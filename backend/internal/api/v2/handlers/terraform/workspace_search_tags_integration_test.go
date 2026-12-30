// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestWorkspaceSearch_EffectiveTagsMatchBatch(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	t.Cleanup(func() {
		if err := tx.Rollback().Error; err != nil {
			t.Errorf("rolling back workspace tag fixtures: %v", err)
		}
	})
	create := func(row any) {
		t.Helper()
		if err := tx.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
	}

	org := models.Organization{Name: "fleet-tags-" + uuid.NewString()[:8]}
	create(&org)
	rng := rand.New(rand.NewPCG(1348, 3))
	keys := []string{"env", "team", "a=b", "a"}
	values := []string{"prod", "dev", "", "b=c"}
	bindings := func(projectID *uuid.UUID, workspaceID *string) {
		for _, key := range keys {
			if rng.IntN(2) != 0 {
				create(&models.TagBinding{
					Key: key, Value: values[rng.IntN(len(values))], ProjectID: projectID, WorkspaceID: workspaceID,
				})
			}
		}
	}
	var projects [4]models.Project
	for i := range projects {
		projects[i] = models.Project{OrganizationID: org.ID, Name: fmt.Sprintf("tags-%d", i)}
		create(&projects[i])
		bindings(&projects[i].ID, nil)
	}
	workspaces := make([]models.Workspace, 200)
	for i := range workspaces {
		ws := &workspaces[i]
		*ws = models.Workspace{ProjectID: projects[i%len(projects)].ID, Name: fmt.Sprintf("fleet-%03d", i)}
		create(ws)
		bindings(nil, &ws.ID)
	}

	ids := make([]string, 0, len(workspaces))
	for _, ws := range workspaces {
		ids = append(ids, ws.ID)
	}
	ownTags, err := repository.NewTagBindingRepository(tx).ListByWorkspaces(ids)
	if err != nil {
		t.Fatal(err)
	}
	effective, err := wsEffectiveTagsBatch(tx, workspaces, ownTags)
	if err != nil {
		t.Fatal(err)
	}
	type testCase struct {
		name   string
		filter repository.WorkspaceSearchFilter
		match  func([]models.TagBinding) bool
	}
	var cases []testCase
	for _, key := range keys {
		hasKey := func(tag models.TagBinding) bool { return tag.Key == key }
		cases = append(cases,
			testCase{"include " + key, repository.WorkspaceSearchFilter{IncludeTagKeys: []string{key}}, func(tags []models.TagBinding) bool { return slices.ContainsFunc(tags, hasKey) }},
			testCase{"exclude " + key, repository.WorkspaceSearchFilter{ExcludeTagKeys: []string{key}}, func(tags []models.TagBinding) bool { return !slices.ContainsFunc(tags, hasKey) }},
		)
		for _, value := range values {
			match := func(tags []models.TagBinding) bool {
				return slices.ContainsFunc(tags, func(tag models.TagBinding) bool {
					return tag.Key == key && tag.Value == value
				})
			}
			cases = append(cases, testCase{
				name:   fmt.Sprintf("key %q value %q", key, value),
				filter: repository.WorkspaceSearchFilter{Tags: []repository.WorkspaceSearchTag{{Key: key, Value: &value}}},
				match:  match,
			})
		}
	}
	repo := repository.NewWorkspaceRepository(tx)
	scope := repository.ReadScope{OrganizationID: org.ID, All: true}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var want []string
			for _, ws := range workspaces {
				if tc.match(effective[ws.ID]) {
					want = append(want, ws.ID)
				}
			}
			page, total, err := repo.Search(scope, tc.filter, len(workspaces), 0)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, row := range page {
				got = append(got, row.ID)
			}
			slices.Sort(want)
			slices.Sort(got)
			if !slices.Equal(got, want) || total != int64(len(want)) {
				t.Errorf("SQL matched %v (total %d), effective tags matched %v", got, total, want)
			}
		})
	}
}
