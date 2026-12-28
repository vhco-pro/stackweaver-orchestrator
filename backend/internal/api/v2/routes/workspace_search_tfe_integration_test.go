// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
)

func TestWorkspaceSearch_GoTFE(t *testing.T) {
	t.Setenv(settings.EnvTofuDefaultVersion, "1.13.12")
	f := newWorkspaceListFixture(t)
	p := &models.Project{OrganizationID: f.org.ID, Name: "default"}
	other := &models.Project{OrganizationID: f.org.ID, Name: "other"}
	createWorkspaceSearchRow(t, f.db, p)
	createWorkspaceSearchRow(t, f.db, other)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var workspaces []*models.Workspace
	for i, name := range []string{"fleet-zulu", "fleet-echo", "fleet-charlie", "fleet-bravo", "fleet-alpha"} {
		projectID := p.ID
		if i >= 3 {
			projectID = other.ID
		}
		ws := &models.Workspace{ProjectID: projectID, Name: name, CreatedAt: start.Add(time.Duration(i) * time.Minute), UpdatedAt: start.Add(time.Hour)}
		createWorkspaceSearchRow(t, f.db, ws)
		workspaces = append(workspaces, ws)
	}
	a, b, c, d, e := workspaces[0], workspaces[1], workspaces[2], workspaces[3], workspaces[4]
	createWorkspaceSearchRow(t, f.db, &models.Run{
		WorkspaceID: a.ID, Status: models.RunStatusErrored, Operation: models.RunOperationPlanAndApply, CreatedAt: start.Add(time.Hour),
	})
	createWorkspaceSearchRow(t, f.db, &models.StateVersion{WorkspaceID: a.ID, Version: 1, CreatedAt: start.Add(2 * time.Hour)})
	for _, tag := range []*models.TagBinding{
		{ProjectID: &p.ID, Key: "env", Value: "prod"},
		{WorkspaceID: &b.ID, Key: "env", Value: "dev"},
		{WorkspaceID: &c.ID, Key: "exclude", Value: "yes"},
	} {
		createWorkspaceSearchRow(t, f.db, tag)
	}

	t.Run("stock response", func(t *testing.T) {
		rec := f.get(t, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("stock list returned %d: %s", rec.Code, rec.Body)
		}
		var body any
		if err := json.Unmarshal(bytes.ReplaceAll(rec.Body.Bytes(), []byte(f.org.Name), []byte("fleet-list")), &body); err != nil {
			t.Fatal(err)
		}
		// Compare the full stock response, preserving null links and their keys.
		got, err := json.MarshalIndent(normalise(body), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(goldenDir, "workspace-search", "stock.json")
		if *updateGolden {
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(got, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(append(got, '\n'), raw) {
			t.Fatalf("stock response differs from %s:\n%s", path, got)
		}
		doc := readWorkspaceSearch(t, rec)
		for i, row := range doc.Data {
			changeAt := workspaces[i].CreatedAt
			if row.ID == a.ID {
				changeAt = start.Add(2 * time.Hour)
			}
			if !row.Attributes.LatestChangeAt.Equal(changeAt) {
				t.Errorf("workspace %s latest-change-at = %v, want %v", row.ID, row.Attributes.LatestChangeAt, changeAt)
			}
		}
	})

	server := httptest.NewServer(f.router)
	t.Cleanup(server.Close)
	client, err := tfe.NewClient(&tfe.Config{Address: server.URL, Token: f.token, RetryServerErrors: false})
	if err != nil {
		t.Fatal(err)
	}
	checkPage := func(t *testing.T, opts tfe.WorkspaceListOptions, wantTotal int, wantIDs ...string) int {
		t.Helper()
		list, err := client.Workspaces.List(t.Context(), f.org.Name, &opts)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, ws := range list.Items {
			ids = append(ids, ws.ID)
		}
		if list.Pagination == nil || list.TotalCount != wantTotal || !slices.Equal(ids, wantIDs) {
			t.Fatalf("SDK returned IDs %v and pagination %+v, want IDs %v and total %d", ids, list.Pagination, wantIDs, wantTotal)
		}
		return list.NextPage
	}
	for _, tc := range []struct {
		name string
		opts tfe.WorkspaceListOptions
		want []string
	}{
		{"stock SDK list", tfe.WorkspaceListOptions{}, []string{a.ID, b.ID, c.ID, d.ID, e.ID}},
		{"name", tfe.WorkspaceListOptions{Search: "CHARLIE"}, []string{c.ID}},
		{"wildcard", tfe.WorkspaceListOptions{WildcardName: "*ECHO"}, []string{b.ID}},
		{"tags", tfe.WorkspaceListOptions{Tags: "env"}, []string{a.ID, b.ID, c.ID}},
		{"excluded tags", tfe.WorkspaceListOptions{ExcludeTags: "exclude"}, []string{a.ID, b.ID, d.ID, e.ID}},
		{"tag bindings", tfe.WorkspaceListOptions{TagBindings: []*tfe.TagBinding{{Key: "env", Value: "prod"}}}, []string{a.ID, c.ID}},
		{"key-only tag binding", tfe.WorkspaceListOptions{TagBindings: []*tfe.TagBinding{{Key: "env"}}}, []string{a.ID, b.ID, c.ID}},
		{"project", tfe.WorkspaceListOptions{ProjectID: other.ID.String()}, []string{d.ID, e.ID}},
		{"current run status", tfe.WorkspaceListOptions{CurrentRunStatus: "errored"}, []string{a.ID}},
		{"sort", tfe.WorkspaceListOptions{Sort: "name"}, []string{e.ID, d.ID, c.ID, b.ID, a.ID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkPage(t, tc.opts, len(tc.want), tc.want...)
		})
	}
	t.Run("three pages", func(t *testing.T) {
		page := 1
		for i, ids := range [][]string{{a.ID, b.ID}, {c.ID, d.ID}, {e.ID}} {
			opts := tfe.WorkspaceListOptions{Search: "fleet", ListOptions: tfe.ListOptions{PageNumber: page, PageSize: 2}}
			next := checkPage(t, opts, 5, ids...)
			want := []int{2, 3, 0}[i]
			if next != want {
				t.Fatalf("after page %d: next page = %d, want %d", page, next, want)
			}
			page = next
		}
	})
}
