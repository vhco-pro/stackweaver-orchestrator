// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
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

// However many older runs only wait, a run that still needs a pool or its configuration is on the next
// page, so nobody's queue keeps another workspace's run from being dispatched.
func TestListForDispatch_WaitingRunsDoNotHideOnesThatNeedDispatch(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "page-" + sfx}
	pool := models.NewHostedPool(org.ID)
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "page-" + sfx}
	ws := &models.Workspace{ProjectID: proj.ID, Name: "page-" + sfx, ExecutionMode: "remote"}
	for _, obj := range []any{org, pool, proj, ws} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		db.Where("workspace_id = ?", ws.ID).Delete(&models.Run{})
		db.Where("workspace_id = ?", ws.ID).Delete(&models.ConfigurationVersion{})
		db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})
	add := func(pool *uuid.UUID, cv *string) string {
		t.Helper()
		run := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly, AgentPoolID: pool, ConfigurationVersionID: cv}
		if err := db.Create(run).Error; err != nil {
			t.Fatal(err)
		}
		return run.ID
	}
	for range 11 {
		add(&pool.ID, nil)
	}
	fetching := &models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs"}
	if err := db.Create(fetching).Error; err != nil {
		t.Fatal(err)
	}
	want := []string{add(nil, nil), add(&pool.ID, &fetching.ID)}

	// The page is as large as the number of runs, here and of anything else in this database, that need
	// dispatch now, so a run that only waits has no place on it.
	var needing int
	for limit := 2; ; limit++ {
		runs, err := repository.NewRunRepository(db).ListForDispatch(limit)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]string, 0, len(runs))
		for _, r := range runs {
			got = append(got, r.ID)
		}
		if slices.Contains(got, want[0]) && slices.Contains(got, want[1]) {
			needing = limit
			break
		}
		if len(runs) < limit {
			t.Fatalf("the runs that need dispatch are not listed at all: %v", got)
		}
		var waiting int64
		if err := db.Model(&models.Run{}).Where("id IN ? AND workspace_id = ? AND id NOT IN ?", got, ws.ID, want).Count(&waiting).Error; err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			t.Fatalf("with %d places a waiting run is listed before one that needs dispatch", limit)
		}
	}
	t.Logf("both runs are on a page of %d", needing)

	// Runs whose dispatch keeps failing stay on the list. More of them than fit a page do not keep a
	// newer run off every page.
	for range dispatchPage + 10 {
		add(nil, nil)
	}
	last := add(nil, nil)
	for range 100 {
		runs, err := repository.NewRunRepository(db).ListForDispatch(dispatchPage)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(runs, func(r models.Run) bool { return r.ID == last }) {
			return
		}
	}
	t.Error("a run behind a page of failing ones was on none of 100 pages")
}
