// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

func TestAdminTofuVersionsDecidedRunKeepsItsVersion(t *testing.T) {
	t.Setenv(settings.EnvTofuDefaultVersion, "1.8.5")
	f := setupAgentPrepFixture(t)
	seedRunVersionCatalogue(t, f.db)
	_, admin, routes := installationDefaultRefusalFixture(t)
	adminRouter := routes(f.db)
	setEngineCatalogueEnabled(t, f.db, false, "1.9.4")
	store := newSnapshotStore()
	runnerRouter, svc := f.cacheRouter(t, store)
	old := f.seedNamedCacheEntry(t, store, f.orgA, "tofu", "tofu", "1.9.2", "linux_amd64", []byte("tofu 1.9.2"), time.Now())
	next := f.seedNamedCacheEntry(t, store, f.orgA, "tofu", "tofu", "1.9.4", "linux_amd64", []byte("tofu 1.9.4"), time.Now())
	run := f.seedClaimedPlan(t)
	setEngineWorkspaceVersion(t, f.db, run, "~> 1.9.0")
	queued := &models.Run{
		WorkspaceID: run.WorkspaceID, Status: models.RunStatusPending,
		AgentPoolID: &f.poolA, Operation: models.RunOperationPlanOnly,
	}
	if err := f.db.Create(queued).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(queued) })
	f.checkEngineHandout(t, runnerRouter, svc, run.ID, "decided", old.Version, old.SHA256)
	oldRow, ok := catalogueRow(t, f.db, old.Version)
	if !ok {
		t.Fatal("the decided release is missing from the test catalogue")
	}
	nextRow, ok := catalogueRow(t, f.db, next.Version)
	if !ok {
		t.Fatal("the newer release is missing from the test catalogue")
	}
	const base = "/api/v2/admin/terraform-versions/"
	update := func(id string, enabled bool) {
		t.Helper()
		status, body := storedAsSentCall(t, adminRouter, http.MethodPatch, base+id, admin.ID,
			storedAsSentDocument(t, "terraform-versions", map[string]any{"enabled": enabled}))
		if status != http.StatusOK {
			t.Fatalf("editing catalogue entry: HTTP %d %s", status, body)
		}
	}
	update(nextRow.ID, true)
	update(oldRow.ID, false)
	f.checkEngineHandout(t, runnerRouter, svc, run.ID, "after disable", old.Version, old.SHA256)
	if status, body := storedAsSentCall(t, adminRouter, http.MethodDelete, base+oldRow.ID, admin.ID, ""); status != http.StatusNoContent {
		t.Fatalf("deleting the decided release: HTTP %d %s", status, body)
	}
	f.checkEngineHandout(t, runnerRouter, svc, run.ID, "after delete", old.Version, old.SHA256)
	if got := engineVersionRun(t, f.db, run.ID).EngineVersion; got != old.Version {
		t.Errorf("the decided run stores %q, want %q", got, old.Version)
	}

	runs := repository.NewRunRepository(f.db)
	if _, started, err := runs.ClaimAttempt(t.Context(), queued.ID, f.runnerA1.ID, runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()}); err != nil || !started {
		t.Fatalf("claiming the queued plan: started=%t, %v", started, err)
	}
	f.checkEngineHandout(t, runnerRouter, svc, queued.ID, "new plan", next.Version, next.SHA256)
	if got := engineVersionRun(t, f.db, queued.ID).EngineVersion; got != next.Version {
		t.Errorf("the queued run stores %q, want %q", got, next.Version)
	}
}
