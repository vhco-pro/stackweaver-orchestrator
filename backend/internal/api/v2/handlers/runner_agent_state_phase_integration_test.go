// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The state route takes a state from the apply of a run. The job token of a plan claim is refused
// there, and the token of an apply claim, also the apply of a destroy, is accepted.
func TestUploadState_TakesAStateFromAnApplyOnly(t *testing.T) {
	upload := func(f *agentPrepFixture, runID string) jobDataCall {
		return jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + runID + "/state", body: f.stateUpload()}
	}
	for _, operation := range []models.RunOperation{models.RunOperationPlanOnly, models.RunOperationPlanAndApply, models.RunOperationDestroy} {
		t.Run("the plan of a "+string(operation)+" run", func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			r, svc := f.jobDataRouter(t)
			run := f.seedRun(t, f.runnerA1)
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
				"operation": operation, "dispatched_at": time.Now(), "claimed_phase": "plan", "phase_attempt": 1,
			}).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateVersion{}) })
			if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan"); code != http.StatusOK {
				t.Fatalf("minting the plan's job token: %d", code)
			}
			var before models.Workspace
			if err := f.db.Select("state_generation").Take(&before, "id = ?", run.WorkspaceID).Error; err != nil {
				t.Fatal(err)
			}
			if code, _, body := f.doJobData(t, r, "plan", upload(f, run.ID)); code != http.StatusForbidden || !strings.Contains(body, stateNeedsApplyClaim) {
				t.Errorf("state upload with the plan's job token: %d %s, want 403 saying %q", code, body, stateNeedsApplyClaim)
			}
			var versions int64
			if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", run.WorkspaceID).Count(&versions).Error; err != nil || versions != 0 {
				t.Errorf("%d state versions after the refusal (%v), want none", versions, err)
			}
			var after models.Workspace
			if err := f.db.Select("state_generation").Take(&after, "id = ?", run.WorkspaceID).Error; err != nil || after.StateGeneration != before.StateGeneration {
				t.Errorf("state generation %d after the refusal (%v), want it left at %d", after.StateGeneration, err, before.StateGeneration)
			}
			if objects, err := f.jobDataStore.List(t.Context(), models.WorkspaceStoragePrefix(run.WorkspaceID)+"state/"); err != nil || len(objects) != 0 {
				t.Errorf("state objects after the refusal: %v (%v), want none", objects, err)
			}
		})
	}
	for _, operation := range []models.RunOperation{models.RunOperationPlanAndApply, models.RunOperationDestroy} {
		t.Run("the apply of a "+string(operation)+" run", func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			r, svc := f.jobDataRouter(t)
			run := f.seedApplyingRun(t)
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
				"operation": operation, "claimed_run_type": runnercontract.ExecutableRunType(operation, "apply"),
			}).Error; err != nil {
				t.Fatal(err)
			}
			if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "apply"); code != http.StatusOK {
				t.Fatalf("minting the apply's job token: %d", code)
			}
			if code, _, body := f.doJobData(t, r, "apply", upload(f, run.ID)); code != http.StatusOK {
				t.Errorf("state upload with the apply's job token: %d %s, want 200", code, body)
			}
		})
	}
}

func TestUploadState_ConflictingLineage(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	run := f.seedApplyingRun(t)
	serial := 0
	current := &models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1, Serial: &serial, Lineage: "other"}
	if err := f.db.Create(current).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateVersion{}) })
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "apply"); code != http.StatusOK {
		t.Fatalf("minting the apply's job token: %d", code)
	}
	code, _, body := f.doJobData(t, r, "apply", jobDataCall{
		method: http.MethodPost, path: "/api/v2/runner/jobs/" + run.ID + "/state", body: f.stateUpload(),
	})
	if code != http.StatusConflict || !strings.Contains(body, "lineage") {
		t.Fatalf("uploading a different lineage: got %d %s, want 409 naming lineage", code, body)
	}
}
