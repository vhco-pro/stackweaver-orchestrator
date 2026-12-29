// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// Only an apply stores a state. The job token of a plan claim is refused on the state route in every
// status its run can have, and the token of the apply claim is accepted.
func TestUploadState_OnlyAnApplyClaimStoresAState(t *testing.T) {
	type phaseCase struct {
		name      string
		operation models.RunOperation
		// after changes the run once the plan's job token exists.
		after func(t *testing.T, f *agentPrepFixture, run *models.Run)
	}
	unclaimedApply := func(t *testing.T, f *agentPrepFixture, run *models.Run) {
		t.Helper()
		// As a confirmed run is: applying, and no launcher has claimed the apply yet.
		if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
			"status": models.RunStatusApplying, "dispatched_at": nil, "runner_id": nil, "plan_completed_at": time.Now(),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	attemptRow := func(t *testing.T, f *agentPrepFixture, run *models.Run, attempt int) {
		t.Helper()
		row := &models.ApplyAttempt{
			ID: uuid.New(), RunID: run.ID, Attempt: attempt, WorkspaceID: run.WorkspaceID, OrganizationID: f.orgA,
			LauncherID: f.runnerA1.ID, StateDeadline: time.Now().Add(time.Hour),
		}
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", row.ID).Delete(&models.ApplyAttempt{}) })
	}
	for _, tc := range []phaseCase{
		{name: "a plan-only run that is planning", operation: models.RunOperationPlanOnly},
		{name: "a run that is planning", operation: models.RunOperationPlanAndApply},
		{name: "applying and unclaimed", operation: models.RunOperationPlanAndApply, after: unclaimedApply},
		// A record belongs to the claim of an apply, which has an attempt number of its own. The plan's
		// token names the plan's attempt and cannot use it.
		{name: "applying and unclaimed, with the record of an earlier apply attempt", operation: models.RunOperationPlanAndApply, after: func(t *testing.T, f *agentPrepFixture, run *models.Run) {
			unclaimedApply(t, f, run)
			attemptRow(t, f, run, 2)
		}},
		{name: "after another claim took the apply", operation: models.RunOperationPlanAndApply, after: func(t *testing.T, f *agentPrepFixture, run *models.Run) {
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
				"status": models.RunStatusApplying, "dispatched_at": time.Now(), "plan_completed_at": time.Now(),
				"attempt": 2, "claimed_phase": "apply", "claimed_run_type": "apply", "phase_attempt": 1,
			}).Error; err != nil {
				t.Fatal(err)
			}
			attemptRow(t, f, run, 2)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			r, svc := f.jobDataRouter(t)
			run := f.seedRun(t, f.runnerA1)
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
				"operation": tc.operation, "dispatched_at": time.Now(), "claimed_phase": "plan", "claimed_run_type": "plan", "phase_attempt": 1,
			}).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateVersion{}) })
			if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan"); code != http.StatusOK {
				t.Fatalf("minting the plan's job token: %d", code)
			}
			if tc.after != nil {
				tc.after(t, f, run)
			}
			var before models.Workspace
			if err := f.db.Select("state_generation").Take(&before, "id = ?", run.WorkspaceID).Error; err != nil {
				t.Fatal(err)
			}
			code, _, body := f.doJobData(t, r, "plan", jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + run.ID + "/state", body: f.stateUpload()})
			if code != http.StatusForbidden {
				t.Errorf("state upload with the plan's job token: %d %s, want 403", code, body)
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

	t.Run("the apply claim's token", func(t *testing.T) {
		f := setupAgentPrepFixture(t)
		r, svc := f.jobDataRouter(t)
		run := f.seedApplyingRun(t)
		if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "apply"); code != http.StatusOK {
			t.Fatalf("minting the apply's job token: %d", code)
		}
		if code, _, body := f.doJobData(t, r, "apply", jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + run.ID + "/state", body: f.stateUpload()}); code != http.StatusOK {
			t.Errorf("state upload with the apply's job token: %d %s, want 200", code, body)
		}
	})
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
