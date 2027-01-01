// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestRunnerMutationAdmission_StaleApply(t *testing.T) {
	for _, name := range []string{"first apply", "requeued", "other refusal"} {
		t.Run(name, func(t *testing.T) { testMutationPreparation(t, nil, false, false, name) })
	}
}

func TestRunnerArtifacts_StaleApply(t *testing.T) {
	for _, name := range []string{"before artifacts", "before artifacts unguarded", "before artifacts requeued"} {
		t.Run(name, func(t *testing.T) { testMutationPreparation(t, nil, false, false, name) })
	}
}

// watchStaleApplyHandoff verifies the wake can see the discard from a separate connection.
func (f *agentPrepFixture) watchStaleApplyHandoff(t *testing.T, run *models.Run) func(bool) {
	t.Helper()
	pool := *f.runnerA3.AgentPoolID
	follower := &models.Run{
		WorkspaceID: run.WorkspaceID, AgentPoolID: &pool, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
	}
	if err := f.db.Create(follower).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(follower).Error; err != nil {
			t.Error(err)
		}
	})
	woke := false
	repository.SetRunWaker(func(id uuid.UUID, _ bool) {
		if id != pool {
			return
		}
		woke = true
		var stored models.Run
		if err := f.db.Take(&stored, "id = ?", run.ID).Error; err != nil || stored.Status != models.RunStatusDiscarded || stored.HoldsState {
			t.Errorf("follower woke before discard and release committed: %s, holds state %t, %v", stored.Status, stored.HoldsState, err)
		}
	})
	t.Cleanup(func() { repository.SetRunWaker(nil) })
	return func(want bool) {
		t.Helper()
		if woke != want {
			t.Errorf("follower pool woke = %t, want %t", woke, want)
		}
		repository.SetRunWaker(nil)
	}
}

func checkMutationAdmissionRefusal(t *testing.T, f *agentPrepFixture, router *gin.Engine, run *models.Run, base string, prepared runnercontract.MutationPreparation, sign func(runnercontract.MutationPreparation) runnercontract.MutationAdmissionRequest, refusal string) {
	t.Helper()
	var wantVersions int64
	if refusal == "other refusal" {
		prepared.State.Generation++
	} else {
		version := models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1}
		if err := f.db.Create(&version).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(&version).Error; err != nil {
				t.Error(err)
			}
		})
		wantVersions = 1
	}

	checkWake := f.watchStaleApplyHandoff(t, run)
	rec := runnerDo(t, router, "apply-job", http.MethodPost, base+"/admit-mutation", sign(prepared))
	checkWake(refusal == "first apply")
	if rec.Code != http.StatusConflict || errorCode(t, rec.Body.Bytes()) != "mutation_admission_refused" {
		t.Fatalf("admission = HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var stored models.Run
	if err := f.db.Take(&stored, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	first := refusal == "first apply"
	if first && (stored.Status != models.RunStatusDiscarded || stored.CompletedAt == nil || stored.StatusDetail != "Discarded: the workspace state changed after this plan was made.") {
		t.Errorf("stale first apply = %s, %q, completed %v", stored.Status, stored.StatusDetail, stored.CompletedAt)
	}
	if first {
		wantApplyNeverStarted(t, f.db, run.ID, prepared.Attempt)
	}
	completion := runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Status: "failed", Attempt: prepared.Attempt, Phase: "apply", ErrorMessage: "admission refused",
	}
	rec = runnerDo(t, router, "apply-job", http.MethodPost, base+"/complete", completion)
	wantCode, wantStatus := http.StatusOK, models.RunStatusErrored
	if first {
		wantCode, wantStatus = http.StatusForbidden, models.RunStatusDiscarded
	}
	if rec.Code != wantCode {
		t.Errorf("failure report = HTTP %d, want %d", rec.Code, wantCode)
	}
	var final models.Run
	if err := f.db.Take(&final, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if final.Status != wantStatus || (first && (final.StatusDetail != stored.StatusDetail || final.ErrorMessage != stored.ErrorMessage)) {
		t.Errorf("final run = %s, %q, error %q, want %s", final.Status, final.StatusDetail, final.ErrorMessage, wantStatus)
	}
	var holds, versions int64
	if err := f.db.Model(&models.RunnerMutationAttempt{}).Where("run_id = ?", run.ID).Count(&holds).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", run.WorkspaceID).Count(&versions).Error; err != nil {
		t.Fatal(err)
	}
	if holds != 0 || versions != wantVersions {
		t.Errorf("holds = %d, state versions = %d, want 0 and %d", holds, versions, wantVersions)
	}
}
