// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestSavedPlanClaimDoesNotHoldState(t *testing.T) {
	for _, anotherRunHoldsState := range []bool{false, true} {
		name := "empty workspace"
		if anotherRunHoldsState {
			name = "another run holds state"
		}
		t.Run(name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			startRouter, _ := f.attemptRouter()
			dataRouter, keys := f.jobDataRouter(t)
			run := f.seedRunWithConfig(t, f.jobDataStore, gzTar(t, map[string]string{"main.tf": ""}))
			if err := f.db.Model(run).Updates(map[string]any{
				"status": models.RunStatusPending, "operation": models.RunOperationPlanAndApply, "save_plan": true,
				"attempt": 0, "claimed_phase": "", "claimed_run_type": "", "phase_attempt": 0, "dispatched_at": nil,
			}).Error; err != nil {
				t.Fatal(err)
			}
			if anotherRunHoldsState {
				f.holdState(t, &models.Run{
					ID: "run-" + uuid.NewString()[:8], WorkspaceID: run.WorkspaceID, Operation: models.RunOperationPlanAndApply,
				})
			}
			offer, eligible, err := repository.NewRunnerRepository(f.db).PrepareOffer(t.Context(), f.runnerA1.ID,
				runnercontract.PendingJob{JobID: run.ID, JobType: string(models.JobTypeTofuRun)})
			if err != nil || !eligible || offer.Phase != "plan" {
				t.Fatalf("preparing the saved plan offer: phase %q, eligible %t, %v", offer.Phase, eligible, err)
			}
			base := "/api/v2/runner/jobs/" + run.ID
			rec := runnerDo(t, startRouter, "a1", http.MethodPost, base+"/start", runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()})
			if rec.Code != http.StatusOK {
				t.Fatalf("claiming the saved plan: %d %s", rec.Code, rec.Body.String())
			}
			var claimed models.Run
			if err := f.db.Take(&claimed, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			var locks int64
			if err := f.db.Model(&models.StateLock{}).Where("workspace_id = ? AND lock_id = ?", run.WorkspaceID, repository.RunStateLockID(run.ID)).Count(&locks).Error; err != nil {
				t.Fatal(err)
			}
			if locks != 0 || claimed.HoldsState {
				t.Fatalf("saved plan claim has %d state locks and holds_state=%t", locks, claimed.HoldsState)
			}
			if code, token := f.mintJobToken(t, dataRouter, keys, "a1", run.ID, "saved-plan"); code != http.StatusOK || token.Attempt != claimed.Attempt {
				t.Fatalf("minting the claim's job token: status %d, attempt %d", code, token.Attempt)
			}
			collectPlanInputs(t, dataRouter, "saved-plan", run.ID)
			plan := providerLockPlan(t, "")
			rec = rawPost(t, dataRouter, "saved-plan", base+"/plan", plan)
			if rec.Code != http.StatusOK {
				t.Fatalf("uploading the binary plan: %d %s", rec.Code, rec.Body.String())
			}
			artifact, found, err := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, claimed.Attempt)
			sum := sha256.Sum256(plan)
			if err != nil || !found || artifact.Input.WorkspaceID != run.WorkspaceID ||
				artifact.Input.Attempt != claimed.Attempt || !bytes.Equal(artifact.Digest, sum[:]) {
				t.Fatalf("reading the artifact and its plan input: %+v, found %t, %v", artifact, found, err)
			}
			rec = runnerDo(t, dataRouter, "saved-plan", http.MethodPost, base+"/state", f.stateUpload())
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "a state is stored by the apply of a run") {
				t.Fatalf("uploading state with the plan claim: %d %s", rec.Code, rec.Body.String())
			}
			if versions := f.stateVersions(t, run.WorkspaceID); versions != 0 {
				t.Fatalf("saved plan uploaded %d state versions", versions)
			}
		})
	}
}
