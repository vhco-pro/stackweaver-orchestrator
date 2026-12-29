// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The API stores the state of an apply that then reports failed, and keeps it with the errored run.
//
//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
)

// An apply is only completed once the state it left is stored.
func TestRunnerCompletion_CompletedApplyNeedsItsStoredState(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	run := f.seedApplyingRun(t)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	// A version another run stored in the same workspace is not this apply's.
	other := f.seedRun(t, f.runnerA1)
	foreign := models.StateVersion{WorkspaceID: run.WorkspaceID, RunID: &other.ID, Version: 1}
	if err := f.db.Create(&foreign).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", foreign.ID).Delete(&models.StateVersion{}) })

	base := "/api/v2/runner/jobs/" + run.ID
	complete := func(status string) jobDataCall {
		return jobDataCall{method: http.MethodPost, path: base + "/complete", body: map[string]any{"runner_id": f.runnerA1.ID.String(), "status": status}}
	}
	status := func() models.RunStatus {
		t.Helper()
		var got models.Run
		if err := f.db.First(&got, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		return got.Status
	}

	if code, _, body := f.doJobData(t, r, "job", complete("completed")); code != http.StatusConflict {
		t.Fatalf("completed apply without a state: %d %s, want 409", code, body)
	}
	// A version that only names the run, as a push may, is not the state this attempt stored.
	named := models.StateVersion{WorkspaceID: run.WorkspaceID, RunID: &run.ID, Version: 2}
	if err := f.db.Create(&named).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", named.ID).Delete(&models.StateVersion{}) })
	if code, _, body := f.doJobData(t, r, "job", complete("completed")); code != http.StatusConflict {
		t.Fatalf("completed apply with only a version that names its run: %d %s, want 409", code, body)
	}
	if err := f.db.Where("id = ?", named.ID).Delete(&models.StateVersion{}).Error; err != nil {
		t.Fatal(err)
	}
	if got := status(); got != models.RunStatusApplying {
		t.Fatalf("run is %s after the refusal, want it still applying so its state can be stored", got)
	}
	if code, _, body := f.doJobData(t, r, "job", jobDataCall{method: http.MethodPost, path: base + "/state", body: f.stateUpload()}); code != http.StatusOK {
		t.Fatalf("state upload: %d %s", code, body)
	}
	if code, _, body := f.doJobData(t, r, "job", complete("completed")); code != http.StatusOK {
		t.Fatalf("completed apply with its state: %d %s", code, body)
	}
	if got := status(); got != models.RunStatusApplied {
		t.Errorf("run is %s, want applied", got)
	}
}

// partialState is what an apply left that created one of its resources.
const partialState = `{
  "version": 4, "terraform_version": "1.13.1", "serial": 3, "lineage": "partial-apply",
  "outputs": {"count": {"value": 1, "type": "number"}},
  "resources": [{"mode": "managed", "type": "terraform_data", "name": "demo", "provider": "provider[\"terraform.io/builtin/terraform\"]", "instances": [{"schema_version": 0, "attributes": {"id": "one"}}]}]
}
`

// A failed apply stores what it changed, and reports failed with or without a state.
func TestRunnerCompletion_FailedApplyKeepsItsState(t *testing.T) {
	for name, upload := range map[string]bool{"state stored": true, "nothing changed": false} {
		t.Run(name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			r, svc := f.jobDataRouter(t)
			run := f.seedApplyingRun(t)
			cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
			if err != nil {
				t.Fatal(err)
			}
			states := state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db), repository.NewWorkspaceRepository(f.db), f.jobDataStore, nil, cs)
			if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
				t.Fatalf("mint: %d", code)
			}
			base := "/api/v2/runner/jobs/" + run.ID
			if upload {
				// The raw file, as the executor sends it.
				if rec := rawPost(t, r, "job", base+"/state", []byte(partialState)); rec.Code != http.StatusOK {
					t.Fatalf("state upload: %d %s", rec.Code, rec.Body.String())
				}
			}
			body := map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "failed", "error_message": "creating the fourth resource"}
			if code, _, answer := f.doJobData(t, r, "job", jobDataCall{method: http.MethodPost, path: base + "/complete", body: body}); code != http.StatusOK {
				t.Fatalf("failed apply: %d %s", code, answer)
			}
			var got models.Run
			if err := f.db.First(&got, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			var versions []models.StateVersion
			if err := f.db.Where("run_id = ?", run.ID).Find(&versions).Error; err != nil {
				t.Fatal(err)
			}
			want := 0
			if upload {
				want = 1
			}
			if got.Status != models.RunStatusErrored || len(versions) != want {
				t.Fatalf("run is %s with %d state versions, want errored with %d", got.Status, len(versions), want)
			}
			for _, v := range versions {
				stored, err := states.GetStateObject(t.Context(), run.WorkspaceID, v.Version)
				if err != nil || string(stored) != partialState {
					t.Errorf("stored state = %q (%v), want exactly the bytes the apply uploaded", stored, err)
				}
			}
		})
	}
}
