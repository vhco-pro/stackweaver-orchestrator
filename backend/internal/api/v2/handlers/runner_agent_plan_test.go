// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the saved-plan round trip (#933, D2, AC6, AC73): the plan job uploads
// plan.out, the API finalizes a sealed object for the claim, and the apply job's artifacts point at
// the download route, which returns the plaintext to that job's token only.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestSavedPlan

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
)

func (f *agentPrepFixture) planRouter(t *testing.T, store *snapshotStore) (*gin.Engine, *apikey.Service, *crypto.CryptoService) {
	t.Helper()
	cs := legacy.Keyring(t)
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	states := state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db), repository.NewWorkspaceRepository(f.db), store, nil, cs)
	h := &RunnerAgentHandler{
		db:             f.db,
		runnerRepo:     repository.NewRunnerRepository(f.db),
		apiKeyService:  svc,
		ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		storageClient:  store,
		cryptoService:  cs,
		stateService:   states,
	}
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.POST("/jobs/:id/plan", middleware.JobData(), h.UploadPlan)
		authed.GET("/jobs/:id/plan", middleware.JobData(), h.DownloadPlan)
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
	}), svc, cs
}

func rawPost(t *testing.T, r *gin.Engine, key, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Test-Key", key)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func collectPlanInputs(t *testing.T, r *gin.Engine, key, runID string) runnercontract.TofuArtifacts {
	t.Helper()
	rec := runnerDo(t, r, key, http.MethodGet, "/api/v2/runner/jobs/"+runID+"/artifacts", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("fetching planning inputs: status %d, response %s", rec.Code, rec.Body.String())
	}
	var artifacts runnercontract.TofuArtifacts
	if err := json.Unmarshal(rec.Body.Bytes(), &artifacts); err != nil {
		t.Fatal(err)
	}
	if artifacts.StateInput == nil {
		t.Fatal("planning inputs lack an exact state binding")
	}
	return artifacts
}

func (f *agentPrepFixture) startSavedPlanApply(t *testing.T, r *gin.Engine, svc *apikey.Service, runID string) {
	t.Helper()
	if err := f.db.Model(&models.Run{}).Where("id = ?", runID).Updates(map[string]any{
		"status": models.RunStatusApplying, "attempt": 2, "operation": models.RunOperationPlanAndApply,
		"dispatched_at": time.Now(), "claimed_phase": "apply", "claimed_run_type": "apply", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, r, svc, "a1", runID, "apply-job"); code != http.StatusOK {
		t.Fatalf("minting apply job token: %d", code)
	}
}

func TestSavedPlan_RoundTrip(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc, cs := f.planRouter(t, store)
	run := f.seedRun(t, f.runnerA1)
	legacyPlan := legacy.Values(t)["bound saved plans"]
	plan := []byte(legacyPlan.Plaintext)

	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan-job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	originalInput := collectPlanInputs(t, r, "plan-job", run.ID).StateInput
	invocation, engine := strings.Repeat("a", 64), strings.Repeat("b", 64)
	slowRunnerUpload(t, r, "/api/v2/runner/jobs/"+run.ID+"/plan", "plan-job", plan,
		map[string]string{runnercontract.PlanInvocationHeader: invocation, runnercontract.PlanEngineHeader: engine})

	artifact, found, err := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1)
	if err != nil || !found {
		t.Fatalf("the saved plan had no finalized object binding: found=%v err=%v", found, err)
	}
	raw, err := store.Get(t.Context(), artifact.ObjectKey())
	if err != nil {
		t.Fatalf("no object at the finalized plan binding: %v", err)
	}
	if bytes.Contains(raw, []byte("hunter2")) || bytes.Equal(raw, plan) {
		t.Fatal("the stored plan is readable as plaintext")
	}
	if opened, err := cs.DecryptAtRest(raw, nil); err != nil || !bytes.Equal(opened, plan) {
		t.Fatalf("the stored plan does not open with the at-rest helper: %v", err)
	}

	legacy.CheckSealed(t, cs, string(raw))
	if err := store.Put(t.Context(), artifact.ObjectKey(), []byte(legacyPlan.Ciphertext)); err != nil {
		t.Fatal("storing the legacy bound plan fixture")
	}

	// The apply phase: a new claim, a new attempt, a new token.
	f.startSavedPlanApply(t, r, svc, run.ID)
	rec := runnerDo(t, r, "apply-job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/artifacts", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply artifacts: %d (%s)", rec.Code, rec.Body.String())
	}
	var arts runnercontract.TofuArtifacts
	if err := json.Unmarshal(rec.Body.Bytes(), &arts); err != nil {
		t.Fatal(err)
	}
	if arts.Plan == nil || arts.Plan.Path != "/api/v2/runner/jobs/"+run.ID+"/plan" || arts.Plan.SHA256 == "" ||
		arts.Plan.SizeBytes != int64(len(plan)) || arts.Plan.StateInput == nil || *arts.Plan.StateInput != *originalInput ||
		arts.Plan.InvocationSHA256 != invocation || arts.Plan.EngineSHA256 != engine {
		t.Fatalf("apply artifacts plan descriptor = %+v", arts.Plan)
	}

	got := runnerDo(t, r, "apply-job", http.MethodGet, arts.Plan.Path, nil)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), plan) {
		t.Fatalf("download: %d, %d bytes, want the plan back", got.Code, got.Body.Len())
	}
	// The plan job's token belongs to an earlier attempt and reads nothing.
	if stale := runnerDo(t, r, "plan-job", http.MethodGet, arts.Plan.Path, nil); stale.Code != http.StatusForbidden {
		t.Errorf("download with the plan attempt's token: %d, want 403", stale.Code)
	}
}

func TestSavedPlan_UploadOnlyWhilePlanning(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc, _ := f.planRouter(t, newSnapshotStore())
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
		"status": models.RunStatusApplying, "operation": models.RunOperationPlanAndApply,
		"dispatched_at": time.Now(), "claimed_phase": "apply", "claimed_run_type": "apply", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	if rec := rawPost(t, r, "job", "/api/v2/runner/jobs/"+run.ID+"/plan", []byte("x")); rec.Code != http.StatusConflict {
		t.Errorf("uploading a plan during the apply: %d, want 409", rec.Code)
	}
}

func TestSavedPlan_RejectsDifferentReplayForSameAttempt(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc, cs := f.planRouter(t, store)
	run := f.seedRun(t, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan-job"); code != http.StatusOK {
		t.Fatalf("minting job token: %d", code)
	}
	collectPlanInputs(t, r, "plan-job", run.ID)
	path := "/api/v2/runner/jobs/" + run.ID + "/plan"
	original := []byte("PK\x03\x04 original synthetic plan")
	for i := 0; i < 2; i++ {
		if rec := rawPost(t, r, "plan-job", path, original); rec.Code != http.StatusOK {
			t.Fatalf("uploading or retrying the original plan: status %d, response %s", rec.Code, rec.Body.String())
		}
	}
	if rec := rawPost(t, r, "plan-job", path, []byte("PK\x03\x04 different synthetic plan")); rec.Code != http.StatusConflict {
		t.Fatalf("replacing the plan for the same attempt: status %d, want 409", rec.Code)
	}
	objects, err := store.List(t.Context(), models.RunStoragePrefix(run.ID))
	if err != nil || len(objects) != 1 {
		t.Fatalf("listing original attempt's objects: count=%d, error=%v", len(objects), err)
	}
	sealed, err := store.Get(t.Context(), objects[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cs.DecryptAtRest(sealed, nil)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("the stored plan changed after a conflicting retry: length=%d, error=%v", len(got), err)
	}
}

func TestSavedPlan_RefusedFinalizationKeepsOnlyPreviouslyBoundObjects(t *testing.T) {
	for _, bound := range []bool{false, true} {
		name := "new upload"
		if bound {
			name = "retry of a finalized upload"
		}
		t.Run(name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			store := newSnapshotStore()
			router, keys, _ := f.planRouter(t, store)
			run := f.seedRun(t, f.runnerA1)
			if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != http.StatusOK {
				t.Fatalf("minting job token: status %d", code)
			}
			collectPlanInputs(t, router, "plan-job", run.ID)
			path := "/api/v2/runner/jobs/" + run.ID + "/plan"
			plan := []byte("PK\x03\x04 synthetic saved plan")
			var wantKey string
			if bound {
				if rec := rawPost(t, router, "plan-job", path, plan); rec.Code != http.StatusOK {
					t.Fatalf("finalizing initial upload: status %d, response %s", rec.Code, rec.Body.String())
				}
				artifact, found, err := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1)
				if err != nil || !found {
					t.Fatalf("loading finalized plan: found=%v err=%v", found, err)
				}
				wantKey = artifact.ObjectKey()
			}
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).
				UpdateColumn("state_generation", 1).Error; err != nil {
				t.Fatal(err)
			}
			if rec := rawPost(t, router, "plan-job", path, plan); rec.Code != http.StatusConflict {
				t.Fatalf("upload after state moved: status %d, response %s, want 409", rec.Code, rec.Body.String())
			}
			objects, err := store.List(t.Context(), models.RunStoragePrefix(run.ID))
			if err != nil {
				t.Fatal(err)
			}
			if !bound && len(objects) != 0 {
				t.Fatalf("refused upload left %d objects, want 0", len(objects))
			}
			if bound && (len(objects) != 1 || objects[0].Key != wantKey) {
				t.Fatalf("objects after refused retry = %v, want only %q", objects, wantKey)
			}
		})
	}
}

func TestSavedPlan_RejectsChangedPlanningState(t *testing.T) {
	for _, present := range []bool{true, false} {
		name := "state created and deleted after planning an empty workspace"
		if present {
			name = "same serial and version with different bytes"
		}
		t.Run(name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			store := newSnapshotStore()
			r, svc, _ := f.planRouter(t, store)
			run := f.seedRun(t, f.runnerA1)
			current := models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateVersion{}) })
			key := models.StateObjectKey(run.WorkspaceID, 1)
			if present {
				if err := f.db.Create(&current).Error; err != nil {
					t.Fatal(err)
				}
				if err := store.Put(t.Context(), key, []byte(`{"version":4,"serial":1,"lineage":"same","outputs":{},"resources":[]}`)); err != nil {
					t.Fatal(err)
				}
			}
			if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan-job"); code != http.StatusOK {
				t.Fatalf("minting plan job token: %d", code)
			}
			collectPlanInputs(t, r, "plan-job", run.ID)
			path := "/api/v2/runner/jobs/" + run.ID
			if rec := rawPost(t, r, "plan-job", path+"/plan", []byte("PK\x03\x04 synthetic saved plan")); rec.Code != http.StatusOK {
				t.Fatalf("finalizing saved plan: %d %s", rec.Code, rec.Body.String())
			}
			if present {
				replacement := []byte(`{"version":4,"serial":1,"lineage":"same","outputs":{"x":{"value":"changed"}},"resources":[]}`)
				if err := store.Put(t.Context(), key, replacement); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := f.db.Create(&current).Error; err != nil {
					t.Fatal(err)
				}
				if err := f.db.Delete(&current).Error; err != nil {
					t.Fatal(err)
				}
			}
			f.startSavedPlanApply(t, r, svc, run.ID)
			if rec := runnerDo(t, r, "apply-job", http.MethodGet, path+"/artifacts", nil); rec.Code != http.StatusConflict {
				t.Fatalf("fetching apply artifacts with different state: %d, want 409", rec.Code)
			}
		})
	}
}

// TestSavedPlan_UnboundPlanThatDoesNotOpenIsRefused pins the terminal prefix through the reader
// of a saved plan with no finalized binding, the one plan reader that accepts a payload stored
// before encryption at rest. A stored plan that carries the envelope prefix and does not open is
// an error and is never served: a truncated envelope is not base64 text, so the legacy check alone
// would hand it to the apply job as the plan.
func TestSavedPlan_UnboundPlanThatDoesNotOpenIsRefused(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc, cs := f.planRouter(t, store)
	plan := []byte("PK\x03\x04 a saved plan with a sensitive value: hunter2")

	other, err := crypto.NewCryptoService([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.EncryptAtRest(plan)
	if err != nil {
		t.Fatal(err)
	}
	good, err := cs.EncryptAtRest(plan)
	if err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(good)
	at := len(flipped) - 6
	if flipped[at] == 'A' {
		flipped[at] = 'B'
	} else {
		flipped[at] = 'A'
	}

	run := f.seedRun(t, f.runnerA1)
	f.startSavedPlanApply(t, r, svc, run.ID)
	path := "/api/v2/runner/jobs/" + run.ID + "/plan"

	// The reader itself works: the same run serves a plan that opens.
	if err := store.Put(t.Context(), planFileKey(run.ID), good); err != nil {
		t.Fatal(err)
	}
	if got := runnerDo(t, r, "apply-job", http.MethodGet, path, nil); got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), plan) {
		t.Fatalf("a plan that opens: %d, %d bytes; want the plan back", got.Code, got.Body.Len())
	}

	legacyPlan := legacy.Values(t)["fixed saved plans"]
	if err := store.Put(t.Context(), planFileKey(run.ID), []byte(legacyPlan.Ciphertext)); err != nil {
		t.Fatal("storing the legacy fixed plan fixture")
	}
	if got := runnerDo(t, r, "apply-job", http.MethodGet, path, nil); got.Code != http.StatusOK || got.Body.String() != legacyPlan.Plaintext {
		t.Fatalf("the legacy fixed plan did not open, status %d", got.Code)
	}

	for name, stored := range map[string][]byte{
		"a key that is not held": foreign,
		"a truncated envelope":   good[:crypto.EnvelopeOverhead+7],
		"a seal that fails":      flipped,
	} {
		t.Run(name, func(t *testing.T) {
			if err := store.Put(t.Context(), planFileKey(run.ID), stored); err != nil {
				t.Fatal(err)
			}
			got := runnerDo(t, r, "apply-job", http.MethodGet, path, nil)
			// The conflict has to come from the plan that does not open, not from another check of the run.
			const reason = "The saved plan cannot be opened"
			if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), reason) {
				t.Fatalf("download: %d %s, want 409 with %q", got.Code, got.Body, reason)
			}
			var recorded string
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Pluck("status_detail", &recorded).Error; err != nil || !strings.HasPrefix(recorded, reason) {
				t.Fatalf("the run records %q, %v; want %q", recorded, err, reason)
			}
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).UpdateColumn("status_detail", "").Error; err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(got.Body.Bytes(), stored) || bytes.Contains(got.Body.Bytes(), []byte("sw1:")) {
				t.Fatal("the response carries the stored payload")
			}
		})
	}
}
