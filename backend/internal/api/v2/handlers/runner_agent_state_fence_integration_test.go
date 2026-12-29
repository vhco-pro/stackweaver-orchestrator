// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// fenceFixture is an apply whose launcher holds a job token, with the state service an operator's
// changes go through.
type fenceFixture struct {
	*agentPrepFixture
	r     *gin.Engine
	state *state.Service
	store *storagetest.Memory
	run   *models.Run
}

// fenceState is a state file with one resource named after who wrote it.
func fenceState(serial int, writer string) []byte {
	return []byte(`{"version":4,"serial":` + strconv.Itoa(serial) + `,"lineage":"fence","outputs":{},"resources":[{"mode":"managed","type":"terraform_data","name":"` + writer +
		`","instances":[{"attributes":{"id":"` + writer + `"}}]},{"mode":"managed","type":"terraform_data","name":"shared","instances":[{"attributes":{"id":"shared"}}]}]}`)
}

// setupFence seeds a workspace with baseline state versions, then an apply that was claimed at the
// workspace's generation after them and whose launcher holds the job token "job".
func setupFence(t *testing.T, baseline ...int) *fenceFixture {
	t.Helper()
	return setupFenceWithIndex(t, false, baseline...)
}

func setupFenceWithIndex(t *testing.T, index bool, baseline ...int) *fenceFixture {
	t.Helper()
	f := setupAgentPrepFixture(t)
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	store := storagetest.NewMemory()
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db: f.db, runnerRepo: repository.NewRunnerRepository(f.db), jobExecRepo: repository.NewRunnerJobExecutionRepository(f.db),
		apiKeyService: keys, ansibleJobRepo: repository.NewAnsibleJobRepository(f.db), playbookRepo: repository.NewAnsiblePlaybookRepository(f.db),
		vcsRegistry: vcs.NewProviderRegistry(nil, nil, nil, nil), storageClient: store, cryptoService: cs,
	}
	var materializer *state.Materializer
	if index {
		materializer = state.NewMaterializer(repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db), cs)
	}
	h.stateService = state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db), repository.NewWorkspaceRepository(f.db), store, materializer, cs)
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.POST("/jobs/:id/state", middleware.JobData(), h.UploadState)
	})
	run := f.seedApplyingRun(t)
	t.Cleanup(func() {
		f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateVersion{})
		f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateObjectDisposal{})
		f.db.Where("run_id = ?", run.ID).Delete(&models.ApplyAttempt{})
	})
	fx := &fenceFixture{agentPrepFixture: f, r: r, state: h.stateService, store: store, run: run}
	// The baseline is older than the claim: an apply that holds the state lets nobody else write one.
	fx.setHold(t, false)
	for _, serial := range baseline {
		fx.operatorSave(t, serial, "baseline", nil)
	}
	fx.setHold(t, true)
	// The claim: the attempt may write on the state its plan was made from.
	attempt := &models.ApplyAttempt{
		ID: uuid.New(), RunID: run.ID, Attempt: 1, WorkspaceID: run.WorkspaceID, OrganizationID: f.orgA, LauncherID: f.runnerA1.ID,
		StartingGeneration: fx.generation(t), StateDeadline: time.Now().Add(time.Hour),
	}
	if err := f.db.Create(attempt).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, r, keys, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	return fx
}

func (f *fenceFixture) setHold(t *testing.T, holds bool) {
	t.Helper()
	if err := f.db.Model(&models.Run{}).Where("id = ?", f.run.ID).Update("holds_state", holds).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *fenceFixture) generation(t *testing.T) int64 {
	t.Helper()
	var ws models.Workspace
	if err := f.db.Select("state_generation").Take(&ws, "id = ?", f.run.WorkspaceID).Error; err != nil {
		t.Fatal(err)
	}
	return ws.StateGeneration
}

// operatorSave stores a state as a push does, naming runID when it is given.
func (f *fenceFixture) operatorSave(t *testing.T, serial int, writer string, runID *string) {
	t.Helper()
	var data map[string]any
	if err := json.Unmarshal(fenceState(serial, writer), &data); err != nil {
		t.Fatal(err)
	}
	if _, err := f.state.SaveState(t.Context(), f.run.WorkspaceID, data, runID, "", ""); err != nil {
		t.Fatalf("the operator's push: %v", err)
	}
}

// current returns the bytes of the workspace's current state, or nil when it has none.
func (f *fenceFixture) current(t *testing.T) []byte {
	t.Helper()
	latest, err := repository.NewStateVersionRepository(f.db).GetLatest(f.run.WorkspaceID)
	if err != nil {
		return nil
	}
	raw, err := f.state.ReadVersionObject(t.Context(), latest.ID)
	if err != nil {
		t.Fatalf("reading the current state: %v", err)
	}
	return raw
}

func (f *fenceFixture) versions(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.run.WorkspaceID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fenceFixture) objects(t *testing.T) int {
	t.Helper()
	list, err := f.store.List(t.Context(), models.WorkspaceStoragePrefix(f.run.WorkspaceID))
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

// upload sends the apply's state as an executor does: the raw file, its sequence and its digest.
func (f *fenceFixture) upload(t *testing.T, sequence int, body []byte) (code int, errorCodeOf string, version int) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+f.run.ID+"/state", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Test-Key", "job")
	req.Header.Set(runnercontract.StateSequenceHeader, strconv.Itoa(sequence))
	digest := sha256.Sum256(body)
	req.Header.Set(runnercontract.StateDigestHeader, hex.EncodeToString(digest[:]))
	rec := httptest.NewRecorder()
	f.r.ServeHTTP(rec, req)
	var saved StateVersionSavedResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &saved)
	return rec.Code, errorCode(t, rec.Body.Bytes()), saved.Version
}

func TestUploadState_LargeDocumentAllocations(t *testing.T) {
	f := setupFenceWithIndex(t, true, 1)
	for _, invalid := range []string{
		`{"serial":2,"lineage":"fence","resources":[{}]} {}`,
		`{"serial":2,"lineage":"fence","resources":[1e1000]}`,
	} {
		status, code, _ := f.upload(t, 1, []byte(invalid))
		if status != http.StatusBadRequest || code != runnercontract.ErrorCodeStateInvalid {
			t.Fatalf("uploading an invalid state: HTTP %d (%s)", status, code)
		}
	}
	if got := f.versions(t); got != 1 {
		t.Fatalf("versions after invalid uploads: got %d, want 1", got)
	}
	raw := []byte(`{"serial":2,"lineage":"fence","outputs":{"number":{"type":"number","value":9007199254740993},"secret":{"sensitive":true,"value":"s"}},"resources":[{"type":"terraform_data","name":"items","instances":[` +
		strings.Repeat(`{},`, 1<<20) + `{}]}]}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	status, code, version := f.upload(t, 1, raw)
	runtime.ReadMemStats(&after)
	if status != http.StatusOK && status != http.StatusCreated {
		t.Fatalf("uploading state: HTTP %d (%s)", status, code)
	}
	if version != 2 || !bytes.Equal(f.current(t), raw) {
		t.Fatalf("uploading state: version %d, want version 2 with the uploaded bytes", version)
	}
	stored, err := f.state.GetLatestState(t.Context(), f.run.WorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Serial == nil || *stored.Serial != 2 || stored.Lineage != "fence" {
		t.Fatalf("version metadata: serial %v, lineage %q", stored.Serial, stored.Lineage)
	}
	if stored.ResourcesProcessed == nil || !*stored.ResourcesProcessed {
		t.Fatal("the uploaded state was not indexed")
	}
	rows, err := repository.NewStateVersionResourceRepository(f.db).ListByStateVersion(stored.ID, "")
	if err != nil || len(rows) != 1 || rows[0].Address != "terraform_data.items" || rows[0].InstanceCount != (1<<20)+1 {
		t.Fatalf("indexed resources: %v, %v", rows, err)
	}
	outputs, err := repository.NewStateVersionOutputRepository(f.db).ListByStateVersion(stored.ID)
	if err != nil || len(outputs) != 2 || outputs[0].Name != "number" || outputs[1].Name != "secret" || !outputs[1].ValueEncrypted {
		t.Fatalf("indexed outputs: %d rows, %v", len(outputs), err)
	}
	ratio := float64(after.TotalAlloc-before.TotalAlloc) / float64(len(raw))
	t.Logf("upload allocated %.1f times the document size", ratio)
	if ratio > 16 {
		t.Errorf("upload allocated %.1f times the document size, want at most 16", ratio)
	}
}

// After an operator changed a workspace's state, a late upload of an earlier apply leaves the
// operator's state current, whatever the operator's change was and whichever run it names (AC-01).
func TestUploadState_ALateUploadNeverReplacesAnOperatorsChange(t *testing.T) {
	for _, tc := range []struct {
		name     string
		baseline []int
		change   func(t *testing.T, f *fenceFixture)
	}{
		{"a push naming the canceled run at an equal serial", []int{1}, func(t *testing.T, f *fenceFixture) {
			f.operatorSave(t, 1, "operator", &f.run.ID)
		}},
		{"a push naming no run", []int{1}, func(t *testing.T, f *fenceFixture) { f.operatorSave(t, 2, "operator", nil) }},
		{"a resource removal", []int{1}, func(t *testing.T, f *fenceFixture) {
			if err := f.state.RemoveResourceFromState(t.Context(), f.run.WorkspaceID, "terraform_data.shared"); err != nil {
				t.Fatal(err)
			}
		}},
		{"a deletion of the latest version", []int{1, 2}, func(t *testing.T, f *fenceFixture) {
			latest, err := repository.NewStateVersionRepository(f.db).GetLatest(f.run.WorkspaceID)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.state.DeleteStateVersion(t.Context(), latest.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{"a deletion of the only version", []int{1}, func(t *testing.T, f *fenceFixture) {
			latest, err := repository.NewStateVersionRepository(f.db).GetLatest(f.run.WorkspaceID)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.state.DeleteStateVersion(t.Context(), latest.ID); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupFence(t, tc.baseline...)
			f.cancelAsTheAPIDoes(t, f.run.ID)
			// The canceled apply holds the state until it stopped, so the operator force-cancels it first.
			if forced, err := repository.NewRunRepository(f.db).ForceCancel(f.run.ID); err != nil || !forced {
				t.Fatalf("force cancel: %v, %v", forced, err)
			}
			tc.change(t, f)
			want, versions := f.current(t), f.versions(t)
			code, refusal, _ := f.upload(t, 1, fenceState(5, "late-apply"))
			if code != http.StatusConflict || refusal != runnercontract.ErrorCodeStateSuperseded {
				t.Errorf("late upload: %d %q, want 409 %s", code, refusal, runnercontract.ErrorCodeStateSuperseded)
			}
			if got := f.current(t); !bytes.Equal(got, want) {
				t.Errorf("current state after the late upload = %q, want the operator's: %q", got, want)
			}
			if got := f.versions(t); got != versions {
				t.Errorf("%d versions after the late upload, want %d", got, versions)
			}
		})
	}
}

// One attempt can upload more than once. The current state is always its newest upload, whatever
// order the uploads and their repeats arrive in, and a repeat adds neither a version nor an object
// (AC-03).
func TestUploadState_AnAttemptsNewestUploadIsCurrent(t *testing.T) {
	t.Run("uploads arriving in reverse order", func(t *testing.T) {
		f := setupFence(t, 1)
		if code, refusal, _ := f.upload(t, 2, fenceState(3, "second")); code != http.StatusOK {
			t.Fatalf("the newer upload: %d %q", code, refusal)
		}
		code, refusal, _ := f.upload(t, 1, fenceState(2, "first"))
		if code != http.StatusConflict || refusal != runnercontract.ErrorCodeStateSuperseded {
			t.Errorf("the older upload after the newer one: %d %q, want 409 %s", code, refusal, runnercontract.ErrorCodeStateSuperseded)
		}
		// Sent again after the newer one committed, it is refused again.
		if code, refusal, _ := f.upload(t, 1, fenceState(2, "first")); code != http.StatusConflict || refusal != runnercontract.ErrorCodeStateSuperseded {
			t.Errorf("the older upload repeated: %d %q, want 409 %s", code, refusal, runnercontract.ErrorCodeStateSuperseded)
		}
		if got := f.current(t); !bytes.Contains(got, []byte(`"second"`)) {
			t.Errorf("current state = %q, want the newer upload", got)
		}
	})

	t.Run("an exact repeat after a lost answer", func(t *testing.T) {
		f := setupFence(t, 1)
		body := fenceState(2, "apply")
		code, _, first := f.upload(t, 1, body)
		if code != http.StatusOK {
			t.Fatalf("the upload: %d", code)
		}
		versions, objects := f.versions(t), f.objects(t)
		code, refusal, again := f.upload(t, 1, body)
		if code != http.StatusOK || again != first {
			t.Errorf("the repeat: %d %q version %d, want 200 and version %d again", code, refusal, again, first)
		}
		if got := f.versions(t); got != versions {
			t.Errorf("%d versions after the repeat, want %d", got, versions)
		}
		if got := f.objects(t); got != objects {
			t.Errorf("%d objects after the repeat, want %d", got, objects)
		}
	})

	t.Run("a second upload of the attempt follows its first", func(t *testing.T) {
		f := setupFence(t, 1)
		if code, refusal, _ := f.upload(t, 1, fenceState(2, "first")); code != http.StatusOK {
			t.Fatalf("the first upload: %d %q", code, refusal)
		}
		if code, refusal, _ := f.upload(t, 2, fenceState(3, "second")); code != http.StatusOK {
			t.Errorf("the second upload: %d %q, want 200: the attempt writes on the state its own upload left", code, refusal)
		}
		if got := f.current(t); !bytes.Contains(got, []byte(`"second"`)) {
			t.Errorf("current state = %q, want the second upload", got)
		}
	})

	t.Run("the same upload sent twice at once", func(t *testing.T) {
		f := setupFence(t, 1)
		versions, objects := f.versions(t), f.objects(t)
		body := fenceState(2, "apply")
		var wg sync.WaitGroup
		codes, numbers := make([]int, 2), make([]int, 2)
		for i := range codes {
			wg.Go(func() { codes[i], _, numbers[i] = f.upload(t, 1, body) })
		}
		wg.Wait()
		if codes[0] != http.StatusOK || codes[1] != http.StatusOK || numbers[0] != numbers[1] {
			t.Errorf("answers %v with versions %v, want 200 twice with one version", codes, numbers)
		}
		if got := f.versions(t); got != versions+1 {
			t.Errorf("%d versions, want %d", got, versions+1)
		}
		if got := f.objects(t); got != objects+1 {
			t.Errorf("%d objects under the workspace, want %d: one for the one version", got, objects+1)
		}
	})

	t.Run("a workspace without a state", func(t *testing.T) {
		f := setupFence(t)
		if code, refusal, version := f.upload(t, 1, fenceState(1, "first-apply")); code != http.StatusOK || version != 1 {
			t.Errorf("the first apply's upload: %d %q version %d, want 200 and version 1", code, refusal, version)
		}
		if got := f.current(t); !bytes.Contains(got, []byte(`"first-apply"`)) {
			t.Errorf("current state = %q, want the first apply's", got)
		}
	})
}

// While somebody else holds the workspace, an apply's upload at the unchanged generation is refused as
// held, not as superseded: the executor sends it again for a while before it keeps the state (AC-02).
func TestUploadState_AnUploadWaitsWhileSomebodyElseHoldsTheWorkspace(t *testing.T) {
	for _, tc := range []struct {
		name string
		hold func(t *testing.T, f *fenceFixture)
	}{
		{"a person's lock", func(t *testing.T, f *fenceFixture) {
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.run.WorkspaceID).Updates(map[string]any{"locked": true, "locked_reason": "repairing the state"}).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"another run that is applying", func(t *testing.T, f *fenceFixture) {
			now := time.Now()
			other := &models.Run{
				WorkspaceID: f.run.WorkspaceID, Status: models.RunStatusApplying, Operation: models.RunOperationPlanAndApply,
				AgentPoolID: &f.poolA, RunnerID: &f.runnerA2.ID, Attempt: 1, DispatchedAt: &now, ClaimedPhase: "apply", HoldsState: true,
			}
			if err := f.db.Create(other).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.Run{}) })
		}},
		{"a state lock of another holder", func(t *testing.T, f *fenceFixture) {
			holder := "run-someoneelse0001"
			lock := &models.StateLock{WorkspaceID: f.run.WorkspaceID, LockID: uuid.NewString(), Operation: "OperationTypeApply", LockedBy: &holder, ExpiresAt: time.Now().Add(time.Hour)}
			if err := f.db.Create(lock).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", f.run.WorkspaceID).Delete(&models.StateLock{}) })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupFence(t, 1)
			tc.hold(t, f)
			want, versions := f.current(t), f.versions(t)
			code, refusal, _ := f.upload(t, 1, fenceState(2, "apply"))
			if code != http.StatusConflict || refusal != runnercontract.ErrorCodeStateHeld {
				t.Errorf("upload while the workspace is held: %d %q, want 409 %s", code, refusal, runnercontract.ErrorCodeStateHeld)
			}
			if got := f.current(t); !bytes.Equal(got, want) || f.versions(t) != versions {
				t.Errorf("the refused upload changed the workspace's state: %q", got)
			}
		})
	}
}
