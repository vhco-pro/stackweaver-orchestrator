// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

func TestRunnerStatePublication_IdenticalReportReusesReceipt(t *testing.T) {
	t.Run("successful completion", func(t *testing.T) { testRunnerStatePublication(t, false, false) })
	t.Run("late report after failure", func(t *testing.T) { testRunnerStatePublication(t, false, true) })
}

func TestRunnerStatePublication_DelayedWriteCannotFinalizeASupersededGeneration(t *testing.T) {
	testRunnerStatePublication(t, true, true)
}

func testRunnerStatePublication(t *testing.T, changeGeneration, failBeforePublication bool) {
	t.Helper()
	f := setupAgentPrepFixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	store := &publicationTestStorage{Memory: storagetest.NewMemory(), loseAcknowledgement: true, started: started, release: release}
	allowWrite := sync.OnceFunc(func() { close(release) })
	defer allowWrite()
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	router, keys := f.blobRouterWithMutationAuthority(t, store, &admissionTestAuthority{key: pub})
	run := f.seedRun(t, f.runnerA1)
	f.startSavedPlanApply(t, router, keys, run.ID)
	savedPlans := savedPlansAtCurrentGeneration(t, f.db, run.WorkspaceID)
	token := f.keys["apply-job"]
	deadline := time.Now().Add(time.Hour)
	expectedPlan := sha256.Sum256([]byte("exact plan"))
	held := &models.RunnerMutationAttempt{
		WorkspaceID: run.WorkspaceID, RunID: run.ID, Attempt: 2, OrganizationID: *token.OrganizationID,
		AgentPoolID: *f.runnerA1.AgentPoolID, LauncherID: f.runnerA1.ID, PlacementKind: "docker",
		PlacementIdentity: "test-boot/test-container/test-scope", InputStateAbsent: true, PlanDigest: expectedPlan[:],
		PublicationProfile: "standard", ReportingCredentialID: token.ID, ExecutionDeadline: deadline,
		ReportDeadline: deadline.Add(time.Minute), AuthorizedAt: time.Now(), AuthorityID: "test-authority",
		PreparationSHA256: strings.Repeat("a", 64), PublicationQualification: "test-profile-one",
	}
	if err := f.db.Create(held).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateVersion{})
		f.db.Where("owner_id = ?", held.ID).Delete(&models.StatePublication{})
		f.db.Delete(held)
	})
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "replacement"); code != http.StatusConflict {
		t.Fatalf("reissuing the admitted reporter: status %d, want 409", code)
	}
	completePath := "/api/v2/runner/jobs/" + run.ID + "/complete"
	reportCompletion := func(status string) *httptest.ResponseRecorder {
		return runnerDo(t, router, "apply-job", http.MethodPost, completePath, runnercontract.JobCompleteRequest{
			RunnerID: f.runnerA1.ID.String(), Status: status,
		})
	}
	if rec := reportCompletion("completed"); rec.Code != http.StatusConflict {
		t.Fatalf("completion without state receipt: status %d, want 409", rec.Code)
	}
	if failBeforePublication {
		if rec := reportCompletion("failed"); rec.Code != http.StatusOK {
			t.Fatalf("recording failed run: status %d (%s)", rec.Code, rec.Body.String())
		}
	}
	raw := []byte(`{"version":4,"serial":1,"lineage":"synthetic-runner-publication","outputs":{"region":{"value":"west","type":"string"}},"resources":[{"mode":"managed","type":"terraform_data","name":"one"}]}`)
	checkpoint := func(data []byte) string {
		t.Helper()
		digest := sha256.Sum256(data)
		wire, err := json.Marshal(runnercontract.StateCheckpoint{
			HoldID: held.ID.String(), RunID: held.RunID, Attempt: held.Attempt,
			PreparationSHA256: held.PreparationSHA256, RuntimeIdentity: held.PlacementIdentity, SHA256: hex.EncodeToString(digest[:]),
			SizeBytes: int64(len(data)), CheckpointID: "synthetic-terminal-checkpoint", CompletedAt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		signed := runnercontract.SignedStateCheckpoint{Evidence: wire, Signature: ed25519.Sign(secret, append([]byte(runnercontract.StateCheckpointDomain), wire...))}
		header, err := signed.HeaderValue()
		if err != nil {
			t.Fatal(err)
		}
		return header
	}
	post := func(data []byte, proof string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/state", bytes.NewReader(data))
		req.Header.Set("X-Test-Key", "apply-job")
		req.Header.Set("Content-Type", "application/octet-stream")
		if proof != "" {
			req.Header.Set(runnercontract.StateCheckpointHeader, proof)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	readReceipt := func(result *httptest.ResponseRecorder) runnercontract.StatePublicationReceipt {
		t.Helper()
		if result.Code != http.StatusOK {
			t.Fatalf("report returned status %d (%s)", result.Code, result.Body.String())
		}
		var saved struct {
			Meta runnercontract.StatePublicationReceipt `json:"meta"`
		}
		if err := json.Unmarshal(result.Body.Bytes(), &saved); err != nil {
			t.Fatal(err)
		}
		return saved.Meta
	}
	if got := post(raw, ""); got.Code != http.StatusConflict {
		t.Fatalf("an unsigned snapshot answered %d, want 409", got.Code)
	}
	if !changeGeneration && !failBeforePublication {
		t.Run("checkpoint-sized read", func(t *testing.T) {
			document := []byte(`{"version":4,"serial":1,"lineage":"test","padding":"` + strings.Repeat("x", 1<<20) + `"}`)
			proof := checkpoint(document)
			document[len(document)-3] = 'y'
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			rec := post(document, proof)
			runtime.ReadMemStats(&after)
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "does not match the checkpoint") || store.writes.Load() != 0 {
				t.Fatalf("checkpoint response: %d (%s), writes %d", rec.Code, rec.Body.String(), store.writes.Load())
			}
			allocated := after.TotalAlloc - before.TotalAlloc
			t.Logf("reading %d checkpoint bytes allocated %d bytes", len(document), allocated)
			if allocated > 7*uint64(len(document))/4 {
				t.Errorf("allocation exceeds the checkpoint read budget of %d bytes", 7*uint64(len(document))/4)
			}
		})
	}
	proof := checkpoint(raw)
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- post(raw, proof) }()
	select {
	case <-started:
	case premature := <-result:
		t.Fatalf("the publication did not reserve a writer: status %d (%s)", premature.Code, premature.Body.String())
	}
	if got := post(raw, proof); got.Code != http.StatusConflict || store.writes.Load() != 1 {
		t.Fatalf("the concurrent replay opened a writer or answered before readback: status %d", got.Code)
	}
	var visible int64
	if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", run.WorkspaceID).Count(&visible).Error; err != nil || visible != 0 {
		t.Fatalf("the pending reservation is already visible: versions=%d err=%v", visible, err)
	}
	sweepAndCheckSavedPlans(t, f.db, savedPlans, models.RunStatusPlannedAndSaved, "")
	if changeGeneration {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).
			UpdateColumn("state_generation", held.InputStateGeneration+1).Error; err != nil {
			t.Fatal(err)
		}
	}
	allowWrite()
	saved := <-result
	if changeGeneration {
		if saved.Code != http.StatusConflict {
			t.Fatalf("the delayed publication advanced a superseded generation: status %d", saved.Code)
		}
		var pending models.StatePublication
		if err := f.db.Take(&pending, "owner_id = ?", held.ID).Error; err != nil || pending.FinalizedAt != nil {
			t.Fatalf("the stale result did not leave its reservation pending: %v", err)
		}
		return
	}
	first, same := readReceipt(saved), readReceipt(post(raw, proof))
	sweepAndCheckSavedPlans(t, f.db, savedPlans, models.RunStatusDiscarded, repository.StalePlanDetail)
	f.checkSavedPlanDiscardRead(t, run.WorkspaceID, savedPlans)
	if first.Version == 0 || first != same || store.writes.Load() != 1 {
		t.Fatal("an exact report did not reuse its committed receipt and storage object")
	}
	var version models.StateVersion
	if err := f.db.Take(&version, "id = ?", first.VersionID).Error; err != nil {
		t.Fatal(err)
	}
	if version.ResourcesProcessed == nil || *version.ResourcesProcessed {
		t.Fatal("guarded upload without processing must stay unmarked")
	}
	f.checkFirstOutputRead(t, store, &version, nil)
	if version.PublicationID == nil || version.PublicationID.String() != first.PublicationID {
		t.Fatal("visible state did not bind the exact publication")
	}
	if _, err := store.Get(t.Context(), models.StateObjectKey(run.WorkspaceID, first.Version)); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("guarded publication used the legacy key: %v", err)
	}
	changed := bytes.Replace(raw, []byte(`"serial":1`), []byte(`"serial":2`), 1)
	if got := post(changed, checkpoint(changed)); got.Code != http.StatusConflict {
		t.Fatalf("a different report answered %d, want 409", got.Code)
	}
	if err := f.db.Take(&held, "id = ?", held.ID).Error; err != nil || held.SettledAt != nil {
		t.Fatal("publication settled a hold before verifying the original placement's isolation")
	}
	if failBeforePublication {
		return
	}
	if rec := reportCompletion("completed"); rec.Code != http.StatusOK {
		t.Fatalf("recording the completed mutation with a terminal receipt: status %d (%s)", rec.Code, rec.Body.String())
	}
	if err := f.db.Take(&held, "id = ?", held.ID).Error; err != nil || held.SettledAt == nil {
		t.Fatalf("successful guarded completion did not settle the hold: %v", err)
	}
	var locks int64
	if err := f.db.Model(&models.StateLock{}).Where("workspace_id = ?", run.WorkspaceID).Count(&locks).Error; err != nil || locks != 0 {
		t.Fatalf("successful guarded completion did not release its state lock: locks=%d err=%v", locks, err)
	}
}

type publicationTestStorage struct {
	*storagetest.Memory
	writes              atomic.Int32
	loseAcknowledgement bool
	started             chan struct{}
	release             chan struct{}
}

func (s *publicationTestStorage) PutImmutable(ctx context.Context, key string, data []byte) error {
	if s.writes.Add(1) != 1 {
		return errors.New("publication opened a second writer")
	}
	close(s.started)
	select {
	case <-s.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := s.Memory.PutImmutable(ctx, key, data); err != nil {
		return err
	}
	if s.loseAcknowledgement {
		return errors.New("synthetic lost object acknowledgement")
	}
	return nil
}
