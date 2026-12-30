// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// keep sends bytes to the kept-state route with the apply's job token, as an executor does with a
// state the API refused: the raw bytes, their digest and the code of the refusal.
func (a *lateApply) keep(t *testing.T, body []byte, digestOf []byte, reason string) (code int, id string) {
	t.Helper()
	sum := sha256.Sum256(digestOf)
	rec := a.keepFrom(t, bytes.NewReader(body), sum[:], reason)
	var answer struct {
		Meta struct {
			ID string `json:"id"`
		} `json:"meta"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &answer)
	return rec.Code, answer.Meta.ID
}

// keepFrom sends a body that need not be in memory to the kept-state route, with the digest it is
// announced with.
func (a *lateApply) keepFrom(t *testing.T, body io.Reader, digest []byte, reason string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+a.runID+"/kept-state", body)
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(runnercontract.StateDigestHeader, hex.EncodeToString(digest))
	if reason != "" {
		req.Header.Set(runnercontract.KeptStateReasonHeader, reason)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	a.router.ServeHTTP(rec, req)
	return rec
}

// keptBytes reads a kept state back from object storage: its parts in order, unsealed.
func (a *lateApply) keptBytes(t *testing.T, row *models.KeptState) []byte {
	t.Helper()
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	var whole []byte
	for part := range row.Parts {
		sealed, err := a.handler.storageClient.Get(context.Background(), models.KeptStatePartKey(row.WorkspaceID, row.ID, part))
		if err != nil {
			t.Fatalf("part %d of the kept state: %v", part, err)
		}
		plain, err := cs.DecryptAtRest(sealed, nil)
		if err != nil {
			t.Fatalf("unsealing part %d: %v", part, err)
		}
		whole = append(whole, plain...)
	}
	return whole
}

// A state the API refused for good is kept byte for byte with the reason, whatever its bytes are: the
// route never reads them as a state (AC-05). A kept state never becomes the workspace's current state
// (AC-07).
func TestKeptState_KeepsWhatAnApplyLeft(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.end(t, models.RunStatusErrored)
	body := []byte("this is not JSON, and it is what the apply left\x00\x01\x02")

	code, id := a.keep(t, body, body, runnercontract.ErrorCodeStateInvalid)
	if code != http.StatusOK || id == "" {
		t.Fatalf("keeping the state: %d, id %q, want 200 and its ID", code, id)
	}
	kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t))
	if err != nil || len(kept) != 1 || kept[0].ID.String() != id {
		t.Fatalf("kept states of the workspace = %+v, %v, want the one that was sent", kept, err)
	}
	row := kept[0]
	if row.Reason != runnercontract.ErrorCodeStateInvalid || row.SizeBytes != int64(len(body)) || row.RunID != a.runID || row.Attempt != 1 {
		t.Errorf("kept state = %+v, want the reason, the size and the attempt of the apply", row)
	}

	for part := range row.Parts {
		ciphertext, err := a.handler.storageClient.Get(t.Context(), models.KeptStatePartKey(row.WorkspaceID, row.ID, part))
		if err != nil {
			t.Fatal("the kept state writer did not store a part")
		}
		legacy.CheckSealed(t, a.handler.atRest(), string(ciphertext))
	}
	if got := a.keptBytes(t, &row); !bytes.Equal(got, body) {
		t.Errorf("kept bytes = %q, want exactly what was sent", got)
	}
	if latest, err := repository.NewStateVersionRepository(a.db).GetLatest(a.workspace(t)); err == nil {
		t.Errorf("the workspace has a current state %s after a state was only kept", latest.ID)
	}
	var run models.Run
	if err := a.db.Take(&run, "id = ?", a.runID).Error; err != nil || run.Status != models.RunStatusErrored {
		t.Errorf("the run is %s (%v), want it left errored", run.Status, err)
	}

	// The same bytes of the same attempt, sent again after a lost answer, are the same kept state.
	if again, sameID := a.keep(t, body, body, runnercontract.ErrorCodeStateInvalid); again != http.StatusOK || sameID != id {
		t.Errorf("keeping the same state again: %d, id %q, want 200 and %q", again, sameID, id)
	}
	if kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t)); err != nil || len(kept) != 1 {
		t.Errorf("%d kept states after the repeat (%v), want 1", len(kept), err)
	}
}

// Bytes that do not match the digest they were sent with are not a kept state: nothing is listed, and
// the row is left for the disposal loop to remove its parts.
func TestKeptState_RefusesBytesThatDoNotMatchTheirDigest(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.end(t, models.RunStatusErrored)

	if code, _ := a.keep(t, []byte("what arrived"), []byte("what was sent"), runnercontract.ErrorCodeStateSuperseded); code != http.StatusBadRequest {
		t.Errorf("bytes with another digest: %d, want 400", code)
	}
	if kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t)); err != nil || len(kept) != 0 {
		t.Errorf("%d kept states listed after the refusal (%v), want none", len(kept), err)
	}
	var rows []models.KeptState
	if err := a.db.Find(&rows, "run_id = ?", a.runID).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != models.KeptStateDeleting {
		t.Errorf("the refused upload left %+v, want one row that is deleting, for the disposal loop to remove its parts", rows)
	}
	// The refused upload gave its room back: the same organization's next one is taken.
	body := []byte("what was sent")
	if code, id := a.keep(t, body, body, runnercontract.ErrorCodeStateSuperseded); code != http.StatusOK || id == "" {
		t.Errorf("the next upload after the refused one: %d, id %q, want 200", code, id)
	}
}

// Only the apply attempt a state belongs to can keep it (AC-08, AC-14).
func TestKeptState_TakesAStateFromItsApplyAttemptOnly(t *testing.T) {
	f := setupClaimRouteFixture(t)
	a, other := startLateApply(t, f), startLateApply(t, f)
	t.Cleanup(func() { a.db.Where("run_id IN ?", []string{a.runID, other.runID}).Delete(&models.KeptState{}) })
	body := []byte(`{"version":4}`)
	// Another run's token on this run's route.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+a.runID+"/kept-state", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+other.token)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("another run's token: %d, want 403", rec.Code)
	}
	// After the attempt's deadline and the week a state may still only be kept.
	a.end(t, models.RunStatusErrored)
	if err := a.db.Model(&models.ApplyAttempt{}).Where("run_id = ?", a.runID).Update("state_deadline", a.farPast()).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := a.keep(t, body, body, runnercontract.ErrorCodeStateSuperseded); code != http.StatusForbidden {
		t.Errorf("keeping a state long after the attempt's deadline: %d, want 403", code)
	}
	if kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t)); err != nil || len(kept) != 0 {
		t.Errorf("%d kept states after the refusals (%v), want none", len(kept), err)
	}
}

// An apply whose state was only kept cannot end applied: the workspace does not show what it did. Its
// completion as completed is refused, its failure ends the run errored, and the kept state carries
// the reason for the run's page (AC-05).
func TestKeptState_AnApplyThatIsStillRunningEndsErrored(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	body := []byte(`{"version":4,"serial":9,"lineage":"refused"}`)
	if code, id := a.keep(t, body, body, runnercontract.ErrorCodeStateSuperseded); code != http.StatusOK || id == "" {
		t.Fatalf("keeping the state of a running apply: %d, id %q", code, id)
	}
	status := func() models.RunStatus {
		t.Helper()
		var run models.Run
		if err := a.db.Take(&run, "id = ?", a.runID).Error; err != nil {
			t.Fatal(err)
		}
		return run.Status
	}
	if got := status(); got != models.RunStatusApplying {
		t.Fatalf("the run is %s after its state was kept, want it still applying until its executor reports", got)
	}
	complete := func(outcome, message string) *httptest.ResponseRecorder {
		return a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+"/complete", runnercontract.JobCompleteRequest{
			RunnerID: a.runnerA1.ID.String(), Status: outcome, ErrorMessage: message, Attempt: 1, Phase: "apply",
		})
	}
	if rec := complete("completed", ""); rec.Code != http.StatusConflict {
		t.Errorf("completing the apply as completed: %d %s, want 409", rec.Code, rec.Body.String())
	}
	if got := status(); got != models.RunStatusApplying {
		t.Fatalf("the run is %s after the refused completion, want it still applying", got)
	}
	const reason = "the state this apply left was kept and is not the workspace's state: state-superseded"
	if rec := complete("failed", reason); rec.Code != http.StatusOK {
		t.Fatalf("reporting the apply failed: %d %s", rec.Code, rec.Body.String())
	}
	var run models.Run
	if err := a.db.Take(&run, "id = ?", a.runID).Error; err != nil || run.Status != models.RunStatusErrored || run.ErrorMessage != reason {
		t.Errorf("the run is %s with %q (%v), want errored with the reason", run.Status, run.ErrorMessage, err)
	}
	kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t))
	if err != nil || len(kept) != 1 || kept[0].Reason != runnercontract.ErrorCodeStateSuperseded {
		t.Errorf("kept states = %+v, %v, want the one with its reason", kept, err)
	}
}

// countedBytes is a body of a given size that is never held in memory: every eight bytes are their
// own offset, so parts that arrive out of order or twice change the digest.
type countedBytes struct{ at, size int64 }

func (r *countedBytes) Read(p []byte) (int, error) {
	if r.at >= r.size {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), r.size-r.at))
	var word [8]byte
	for i := 0; i < n; {
		binary.BigEndian.PutUint64(word[:], uint64(r.at)&^7)
		c := copy(p[i:n], word[r.at&7:])
		i += c
		r.at += int64(c)
	}
	return n, nil
}

// digestingStore takes the parts of a kept state without holding them: it unseals each part and adds
// it to a digest, so a test can send more than it could keep and still prove what arrived. Its lock
// also keeps a memory reading from being taken while it unseals.
type digestingStore struct {
	storage.Client
	unseal *crypto.CryptoService
	mu     sync.Mutex
	sum    hash.Hash
	size   int64
	parts  int
	err    error
}

func (s *digestingStore) Put(_ context.Context, _ string, sealed []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	plain, err := s.unseal.DecryptAtRest(sealed, nil)
	if err != nil {
		s.err = err
		return err
	}
	s.sum.Write(plain)
	s.size += int64(len(plain))
	s.parts++
	return nil
}

// peakHeldDuring runs work and returns what the process held before it and the most it held while
// it ran. Each reading is taken after a collection, so garbage a collection has not reached yet does
// not count: the number is what the requests keep alive. The store's lock is held for a reading, so
// what a test allocates to unseal a part is never counted as the route's.
func (s *digestingStore) peakHeldDuring(work func()) (before, most uint64) {
	held := func() uint64 {
		s.mu.Lock()
		defer s.mu.Unlock()
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before = held()
	done := make(chan struct{})
	peak := make(chan uint64, 1)
	go func() {
		var seen uint64
		for {
			select {
			case <-done:
				peak <- seen
				return
			case <-time.After(10 * time.Millisecond):
				seen = max(seen, held())
			}
		}
	}()
	work()
	close(done)
	return before, <-peak
}

// sizeSoFar is how many bytes the store has taken.
func (s *digestingStore) sizeSoFar() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.size
}

// A state larger than one that can become current is kept byte for byte, and the route holds one part
// of it at a time however large it is (AC-05).
func TestKeptState_KeepsAStateAboveTheOrdinaryLimitInBoundedMemory(t *testing.T) {
	const size = 600 << 20
	const allowed = 64 << 20
	if size <= MaxStateUploadBytes {
		t.Fatalf("the body is %d bytes, which the state route would take; it must be above %d", size, MaxStateUploadBytes)
	}
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.end(t, models.RunStatusErrored)
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	store := &digestingStore{Client: a.handler.storageClient, unseal: cs, sum: sha256.New()}
	a.handler.storageClient = store
	want := sha256.New()
	if _, err := io.Copy(want, &countedBytes{size: size}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+a.runID+"/kept-state", &countedBytes{size: size})
	req.ContentLength = size
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(runnercontract.StateDigestHeader, hex.EncodeToString(want.Sum(nil)))
	req.Header.Set(runnercontract.KeptStateReasonHeader, runnercontract.ErrorCodeRequestBodyTooLarge)
	rec := httptest.NewRecorder()

	before, most := store.peakHeldDuring(func() { a.router.ServeHTTP(rec, req) })

	if rec.Code != http.StatusOK {
		t.Fatalf("keeping a state of %d bytes: %d %s, want 200", size, rec.Code, rec.Body.String())
	}
	t.Logf("held %d bytes above the %d before", most-before, before)
	if most > before+allowed {
		t.Errorf("the request held %d bytes above the %d held before it, want at most %d", most-before, before, allowed)
	}
	if store.err != nil || store.size != size || !bytes.Equal(store.sum.Sum(nil), want.Sum(nil)) {
		t.Errorf("stored %d bytes in %d parts (%v) with another digest than was sent, want the %d bytes in order", store.size, store.parts, store.err, size)
	}
	kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t))
	if err != nil || len(kept) != 1 || kept[0].SizeBytes != size || kept[0].Parts != store.parts || kept[0].Reason != runnercontract.ErrorCodeRequestBodyTooLarge {
		t.Fatalf("kept states = %+v, %v, want one of %d bytes in %d parts with its reason", kept, err, size, store.parts)
	}
	if latest, err := repository.NewStateVersionRepository(a.db).GetLatest(a.workspace(t)); err == nil {
		t.Errorf("the workspace has a current state %s after a state was only kept", latest.ID)
	}
}

// keptCount is how many kept states the apply's workspace lists.
func (a *lateApply) keptCount(t *testing.T) int {
	t.Helper()
	kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t))
	if err != nil {
		t.Fatal(err)
	}
	return len(kept)
}

// An engine can outlive its attempt's deadline. For a week after it, the state of an attempt that
// reported no ending and stored no final state is still kept, and only kept (AC-08).
func TestKeptState_ForAWeekAfterTheDeadline(t *testing.T) {
	deadline := func(t *testing.T, a *lateApply, ago time.Duration) {
		t.Helper()
		if err := a.db.Model(&models.ApplyAttempt{}).Where("run_id = ?", a.runID).Update("state_deadline", time.Now().Add(-ago)).Error; err != nil {
			t.Fatal(err)
		}
	}
	const day = 24 * time.Hour
	body := []byte(`{"version":4,"serial":3,"lineage":"outlived"}`)

	t.Run("an attempt that reported no ending", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
		a.end(t, models.RunStatusErrored)
		deadline(t, a, 6*day)
		// The state route refuses it, as an executor finds before it asks for the state to be kept.
		if code, _ := a.upload(t, 1, false, "outlived"); code != http.StatusForbidden {
			t.Fatalf("the state route six days after the deadline: %d, want 403", code)
		}
		if code, id := a.keep(t, body, body, runnercontract.ErrorCodeJobTokenRevoked); code != http.StatusOK || id == "" {
			t.Fatalf("keeping a state six days after the deadline: %d, id %q, want 200 and its ID", code, id)
		}
		if got := a.keptCount(t); got != 1 {
			t.Errorf("%d kept states, want 1", got)
		}
		if latest, err := repository.NewStateVersionRepository(a.db).GetLatest(a.workspace(t)); err == nil {
			t.Errorf("the workspace has a current state %s after a state was only kept", latest.ID)
		}
		deadline(t, a, 7*day+time.Minute)
		later := []byte(`{"version":4,"serial":4,"lineage":"outlived"}`)
		if code, _ := a.keep(t, later, later, runnercontract.ErrorCodeJobTokenRevoked); code != http.StatusForbidden {
			t.Errorf("keeping a state more than seven days after the deadline: %d, want 403", code)
		}
		if got := a.keptCount(t); got != 1 {
			t.Errorf("%d kept states after the refusal, want the 1 from before", got)
		}
	})

	for _, reason := range []string{models.ApplyAttemptClosedByCompletion, models.ApplyAttemptClosedByFinalState, models.ApplyAttemptClosedByFinalKeep, models.ApplyAttemptClosedByLauncherDeletion} {
		t.Run("an attempt closed by "+reason, func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
			a.end(t, models.RunStatusErrored)
			if err := a.db.Model(&models.ApplyAttempt{}).Where("run_id = ?", a.runID).
				Updates(map[string]any{"closed_at": time.Now().Add(-time.Hour), "close_reason": reason}).Error; err != nil {
				t.Fatal(err)
			}
			if code, _ := a.keep(t, body, body, runnercontract.ErrorCodeJobTokenRevoked); code != http.StatusForbidden {
				t.Errorf("keeping a state before the deadline of a closed attempt: %d, want 403", code)
			}
			deadline(t, a, day)
			if code, _ := a.keep(t, body, body, runnercontract.ErrorCodeJobTokenRevoked); code != http.StatusForbidden {
				t.Errorf("keeping a state a day after the deadline of a closed attempt: %d, want 403", code)
			}
			if got := a.keptCount(t); got != 0 {
				t.Errorf("%d kept states, want none", got)
			}
		})
	}
}

// A kept state is taken from a job token of the attempt's own organization only (AC-08).
func TestKeptState_RefusesTokensOfOtherOrganizations(t *testing.T) {
	body := []byte(`{"version":4,"serial":5,"lineage":"elsewhere"}`)
	// moveJobKeys binds the job tokens of the fixture's organization to its other organization.
	moveJobKeys := func(t *testing.T, a *lateApply) {
		t.Helper()
		orgB := *a.runnerB1.OrganizationID
		t.Cleanup(func() {
			a.db.Where("kind = ? AND organization_id = ?", models.APIKeyKindJob, orgB).Delete(&models.APIKey{})
		})
		moved := a.db.Model(&models.APIKey{}).Where("kind = ? AND organization_id = ?", models.APIKeyKindJob, a.orgA).Update("organization_id", orgB)
		if moved.Error != nil || moved.RowsAffected == 0 {
			t.Fatalf("moving the job tokens: %d rows, %v", moved.RowsAffected, moved.Error)
		}
	}

	t.Run("an organization-bound token that is not a job token", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
		a.token = a.claimRouteFixture.token // the launcher's own key, bound to its organization
		if code, _ := a.keep(t, body, body, runnercontract.ErrorCodeStateSuperseded); code != http.StatusForbidden {
			t.Errorf("the launcher's organization-bound key: %d, want 403", code)
		}
		if got := a.keptCount(t); got != 0 {
			t.Errorf("%d kept states, want none", got)
		}
	})

	t.Run("a job token of another organization", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
		moveJobKeys(t, a)
		if code, _ := a.keep(t, body, body, runnercontract.ErrorCodeStateSuperseded); code != http.StatusForbidden {
			t.Errorf("a job token bound to another organization: %d, want 403", code)
		}
		if got := a.keptCount(t); got != 0 {
			t.Errorf("%d kept states, want none", got)
		}
	})

	t.Run("a hosted launcher's token for another organization", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
		a.end(t, models.RunStatusErrored)
		// A hosted launcher belongs to no organization and serves all of them, so nothing but the
		// token's organization holds it to the organization of the attempt.
		if err := a.db.Model(&models.Runner{}).Where("id = ?", a.runnerA1.ID).
			Updates(map[string]any{"kind": models.RunnerKindHosted, "organization_id": nil}).Error; err != nil {
			t.Fatal(err)
		}
		if code, id := a.keep(t, body, body, runnercontract.ErrorCodeStateSuperseded); code != http.StatusOK || id == "" {
			t.Fatalf("the hosted launcher's token for the attempt's organization: %d, id %q, want 200", code, id)
		}
		moveJobKeys(t, a)
		other := []byte(`{"version":4,"serial":6,"lineage":"elsewhere"}`)
		if code, _ := a.keep(t, other, other, runnercontract.ErrorCodeStateSuperseded); code != http.StatusForbidden {
			t.Errorf("the hosted launcher's token for another organization: %d, want 403", code)
		}
		if got := a.keptCount(t); got != 1 {
			t.Errorf("%d kept states, want only the 1 of the attempt's organization", got)
		}
	})
}

// attemptOf is the apply attempt record of the apply.
func (a *lateApply) attemptOf(t *testing.T) models.ApplyAttempt {
	t.Helper()
	var row models.ApplyAttempt
	if err := a.db.Take(&row, "run_id = ? AND attempt = 1", a.runID).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

// A state is kept only if its attempt may still have one kept when the last byte has arrived, not
// only when the first did: an upload that was admitted in time and whose attempt closed meanwhile
// leaves nothing (AC-08).
func TestKeptState_AnAttemptThatClosesWhileItsStateArrives(t *testing.T) {
	cases := map[string]func(t *testing.T, a *lateApply){
		"its executor reported the ending": func(t *testing.T, a *lateApply) {
			if err := repository.NewApplyAttemptRepository(a.db).CloseOnCompletion(t.Context(), a.runID, 1, false, time.Now()); err != nil {
				t.Fatal(err)
			}
		},
		"the week after its deadline ended": func(t *testing.T, a *lateApply) {
			if err := a.db.Model(&models.ApplyAttempt{}).Where("run_id = ?", a.runID).Update("state_deadline", a.farPast()).Error; err != nil {
				t.Fatal(err)
			}
		},
		"its record went with its run": func(t *testing.T, a *lateApply) {
			if err := a.db.Where("run_id = ?", a.runID).Delete(&models.ApplyAttempt{}).Error; err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, closeAttempt := range cases {
		t.Run(name, func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
			a.end(t, models.RunStatusErrored)
			sent := []byte("a state whose attempt closes before its last byte")
			sum := sha256.Sum256(sent)
			body, send := io.Pipe()
			answered := make(chan *httptest.ResponseRecorder, 1)
			go func() { answered <- a.keepFrom(t, body, sum[:], runnercontract.ErrorCodeStateSuperseded) }()
			// The write returns once the route took the bytes: the upload was admitted.
			if _, err := send.Write(sent); err != nil {
				t.Fatal(err)
			}
			closeAttempt(t, a)
			if err := send.Close(); err != nil {
				t.Fatal(err)
			}
			if rec := <-answered; rec.Code != http.StatusForbidden {
				t.Errorf("the upload that ended after its attempt closed: %d %s, want 403", rec.Code, rec.Body.String())
			}
			var rows []models.KeptState
			if err := a.db.Find(&rows, "run_id = ?", a.runID).Error; err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].Status != models.KeptStateDeleting {
				t.Errorf("the upload left %+v, want one row that is deleting", rows)
			}
		})
	}
}

// A kept state the executor marked final is the last one of its attempt: it closes the attempt, as a
// final state upload does, and its exact repeat still gets its receipt (AC-08).
func TestKeptState_AFinalKeepClosesTheAttempt(t *testing.T) {
	final := []string{runnercontract.StateFinalHeader, "true"}
	keepFinal := func(t *testing.T, a *lateApply, body []byte) (int, string) {
		t.Helper()
		sum := sha256.Sum256(body)
		rec := a.keepFrom(t, bytes.NewReader(body), sum[:], runnercontract.ErrorCodeStateSuperseded, final...)
		var answer struct {
			Meta struct {
				ID string `json:"id"`
			} `json:"meta"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &answer)
		return rec.Code, answer.Meta.ID
	}
	closedByFinalState := func(t *testing.T, a *lateApply) {
		t.Helper()
		if row := a.attemptOf(t); row.ClosedAt == nil || row.CloseReason != models.ApplyAttemptClosedByFinalKeep {
			t.Errorf("the attempt is closed at %v for %q, want it closed by its final state", row.ClosedAt, row.CloseReason)
		}
	}

	t.Run("a final keep", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
		a.end(t, models.RunStatusErrored)
		last := []byte(`{"version":4,"serial":9,"lineage":"final"}`)
		code, id := keepFinal(t, a, last)
		if code != http.StatusOK || id == "" {
			t.Fatalf("the final keep: %d, id %q, want 200", code, id)
		}
		closedByFinalState(t, a)
		later := []byte(`{"version":4,"serial":10,"lineage":"final"}`)
		if code, _ := a.keep(t, later, later, runnercontract.ErrorCodeStateSuperseded); code != http.StatusForbidden {
			t.Errorf("another state after the final keep: %d, want 403", code)
		}
		if again, sameID := keepFinal(t, a, last); again != http.StatusOK || sameID != id {
			t.Errorf("the final keep repeated: %d, id %q, want 200 and %q", again, sameID, id)
		}
		if got := a.keptCount(t); got != 1 {
			t.Errorf("%d kept states, want the final one only", got)
		}
	})

	t.Run("a state kept before the engine exited and sent again as final", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
		a.end(t, models.RunStatusErrored)
		last := []byte(`{"version":4,"serial":11,"lineage":"final"}`)
		code, id := a.keep(t, last, last, runnercontract.ErrorCodeStateSuperseded)
		if code != http.StatusOK {
			t.Fatalf("the keep: %d", code)
		}
		if row := a.attemptOf(t); row.ClosedAt != nil {
			t.Fatalf("the attempt closed at %v on a keep that was not final", row.ClosedAt)
		}
		if again, sameID := keepFinal(t, a, last); again != http.StatusOK || sameID != id {
			t.Errorf("the same bytes sent as final: %d, id %q, want 200 and %q", again, sameID, id)
		}
		closedByFinalState(t, a)
	})
}

// The code a state was refused with is stored when it is one the contract defines. Anything else,
// also no code at all, is stored as unknown, and the state is kept all the same: a state is never
// lost over the label it arrives with.
func TestKeptState_StoresOnlyReasonsTheContractDefines(t *testing.T) {
	for sent, want := range map[string]string{
		runnercontract.ErrorCodeStateHeld:       runnercontract.ErrorCodeStateHeld,
		runnercontract.ErrorCodeJobTokenRevoked: runnercontract.ErrorCodeJobTokenRevoked,
		"<b>not a code</b>":                     runnercontract.KeptStateReasonUnknown,
		"":                                      runnercontract.KeptStateReasonUnknown,
	} {
		t.Run("sent "+strconv.Quote(sent), func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
			body := []byte(`{"version":4,"serial":12,"lineage":"reason"}`)
			sum := sha256.Sum256(body)
			if rec := a.keepFrom(t, bytes.NewReader(body), sum[:], sent); rec.Code != http.StatusOK {
				t.Fatalf("keeping a state refused with %q: %d %s, want 200", sent, rec.Code, rec.Body.String())
			}
			kept, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t))
			if err != nil || len(kept) != 1 || kept[0].Reason != want {
				t.Errorf("kept states = %+v, %v, want one with the reason %q", kept, err, want)
			}
		})
	}
}

// A kept state has an hour to arrive, whatever time the server gives an ordinary request: a state
// that is the only copy of what an apply did is not cut off because it is large or its link is slow.
func TestKeptState_HasAnHourToArrive(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.end(t, models.RunStatusErrored)
	server := httptest.NewUnstartedServer(a.router)
	server.Config.ReadTimeout, server.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	server.Start()
	t.Cleanup(server.Close)

	chunks := [][]byte{[]byte(`{"version":4,`), []byte(`"serial":13,`), []byte(`"lineage":"slow"}`)}
	sum := sha256.Sum256(bytes.Join(chunks, nil))
	body, send := io.Pipe()
	go func() {
		for _, chunk := range chunks {
			time.Sleep(250 * time.Millisecond)
			if _, err := send.Write(chunk); err != nil {
				return
			}
		}
		send.Close()
	}()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/api/v2/runner/jobs/"+a.runID+"/kept-state", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(runnercontract.StateDigestHeader, hex.EncodeToString(sum[:]))
	req.Header.Set(runnercontract.KeptStateReasonHeader, runnercontract.ErrorCodeStateSuperseded)
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("a body that takes longer than the server's request timeout: %v, want it kept", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || a.keptCount(t) != 1 {
		t.Errorf("a body that takes longer than the server's request timeout: %d with %d kept states, want 200 and 1", resp.StatusCode, a.keptCount(t))
	}
}

// lostCommits is a connection pool whose transactions commit and then, once lose is set, report that
// they failed: what a caller sees when the database committed and its answer never arrived.
type lostCommits struct {
	*sql.DB
	lose *atomic.Bool
	lost *atomic.Int32
}

func (p *lostCommits) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	tx, err := p.DB.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &lostCommit{Tx: tx, lose: p.lose, lost: p.lost}, nil
}

type lostCommit struct {
	*sql.Tx
	lose *atomic.Bool
	lost *atomic.Int32
}

func (t *lostCommit) Commit() error {
	if err := t.Tx.Commit(); err != nil || !t.lose.Load() {
		return err
	}
	t.lost.Add(1)
	return errors.New("the answer to the commit was lost")
}

// tellAtEnd sets a flag when the body has been read to its end.
type tellAtEnd struct {
	io.Reader
	ended *atomic.Bool
}

func (r tellAtEnd) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		r.ended.Store(true)
	}
	return n, err
}

// A state that was kept stays kept when only the answer to its last step was lost: the upload does
// not give up what the database already holds, because the executor cannot send it again once a
// final state closed its attempt.
func TestKeptState_AKeptStateIsNotGivenUpWhenItsCommitAnswerIsLost(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.end(t, models.RunStatusErrored)
	pool, err := a.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	lose, lost := &atomic.Bool{}, &atomic.Int32{}
	// A session with a context has a statement of its own, so only the handler gets the lossy pool:
	// nothing else in the fixture loses its commits.
	lossy := a.db.Session(&gorm.Session{NewDB: true, Context: t.Context()})
	lossy.Statement.ConnPool = &lostCommits{DB: pool, lose: lose, lost: lost}
	a.handler.db = lossy

	body := []byte(`{"version":4,"serial":14,"lineage":"lost answer"}`)
	sum := sha256.Sum256(body)
	// Every commit after the body arrived loses its answer; the only one is the step that keeps it.
	rec := a.keepFrom(t, tellAtEnd{Reader: bytes.NewReader(body), ended: lose}, sum[:], runnercontract.ErrorCodeStateSuperseded, runnercontract.StateFinalHeader, "true")
	lose.Store(false)
	if lost.Load() == 0 {
		t.Fatal("no commit lost its answer, so the test proved nothing")
	}
	var rows []models.KeptState
	if err := a.db.Find(&rows, "run_id = ?", a.runID).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != models.KeptStateKept {
		t.Fatalf("after the lost answer the attempt has %+v, want its one state still kept", rows)
	}
	if !rows[0].Final || !bytes.Equal(a.keptBytes(t, &rows[0]), body) {
		t.Errorf("the kept state is final %t and its bytes differ from what was sent, want it final with the sent bytes", rows[0].Final)
	}
	if attempt := a.attemptOf(t); attempt.ClosedAt == nil || attempt.CloseReason != models.ApplyAttemptClosedByFinalKeep {
		t.Errorf("the attempt closed %v by %q, want it closed by its final state", attempt.ClosedAt, attempt.CloseReason)
	}
	var answer struct {
		Meta struct {
			ID string `json:"id"`
		} `json:"meta"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &answer)
	if rec.Code != http.StatusOK || answer.Meta.ID != rows[0].ID.String() {
		t.Errorf("the upload answered %d %s, want 200 with the kept state's ID %s", rec.Code, rec.Body.String(), rows[0].ID)
	}
}

// A body that stops arriving is cut off after the time one part has, long before the upload's own
// time: it is not kept, its row is given up and its organization's room is free again.
func TestKeptState_AStalledUploadGivesItsRoomBack(t *testing.T) {
	previous := keptStatePartTime
	keptStatePartTime = 200 * time.Millisecond
	t.Cleanup(func() { keptStatePartTime = previous })
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.end(t, models.RunStatusErrored)
	server := httptest.NewUnstartedServer(a.router)
	server.Start()
	t.Cleanup(server.Close)

	whole := []byte(`{"version":4,"serial":15,"lineage":"stalled"}`)
	sum := sha256.Sum256(whole)
	body, send := io.Pipe()
	t.Cleanup(func() { send.Close() })
	go func() { _, _ = send.Write(whole[:10]) }() // and then nothing more
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/api/v2/runner/jobs/"+a.runID+"/kept-state", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(runnercontract.StateDigestHeader, hex.EncodeToString(sum[:]))
	req.Header.Set(runnercontract.KeptStateReasonHeader, runnercontract.ErrorCodeStateSuperseded)
	started := time.Now()
	if resp, err := server.Client().Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Errorf("a body that stalled was answered 200")
		}
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("the stalled upload held its request for %s, want it cut off after the time one part has", took)
	}
	var rows []models.KeptState
	if err := a.db.Find(&rows, "run_id = ?", a.runID).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != models.KeptStateDeleting {
		t.Errorf("the stalled upload left %+v, want one row that is deleting", rows)
	}
	if code, id := a.keep(t, whole, whole, runnercontract.ErrorCodeStateSuperseded); code != http.StatusOK || id == "" {
		t.Errorf("the next upload after the stalled one: %d, id %q, want 200", code, id)
	}
}

// keepNumbered keeps a state with the sequence its executor gave it.
func (a *lateApply) keepNumbered(t *testing.T, content string, sequence int) *httptest.ResponseRecorder {
	t.Helper()
	sum := sha256.Sum256([]byte(content))
	return a.keepFrom(t, strings.NewReader(content), sum[:], runnercontract.ErrorCodeStateSuperseded, runnercontract.StateSequenceHeader, strconv.Itoa(sequence))
}

// An apply attempt keeps three states. A fourth that arrives is kept and the lowest of the others is
// given up; while three given-up ones wait for disposal the next is told to come back, with its body
// unread, and is taken once the disposal caught up.
func TestKeptState_AnAttemptKeepsThreeStates(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.end(t, models.RunStatusErrored)
	kept := func() []int64 {
		t.Helper()
		rows, err := repository.NewKeptStateRepository(a.db).ListKept(t.Context(), a.workspace(t))
		if err != nil {
			t.Fatal(err)
		}
		var sequences []int64
		for _, row := range rows {
			if row.Sequence == nil {
				t.Fatalf("kept state %s has no sequence", row.ID)
			}
			sequences = append(sequences, *row.Sequence)
		}
		slices.Sort(sequences)
		return sequences
	}
	for _, sequence := range []int{1, 2, 4, 3, 5, 6} {
		if rec := a.keepNumbered(t, "state "+strconv.Itoa(sequence), sequence); rec.Code != http.StatusOK {
			t.Fatalf("keeping state %d: %d %s", sequence, rec.Code, rec.Body.String())
		}
	}
	if got := kept(); !slices.Equal(got, []int64{4, 5, 6}) {
		t.Errorf("kept sequences = %v, want 4, 5 and 6", got)
	}
	// 1, 2 and 3 were given up and wait for disposal. While storage refuses their deletion, the next
	// upload is told to come back.
	waiting, err := repository.NewKeptStateRepository(a.db).WaitingOfAttempt(t.Context(), a.runID, a.attemptOf(t).Attempt)
	if err != nil || len(waiting) != 3 {
		t.Fatalf("%d given-up states wait for disposal (%v), want 3", len(waiting), err)
	}
	partsWaiting := func() int {
		t.Helper()
		parts := 0
		for _, row := range waiting {
			objects, err := a.handler.storageClient.List(t.Context(), models.KeptStatePrefix(row.WorkspaceID, row.ID))
			if err != nil {
				t.Fatal(err)
			}
			parts += len(objects)
		}
		return parts
	}
	outage := &refusedDeletes{Client: a.handler.storageClient}
	a.handler.storageClient = outage
	outage.refuse.Store(true)
	body := &unreadBody{Reader: strings.NewReader("state 7")}
	sum := sha256.Sum256([]byte("state 7"))
	wantBusy(t, a.keepFrom(t, body, sum[:], runnercontract.ErrorCodeStateSuperseded, runnercontract.StateSequenceHeader, "7"), body)
	if got := kept(); !slices.Equal(got, []int64{4, 5, 6}) {
		t.Errorf("kept sequences after the refusal = %v, want them unchanged", got)
	}
	if got := partsWaiting(); got != 3 {
		t.Fatalf("the given-up states have %d parts during the storage outage, want their 3", got)
	}
	// Once storage answers, the upload removes what holds it back and is taken, without the loop.
	outage.refuse.Store(false)
	if rec := a.keepNumbered(t, "state 7", 7); rec.Code != http.StatusOK {
		t.Fatalf("keeping state 7 once storage answers: %d %s", rec.Code, rec.Body.String())
	}
	if got := kept(); !slices.Equal(got, []int64{5, 6, 7}) {
		t.Errorf("kept sequences = %v, want 5, 6 and 7", got)
	}
	if got := partsWaiting(); got != 0 {
		t.Errorf("the given-up states have %d parts left after the upload that removed them", got)
	}
}

// A kept state that is given up for a newer one of its attempt leaves the list at once, so the audit
// log says which one went, why, and for which. A keep that replaces nothing records nothing, and a keep
// whose commit answer was lost still records what it replaced.
func TestKeptState_AReplacementIsAudited(t *testing.T) {
	// A copy of the package's audit template: the shared test database need not have the audit tables.
	af := audittest.New(t)
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	a := startLateApply(t, setupClaimRouteFixtureWith(t, setupAgentPrepFixtureWith(t, db)))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.end(t, models.RunStatusErrored)
	events := func() []models.AuditLog {
		t.Helper()
		var rows []models.AuditLog
		if err := a.db.Where("organization_id = ? AND resource_type = ?", a.orgA, models.KeptStateAuditResource).Order("created_at").Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		return rows
	}
	keep := func(sequence int) string {
		t.Helper()
		rec := a.keepNumbered(t, "state "+strconv.Itoa(sequence), sequence)
		if rec.Code != http.StatusOK {
			t.Fatalf("keeping state %d: %d %s", sequence, rec.Code, rec.Body.String())
		}
		var row models.KeptState
		if err := a.db.Take(&row, "run_id = ? AND sequence = ?", a.runID, sequence).Error; err != nil {
			t.Fatal(err)
		}
		return row.ID.String()
	}
	first := keep(1)
	second := keep(2)
	keep(3)
	if got := events(); len(got) != 0 {
		t.Fatalf("%d events before anything was replaced, want none", len(got))
	}
	fourth := keep(4)
	check := func(got models.AuditLog, replaced, by string) {
		t.Helper()
		if got.Action != "replace" || got.ResourceRef == nil || *got.ResourceRef != replaced || got.Reason == nil || *got.Reason != "newer_state_of_attempt" {
			t.Errorf("event = %s of %v for %v, want the replacement of %s", got.Action, got.ResourceRef, got.Reason, replaced)
		}
		if got.Details["replaced_by"] != by || got.Details["run_id"] != a.runID || got.Details["reason"] != runnercontract.ErrorCodeStateSuperseded {
			t.Errorf("details = %v, want the run, the refusal's code and the newer state %s", got.Details, by)
		}
		if got.ActorType == nil || *got.ActorType != "launcher" || got.UserID != nil {
			t.Errorf("actor = %v, user %v, want the launcher and no person", got.ActorType, got.UserID)
		}
		if got.TokenKind == nil || *got.TokenKind != "job" {
			t.Errorf("token kind = %v, want the job token that sent the state", got.TokenKind)
		}
	}
	got := events()
	if len(got) != 1 {
		t.Fatalf("%d events after one replacement, want 1", len(got))
	}
	check(got[0], first, fourth)

	pool, err := a.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	lose, lost := &atomic.Bool{}, &atomic.Int32{}
	whole := a.handler.db
	lossy := a.db.Session(&gorm.Session{NewDB: true, Context: t.Context()})
	lossy.Statement.ConnPool = &lostCommits{DB: pool, lose: lose, lost: lost}
	a.handler.db, a.handler.recorder = lossy, audit.New(whole)
	body := []byte("state 5")
	sum := sha256.Sum256(body)
	rec := a.keepFrom(t, tellAtEnd{Reader: bytes.NewReader(body), ended: lose}, sum[:], runnercontract.ErrorCodeStateSuperseded, runnercontract.StateSequenceHeader, "5")
	lose.Store(false)
	if rec.Code != http.StatusOK || lost.Load() == 0 {
		t.Fatalf("the keep whose answer was lost: %d %s after %d lost answers", rec.Code, rec.Body.String(), lost.Load())
	}
	if got = events(); len(got) != 2 {
		t.Fatalf("%d events after a second replacement, want 2", len(got))
	}
	var fifth models.KeptState
	if err := a.db.Take(&fifth, "run_id = ? AND sequence = 5", a.runID).Error; err != nil {
		t.Fatal(err)
	}
	check(got[1], second, fifth.ID.String())
}

// refusedDeletes is a store whose deletes fail while refuse is set.
type refusedDeletes struct {
	storage.Client
	refuse atomic.Bool
}

func (s *refusedDeletes) Delete(ctx context.Context, key string) error {
	if s.refuse.Load() {
		return errors.New("test storage outage")
	}
	return s.Client.Delete(ctx, key)
}

// A job token gets one answer on both state routes for a run that does not exist and for a run of
// another organization, so it cannot tell them apart.
func TestStateRoutes_AnswerAJobTokenTheSameForAnyOtherRun(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	other := startLateApply(t, setupClaimRouteFixture(t)) // its own organization
	for _, route := range []string{"/state", "/kept-state"} {
		ask := func(runID string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+runID+route, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+a.token)
			rec := httptest.NewRecorder()
			a.router.ServeHTTP(rec, req)
			return rec
		}
		unknown, elsewhere := ask("run-doesNotExist0000"), ask(other.runID)
		if unknown.Code != elsewhere.Code || !bytes.Equal(unknown.Body.Bytes(), elsewhere.Body.Bytes()) || unknown.Code == http.StatusOK {
			t.Errorf("%s: a run that does not exist answered %d %s, and another organization's run %d %s; want the same refusal", route, unknown.Code, unknown.Body.String(), elsewhere.Code, elsewhere.Body.String())
		}
	}
}
