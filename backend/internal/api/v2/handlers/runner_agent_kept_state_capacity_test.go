// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
)

// unreadBody counts the reads of a request body, so a test can tell an answer that was given before
// the body was read from one given after.
type unreadBody struct {
	io.Reader
	reads atomic.Int64
}

func (b *unreadBody) Read(p []byte) (int, error) {
	b.reads.Add(1)
	return b.Reader.Read(p)
}

// wantBusy fails unless rec is the answer of a kept-state upload that found no room: 503 with the
// code an executor sends again on, given before the body was read.
func wantBusy(t *testing.T, rec *httptest.ResponseRecorder, body *unreadBody) {
	t.Helper()
	if rec.Code != http.StatusServiceUnavailable || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeStatePublicationBusy {
		t.Errorf("a kept-state upload without room: %d %s, want 503 %s", rec.Code, rec.Body.String(), runnercontract.ErrorCodeStatePublicationBusy)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("the refusal names no time to send again after")
	}
	if n := body.reads.Load(); n != 0 {
		t.Errorf("the body was read %d times before the refusal, want it left unread", n)
	}
}

// One organization has one kept-state upload at a time; a second one is told to come back before
// any of its body is read, and is taken once the first is done (AC-12).
func TestKeptState_OneUploadPerOrganizationAtATime(t *testing.T) {
	f := setupClaimRouteFixture(t)
	first, second := startLateApply(t, f), startLateApply(t, f)
	t.Cleanup(func() { f.db.Where("run_id IN ?", []string{first.runID, second.runID}).Delete(&models.KeptState{}) })
	held := []byte("the first state, whose upload is still arriving")
	sum := sha256.Sum256(held)
	body, send := io.Pipe()
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() { answered <- first.keepFrom(t, body, sum[:], runnercontract.ErrorCodeStateSuperseded) }()
	// The write returns once the route took the bytes, so the first upload is inside its body now.
	if _, err := send.Write(held); err != nil {
		t.Fatal(err)
	}

	waiting := []byte(`{"version":4,"serial":2,"lineage":"waiting"}`)
	waitingSum := sha256.Sum256(waiting)
	unread := &unreadBody{Reader: bytes.NewReader(waiting)}
	wantBusy(t, second.keepFrom(t, unread, waitingSum[:], runnercontract.ErrorCodeStateSuperseded), unread)
	if got := second.keptCount(t); got != 0 {
		t.Errorf("%d kept states of the refused upload's workspace, want none", got)
	}

	if err := send.Close(); err != nil {
		t.Fatal(err)
	}
	if rec := <-answered; rec.Code != http.StatusOK {
		t.Fatalf("the first upload: %d %s, want 200", rec.Code, rec.Body.String())
	}
	if code, id := second.keep(t, waiting, waiting, runnercontract.ErrorCodeStateSuperseded); code != http.StatusOK || id == "" {
		t.Errorf("the second upload sent again after the first was done: %d, id %q, want 200", code, id)
	}
}

// Twenty kept states of 512 MiB sent at once for one organization take one upload's room: the others
// are told to come back with their body unread, the process stays within its budget for four uploads,
// and another organization's apply stores its state meanwhile (AC-12).
func TestKeptState_AFloodOfOneOrganizationLeavesOthersTheirApplies(t *testing.T) {
	const size, flood = 512 << 20, 20
	const budget = 4 * (64 << 20)
	a := startLateApply(t, setupClaimRouteFixture(t))
	elsewhere := setupClaimRouteFixture(t)
	other, usual := startLateApply(t, elsewhere), startLateApply(t, elsewhere)
	// What an apply's state upload takes with nothing else going on.
	start := time.Now()
	if code, refusal := usual.upload(t, 1, false, "usual"); code != http.StatusOK {
		t.Fatalf("an upload before the flood: %d %q", code, refusal)
	}
	usualTook := time.Since(start)
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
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

	bodies := make([]*unreadBody, flood)
	answers := make([]*httptest.ResponseRecorder, flood)
	var floodDone, otherDone time.Time
	var otherCode int
	var otherTook time.Duration
	before, most := store.peakHeldDuring(func() {
		var wg sync.WaitGroup
		for i := range flood {
			bodies[i] = &unreadBody{Reader: &countedBytes{size: size}}
			wg.Go(func() {
				answers[i] = a.keepFrom(t, bodies[i], want.Sum(nil), runnercontract.ErrorCodeRequestBodyTooLarge)
			})
		}
		// The other organization's apply stores its state once the flood's one upload is under way.
		for store.sizeSoFar() < 32<<20 {
			time.Sleep(5 * time.Millisecond)
		}
		start := time.Now()
		otherCode, _ = other.upload(t, 1, false, "other-organization")
		otherDone = time.Now()
		otherTook = otherDone.Sub(start)
		wg.Wait()
		floodDone = time.Now()
	})

	var kept, busy int
	for i, rec := range answers {
		switch rec.Code {
		case http.StatusOK:
			kept++
		default:
			busy++
			wantBusy(t, rec, bodies[i])
		}
	}
	if kept != 1 || busy != flood-1 {
		t.Errorf("%d uploads kept and %d told to come back, want 1 and %d", kept, busy, flood-1)
	}
	if store.err != nil || store.size != size || !bytes.Equal(store.sum.Sum(nil), want.Sum(nil)) {
		t.Errorf("stored %d bytes (%v) with another digest than was sent, want the %d bytes of one upload in order", store.size, store.err, size)
	}
	if otherCode != http.StatusOK || !other.currentStateHas(t, "other-organization") {
		t.Errorf("the other organization's apply: %d, want 200 and its state current", otherCode)
	}
	if !otherDone.Before(floodDone) {
		t.Errorf("the other organization's state was stored %s after the flood ended, want it stored while the flood ran", otherDone.Sub(floodDone))
	}
	t.Logf("the other organization's upload took %s during the flood and %s before it; the process held %d bytes above the %d before", otherTook, usualTook, most-before, before)
	// A wide margin: the claim is that the upload does not wait for the flood, not how fast it is.
	if otherTook > 3*usualTook+5*time.Second {
		t.Errorf("the other organization's upload took %s during the flood and %s without it", otherTook, usualTook)
	}
	if most > before+budget {
		t.Errorf("the process held %d bytes above the %d held before the flood, want at most %d", most-before, before, budget)
	}
}

// One API process takes four kept-state uploads at a time, whichever organizations they are for; a
// fifth is told to come back with its body unread (AC-12).
func TestKeptState_FourUploadsPerProcess(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	releases := make([]func(), state.MaxKeptStateUploads)
	for i := range releases {
		release, err := a.handler.keptStateCapacity.Acquire(uuid.New())
		if err != nil {
			t.Fatalf("upload %d of another organization: %v", i+1, err)
		}
		releases[i] = release
	}
	body := []byte(`{"version":4,"serial":2,"lineage":"fifth"}`)
	sum := sha256.Sum256(body)
	unread := &unreadBody{Reader: bytes.NewReader(body)}
	wantBusy(t, a.keepFrom(t, unread, sum[:], runnercontract.ErrorCodeStateSuperseded), unread)
	if got := a.keptCount(t); got != 0 {
		t.Errorf("%d kept states after the refusal, want none", got)
	}
	releases[0]()
	if code, id := a.keep(t, body, body, runnercontract.ErrorCodeStateSuperseded); code != http.StatusOK || id == "" {
		t.Errorf("the upload sent again after another ended: %d, id %q, want 200", code, id)
	}
	for _, release := range releases[1:] {
		release()
	}
}
