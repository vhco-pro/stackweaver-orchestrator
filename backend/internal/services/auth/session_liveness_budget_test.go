// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

type writtenRetry struct {
	id uuid.UUID
	at time.Time
}

type livenessBudgetStore struct {
	t *testing.T
	// retries is a channel, so the test may look at it while the check runs.
	retries chan writtenRetry
}

func (s *livenessBudgetStore) ClaimDueCheck(uuid.UUID, time.Duration) (bool, error) {
	return true, nil
}

func (s *livenessBudgetStore) SetNextCheck(id uuid.UUID, at time.Time) error {
	s.retries <- writtenRetry{id: id, at: at}
	return nil
}

func (s *livenessBudgetStore) DeleteByID(uuid.UUID) error {
	s.t.Error("a timed-out liveness check deleted the session")
	return nil
}

func (s *livenessBudgetStore) UpdateProfile(uuid.UUID, repository.SessionProfile) error {
	s.t.Error("a timed-out liveness check updated the profile")
	return nil
}

type livenessReadEntry struct {
	method, path string
	deadline     time.Time
	done         <-chan struct{}
}

type livenessReadExit struct {
	err error
	at  time.Time
}

type hungLivenessCaller struct {
	stop    <-chan struct{}
	entered chan livenessReadEntry
	exited  chan livenessReadExit
}

func (c hungLivenessCaller) CallZitadel(ctx context.Context, method, path string, _ any) (int, []byte, error) {
	deadline, _ := ctx.Deadline()
	done := ctx.Done()
	c.entered <- livenessReadEntry{method: method, path: path, deadline: deadline, done: done}
	select {
	case <-done:
		c.exited <- livenessReadExit{err: ctx.Err(), at: time.Now()}
		return 0, nil, ctx.Err()
	case <-c.stop:
		// Release the fake even when a regression drops the caller's context.
		return 0, nil, context.Canceled
	}
}

func TestZitadelLiveness_ConcurrentReadsShareDeadlineAndReschedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = 200 * time.Millisecond
		session := &models.BrowserSession{
			ID:             uuid.New(),
			ZitadelSID:     "session",
			ZitadelSubject: "user",
			OrganizationID: "org",
		}
		wantReads := map[[2]string]bool{
			{http.MethodGet, "/v2/sessions/session"}:       true,
			{http.MethodGet, "/v2/users/user"}:             true,
			{http.MethodPost, "/v2/organizations/_search"}: true,
		}

		stop := make(chan struct{})
		defer close(stop)
		caller := hungLivenessCaller{
			stop:    stop,
			entered: make(chan livenessReadEntry, len(wantReads)),
			exited:  make(chan livenessReadExit, len(wantReads)),
		}
		store := &livenessBudgetStore{t: t, retries: make(chan writtenRetry, 2)}
		liveness := NewZitadelLiveness(store, caller, 5*time.Minute)
		liveness.budget = budget

		deadline := time.Now().Add(budget)
		finished := make(chan error, 1)
		go func() { finished <- liveness.Check(t.Context(), session) }()

		// Wait for the entry barrier while the clock is still at the start of the check.
		synctest.Wait()
		if got := len(caller.entered); got != len(wantReads) {
			t.Fatalf("%d reads entered before cancellation, want %d", got, len(wantReads))
		}
		var sharedDone <-chan struct{}
		for range len(wantReads) {
			read := <-caller.entered
			key := [2]string{read.method, read.path}
			if !wantReads[key] {
				t.Errorf("unexpected or repeated read: %s %s", read.method, read.path)
			}
			delete(wantReads, key)
			if read.done == nil || !read.deadline.Equal(deadline) {
				t.Errorf("%s %s deadline = %v, want %v on a cancellable context", read.method, read.path, read.deadline, deadline)
			}
			if sharedDone == nil {
				sharedDone = read.done
			} else if read.done != sharedDone {
				t.Errorf("%s %s has a separate cancellation channel", read.method, read.path)
			}
		}

		time.Sleep(budget - time.Nanosecond)
		synctest.Wait()
		if len(caller.exited) != 0 || len(finished) != 0 || len(store.retries) != 0 {
			t.Fatal("a read exited, the check returned or the store retried before the shared deadline")
		}

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		select {
		case err := <-finished:
			if err != nil {
				t.Fatalf("the timed-out check refused the session: %v", err)
			}
		default:
			t.Fatal("the check did not finish at the shared deadline")
		}
		if got := len(caller.exited); got != cap(caller.exited) {
			t.Fatalf("%d reads exited at the shared deadline, want %d", got, cap(caller.exited))
		}
		for range cap(caller.exited) {
			exit := <-caller.exited
			if !errors.Is(exit.err, context.DeadlineExceeded) || !exit.at.Equal(deadline) {
				t.Errorf("read exited at %v with %v, want DeadlineExceeded at %v", exit.at, exit.err, deadline)
			}
		}
		wantRetry := deadline.Add(30 * time.Second)
		if n := len(store.retries); n != 1 {
			t.Fatalf("%d retries written, want 1", n)
		}
		if retry := <-store.retries; retry.id != session.ID || !retry.at.Equal(wantRetry) {
			t.Errorf("retry for %s at %v, want %s at %v", retry.id, retry.at, session.ID, wantRetry)
		}
	})
}
