// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/repository"
)

// The sweep's lease against the real database clock, on a throwaway database migrated as the API
// starts (#1128, D3, AC-14). The lease is three seconds here, so the tests stay short.

// failingRelease is a lease store whose Release always fails, as one whose database went away.
type failingRelease struct {
	*repository.UserIdentityRepository
}

func (failingRelease) Release(context.Context, uuid.UUID) error {
	return errors.New("injected release failure")
}

// TestIdentityLease_HolderRenewsThroughIdlePeriods: polls keep the token through idle time several
// times the lease, and a second replica cannot take it meanwhile.
func TestIdentityLease_HolderRenewsThroughIdlePeriods(t *testing.T) {
	r := newAuditRig(t)
	r.repo.Lease = 3 * time.Second
	other := NewIdentitySweep(r.repo, r.zit, nil, time.Hour, testMaxStaleness)
	other.logf, other.warnf = r.logs.logf, r.logs.logf
	t.Cleanup(other.Stop)

	if r.sweep.poll(t.Context()) == nil {
		t.Fatal("the first poll did not take the seeded lease and sweep")
	}
	r.sweep.mu.Lock()
	first := r.sweep.token
	r.sweep.mu.Unlock()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		r.sweep.poll(t.Context())
		if done := other.poll(t.Context()); done != nil {
			t.Fatal("a second replica took the lease of a holder that kept renewing")
		}
	}
	r.sweep.mu.Lock()
	held, token := r.sweep.held, r.sweep.token
	r.sweep.mu.Unlock()
	if !held || token != first {
		t.Errorf("the holder lost its token through idle time: held %v, same token %v", held, token == first)
	}
}

// TestIdentityLease_FailedReleaseExpiresAndAnotherReplicaTakesOver: a holder whose release fails at
// shutdown leaves the lease to expire; the other replica takes it at its next poll after the expiry
// and logs a sweep start.
func TestIdentityLease_FailedReleaseExpiresAndAnotherReplicaTakesOver(t *testing.T) {
	r := newAuditRig(t)
	r.repo.Lease = 3 * time.Second
	holder := NewIdentitySweep(failingRelease{r.repo}, r.zit, nil, time.Hour, testMaxStaleness)
	holder.logf, holder.warnf = r.logs.logf, r.logs.logf
	first := holder.poll(t.Context())
	if first == nil {
		t.Fatal("the holder did not take the lease")
	}
	<-first // the holder's sweep finishes before it shuts down
	stopped := time.Now()
	holder.Stop()
	if !r.logs.has("releasing the lease failed") {
		t.Errorf("no failed-release line:\n%s", r.logs.all())
	}
	if time.Since(stopped) > identityStopBudget {
		t.Errorf("Stop took %s", time.Since(stopped))
	}
	// Before the expiry the lease is still held.
	if done := r.sweep.poll(t.Context()); done != nil {
		t.Fatal("the other replica took a lease that had not expired")
	}
	took := time.Time{}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if done := r.sweep.poll(t.Context()); done != nil {
			<-done
			took = time.Now()
			break
		}
	}
	if took.IsZero() {
		t.Fatal("the other replica never took the expired lease")
	}
	if d := took.Sub(stopped); d < 2*time.Second || d > 5*time.Second {
		t.Errorf("the takeover came %s after the failed release, want about the three-second lease", d)
	}
	if n := countLines(r.logs, ": started with"); n != 2 {
		t.Errorf("sweep starts logged = %d, want 2 (the holder, then the other replica)", n)
	}
}

func countLines(g *logLines, sub string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, l := range g.lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}
