// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// AC-12: the time team sync may add to a session request follows the server's write timeout W: ten
// seconds or W/3, whichever is shorter, and nothing starts after 2W/3 from the request's origin.
// Without a write timeout the server sets no write deadline: ten seconds and no cutoff.
func TestSyncBudget_FollowsTheWriteTimeout(t *testing.T) {
	origin := time.Now()
	for _, tc := range []struct {
		write, budget, cutoff time.Duration // cutoff 0 for none
	}{
		{9 * time.Second, 3 * time.Second, 6 * time.Second},
		{30 * time.Second, 10 * time.Second, 20 * time.Second},
		{60 * time.Second, 10 * time.Second, 40 * time.Second},
		{time.Second, time.Second / 3, 2 * time.Second / 3},
		{0, 10 * time.Second, 0},
		{-time.Second, 10 * time.Second, 0},
	} {
		b := newSyncBudget(origin, tc.write)
		if b.left != tc.budget {
			t.Errorf("write timeout %s: budget %s, want %s", tc.write, b.left, tc.budget)
		}
		if tc.cutoff == 0 && !b.cutoff.IsZero() {
			t.Errorf("write timeout %s: cutoff %s after the origin, want none", tc.write, b.cutoff.Sub(origin))
		}
		if tc.cutoff != 0 && !b.cutoff.Equal(origin.Add(tc.cutoff)) {
			t.Errorf("write timeout %s: cutoff %s after the origin, want %s", tc.write, b.cutoff.Sub(origin), tc.cutoff)
		}
	}
}

// AC-12: a stage runs under the sooner of what is left of the budget and the cutoff, uses up the
// budget by the time it took, and is not started at all once that deadline has passed.
func TestSyncBudget_StartsNothingAfterItsDeadline(t *testing.T) {
	ran := func(b *syncBudget) (started bool, deadline time.Time, err error) {
		err = b.stage(context.Background(), func(ctx context.Context) error {
			started = true
			deadline, _ = ctx.Deadline()
			return nil
		})
		return started, deadline, err
	}

	// The cutoff is sooner than the budget.
	b := newSyncBudget(time.Now(), 3*time.Second)
	b.cutoff = time.Now().Add(200 * time.Millisecond)
	if started, deadline, err := ran(b); !started || err != nil || !deadline.Equal(b.cutoff) {
		t.Errorf("stage before the cutoff: started %v, deadline %s, err %v; want it run until the cutoff", started, deadline, err)
	}

	// The budget is sooner than the cutoff, and a stage uses it up.
	b = newSyncBudget(time.Now(), 3*time.Second)
	b.left = 60 * time.Millisecond
	err := b.stage(context.Background(), func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a stage that outlasts the budget returned %v, want the deadline", err)
	}
	if started, _, err := ran(b); started || !errors.Is(err, errStageSkipped) {
		t.Errorf("a stage after the budget is spent: started %v, err %v; want it skipped", started, err)
	}

	// The cutoff has passed, with budget left.
	b = newSyncBudget(time.Now().Add(-time.Second), 900*time.Millisecond)
	if started, _, err := ran(b); started || !errors.Is(err, errStageSkipped) {
		t.Errorf("a stage after the cutoff: started %v, err %v; want it skipped", started, err)
	}

	// No write timeout: no cutoff, however long ago the request began.
	b = newSyncBudget(time.Now().Add(-time.Hour), 0)
	if started, _, err := ran(b); !started || err != nil {
		t.Errorf("a stage without a write timeout: started %v, err %v; want it run", started, err)
	}
}

// A browser that goes away does not stop an answer Zitadel has accepted from being applied: the
// stage keeps its own deadline.
func TestSyncBudget_StageOutlivesTheRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b := newSyncBudget(time.Now(), 3*time.Second)
	err := b.stage(ctx, func(ctx context.Context) error { return ctx.Err() })
	if err != nil {
		t.Errorf("a stage under a cancelled request context saw %v, want a live context", err)
	}
}

// A bounded upstream read stops one byte past its limit and reports the response as too large; an
// answer of exactly the limit is returned whole.
func TestProxyRequestWithin_StopsAtTheLimit(t *testing.T) {
	for _, tc := range []struct {
		size    int
		tooLong bool
	}{{64, false}, {65, true}, {4096, true}} {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("x"), tc.size))
		}))
		proxy := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: upstream.URL, PAT: "pat"})
		body, _, _, err := proxy.proxyRequestWithin(context.Background(), http.MethodGet, "/v2/anything", nil, "", 64)
		upstream.Close()
		if tooLong := errors.Is(err, errUpstreamResponseTooLarge); tooLong != tc.tooLong {
			t.Errorf("a %d byte answer under a 64 byte limit: too large = %v (%v), want %v", tc.size, tooLong, err, tc.tooLong)
		}
		if !tc.tooLong && len(body) != tc.size {
			t.Errorf("a %d byte answer came back as %d bytes", tc.size, len(body))
		}
	}
}
