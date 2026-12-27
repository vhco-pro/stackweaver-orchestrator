// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyqueue

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// waitFor polls cond until it holds or five seconds have passed.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// hold takes key and keeps it until release is called; release returns once the key is free again.
func hold(t *testing.T, q *Queue, key string) (release func()) {
	t.Helper()
	held, free, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		if err := q.Do(context.Background(), key, func() { close(held); <-free }); err != nil {
			t.Errorf("the holder's Do: %v", err)
		}
	}()
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the holder did not get a free key")
	}
	return sync.OnceFunc(func() { close(free); <-done })
}

func entries(q *Queue) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.keys)
}

func TestCallersRunInArrivalOrder(t *testing.T) {
	q := New("test", Options{})
	release := hold(t, q, "k")
	const callers = 60
	var order []int // written under the key only
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			if err := q.Do(t.Context(), "k", func() { order = append(order, i) }); err != nil {
				t.Errorf("caller %d: %v", i, err)
			}
		})
		waitFor(t, "the caller to queue", func() bool { return q.WaitingFor("k") == i+1 })
	}
	if got := q.Waiting(); got != callers {
		t.Errorf("Waiting() = %d, want %d", got, callers)
	}
	release()
	wg.Wait()
	want := make([]int, callers)
	for i := range want {
		want[i] = i
	}
	if !slices.Equal(order, want) {
		t.Errorf("callers ran in the order %v", order)
	}
	if q.Waiting() != 0 || entries(q) != 0 || q.Failed() != 0 {
		t.Errorf("afterwards %d wait, %d entries, %d failed waits, want none", q.Waiting(), entries(q), q.Failed())
	}
}

func TestWaiterLimit(t *testing.T) {
	const limit = 64
	for _, tc := range []struct {
		name    string
		options Options
		full    bool
	}{
		{"with a limit", Options{MaxWaiters: limit}, true},
		{"without a limit", Options{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := New("test", tc.options)
			release := hold(t, q, "k")
			var wg sync.WaitGroup
			enqueue := func() {
				wg.Go(func() {
					if err := q.Do(t.Context(), "k", func() {}); err != nil {
						t.Errorf("a queued caller: %v", err)
					}
				})
			}
			for range limit {
				enqueue()
			}
			waitFor(t, "64 waiters", func() bool { return q.WaitingFor("k") == limit })
			if tc.full {
				err := q.Do(t.Context(), "k", func() { t.Error("a caller beyond the limit ran") })
				if !errors.Is(err, ErrQueueFull) {
					t.Errorf("a caller beyond the limit got %v, want ErrQueueFull", err)
				}
				if q.Failed() != 1 {
					t.Errorf("%d failed waits, want 1", q.Failed())
				}
			} else {
				enqueue()
				waitFor(t, "one waiter more", func() bool { return q.WaitingFor("k") == limit+1 })
			}
			release()
			wg.Wait()
		})
	}
}

func TestCanceledWaiterNeverRuns(t *testing.T) {
	q := New("test", Options{})
	release := hold(t, q, "k")
	ctx, cancel := context.WithCancel(t.Context())
	canceled, next := make(chan error, 1), make(chan error, 1)
	go func() { canceled <- q.Do(ctx, "k", func() { t.Error("the canceled caller ran") }) }()
	waitFor(t, "the first waiter", func() bool { return q.WaitingFor("k") == 1 })
	ran := false
	go func() { next <- q.Do(t.Context(), "k", func() { ran = true }) }()
	waitFor(t, "the second waiter", func() bool { return q.WaitingFor("k") == 2 })

	cancel()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Errorf("the canceled caller got %v, want context.Canceled", err)
	}
	if got := q.WaitingFor("k"); got != 1 {
		t.Errorf("%d waiters after one left, want 1", got)
	}
	release()
	if err := <-next; err != nil || !ran {
		t.Errorf("the next caller: ran %v, error %v", ran, err)
	}
	if q.Failed() != 1 {
		t.Errorf("%d failed waits, want 1", q.Failed())
	}
}

func TestEndedContextIsRefusedOnAFreeKey(t *testing.T) {
	q := New("test", Options{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := q.Do(ctx, "k", func() { t.Error("the caller ran") }); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if entries(q) != 0 {
		t.Error("the refused caller left an entry")
	}
}

// TestCancelAtHandoff cancels a waiter after the key was handed to it and before it looks at it.
func TestCancelAtHandoff(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	first := true
	q := New("test", Options{Hooks: Hooks{Handoff: func(string) {
		if first { // under the queue's lock, so in order
			first = false
			cancel()
		}
	}}})
	release := hold(t, q, "k")
	canceled, next := make(chan error, 1), make(chan error, 1)
	go func() { canceled <- q.Do(ctx, "k", func() { t.Error("the caller canceled at handoff ran") }) }()
	waitFor(t, "the first waiter", func() bool { return q.WaitingFor("k") == 1 })
	ran := false
	go func() { next <- q.Do(t.Context(), "k", func() { ran = true }) }()
	waitFor(t, "the second waiter", func() bool { return q.WaitingFor("k") == 2 })

	release()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Errorf("the caller canceled at handoff got %v, want context.Canceled", err)
	}
	if err := <-next; err != nil || !ran {
		t.Errorf("the next caller: ran %v, error %v", ran, err)
	}
	if entries(q) != 0 {
		t.Error("an entry is left")
	}
}

func TestPanicFreesTheKey(t *testing.T) {
	q := New("test", Options{})
	release := hold(t, q, "k")
	recovered, next := make(chan any, 1), make(chan error, 1)
	go func() {
		defer func() { recovered <- recover() }()
		_ = q.Do(t.Context(), "k", func() { panic("boom") })
	}()
	waitFor(t, "the first waiter", func() bool { return q.WaitingFor("k") == 1 })
	go func() { next <- q.Do(t.Context(), "k", func() {}) }()
	waitFor(t, "the second waiter", func() bool { return q.WaitingFor("k") == 2 })
	release()
	if got := <-recovered; got != "boom" {
		t.Errorf("recovered %v, want the panic of the work", got)
	}
	select {
	case err := <-next:
		if err != nil {
			t.Errorf("the next caller: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the key stayed held after a panic")
	}
}

// TestKeyIsHeldWhileTheWorkRuns: the end of the holder's context does not free its key.
func TestKeyIsHeldWhileTheWorkRuns(t *testing.T) {
	q := New("test", Options{})
	ctx, cancel := context.WithCancel(t.Context())
	started, finish, first := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { first <- q.Do(ctx, "k", func() { close(started); <-finish }) }()
	<-started
	second := make(chan struct{})
	go func() { _ = q.Do(t.Context(), "k", func() { close(second) }) }()
	waitFor(t, "the waiter", func() bool { return q.WaitingFor("k") == 1 })
	cancel()
	select {
	case <-second:
		t.Fatal("the key was handed over while the holder's work was running")
	case <-time.After(50 * time.Millisecond):
	}
	close(finish)
	if err := <-first; err != nil {
		t.Errorf("work that ran gave %v, want nil", err)
	}
	<-second
}

func TestKeysDoNotBlockEachOther(t *testing.T) {
	q := New("test", Options{})
	release := hold(t, q, "a")
	defer release()
	done := make(chan error, 1)
	go func() { done <- q.Do(t.Context(), "b", func() {}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a held key blocked another key")
	}
}

// TestNoEntryIsLeft runs 10,000 callers over 50 keys, some canceled at a random moment, and checks
// that a key never has two holders and that the queue is empty afterwards.
func TestNoEntryIsLeft(t *testing.T) {
	const workers, steps, keys = 50, 200, 50
	q := New("test", Options{MaxWaiters: 3})
	seed := rand.Uint64() //nolint:gosec // G404: only seeds the test sequence
	t.Logf("seed %d", seed)
	var holders [keys]int // written under each key only; the race detector sees a second holder
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(seed, uint64(w))) //nolint:gosec // G404: a reproducible test sequence
			for range steps {
				key := r.IntN(keys)
				ctx, cancel := context.WithCancel(t.Context())
				if r.IntN(2) == 0 {
					time.AfterFunc(time.Duration(r.IntN(200))*time.Microsecond, cancel)
				}
				pause := time.Duration(r.IntN(100)) * time.Microsecond
				err := q.Do(ctx, strconv.Itoa(key), func() {
					holders[key]++
					if holders[key] != 1 {
						t.Errorf("key %d has %d holders", key, holders[key])
					}
					time.Sleep(pause)
					holders[key]--
				})
				if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, ErrQueueFull) {
					t.Errorf("unexpected error %v", err)
				}
				cancel()
			}
		})
	}
	wg.Wait()
	if entries(q) != 0 || q.Waiting() != 0 {
		t.Errorf("%d entries and %d waiters are left, want none", entries(q), q.Waiting())
	}
}

// TestNilQueueRunsAtOnce: a handler built without a queue runs its work directly.
func TestNilQueueRunsAtOnce(t *testing.T) {
	var q *Queue
	ran := false
	if err := q.Do(t.Context(), "k", func() { ran = true }); err != nil || !ran {
		t.Errorf("ran %v, error %v", ran, err)
	}
}

// DoInTime gives up a wait after the queue's timeout, and lets the work take longer than that.
func TestDoInTimeLimitsTheWaitAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := New("test", Options{Timeout: time.Second})
		done := make(chan error)
		go func() { done <- q.DoInTime(t.Context(), "a", func() { time.Sleep(time.Minute) }) }()
		synctest.Wait()
		start := time.Now()
		err := q.DoInTime(t.Context(), "a", func() { t.Error("ran without the key") })
		if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took != time.Second {
			t.Errorf("the wait ended after %v with %v, want the deadline after a second", took, err)
		}
		if err := <-done; err != nil {
			t.Errorf("the holder that worked for a minute: %v", err)
		}
	})
}
