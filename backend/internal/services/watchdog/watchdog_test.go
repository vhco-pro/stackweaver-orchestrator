// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package watchdog

import (
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestStallLimitBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active bool
		limit  time.Duration
	}{
		{name: "active", active: true, limit: time.Minute},
		{name: "idle", limit: 2 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := New(time.Minute)
				loop := w.Register("cleanup", time.Minute)
				if tc.active {
					loop.Start(time.Now())
				}
				if !w.Start() {
					t.Fatal("starting the watchdog")
				}
				time.Sleep(tc.limit)
				if !w.Live() {
					t.Fatal("loop became stalled at the exact limit")
				}
				time.Sleep(time.Nanosecond)
				if w.Live() || w.State() != Running {
					t.Fatal("liveness must see the stall without changing state")
				}
				var line string
				var codes []int
				w.check(func(s string) { line = s }, func(code int) { codes = append(codes, code) })
				w.check(func(s string) { line = s }, func(code int) { codes = append(codes, code) })
				if w.State() != Stalled || len(codes) != 1 || codes[0] != 3 || !strings.Contains(line, "loop cleanup made no progress") {
					t.Fatalf("state = %v, exits = %v, line = %q", w.State(), codes, line)
				}
			})
		})
	}
}

func TestStopRacesWithStall(t *testing.T) {
	for i := range 10000 {
		w := New(time.Minute)
		w.Register("cleanup", time.Minute).Start(time.Now().Add(-2 * time.Minute))
		w.Start()
		start := make(chan struct{})
		var stopped bool
		var watchdogExit int
		var racers sync.WaitGroup
		racers.Go(func() {
			<-start
			stopped = w.Stop()
		})
		racers.Go(func() {
			<-start
			w.check(func(string) {}, func(code int) { watchdogExit = code })
		})
		close(start)
		racers.Wait()
		if !stopped {
			if w.State() != Stalled || watchdogExit != 3 {
				t.Fatalf("race %d: stall won, state = %v, exit = %d", i, w.State(), watchdogExit)
			}
			continue
		}
		if w.State() != Stopping || watchdogExit != 0 || !w.Live() {
			t.Fatalf("race %d: stop won, state = %v, watchdog exit = %d", i, w.State(), watchdogExit)
		}
		done, expired := make(chan time.Time, 1), make(chan time.Time, 1)
		deadline := time.Now()
		want := 0
		if i%2 == 0 {
			expired <- deadline
			want = 1
		} else {
			done <- deadline.Add(-time.Nanosecond)
		}
		if code := DrainStatus(done, expired, deadline); code != want {
			t.Fatalf("race %d: drain exit = %d, want %d", i, code, want)
		}
	}
}

func TestStopBeforeStartIsFinal(t *testing.T) {
	w := New(time.Minute)
	if !w.Stop() || w.Start() || w.Stop() || w.State() != Stopping {
		t.Fatalf("state = %v, want the first stop to win permanently", w.State())
	}
}

func TestDrainStatusWhenBothSignalsAreReady(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
		want   int
	}{
		{"completed before deadline", -time.Nanosecond, 0},
		{"completed after deadline", time.Nanosecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Now()
			for range 100 {
				done, expired := make(chan time.Time, 1), make(chan time.Time, 1)
				if tc.offset < 0 {
					done <- at.Add(tc.offset)
					expired <- at
				} else {
					expired <- at
					done <- at.Add(tc.offset)
				}
				if got := DrainStatus(done, expired, at); got != tc.want {
					t.Fatalf("exit status with both signals ready = %d, want %d", got, tc.want)
				}
			}
		})
	}
}

func TestDeadlineExitAllowsBlockedLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)
		start := time.Now()
		code := 0
		DeadlineExit(1, "deadline", func(string) { <-unblock }, func(status int) { code = status })
		if code != 1 || time.Since(start) != time.Second {
			t.Fatalf("exit = %d after %v, want 1 after one second", code, time.Since(start))
		}
	})
}
