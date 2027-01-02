// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package watchdog checks progress of the orchestrator's loops.
package watchdog

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michielvha/stackweaver/core/progress"
)

// State is the orchestrator's lifecycle state.
type State uint32

const (
	Starting State = iota
	Running
	Stopping
	Stalled
)

type loop struct {
	reporter *progress.Reporter
	interval time.Duration
}

// Watchdog tracks progress and arbitrates between stall and stop.
type Watchdog struct {
	state atomic.Uint32
	limit time.Duration
	mu    sync.RWMutex
	loops map[string]loop
}

// New creates a watchdog in Starting.
func New(limit time.Duration) *Watchdog {
	return &Watchdog{limit: limit, loops: make(map[string]loop)}
}

// Register starts tracking a loop as idle. Register it when it starts.
func (w *Watchdog) Register(name string, interval time.Duration) *progress.Reporter {
	reporter := new(progress.Reporter)
	reporter.Finish(time.Now())
	w.mu.Lock()
	w.loops[name] = loop{reporter: reporter, interval: interval}
	w.mu.Unlock()
	return reporter
}

// Retire stops tracking a loop that has finished for good.
func (w *Watchdog) Retire(name string) {
	w.mu.Lock()
	delete(w.loops, name)
	w.mu.Unlock()
}

// LoopProgress reports the most recent mark of a registered loop.
func (w *Watchdog) LoopProgress(name string) (time.Time, bool) {
	w.mu.RLock()
	tracked, ok := w.loops[name]
	w.mu.RUnlock()
	if !ok {
		return time.Time{}, false
	}
	return tracked.reporter.Snapshot()
}

// State returns the lifecycle state.
func (w *Watchdog) State() State {
	return State(w.state.Load())
}

// Start enters Running if a stop has not won.
func (w *Watchdog) Start() bool {
	return w.state.CompareAndSwap(uint32(Starting), uint32(Running))
}

// Stop enters Stopping if a stall or another stop has not won.
func (w *Watchdog) Stop() bool {
	for state := w.State(); state == Starting || state == Running; state = w.State() {
		if w.state.CompareAndSwap(uint32(state), uint32(Stopping)) {
			return true
		}
	}
	return false
}

// Live checks liveness even when Run is not active.
func (w *Watchdog) Live() bool {
	if w.State() == Running {
		_, _, stalled := w.stalledLoop()
		if stalled && w.State() == Running {
			return false
		}
	}
	return w.State() != Stalled
}

func (w *Watchdog) stalledLoop() (string, time.Duration, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	now := time.Now()
	for name, tracked := range w.loops {
		at, active := tracked.reporter.Snapshot()
		elapsed := now.Sub(at)
		overdue := elapsed
		if !active {
			overdue -= tracked.interval
		}
		if overdue > w.limit {
			return name, elapsed, true
		}
	}
	return "", 0, false
}

// Run checks progress every ten seconds until ctx ends or a stall wins.
func (w *Watchdog) Run(ctx context.Context, write func(string), exit func(int)) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if w.check(write, exit) {
				return
			}
		}
	}
}

func (w *Watchdog) check(write func(string), exit func(int)) bool {
	if w.State() != Running {
		return false
	}
	name, elapsed, stalled := w.stalledLoop()
	if !stalled || !w.state.CompareAndSwap(uint32(Running), uint32(Stalled)) {
		return false
	}
	DeadlineExit(3, fmt.Sprintf("orchestrator: loop %s made no progress for %s; exiting so the supervisor restarts it", name, elapsed.Round(time.Second)), write, exit)
	return true
}

// DrainStatus compares the drain's completion time with the deadline.
func DrainStatus(done, expired <-chan time.Time, deadline time.Time) int {
	var completed time.Time
	select {
	case completed = <-done:
	case <-expired:
		select {
		case completed = <-done:
		default:
			return 1
		}
	}
	if completed.Before(deadline) {
		return 0
	}
	return 1
}

// DeadlineExit gives the diagnostic up to one second to reach its sink before exiting.
func DeadlineExit(status int, line string, write func(string), exit func(int)) {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	written := make(chan struct{})
	go func() {
		write(line)
		close(written)
	}()
	select {
	case <-written:
	case <-timer.C:
	}
	exit(status)
}
