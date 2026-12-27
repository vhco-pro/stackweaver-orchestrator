// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package keyqueue makes requests that need the same database lock wait in the API's memory instead
// of on a pooled connection each: a Queue lets one caller per key work at a time, first come, first
// served.
//
// A caller holds no pooled connection and no database lock when it enters a queue, and never holds two
// keys. So nothing that holds a database lock waits for a queue, and a queue cannot deadlock with the
// database or with itself.
package keyqueue

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michielvha/logger"
)

// ErrQueueFull is what Do returns when the key already has Options.MaxWaiters callers waiting.
var ErrQueueFull = errors.New("too many requests are waiting for this key")

// Options configures a Queue. The zero value has no limit on waiters and no timeout.
type Options struct {
	// MaxWaiters is how many callers may wait for one key; 0 means any number.
	MaxWaiters int
	// Timeout is how long DoInTime waits for a key; 0 means until its context ends. Do does not apply
	// it: a caller that bounds its work as well reads it with Queue.Timeout.
	Timeout time.Duration
	// Hooks observe the queue in tests.
	Hooks Hooks
}

// Hooks are called with the queue locked, so they see its events in order and must not call it. Any
// of them may be nil.
type Hooks struct {
	// Handoff runs when a key passes from its holder to a waiter, before the waiter looks at it.
	Handoff func(key string)
	// Acquired runs when a caller has the key and is about to work.
	Acquired func(key string)
	// Released runs when a caller that worked gives the key up.
	Released func(key string)
}

// Queue is a set of mutexes by key whose waiters are served in arrival order and leave when their
// context ends. A nil Queue runs every caller at once.
type Queue struct {
	name    string
	options Options

	mu   sync.Mutex
	keys map[string][]*waiter // the waiters of each held key, oldest first; a free key has no entry

	waiting atomic.Int64
	failed  atomic.Int64
}

// waiter is a caller in the queue. ready is closed, with the queue locked, when it is given the key.
type waiter struct{ ready chan struct{} }

// New returns an empty queue. name identifies it in the log.
func New(name string, options Options) *Queue {
	return &Queue{name: name, options: options, keys: map[string][]*waiter{}}
}

// Timeout is Options.Timeout, 0 for a nil queue.
func (q *Queue) Timeout() time.Duration {
	if q == nil {
		return 0
	}
	return q.options.Timeout
}

// Waiting is how many callers wait now, over all keys.
func (q *Queue) Waiting() int64 { return q.waiting.Load() }

// Failed is how many callers left without the key since the queue was made.
func (q *Queue) Failed() int64 { return q.failed.Load() }

// WaitingFor is how many callers wait for key now.
func (q *Queue) WaitingFor(key string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.keys[key])
}

// Do waits for key, runs work and frees the key once work has returned or panicked, whatever happens
// to ctx meanwhile. It returns an error only when work did not run: the context's, when ctx ends
// before the caller has the key, or ErrQueueFull.
func (q *Queue) Do(ctx context.Context, key string, work func()) error {
	if q == nil {
		work()
		return nil
	}
	if err := q.acquire(ctx, key); err != nil {
		q.failed.Add(1)
		logger.Warnf("The %s queue did not serve a request for %s: %v", q.name, key, err)
		return err
	}
	defer q.release(key, true)
	work()
	return nil
}

// DoInTime is Do with the wait for key limited to the queue's timeout. The work is not limited.
func (q *Queue) DoInTime(ctx context.Context, key string, work func()) error {
	if timeout := q.Timeout(); timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return q.Do(ctx, key, work)
}

func (q *Queue) acquire(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	q.mu.Lock()
	waiters, held := q.keys[key]
	if !held {
		q.keys[key] = nil
		call(q.options.Hooks.Acquired, key)
		q.mu.Unlock()
		return nil
	}
	if limit := q.options.MaxWaiters; limit > 0 && len(waiters) >= limit {
		q.mu.Unlock()
		return ErrQueueFull
	}
	w := &waiter{ready: make(chan struct{})}
	q.keys[key] = append(waiters, w)
	q.waiting.Add(1)
	q.mu.Unlock()
	defer q.waiting.Add(-1)

	select {
	case <-w.ready:
	case <-ctx.Done():
	}
	q.mu.Lock()
	if err := ctx.Err(); err != nil {
		i := slices.Index(q.keys[key], w)
		if i >= 0 {
			q.keys[key] = slices.Delete(q.keys[key], i, i+1)
		}
		q.mu.Unlock()
		if i < 0 { // the key was handed over before the caller could leave
			q.release(key, false)
		}
		return err
	}
	call(q.options.Hooks.Acquired, key)
	q.mu.Unlock()
	return nil
}

// release passes key to its oldest waiter, or frees it. worked tells a caller that did its work from
// one that passes on a key it did not use.
func (q *Queue) release(key string, worked bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if worked {
		call(q.options.Hooks.Released, key)
	}
	waiters := q.keys[key]
	if len(waiters) == 0 {
		delete(q.keys, key)
		return
	}
	q.keys[key] = waiters[1:]
	call(q.options.Hooks.Handoff, key)
	close(waiters[0].ready)
}

func call(hook func(key string), key string) {
	if hook != nil {
		hook(key)
	}
}
