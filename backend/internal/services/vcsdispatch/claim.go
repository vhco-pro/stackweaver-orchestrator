// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/repository"
)

// Claim is a caller's hold on the checkpoints whose dispatch it owes. It renews the hold until Finish
// or Release, so a hold that is not renewed belongs to a caller that died, and a poll takes the
// dispatch over. Use one Claim per change, and always end it.
type Claim struct {
	polls *repository.VCSPollRepository
	ctx   context.Context //nolint:containedctx // the renewals outlive no call: Finish or Release ends them
	stop  context.CancelFunc
	done  chan struct{}

	mu   sync.Mutex
	held map[uuid.UUID]string // the commit owed, by checkpoint
}

// Claim starts a claim that holds nothing yet. It outlasts the cancellation of ctx, because the
// dispatch may.
func (d *Dispatcher) Claim(ctx context.Context) *Claim {
	ctx = context.WithoutCancel(ctx)
	beat, stop := context.WithCancel(ctx)
	c := &Claim{polls: d.Polls, ctx: ctx, stop: stop, done: make(chan struct{}), held: map[uuid.UUID]string{}}
	go c.renew(beat)
	return c
}

func (c *Claim) renew(ctx context.Context) {
	defer close(c.done)
	ticker := time.NewTicker(repository.CheckpointLease / 5)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for id, commit := range c.holds() {
			if err := c.polls.HoldCheckpoint(ctx, id, commit); err != nil && ctx.Err() == nil {
				logger.Warnf("VCS dispatch of %s: %v", commit, err)
			}
		}
	}
}

func (c *Claim) holds() map[uuid.UUID]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.held)
}

// Hold adds a checkpoint the caller moved to commit, or took over at it.
func (c *Claim) Hold(id uuid.UUID, commit string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.held[id] = commit
}

// Drop gives one checkpoint up, for the next poll to dispatch. One that is not held stays as it is.
func (c *Claim) Drop(id uuid.UUID) {
	c.mu.Lock()
	commit, ok := c.held[id]
	delete(c.held, id)
	c.mu.Unlock()
	if !ok {
		return
	}
	if err := c.polls.ReleaseCheckpoint(c.ctx, id, commit); err != nil {
		logger.Warnf("VCS dispatch of %s: %v", commit, err) // taken over when the hold lapses
	}
}

// Finish records that the Ansible work of every checkpoint held has been requested, and ends the
// claim.
func (c *Claim) Finish() error {
	c.end()
	var errs []error
	for id, commit := range c.holds() {
		if err := c.polls.MarkDispatched(c.ctx, id, commit); err != nil {
			errs = append(errs, err)
			continue
		}
		c.mu.Lock()
		delete(c.held, id)
		c.mu.Unlock()
	}
	return errors.Join(errs...)
}

// Release gives up what is still held and ends the claim. After a Finish that succeeded it does
// nothing.
func (c *Claim) Release() {
	c.end()
	for id := range c.holds() {
		c.Drop(id)
	}
}

func (c *Claim) end() {
	c.stop()
	<-c.done
}
