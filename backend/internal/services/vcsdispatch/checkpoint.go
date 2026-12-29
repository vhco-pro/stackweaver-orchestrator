// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// settleTimeout bounds the comparison of a delivery with one checkpoint, its provider calls and waits
// for the database included.
const settleTimeout = time.Minute

// errContended is a checkpoint that kept moving under a delivery.
var errContended = errors.New("the checkpoint keeps moving")

// DeliverPush is Push for a webhook's delivery, which updated the branch of each change. It moves each
// connection's checkpoint of a branch to the delivered commit, so that a poll does not find the change
// again, and only the connections whose checkpoint it moved run the change's Ansible work. A delivery older
// than the checkpoint does nothing. A checkpoint that cannot be read or compared never drops a delivery:
// the change is then dispatched as if there were none. The delivery is recorded once, with its first change.
//
// The dispatch outlives ctx: the sender stops waiting after some seconds (GitHub after 10) and does not
// deliver again.
func (d *Dispatcher) DeliverPush(ctx context.Context, first PushChange, others ...PushChange) (Reached, error) {
	ctx = context.WithoutCancel(ctx)
	reached := newByOrganization(first.Targets)
	errs := []error{d.deliver(ctx, first, reached)}
	for _, c := range others {
		errs = append(errs, d.deliver(ctx, c, reached))
	}
	d.recordPush(ctx, &first, reached)
	return reached.total(), errors.Join(errs...)
}

func (d *Dispatcher) deliver(ctx context.Context, c PushChange, reached *byOrganization) error {
	c.Targets = slices.Clone(c.Targets)                             // each branch has a checkpoint of its own
	if d.Polls == nil || c.Commit == "" || isZeroCommit(c.Commit) { // a deleted branch has no commit to record
		return d.push(ctx, &c, reached)
	}
	if isZeroCommit(c.PreviousCommit) { // a new branch
		c.PreviousCommit = ""
	}
	claim := d.Claim(ctx)
	defer claim.Release()
	targets := c.Targets[:0]
	for i := range c.Targets {
		t := &c.Targets[i]
		if !t.Connection.IsOrganizationScoped() {
			repo := c.Repository
			if c.Provider == models.VCSProviderGitHub {
				repo = strings.ToLower(repo)
			}
			tracked, err := d.Polls.ConnectionTracksBranch(ctx, t.Connection.ID, repo, c.RepositoryID, c.Branch, c.Branch == c.DefaultBranch)
			if err != nil {
				return fmt.Errorf("checking the VCS scope for branch %q: %w", c.Branch, err)
			}
			if !tracked {
				continue
			}
		}
		if err := d.settle(ctx, claim, t, &c); err != nil {
			logger.Warnf("Push to %s@%s: the checkpoint of VCS connection %s: %v", c.Repository, c.Branch, t.Connection.ID, err)
		}
		if t.NewerCommit != "" {
			reached.superseded(t.Connection.ID, t.NewerCommit)
		}
		targets = append(targets, *t)
	}
	c.Targets = targets
	if err := d.push(ctx, &c, reached); err != nil {
		return err // the claim is released, so the next poll repeats the change
	}
	return claim.Finish()
}

// settle compares a delivery with one target's checkpoint and sets what the delivery may do through
// the target. The claim holds the checkpoint when the target owns the change's Ansible work.
func (d *Dispatcher) settle(ctx context.Context, claim *Claim, t *Target, c *PushChange) error {
	ctx, cancel := context.WithTimeout(ctx, settleTimeout)
	defer cancel()
	for range 3 {
		cp, err := d.Polls.EnsureRepositoryCheckpoint(ctx, t.Connection.ID, c.Repository, c.RepositoryID, c.Branch)
		if err != nil {
			return err
		}
		if cp.Commit == c.Commit {
			return d.join(ctx, claim, t, cp)
		}
		done, err := d.advance(ctx, claim, t, c, cp)
		if err != nil || done {
			return err
		}
	}
	return errContended
}

// join is for a delivery of the commit its checkpoint is at already. Its Ansible work belongs to
// whoever moved the checkpoint, unless that caller died before it finished.
func (d *Dispatcher) join(ctx context.Context, claim *Claim, t *Target, cp *models.VCSRefCheckpoint) error {
	interrupted := false
	if !cp.Dispatched {
		var err error
		if interrupted, err = d.Polls.TakeCheckpoint(ctx, cp.ID, cp.Commit); err != nil {
			return err
		}
	}
	if interrupted {
		claim.Hold(cp.ID, cp.Commit)
	}
	t.Checkpoint, t.WorkspacesOnly = cp.ID, !interrupted
	return nil
}

// advance moves a checkpoint to the delivered commit, unless it is past it. It reports false when
// another change moved the checkpoint first. A change the checkpoint still owes, whether its caller
// died or is at work, is taken over: that caller stops, and this delivery covers what both changed.
func (d *Dispatcher) advance(ctx context.Context, claim *Claim, t *Target, c *PushChange, cp *models.VCSRefCheckpoint) (bool, error) {
	previous := c.PreviousCommit
	var files *Files
	if cp.Commit != "" && cp.Commit != c.PreviousCommit {
		// Deliveries in between were lost or are still to come: what changed is everything since
		// the checkpoint, not only what this delivery lists.
		change, err := d.compare(ctx, t.Connection, c.Repository, cp.Commit, c.Commit)
		if err != nil {
			return false, err
		}
		if change.Relation == vcs.RelationBehind && !d.wentBack(ctx, t.Connection, c) {
			t.NewerCommit = cp.Commit
			return true, nil
		}
		previous, files = cp.Commit, FilesOf(change)
	}
	if cp.Commit != "" && !cp.Dispatched {
		files = d.filesSince(ctx, t.Connection, c, cp.PreviousCommit)
	}
	won, err := d.Polls.MoveCheckpoint(ctx, cp.ID, repository.CheckpointMove{
		From: cp.Commit, Previous: previous, To: c.Commit, Source: c.Source,
	})
	if err != nil || !won {
		return false, err
	}
	claim.Hold(cp.ID, c.Commit)
	t.Checkpoint, t.Files = cp.ID, files
	return true, nil
}

// wentBack reports whether the branch is known to be at the delivered commit although a later one was
// handled: it was moved back, and the delivery is no old one.
func (d *Dispatcher) wentBack(ctx context.Context, conn models.VCSConnection, c *PushChange) bool {
	head, err := d.headOf(ctx, &conn, c.Repository, c.Branch)
	if err != nil {
		logger.Warnf("Push to %s@%s: reading the head of the branch: %v", c.Repository, c.Branch, err)
	}
	return err == nil && head == c.Commit
}

// filesSince is what the branch changed from base to the delivered commit. A list that cannot be read
// is incomplete, so it reaches everything on the branch.
func (d *Dispatcher) filesSince(ctx context.Context, conn models.VCSConnection, c *PushChange, base string) *Files {
	if base == "" {
		return &Files{}
	}
	change, err := d.compare(ctx, conn, c.Repository, base, c.Commit)
	if err != nil {
		logger.Warnf("Push to %s@%s: what changed since %s: %v", c.Repository, c.Branch, base, err)
		return &Files{}
	}
	return FilesOf(change)
}

// overtaken returns the commit that took the branch over from the change of this target, or nothing
// while the change is current. polls may be bound to a transaction, which then keeps it current.
func overtaken(ctx context.Context, polls *repository.VCSPollRepository, t *Target, commit string) (newer string, err error) {
	if t == nil || t.Checkpoint == uuid.Nil {
		return "", nil
	}
	at, err := polls.CheckpointCommit(ctx, t.Checkpoint)
	if err != nil || at == commit {
		return "", err
	}
	return cmp.Or(at, "unknown"), nil
}

// FilesOf is what a comparison says a branch changed.
func FilesOf(change *vcs.Comparison) *Files {
	return &Files{Paths: change.Files, Complete: change.Complete()}
}

// isZeroCommit reports whether a delivery's commit stands for no commit: all zeros.
func isZeroCommit(commit string) bool { return commit != "" && strings.Trim(commit, "0") == "" }
