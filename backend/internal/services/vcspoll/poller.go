// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package vcspoll finds the changes in connected repositories that no webhook delivered, and
// dispatches them as a webhook would.
package vcspoll

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

const (
	// TickInterval is how often due targets are looked for.
	TickInterval = 15 * time.Second
	// lease is how long a claimed target belongs to its poller. A target whose poller died is due
	// again after it.
	lease = 5 * time.Minute
	// leaseMargin is the least of the lease that starting a poll needs.
	leaseMargin = 2 * time.Minute
	// batchSize bounds the targets of one claim, and concurrency the connections polled at once.
	batchSize   = 50
	concurrency = 16
	// takeOverWait is how long a poll waits for a dispatch that is still owed: long enough for the
	// hold of a caller that died to lapse. It looks again every takeOverRetry.
	takeOverWait  = repository.CheckpointLease + 5*time.Second
	takeOverRetry = time.Second
	// apiLag is how long after a webhook moved a branch the provider's API may still answer with an earlier
	// commit. A poll believes a branch that went back only after it.
	apiLag = 20 * time.Second
)

// Poller polls the repositories that resources track through VCS connections. Several pollers on
// one database share the work.
type Poller struct {
	dispatcher *vcsdispatch.Dispatcher
	polls      *repository.VCSPollRepository
	health     *repository.VCSConnectionHealthRepository
	settings   Settings

	comparisonMu      sync.Mutex
	lastComparisonOrg uuid.UUID
	now               func() time.Time
	jitter            func() float64
	// claim takes the due targets, none of the connections in busy.
	claim func(ctx context.Context, limit int, lease time.Duration, busy []uuid.UUID) ([]models.VCSPollTarget, error)

	// Each connection is polled by one goroutine of its own, so that one whose provider hangs holds up no
	// other. slots bounds how many call their provider at once.
	polling sync.WaitGroup
	slots   chan struct{}
	mu      sync.Mutex
	busy    map[uuid.UUID]bool
}

// New creates a Poller that dispatches through d, whose Polls and Providers must be set.
func New(d *vcsdispatch.Dispatcher, health *repository.VCSConnectionHealthRepository, settings Settings) *Poller {
	return &Poller{
		dispatcher: d, polls: d.Polls, health: health, settings: settings,
		now: time.Now, jitter: rand.Float64, claim: d.Polls.ReconcileAndClaim,
		slots: make(chan struct{}, concurrency), busy: map[uuid.UUID]bool{},
	}
}

// Run looks for due targets until ctx ends, and returns when the polls under way have stopped. It does not
// wait for them in between: the next look finds the connections that are free.
func (p *Poller) Run(ctx context.Context, reporter *progress.Reporter) {
	defer p.polling.Wait()
	ticker := time.NewTicker(TickInterval)
	defer ticker.Stop()
	ctx = progress.WithReporter(ctx, func() { reporter.Report(time.Now()) })
	for {
		reporter.Start(time.Now())
		if err := p.start(ctx); err != nil && ctx.Err() == nil {
			logger.Errorf("VCS poll: %v", err)
		}
		reporter.Finish(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Tick polls every target that is due and returns when all are done.
func (p *Poller) Tick(ctx context.Context) error {
	err := p.start(ctx)
	p.polling.Wait()
	return errors.Join(err, ctx.Err())
}

// start brings the poll targets in line with the resources and starts polling the ones that are due, the
// targets of one connection one after another, as GitHub asks. A connection that is still being polled keeps
// its other targets for a later look. With polling disabled it only reconciles.
//
// The loop serves every organization, so nothing in it waits for the delete of one (WithoutParentWait).
func (p *Poller) start(ctx context.Context) error {
	ctx = repository.WithoutParentWait(ctx)
	if err := p.comparisonPass(ctx); err != nil && ctx.Err() == nil {
		logger.Warnf("Settling Generic Git comparisons: %v", err)
	}
	if !p.settings.Enabled {
		return p.polls.Reconcile(ctx)
	}
	for ctx.Err() == nil {
		busy := p.busyConnections()
		if len(busy) >= 2*concurrency {
			return nil // what is claimed now would wait for a slot past its lease
		}
		targets, err := p.claim(ctx, batchSize, lease, busy)
		if err != nil {
			return fmt.Errorf("claiming the repositories to poll: %w", err)
		}
		p.pollAll(ctx, targets)
		progress.Report(ctx)
		if len(targets) < batchSize {
			return nil
		}
	}
	return ctx.Err()
}

func (p *Poller) busyConnections() []uuid.UUID {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Collect(maps.Keys(p.busy))
}

func (p *Poller) setBusy(id uuid.UUID, busy bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if busy {
		p.busy[id] = true
	} else {
		delete(p.busy, id)
	}
}

// pollAll starts polling the targets and does not wait for them.
func (p *Poller) pollAll(ctx context.Context, targets []models.VCSPollTarget) {
	byConnection := map[uuid.UUID][]models.VCSPollTarget{}
	for _, t := range targets {
		byConnection[t.VCSConnectionID] = append(byConnection[t.VCSConnectionID], t)
		progress.Report(ctx)
	}
	workerCtx := progress.WithReporter(ctx, nil)
	for id, claimed := range byConnection {
		p.setBusy(id, true)
		p.polling.Go(func() {
			defer p.setBusy(id, false)
			p.slots <- struct{}{} // every holder ends within its lease
			defer func() { <-p.slots }()
			for _, t := range claimed {
				p.pollTarget(workerCtx, t)
			}
		})
	}
}

// pollTarget polls one claimed target and schedules its next poll.
func (p *Poller) pollTarget(ctx context.Context, t models.VCSPollTarget) {
	// Keep the lease deadline even for bookkeeping that outlives a cancelled poll.
	writeCtx, cancelWrites := context.WithDeadline(context.WithoutCancel(ctx), t.NextPollAt)
	defer cancelWrites()
	if ctx.Err() != nil || t.NextPollAt.Sub(p.now()) < leaseMargin {
		// Too late to finish within the lease: whoever ticks next takes the target.
		if err := p.polls.DeferPoll(writeCtx, t, p.now()); err != nil {
			logger.Errorf("VCS poll: %v", err)
		}
		return
	}
	ctx, cancel := context.WithDeadline(ctx, t.NextPollAt)
	defer cancel()
	conn, err := p.polls.ConnectionForTarget(ctx, t)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return // no consumer may poll this repository now
	}
	if err != nil {
		logger.Errorf("VCS poll of %s: loading VCS connection %s: %v", t.Repository, t.VCSConnectionID, err)
		return // due again when the lease ends
	}

	health, err := p.health.Get(ctx, conn.ID)
	if err != nil {
		logger.Errorf("VCS poll of %s: %v", t.Repository, err)
		return // whether the connection may be called is unknown; due again when the lease ends
	}
	if until := heldUntil(p.now(), health); !until.IsZero() {
		if err := p.polls.DeferPoll(ctx, t, until); err != nil {
			logger.Errorf("VCS poll: %v", err)
		}
		return
	}

	if !conn.IsOrganizationScoped() {
		t.PollTags = false
	}
	var pace vcs.Pace
	pollErr, dispatchErr := p.poll(vcs.WithPace(ctx, &pace), conn, &t)
	class := vcs.ErrorClass(pollErr)
	if class == "" && hasDispatchFailure(dispatchErr) {
		class = repository.VCSPollErrorDispatch
	}
	if err := errors.Join(pollErr, dispatchErr); err != nil {
		logger.Warnf("VCS poll of %s through VCS connection %s: %v", t.Repository, conn.ID, err)
	}
	if err := p.health.RecordPoll(writeCtx, conn.ID, pace.RetryAt()); err != nil {
		logger.Warnf("VCS poll: %v", err)
	}
	failures, lastWebhook := 0, (*time.Time)(nil)
	if class != repository.VCSPollErrorDispatch {
		failures = repository.VCSPollFailuresAfterPoll(t, class)
	}
	if health != nil {
		lastWebhook = health.LastWebhookAt
	}
	due := next(p.now(), p.settings.Interval, failures, lastWebhook, p.jitter())
	if until := pace.NotBefore(); until.After(due) {
		due = until
	}
	if _, err := p.polls.FinishPoll(writeCtx, t, due, class); err != nil {
		logger.Errorf("VCS poll: %v", err)
	}
}

// hasDispatchFailure reports whether any dispatch failed apart from calls held by provider pacing.
func hasDispatchFailure(err error) bool {
	if err == nil {
		return false
	}
	if !errors.Is(err, vcs.ErrHeld) {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return slices.ContainsFunc(joined.Unwrap(), hasDispatchFailure)
	}
	return hasDispatchFailure(errors.Unwrap(err))
}

// repo is a target opened for polling.
type repo struct {
	conn        *models.VCSConnection
	target      *models.VCSPollTarget
	provider    vcs.RepositoryPoller
	owner, name string
}

// poll reads everything the target asks for. Dispatch errors keep the change eligible for
// retry and do not hold up the next repository read.
func (p *Poller) poll(ctx context.Context, conn *models.VCSConnection, t *models.VCSPollTarget) (pollErr, dispatchErr error) {
	provider, err := p.dispatcher.Providers.GetProvider(conn)
	if err != nil {
		return err, nil
	}
	poller, ok := provider.(vcs.RepositoryPoller)
	if !ok {
		return nil, nil // the provider's repositories cannot be polled
	}
	r := &repo{conn: conn, target: t, provider: poller}
	name, err := vcs.ResolveRepositoryIdentity(ctx, provider, conn, repositoryID(t), t.Repository)
	if errors.Is(err, vcs.ErrRepositoryIdentityNotFound) {
		return fmt.Errorf("checking the poll target: %w: %w", err,
			&vcs.CallError{Provider: conn.Provider, Class: models.VCSErrorNotFound}), nil
	}
	if err != nil {
		return err, nil
	}
	path := name
	if conn.Provider == models.VCSProviderGitHub {
		path = strings.ToLower(path)
	}
	if path != t.Repository {
		owned, err := p.polls.RenameTarget(ctx, t, path)
		if err != nil {
			return err, nil
		}
		if !owned {
			return vcs.ErrRepositoryIdentityUnconfirmed, nil
		}
		t.Repository = path
	}
	if r.owner, r.name, ok = vcs.RepositoryParts(conn.Provider, name); !ok {
		return &vcs.CallError{Provider: conn.Provider, Class: models.VCSErrorNotFound}, nil
	}
	if defaults, ok := provider.(vcs.DefaultBranchPoller); ok && t.PollDefault {
		// Without the answer nothing else is polled: a pull request judged against a former default branch
		// would count as handled.
		state, err := defaults.PolledDefaultBranch(ctx, conn, r.owner, r.name, t.DefaultETag)
		if err != nil {
			return err, nil
		}
		if !state.NotModified && (state.Name != t.DefaultBranch || state.ETag != t.DefaultETag) {
			if err := p.polls.SaveDefaultBranch(ctx, t, state.Name, state.ETag); err != nil {
				return err, nil
			}
			t.DefaultBranch = state.Name
		}
	}
	branchErr, branchDispatchErr := p.pollBranches(ctx, r)
	errs, dispatchErrors := []error{branchErr}, []error{branchDispatchErr}
	if t.PollPulls && worthAsking(errs) {
		pullErr, pullDispatchErr := p.pollPullRequests(ctx, r)
		errs = append(errs, pullErr)
		dispatchErrors = append(dispatchErrors, pullDispatchErr)
	}
	if t.PollTags && worthAsking(errs) {
		tagErr, tagDispatchErr := p.pollTags(ctx, r)
		errs = append(errs, tagErr)
		dispatchErrors = append(dispatchErrors, tagDispatchErr)
	}
	return errors.Join(errs...), errors.Join(dispatchErrors...)
}

func repositoryID(t *models.VCSPollTarget) string {
	if t.RepositoryID == nil {
		return ""
	}
	return *t.RepositoryID
}

// worthAsking reports whether the provider can be expected to answer the next call: nothing failed
// yet but the lookup of a branch.
func worthAsking(errs []error) bool {
	class := vcs.ErrorClass(errors.Join(errs...))
	return class == "" || class == models.VCSErrorNotFound
}

// pollBranches dispatches the branches that moved since their checkpoint.
func (p *Poller) pollBranches(ctx context.Context, r *repo) (pollErr, dispatchErr error) {
	checkpoints, err := p.polls.Checkpoints(ctx, r.target.ID)
	if err != nil {
		return err, nil
	}
	if len(checkpoints) == 0 {
		return nil, nil
	}
	etags := make(map[string]string, len(checkpoints))
	for _, cp := range checkpoints {
		etags[cp.Branch] = cp.ETag
		if cp.Commit == "" {
			etags[cp.Branch] = ""
		}
	}
	heads, err := r.provider.BranchHeads(ctx, r.conn, r.owner, r.name, etags)
	errs := []error{err}
	var dispatchErrors []error
	for i := range checkpoints {
		cp := &checkpoints[i]
		head, read := heads[cp.Branch]
		if !read {
			continue
		}
		if head.NotFound {
			if r.conn.Provider == models.VCSProviderGit {
				errs = append(errs, p.polls.Comparisons().DeleteBranch(ctx, r.target, cp, vcsdispatch.RecordComparisonEvent))
				continue
			}
			errs = append(errs, fmt.Errorf("branch %s: %w", cp.Branch,
				&vcs.CallError{Provider: r.conn.Provider, Class: models.VCSErrorNotFound, Status: 404}))
			continue
		}
		if head.NotModified {
			head.Commit = cp.Commit
		}
		if err := p.pollBranch(ctx, r, cp, head); err != nil {
			err = fmt.Errorf("polling branch %s: %w", cp.Branch, err)
			if _, dispatched := errors.AsType[pushDispatchError](err); dispatched {
				dispatchErrors = append(dispatchErrors, err)
			} else {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...), errors.Join(dispatchErrors...)
}

type pushDispatchError struct{ error }

func (e pushDispatchError) Unwrap() error { return e.error }

func (p *Poller) pollBranch(ctx context.Context, r *repo, cp *models.VCSRefCheckpoint, head vcs.BranchState) error {
	if r.conn.Provider == models.VCSProviderGit {
		return p.admitComparison(ctx, r, cp, head.Commit)
	}
	if cp.Commit == "" {
		_, err := p.polls.RecordBaseline(ctx, cp.ID, head.Commit, head.ETag)
		return err
	}
	// A change still owed is this poll's to finish once its caller died. When the branch has moved on,
	// this poll takes it over from a caller at work too, which then stops. A branch at the commit before
	// has more likely not been updated yet in the provider's API than been reset.
	interrupted := !cp.Dispatched && head.Commit != cp.Commit && head.Commit != cp.PreviousCommit
	taken := false
	if !cp.Dispatched && !interrupted {
		var settled bool
		var err error
		if interrupted, settled, err = p.takeOver(ctx, cp); err != nil || !settled {
			return err
		}
		taken = interrupted
	}
	if head.Commit == cp.Commit && !interrupted {
		return p.polls.ObserveCheckpoint(ctx, cp.ID, cp.Commit, head.ETag)
	}
	claimCtx, cancelClaim := context.WithDeadline(context.WithoutCancel(ctx), r.target.NextPollAt)
	defer cancelClaim()
	claim := p.dispatcher.Claim(claimCtx)
	defer claim.Release()
	if taken {
		claim.Hold(cp.ID, cp.Commit)
	}

	// An unfinished change is dispatched again together with what followed it.
	base := cp.Commit
	if interrupted {
		base = cp.PreviousCommit
	}
	change := &vcs.Comparison{Truncated: true}
	if base != "" {
		var err error
		if change, err = r.provider.ChangedFiles(ctx, r.conn, r.owner, r.name, base, head.Commit); err != nil {
			return err
		}
	}
	if change.Relation == vcs.RelationBehind && !interrupted && cp.AdvancedBy == models.VCSChangeSourceWebhook &&
		cp.ObservedAt != nil && p.now().Sub(*cp.ObservedAt) < apiLag {
		return nil // the next poll finds it again if the branch was moved back
	}
	target := vcsdispatch.Target{Connection: *r.conn, Checkpoint: cp.ID}
	if head.Commit != cp.Commit {
		moved, err := p.polls.MoveCheckpoint(ctx, cp.ID, repository.CheckpointMove{
			From: cp.Commit, Previous: base, To: head.Commit, ETag: head.ETag, Source: models.VCSChangeSourcePoll,
		})
		if err != nil {
			return err
		}
		if moved {
			claim.Hold(cp.ID, head.Commit)
		} else {
			// A webhook moved it first. Unless it is at this very commit, this poll's head may be
			// the older one, so the next poll decides.
			now, err := p.polls.Checkpoint(ctx, cp.ID)
			if err != nil {
				return err
			}
			if now.Commit != head.Commit {
				return nil
			}
			target.WorkspacesOnly = true
		}
	}
	if change.Relation == vcs.RelationIdentical && !interrupted {
		return claim.Finish()
	}
	_, err := p.dispatcher.Push(ctx, vcsdispatch.PushChange{
		Targets: []vcsdispatch.Target{target}, Provider: r.conn.Provider, Repository: r.target.Repository, Branch: cp.Branch, DefaultBranch: r.target.DefaultBranch,
		RepositoryID:   repositoryID(r.target),
		PreviousCommit: base, Commit: head.Commit, Committer: change.Author, Files: *vcsdispatch.FilesOf(change),
		// The head was read from the provider just now, so a commit it had before is one it was moved back to.
		AtHead: true,
		Source: models.VCSChangeSourcePoll,
	})
	if err != nil {
		// The checkpoint stays owed, and the next poll dispatches it again.
		return pushDispatchError{fmt.Errorf("dispatching commit %s: %w", head.Commit, err)}
	}
	return claim.Finish()
}

// takeOver waits for the dispatch owed at cp's commit. interrupted is set when its caller died or gave
// up, and this poll owns the dispatch now. settled is false when the poll has nothing to decide: the
// caller is still at work, or the branch moved on while the poll waited, so the head it read may be the
// older one.
func (p *Poller) takeOver(ctx context.Context, cp *models.VCSRefCheckpoint) (interrupted, settled bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, takeOverWait)
	defer cancel()
	for {
		if interrupted, err = p.polls.TakeCheckpoint(ctx, cp.ID, cp.Commit); err != nil || interrupted {
			break
		}
		var now *models.VCSRefCheckpoint
		if now, err = p.polls.Checkpoint(ctx, cp.ID); err != nil {
			break
		}
		if now.Commit != cp.Commit {
			return false, false, nil
		}
		if now.Dispatched {
			return false, true, nil
		}
		select {
		case <-ctx.Done():
			return false, false, nil
		case <-time.After(takeOverRetry):
		}
	}
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
		return false, false, nil
	}
	return interrupted, err == nil, err
}
