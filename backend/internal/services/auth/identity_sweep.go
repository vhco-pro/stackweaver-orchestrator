// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// Identity sweep timings (#1128, D3).
const (
	// identityPollEvery is how often a replica tries to take the lease, or renews the one it holds.
	identityPollEvery = 30 * time.Second
	// identityDiscoveryTimeout bounds the candidate query, including the wait for a pool connection.
	identityDiscoveryTimeout = 30 * time.Second
	// identityReadTimeout bounds one Zitadel user read.
	identityReadTimeout = 5 * time.Second
	// identityMaxParallel is how many candidates are read or recorded at once.
	identityMaxParallel = 8
	// identityReleaseTimeout bounds the release Stop sends.
	identityReleaseTimeout = time.Second
	// identityStopBudget is how long Stop may take: recordings already started, each bounded by its
	// own six-second deadline, then the one-second release.
	identityStopBudget = 7 * time.Second
)

// IdentitySweepStore is what the identity sweep needs from the database: the lease, the fenced
// recording and the candidate query. repository.UserIdentityRepository is the production store.
type IdentitySweepStore interface {
	Acquire(ctx context.Context) (uuid.UUID, bool, error)
	Renew(ctx context.Context, token uuid.UUID) (bool, error)
	Release(ctx context.Context, token uuid.UUID) error
	RecordVerdict(ctx context.Context, token uuid.UUID, v repository.IdentityVerdict) (bool, error)
	RecordUnanswered(ctx context.Context, token, userID uuid.UUID) (time.Duration, error)
	ForgetReturned(ctx context.Context, token uuid.UUID) error
	Candidates(ctx context.Context) ([]repository.IdentityCandidate, error)
}

var _ IdentitySweepStore = (*repository.UserIdentityRepository)(nil)

// identityAuditFunc writes a transition's audit events inside the recording transaction tx.
type identityAuditFunc func(ctx context.Context, tx *gorm.DB, runID uuid.UUID, v repository.IdentityVerdict) error

// IdentitySweep reads the Zitadel state of every API key owner and records it, so that a personal
// token stops working when its owner is deactivated and works again on reactivation (#1128, D3).
// Every replica runs one; only the holder of the lease sweeps, and every recording passes the lease's
// fence.
type IdentitySweep struct {
	store    IdentitySweepStore
	caller   ZitadelCaller
	audit    identityAuditFunc
	interval time.Duration
	// maxStaleness is the limit the request path enforces; the sweep only reports who is past it.
	maxStaleness time.Duration

	// Seams for tests; production keeps the defaults NewIdentitySweep sets.
	now              func() time.Time
	after            func(time.Duration) <-chan time.Time
	logf, warnf      func(format string, args ...any)
	pollEvery        time.Duration
	discoveryTimeout time.Duration
	readTimeout      time.Duration
	maxParallel      int

	mu          sync.Mutex
	held        bool
	token       uuid.UUID
	tokenCtx    context.Context //nolint:containedctx // the context of the held token, cancelled when it ends
	cancelToken context.CancelFunc
	hasStart    bool
	lastStart   time.Time
	running     bool
	stopping    bool
	recordings  sync.WaitGroup
	cancelRun   context.CancelFunc
	loopDone    chan struct{}
	stopOnce    sync.Once
}

// NewIdentitySweep returns a sweep that checks every interval and reports the users whose reads have
// given no verdict for longer than maxStaleness (0 for no limit). recorder writes each transition's
// audit events in the recording transaction; nil writes none (tests only).
func NewIdentitySweep(store IdentitySweepStore, caller ZitadelCaller, recorder coreaudit.Recorder, interval, maxStaleness time.Duration) *IdentitySweep {
	s := &IdentitySweep{
		store:            store,
		caller:           caller,
		interval:         interval,
		maxStaleness:     maxStaleness,
		now:              time.Now,
		after:            time.After,
		logf:             logger.Infof,
		warnf:            logger.Warnf,
		pollEvery:        identityPollEvery,
		discoveryTimeout: identityDiscoveryTimeout,
		readTimeout:      identityReadTimeout,
		maxParallel:      identityMaxParallel,
	}
	if recorder != nil {
		s.audit = identityAuditor(recorder)
	}
	return s
}

// Start runs the sweep's poll loop until ctx ends or Stop is called.
func (s *IdentitySweep) Start(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.mu.Lock()
	if s.stopping || s.loopDone != nil {
		s.mu.Unlock()
		cancel()
		return
	}
	s.cancelRun, s.loopDone = cancel, done
	s.mu.Unlock()
	go func() {
		defer close(done)
		for {
			s.poll(runCtx)
			select {
			case <-runCtx.Done():
				return
			case <-s.after(s.pollEvery):
			}
		}
	}()
}

// Stop stops starting reads and recordings and cancels the token's context, waits for recordings
// already started, then releases the token under a fresh one-second context. It returns within
// identityStopBudget; a failed release leaves the lease to expire within its ninety seconds.
func (s *IdentitySweep) Stop() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopping = true
		if s.cancelToken != nil {
			s.cancelToken()
		}
		cancelRun, loopDone := s.cancelRun, s.loopDone
		s.mu.Unlock()
		if cancelRun != nil {
			cancelRun()
		}
		if loopDone != nil {
			// The loop's lease calls run under the cancelled run context, so it ends at once.
			<-loopDone
		}
		s.recordings.Wait()
		s.mu.Lock()
		held, token := s.held, s.token
		s.held = false
		s.mu.Unlock()
		if !held {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), identityReleaseTimeout)
		defer cancel()
		if err := s.store.Release(ctx, token); err != nil {
			s.warnf("identity sweep: releasing the lease failed, it expires within %s: %s", repository.DefaultIdentityLease, failure.Class(err))
		}
	})
}

// poll is one tick of the loop: renew the held token or try to take the lease, then start a sweep
// when one is due. It returns the started sweep's done channel, or nil.
func (s *IdentitySweep) poll(ctx context.Context) <-chan struct{} {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return nil
	}
	held, token, tokenCtx := s.held, s.token, s.tokenCtx
	s.mu.Unlock()

	if held {
		ok, err := s.store.Renew(tokenCtx, token) //nolint:contextcheck // the token's own context carries every renewal made under it (D3)
		if err != nil || !ok {
			if err != nil {
				s.warnf("identity sweep: renewing the lease failed, stopping work under it: %s", failure.Class(err))
			} else {
				s.logf("identity sweep: the lease was lost, stopping work under it")
			}
			s.dropToken(token)
			held = false
		}
	}
	if !held {
		newToken, ok, err := s.store.Acquire(ctx)
		if err != nil {
			// The acquisition may have committed: treat it as unconfirmed, start nothing and release
			// nothing; a lease it may have taken expires on its own.
			s.warnf("identity sweep: acquiring the lease failed: %s", failure.Class(err))
			return nil
		}
		if !ok {
			return nil
		}
		if !s.takeToken(ctx, newToken) {
			return nil
		}
	}
	return s.maybeStartSweep()
}

// takeToken makes token the held one with a fresh context. A new token sweeps at once, since it knows
// no earlier start.
func (s *IdentitySweep) takeToken(ctx context.Context, token uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held, s.token = true, token
	s.tokenCtx, s.cancelToken = context.WithCancel(context.WithoutCancel(ctx))
	s.hasStart = false
	if s.stopping {
		// Stop runs after the loop ends and releases this confirmed token; start nothing under it.
		s.cancelToken()
		return false
	}
	return true
}

// dropToken cancels token's context: no further read or recording starts under it.
func (s *IdentitySweep) dropToken(token uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held && s.token == token {
		s.held = false
		s.cancelToken()
	}
}

func (s *IdentitySweep) maybeStartSweep() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.held || s.running || s.stopping {
		return nil
	}
	now := s.now()
	if s.hasStart && now.Sub(s.lastStart) < s.interval {
		return nil
	}
	s.running, s.hasStart, s.lastStart = true, true, now
	done := make(chan struct{})
	go s.sweep(s.tokenCtx, s.token, now, done)
	return done
}

// sweepCounts is one sweep's report.
type sweepCounts struct {
	active, deactivated, unreachable, failures, stale atomic.Int64
	// account is the last service-account fault a read ran into, or nil.
	account atomic.Pointer[accountFault]
}

func (s *IdentitySweep) sweep(tokenCtx context.Context, token uuid.UUID, startedAt time.Time, done chan struct{}) {
	defer close(done)
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()
	discoverCtx, cancel := context.WithTimeout(tokenCtx, s.discoveryTimeout)
	candidates, err := s.store.Candidates(discoverCtx)
	cancel()
	if err != nil {
		s.warnf("identity sweep: discovery failed: %s", failure.Class(err))
		// A failed discovery does not count as a start: the next poll sweeps whatever the interval.
		s.mu.Lock()
		if s.token == token {
			s.hasStart = false
		}
		s.mu.Unlock()
		return
	}
	runID := uuid.New()
	if s.admit(tokenCtx) {
		if err := s.store.ForgetReturned(context.WithoutCancel(tokenCtx), token); err != nil {
			s.warnf("identity sweep %s: clearing the unanswered reads of users without a live key failed: %s", runID, failure.Class(err))
		}
		s.recordings.Done()
	}
	s.logf("identity sweep %s: started with %d candidates", runID, len(candidates))

	var counts sweepCounts
	sem := make(chan struct{}, s.maxParallel)
	var wg sync.WaitGroup
dispatch:
	for _, c := range candidates {
		select {
		case sem <- struct{}{}:
		case <-tokenCtx.Done():
			break dispatch
		}
		if tokenCtx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func(c repository.IdentityCandidate) {
			defer wg.Done()
			defer func() { <-sem }()
			s.check(tokenCtx, token, runID, c, &counts)
		}(c)
	}
	wg.Wait()

	took := s.now().Sub(startedAt)
	s.logf("identity sweep %s: ended after %s: candidates=%d active=%d deactivated=%d unreachable=%d recording_failures=%d",
		runID, took, len(candidates), counts.active.Load(), counts.deactivated.Load(), counts.unreachable.Load(), counts.failures.Load())
	if fault := counts.account.Load(); fault != nil {
		s.warnf("identity sweep %s: personal tokens do not follow their owners' accounts: %s", runID, *fault)
	}
	if n := counts.stale.Load(); n > 0 {
		s.warnf("identity sweep %s: %d users' personal tokens are refused, because Zitadel has given no answer about them for more than %s (STACKWEAVER_IDENTITY_MAX_STALENESS)",
			runID, n, s.maxStaleness)
	}
	if took > s.interval {
		s.warnf("identity sweep %s: took %s, longer than the interval %s", runID, took, s.interval)
	}
}

// check reads one candidate and records the verdict.
func (s *IdentitySweep) check(tokenCtx context.Context, token, runID uuid.UUID, c repository.IdentityCandidate, counts *sweepCounts) {
	readCtx, cancel := context.WithTimeout(tokenCtx, s.readTimeout)
	status, body, err := s.caller.CallZitadel(readCtx, http.MethodGet, "/v2/users/"+url.PathEscape(c.ZitadelSubject), nil)
	state, zitadelState, ok := identityVerdict(status, body, err)
	fault := accountFaultOf(status, err)
	if ok && zitadelState == models.ZitadelStateNotFound {
		ok, fault = seesEverything(readCtx, s.caller)
	}
	cancel()
	if fault != "" {
		counts.account.Store(&fault)
	}
	if !ok {
		counts.unreachable.Add(1)
		s.logf("identity sweep %s: zitadel unreachable for user %s (status %d): %s", runID, c.UserID, status, failure.Class(err))
	}

	if !s.admit(tokenCtx) {
		return
	}
	defer s.recordings.Done()

	// The recording's transaction is detached from the token's cancellation, so a cancellation never
	// rolls it back midway; the repository bounds it with its own deadline.
	recCtx := context.WithoutCancel(tokenCtx)
	if !ok {
		unanswered, err := s.store.RecordUnanswered(recCtx, token, c.UserID)
		if err != nil {
			s.recordingFailed(runID, c.UserID, err, counts)
			return
		}
		if s.maxStaleness > 0 && unanswered > s.maxStaleness {
			counts.stale.Add(1)
		}
		return
	}
	v := repository.IdentityVerdict{UserID: c.UserID, State: state, ZitadelState: &zitadelState}
	if s.audit != nil {
		v.OnTransition = func(tx *gorm.DB) error { return s.audit(recCtx, tx, runID, v) }
	}
	if _, err := s.store.RecordVerdict(recCtx, token, v); err != nil {
		s.recordingFailed(runID, c.UserID, err, counts)
		return
	}
	if state == models.IdentityStateActive {
		counts.active.Add(1)
	} else {
		counts.deactivated.Add(1)
	}
}

// admit reports whether a recording may start: none does once the token has ended or Stop has begun.
// Stop waits for every admitted one, so the caller calls s.recordings.Done when it ends.
func (s *IdentitySweep) admit(tokenCtx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || tokenCtx.Err() != nil {
		return false
	}
	s.recordings.Add(1)
	return true
}

// recordingFailed logs a recording that wrote nothing or whose outcome is unknown.
func (s *IdentitySweep) recordingFailed(runID, userID uuid.UUID, err error, counts *sweepCounts) {
	switch {
	case errors.Is(err, repository.ErrIdentityLeaseLost):
		s.logf("identity sweep %s: lease lost, nothing recorded for user %s", runID, userID)
	case errors.Is(err, repository.ErrIdentityOutcomeUnknown):
		counts.failures.Add(1)
		s.warnf("identity sweep %s: recording outcome unknown for user %s: %s", runID, userID, failure.Class(err))
	default:
		counts.failures.Add(1)
		s.warnf("identity sweep %s: recording failed for user %s: %s", runID, userID, failure.Class(err))
	}
}

// permissionsPath lists the caller's own permissions at Zitadel.
const permissionsPath = "/auth/v1/permissions/zitadel/me/_search"

// accountFault says why Zitadel does not let the login service account read users, and what to
// repair. It is empty when the account is not at fault.
type accountFault string

const (
	faultToken   accountFault = "Zitadel refuses the token of the login service account, check ZITADEL_LOGIN_SERVICE_USER_TOKEN"
	faultRights  accountFault = "the login service account may not read every user, give it the instance role IAM_LOGIN_CLIENT"
	faultAddress accountFault = "Zitadel knows no instance at the configured address, check ZITADEL_INTERNAL_ADDR and x-zitadel-instance-host in CUSTOM_REQUEST_HEADERS"
)

// accountFaultOf reads the fault out of a refused call. An unanswered call names none.
func accountFaultOf(status int, err error) accountFault {
	switch {
	case err != nil:
		return ""
	case status == http.StatusUnauthorized:
		return faultToken
	case status == http.StatusForbidden:
		return faultRights
	default:
		return ""
	}
}

// seesEverything reports whether a 404 from Zitadel means that the thing asked for is gone. Zitadel
// answers 404 for an existing user, session or organization too, when the address names no instance or
// when the service account has no membership where it lives. An account that holds iam.read, which
// only instance-wide roles have, and user.read is a member everywhere, so its 404 is about the thing.
func seesEverything(ctx context.Context, zitadel ZitadelCaller) (bool, accountFault) {
	status, body, err := zitadel.CallZitadel(ctx, http.MethodPost, permissionsPath, struct{}{})
	if err != nil {
		return false, ""
	}
	if status == http.StatusNotFound {
		return false, faultAddress
	}
	if status != http.StatusOK {
		return false, accountFaultOf(status, nil)
	}
	var permissions struct {
		Result []string `json:"result"`
	}
	if err := json.Unmarshal(body, &permissions); err != nil {
		return false, ""
	}
	if !slices.Contains(permissions.Result, "iam.read") || !slices.Contains(permissions.Result, "user.read") {
		return false, faultRights
	}
	return true, ""
}

// identityVerdict maps a Zitadel user read to a verdict (#1128, D3 step 3): the identity state, the
// Zitadel state to store, and whether there is a verdict at all. Active gives active; inactive,
// locked, deleted and 404 give deactivated; anything else is no verdict. A 404 still needs
// seesEverything.
func identityVerdict(status int, body []byte, err error) (state, zitadelState string, ok bool) {
	if err != nil {
		return "", "", false
	}
	switch status {
	case http.StatusNotFound:
		return models.IdentityStateDeactivated, models.ZitadelStateNotFound, true
	case http.StatusOK:
	default:
		return "", "", false
	}
	u, perr := parseZitadelUser(body)
	if perr != nil {
		return "", "", false
	}
	switch u.State {
	case "USER_STATE_ACTIVE":
		return models.IdentityStateActive, u.State, true
	case "USER_STATE_INACTIVE", "USER_STATE_LOCKED", "USER_STATE_DELETED":
		return models.IdentityStateDeactivated, u.State, true
	default:
		return "", "", false
	}
}
