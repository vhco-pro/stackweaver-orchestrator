// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// The identity sweep's scheduler, reads and recordings, driven by a controlled clock, a fake Zitadel
// and a fake lease store whose fence follows the repository's rules (#1128, D3, D4). The lease and the
// fence against the real database clock are core/repository's integration tests.

// fakeClock is a settable clock.
type fakeClock struct{ ns atomic.Int64 }

func newFakeClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *fakeClock) Now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c *fakeClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

// fakeZitadel answers user reads from a map of subject to state; a missing subject answers 404.
type fakeZitadel struct {
	mu       sync.Mutex
	states   map[string]string
	fail     map[string]error
	statuses map[string]int
	bodies   map[string]string
	reads    atomic.Int64
	block    chan struct{} // when set, every read waits for it or its context
	inFlight *concurrency
	onRead   func(subject string)
	// permissions answers the service account's own permission list; nil gives an account that may
	// read every user.
	permissions func() (int, string, error)
}

// allUsersReadable is the permission list of an account with an instance-wide role.
const allUsersReadable = `{"result":["iam.read","org.read","user.read"]}`

func newFakeZitadel() *fakeZitadel {
	return &fakeZitadel{states: map[string]string{}, fail: map[string]error{}, statuses: map[string]int{}, bodies: map[string]string{}}
}

func (z *fakeZitadel) set(subject, state string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.states[subject] = state
}

func (z *fakeZitadel) CallZitadel(ctx context.Context, method, path string, _ any) (int, []byte, error) {
	if method == http.MethodPost && path == permissionsPath {
		if z.permissions == nil {
			return http.StatusOK, []byte(allUsersReadable), nil
		}
		status, body, err := z.permissions()
		return status, []byte(body), err
	}
	z.reads.Add(1)
	if z.inFlight != nil {
		z.inFlight.enter()
		defer z.inFlight.leave()
	}
	subject := strings.TrimPrefix(path, "/v2/users/")
	if method != http.MethodGet || subject == path {
		return 0, nil, fmt.Errorf("unexpected call %s %s", method, path)
	}
	if z.onRead != nil {
		z.onRead(subject)
	}
	if z.block != nil {
		select {
		case <-z.block:
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		}
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if err := z.fail[subject]; err != nil {
		return 0, nil, err
	}
	if st, ok := z.statuses[subject]; ok {
		return st, []byte(z.bodies[subject]), nil
	}
	state, ok := z.states[subject]
	if !ok {
		return http.StatusNotFound, []byte(`{"code":5}`), nil
	}
	return http.StatusOK, []byte(`{"user":{"userId":"` + subject + `","state":"` + state + `","human":{"email":{"email":"x@example.test"}}}}`), nil
}

// concurrency tracks the most operations in flight at once.
type concurrency struct {
	mu       sync.Mutex
	now, max int
}

func (c *concurrency) enter() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now++
	if c.now > c.max {
		c.max = c.now
	}
}

func (c *concurrency) leave() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now--
}

func (c *concurrency) peak() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.max
}

// fakeLease is an in-memory lease and identity table with the repository's fence: a recording writes
// only while its token holds an unexpired lease at the moment the fence is checked.
type fakeLease struct {
	mu         sync.Mutex
	clock      *fakeClock
	token      uuid.UUID
	expires    time.Time
	states     map[uuid.UUID]string
	unverified map[uuid.UUID]time.Time // since when a user has had no answer
	candidates []repository.IdentityCandidate

	acquireErr   error
	renewErr     error
	renewDelay   time.Duration // Renew waits this long before answering, as one that runs into its deadline
	discoverErr  error
	discoverWait bool // Candidates waits for its context to end
	recordErr    error
	recordWait   chan struct{} // when set, each recording waits for it before its fence
	recordFlight *concurrency
	onCandidates func()
	onRecorded   func(userID uuid.UUID, state string)
	releases     []uuid.UUID
	transitions  int
}

func newFakeLease(clock *fakeClock) *fakeLease {
	return &fakeLease{clock: clock, states: map[uuid.UUID]string{}, unverified: map[uuid.UUID]time.Time{}, expires: time.Unix(0, 0)}
}

func (l *fakeLease) Acquire(context.Context) (uuid.UUID, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.acquireErr != nil {
		return uuid.Nil, false, l.acquireErr
	}
	if l.clock.Now().Before(l.expires) {
		return uuid.Nil, false, nil
	}
	l.token = uuid.New()
	l.expires = l.clock.Now().Add(repository.DefaultIdentityLease)
	return l.token, true, nil
}

func (l *fakeLease) Renew(_ context.Context, token uuid.UUID) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.renewDelay > 0 {
		l.mu.Unlock()
		time.Sleep(l.renewDelay)
		l.mu.Lock()
	}
	if l.renewErr != nil {
		return false, l.renewErr
	}
	if l.token != token || !l.clock.Now().Before(l.expires) {
		return false, nil
	}
	l.expires = l.clock.Now().Add(repository.DefaultIdentityLease)
	return true, nil
}

func (l *fakeLease) Release(_ context.Context, token uuid.UUID) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.releases = append(l.releases, token)
	if l.token == token {
		l.expires = l.clock.Now()
	}
	return nil
}

func (l *fakeLease) Candidates(ctx context.Context) ([]repository.IdentityCandidate, error) {
	l.mu.Lock()
	wait, err, out, hook := l.discoverWait, l.discoverErr, append([]repository.IdentityCandidate(nil), l.candidates...), l.onCandidates
	l.mu.Unlock()
	if wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if hook != nil {
		hook()
	}
	return out, nil
}

func (l *fakeLease) RecordVerdict(_ context.Context, token uuid.UUID, v repository.IdentityVerdict) (bool, error) {
	if l.recordFlight != nil {
		l.recordFlight.enter()
		defer l.recordFlight.leave()
	}
	if l.recordWait != nil {
		<-l.recordWait
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.token != token || !l.clock.Now().Before(l.expires) {
		return false, repository.ErrIdentityLeaseLost
	}
	if l.recordErr != nil {
		return false, l.recordErr
	}
	prev, ok := l.states[v.UserID]
	if !ok {
		prev = models.IdentityStateActive
	}
	l.states[v.UserID] = v.State
	delete(l.unverified, v.UserID)
	changed := prev != v.State
	if changed {
		l.transitions++
		if v.OnTransition != nil {
			if err := v.OnTransition(nil); err != nil {
				l.states[v.UserID] = prev
				l.transitions--
				return false, err
			}
		}
	}
	if l.onRecorded != nil {
		l.onRecorded(v.UserID, v.State)
	}
	return changed, nil
}

func (l *fakeLease) RecordUnanswered(_ context.Context, token, userID uuid.UUID) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.token != token || !l.clock.Now().Before(l.expires) {
		return 0, repository.ErrIdentityLeaseLost
	}
	if l.recordErr != nil {
		return 0, l.recordErr
	}
	since, ok := l.unverified[userID]
	if !ok {
		since = l.clock.Now()
		l.unverified[userID] = since
	}
	return l.clock.Now().Sub(since), nil
}

func (l *fakeLease) ForgetReturned(_ context.Context, token uuid.UUID) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.token != token || !l.clock.Now().Before(l.expires) {
		return repository.ErrIdentityLeaseLost
	}
	for id := range l.unverified {
		if !slices.ContainsFunc(l.candidates, func(c repository.IdentityCandidate) bool { return c.UserID == id }) {
			delete(l.unverified, id)
		}
	}
	return nil
}

// Standing is the request path's read, so the bound tests check the result through authentication.
func (l *fakeLease) Standing(ctx context.Context, userID uuid.UUID) (repository.IdentityStanding, error) {
	state, err := l.State(ctx, userID)
	l.mu.Lock()
	defer l.mu.Unlock()
	st := repository.IdentityStanding{State: state}
	if since, ok := l.unverified[userID]; ok {
		st.Unanswered = l.clock.Now().Sub(since)
	}
	return st, err
}

// State is the stored state alone.
func (l *fakeLease) State(_ context.Context, userID uuid.UUID) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s, ok := l.states[userID]; ok {
		return s, nil
	}
	return models.IdentityStateActive, nil
}

func (l *fakeLease) addCandidate() repository.IdentityCandidate {
	c := repository.IdentityCandidate{UserID: uuid.New(), ZitadelSubject: "sub-" + uuid.NewString()[:8]}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.candidates = append(l.candidates, c)
	return c
}

// logLines collects the sweep's log lines.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (g *logLines) logf(format string, args ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lines = append(g.lines, fmt.Sprintf(format, args...))
}

func (g *logLines) has(sub string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, l := range g.lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func (g *logLines) all() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return strings.Join(g.lines, "\n")
}

// testMaxStaleness is the rigs' limit on how long a user may go without an answer from Zitadel.
const testMaxStaleness = 12 * time.Hour

type sweepRig struct {
	clock *fakeClock
	lease *fakeLease
	zit   *fakeZitadel
	logs  *logLines
	sweep *IdentitySweep
}

func newSweepRig(t *testing.T, interval time.Duration) *sweepRig {
	t.Helper()
	clock := newFakeClock()
	lease := newFakeLease(clock)
	zit := newFakeZitadel()
	logs := &logLines{}
	s := NewIdentitySweep(lease, zit, nil, interval, testMaxStaleness)
	s.now = clock.Now
	s.logf = logs.logf
	s.warnf = logs.logf
	return &sweepRig{clock: clock, lease: lease, zit: zit, logs: logs, sweep: s}
}

// poll runs one poll and waits for any sweep it started.
func (r *sweepRig) poll(t *testing.T) bool {
	t.Helper()
	started := r.sweep.poll(t.Context())
	if started != nil {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			t.Fatal("a sweep did not finish within 10s")
		}
	}
	return started != nil
}

// TestIdentityVerdict: active gives active; inactive, locked, deleted and 404 give deactivated; any
// other answer is no verdict (#1128, D3 step 3).
func TestIdentityVerdict(t *testing.T) {
	body := func(state string) []byte { return []byte(`{"user":{"state":"` + state + `"}}`) }
	cases := []struct {
		name    string
		status  int
		body    []byte
		err     error
		state   string
		zitadel string
		ok      bool
	}{
		{"active", 200, body("USER_STATE_ACTIVE"), nil, models.IdentityStateActive, "USER_STATE_ACTIVE", true},
		{"inactive", 200, body("USER_STATE_INACTIVE"), nil, models.IdentityStateDeactivated, "USER_STATE_INACTIVE", true},
		{"locked", 200, body("USER_STATE_LOCKED"), nil, models.IdentityStateDeactivated, "USER_STATE_LOCKED", true},
		{"deleted", 200, body("USER_STATE_DELETED"), nil, models.IdentityStateDeactivated, "USER_STATE_DELETED", true},
		{"not found", 404, nil, nil, models.IdentityStateDeactivated, models.ZitadelStateNotFound, true},
		{"initial", 200, body("USER_STATE_INITIAL"), nil, "", "", false},
		{"unspecified", 200, body("USER_STATE_UNSPECIFIED"), nil, "", "", false},
		{"no state", 200, []byte(`{"user":{}}`), nil, "", "", false},
		{"not json", 200, []byte(`<html>`), nil, "", "", false},
		{"network", 0, nil, errors.New("dial tcp: refused"), "", "", false},
		{"timeout", 0, nil, context.DeadlineExceeded, "", "", false},
		{"5xx", 503, nil, nil, "", "", false},
		{"401", 401, nil, nil, "", "", false},
		{"403", 403, nil, nil, "", "", false},
	}
	for _, c := range cases {
		state, zitadel, ok := identityVerdict(c.status, c.body, c.err)
		if ok != c.ok || state != c.state || zitadel != c.zitadel {
			t.Errorf("%s: got (%q, %q, %v), want (%q, %q, %v)", c.name, state, zitadel, ok, c.state, c.zitadel, c.ok)
		}
	}
}

// TestIdentitySweep_RecordsVerdicts: one sweep records each candidate's verdict and leaves a user
// whose read gives no verdict unrecorded, logging it as zitadel unreachable with the user id.
func TestIdentitySweep_RecordsVerdicts(t *testing.T) {
	r := newSweepRig(t, 5*time.Minute)
	active, gone, locked, down := r.lease.addCandidate(), r.lease.addCandidate(), r.lease.addCandidate(), r.lease.addCandidate()
	r.zit.set(active.ZitadelSubject, "USER_STATE_ACTIVE")
	r.zit.set(locked.ZitadelSubject, "USER_STATE_LOCKED")
	r.zit.fail[down.ZitadelSubject] = errors.New("connection refused")
	r.lease.mu.Lock()
	r.lease.states[down.UserID] = models.IdentityStateDeactivated
	r.lease.mu.Unlock()
	if !r.poll(t) {
		t.Fatal("the first poll did not start a sweep")
	}
	for _, c := range []struct {
		u    repository.IdentityCandidate
		want string
	}{{active, models.IdentityStateActive}, {gone, models.IdentityStateDeactivated}, {locked, models.IdentityStateDeactivated}, {down, models.IdentityStateDeactivated}} {
		if got, _ := r.lease.State(t.Context(), c.u.UserID); got != c.want {
			t.Errorf("user %s: state %q, want %q", c.u.UserID, got, c.want)
		}
	}
	if !r.logs.has("zitadel unreachable") || !r.logs.has(down.UserID.String()) {
		t.Errorf("no zitadel unreachable line naming %s:\n%s", down.UserID, r.logs.all())
	}
	for _, want := range []string{"candidates=4", "active=1", "deactivated=2", "unreachable=1", "recording_failures=0"} {
		if !r.logs.has(want) {
			t.Errorf("the sweep report lacks %q:\n%s", want, r.logs.all())
		}
	}
}

// TestIdentitySweep_NotFoundNeedsAWorkingServiceAccount: Zitadel also answers 404 for a user that
// exists, when the address names no instance or the service account has no membership where the user
// lives. A 404 counts as a deleted user only while the account may read every user; otherwise nothing
// is recorded and the sweep warns once with what to repair.
func TestIdentitySweep_NotFoundNeedsAWorkingServiceAccount(t *testing.T) {
	answer := func(status int, body string, err error) func() (int, string, error) {
		return func() (int, string, error) { return status, body, err }
	}
	cases := []struct {
		name        string
		permissions func() (int, string, error)
		recorded    bool
		warning     string // empty: no service-account warning
	}{
		{"account reads every user", answer(200, allUsersReadable, nil), true, ""},
		{"address names no instance", answer(404, `{"code":5}`, nil), false, "x-zitadel-instance-host"},
		{"token refused", answer(401, `{"code":16}`, nil), false, "ZITADEL_LOGIN_SERVICE_USER_TOKEN"},
		{"account without any right", answer(200, `{"result":[]}`, nil), false, "IAM_LOGIN_CLIENT"},
		{"account of one organization", answer(200, `{"result":["org.read","user.read"]}`, nil), false, "IAM_LOGIN_CLIENT"},
		{"account may not read users", answer(200, `{"result":["iam.read"]}`, nil), false, "IAM_LOGIN_CLIENT"},
		{"permission list refused", answer(403, `{"code":7}`, nil), false, "IAM_LOGIN_CLIENT"},
		{"not json", answer(200, `<html>`, nil), false, ""},
		{"network", answer(0, "", errors.New("connection reset")), false, ""},
		{"5xx", answer(503, "", nil), false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newSweepRig(t, 5*time.Minute)
			users := []repository.IdentityCandidate{r.lease.addCandidate(), r.lease.addCandidate()}
			r.zit.permissions = c.permissions
			r.poll(t)
			for _, u := range users {
				r.lease.mu.Lock()
				state, recorded := r.lease.states[u.UserID]
				r.lease.mu.Unlock()
				if recorded != c.recorded || (recorded && state != models.IdentityStateDeactivated) {
					t.Errorf("recorded = %v (%q), want %v", recorded, state, c.recorded)
				}
			}
			if !c.recorded && !r.logs.has("unreachable=2") {
				t.Errorf("the report does not count both reads as unreachable:\n%s", r.logs.all())
			}
			assertAccountWarning(t, r.logs, c.warning)
		})
	}
}

// TestIdentitySweep_RefusedServiceAccount: a user read that Zitadel refuses with 401 or 403 is about
// the service account. It changes no stored state in either direction, and the sweep warns.
func TestIdentitySweep_RefusedServiceAccount(t *testing.T) {
	for status, warning := range map[int]string{401: "ZITADEL_LOGIN_SERVICE_USER_TOKEN", 403: "IAM_LOGIN_CLIENT"} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			r := newSweepRig(t, 5*time.Minute)
			on, off := r.lease.addCandidate(), r.lease.addCandidate()
			r.lease.states[on.UserID], r.lease.states[off.UserID] = models.IdentityStateActive, models.IdentityStateDeactivated
			r.zit.statuses[on.ZitadelSubject], r.zit.statuses[off.ZitadelSubject] = status, status
			r.poll(t)
			for u, want := range map[uuid.UUID]string{on.UserID: models.IdentityStateActive, off.UserID: models.IdentityStateDeactivated} {
				if got, _ := r.lease.State(t.Context(), u); got != want {
					t.Errorf("state %q, want %q unchanged", got, want)
				}
			}
			assertAccountWarning(t, r.logs, warning)
		})
	}
}

// assertAccountWarning checks that the sweep logged exactly one service-account warning naming want,
// or none when want is empty.
func assertAccountWarning(t *testing.T, logs *logLines, want string) {
	t.Helper()
	const marker = "personal tokens do not follow their owners' accounts"
	n := strings.Count(logs.all(), marker)
	switch {
	case want == "" && n != 0:
		t.Errorf("unexpected service-account warning:\n%s", logs.all())
	case want != "" && (n != 1 || !logs.has(want)):
		t.Errorf("%d service-account warnings, want one naming %s:\n%s", n, want, logs.all())
	}
}

// TestIdentitySweep_StartsAtTheFirstPollAfterTheInterval: a new token sweeps at once; later sweeps
// start at the first poll at least one interval after the previous start, so between the earliest
// and the latest permitted poll, also for an interval that is not a multiple of the poll.
func TestIdentitySweep_StartsAtTheFirstPollAfterTheInterval(t *testing.T) {
	for _, interval := range []time.Duration{time.Minute, 61 * time.Second, 5 * time.Minute} {
		t.Run(interval.String(), func(t *testing.T) {
			r := newSweepRig(t, interval)
			r.lease.addCandidate()
			if !r.poll(t) {
				t.Fatal("a new token did not sweep at once")
			}
			last := r.clock.Now()
			for range 3 {
				for {
					r.clock.Advance(identityPollEvery)
					if r.poll(t) {
						break
					}
					if r.clock.Now().Sub(last) > interval+identityPollEvery {
						t.Fatalf("no sweep by %s after the previous start", r.clock.Now().Sub(last))
					}
				}
				gap := r.clock.Now().Sub(last)
				if gap < interval || gap >= interval+identityPollEvery {
					t.Fatalf("sweep %s after the previous start, want in [%s, %s)", gap, interval, interval+identityPollEvery)
				}
				last = r.clock.Now()
			}
		})
	}
}

// TestIdentitySweep_OverrunDelaysTheNextAndWarns: a sweep longer than the interval starts no second
// sweep while it runs, logs a warning with its measured duration, and the next starts at the first poll
// after it ends.
func TestIdentitySweep_OverrunDelaysTheNextAndWarns(t *testing.T) {
	r := newSweepRig(t, time.Minute)
	c := r.lease.addCandidate()
	r.zit.set(c.ZitadelSubject, "USER_STATE_ACTIVE")
	r.zit.block = make(chan struct{})
	done := r.sweep.poll(t.Context())
	if done == nil {
		t.Fatal("the first poll did not start a sweep")
	}
	for range 4 {
		r.clock.Advance(identityPollEvery)
		if again := r.sweep.poll(t.Context()); again != nil {
			t.Fatal("a second sweep started while the first ran")
		}
	}
	close(r.zit.block)
	<-done
	if !r.logs.has("longer than the interval") || !r.logs.has("2m0s") {
		t.Errorf("no overrun warning with the measured duration:\n%s", r.logs.all())
	}
	r.clock.Advance(identityPollEvery)
	if !r.poll(t) {
		t.Error("the poll after an overrun did not start the next sweep")
	}
}

// TestIdentitySweep_ConcurrencyLimit: at most eight candidates are read or recorded at once, also
// when recordings are slow.
func TestIdentitySweep_ConcurrencyLimit(t *testing.T) {
	r := newSweepRig(t, 5*time.Minute)
	both := &concurrency{}
	r.zit.inFlight = both
	r.lease.recordFlight = both
	for range 40 {
		c := r.lease.addCandidate()
		r.zit.set(c.ZitadelSubject, "USER_STATE_ACTIVE")
	}
	r.lease.recordWait = make(chan struct{})
	go func() {
		time.Sleep(200 * time.Millisecond)
		close(r.lease.recordWait)
	}()
	r.poll(t)
	if p := both.peak(); p > identityMaxParallel || p < 2 {
		t.Errorf("peak reads plus recordings in flight = %d, want 2..%d", p, identityMaxParallel)
	}
	if !r.logs.has("active=40") {
		t.Errorf("not every candidate was recorded:\n%s", r.logs.all())
	}
}

// TestIdentitySweep_DiscoveryFailure: a failed or timed-out (pool exhausted) candidate query logs
// discovery failed and does not count as a start, so the next poll sweeps within the interval.
func TestIdentitySweep_DiscoveryFailure(t *testing.T) {
	for _, mode := range []string{"error", "pool exhausted"} {
		t.Run(mode, func(t *testing.T) {
			r := newSweepRig(t, 5*time.Minute)
			r.sweep.discoveryTimeout = 50 * time.Millisecond
			c := r.lease.addCandidate()
			r.zit.set(c.ZitadelSubject, "USER_STATE_INACTIVE")
			if mode == "error" {
				r.lease.discoverErr = errors.New("connection reset")
			} else {
				r.lease.discoverWait = true
			}
			if !r.poll(t) {
				t.Fatal("the first poll did not start a sweep")
			}
			if !r.logs.has("discovery failed") {
				t.Fatalf("no discovery failed line:\n%s", r.logs.all())
			}
			r.lease.mu.Lock()
			r.lease.discoverErr, r.lease.discoverWait = nil, false
			r.lease.mu.Unlock()
			r.clock.Advance(identityPollEvery)
			if !r.poll(t) {
				t.Fatal("the poll after a failed discovery did not sweep")
			}
			if got, _ := r.lease.State(t.Context(), c.UserID); got != models.IdentityStateDeactivated {
				t.Errorf("state %q after the retried sweep", got)
			}
		})
	}
}

// TestIdentitySweep_RecordingFailures: a failed recording logs recording failed and is retried by the
// next sweep; a lost commit response logs recording outcome unknown.
func TestIdentitySweep_RecordingFailures(t *testing.T) {
	r := newSweepRig(t, time.Minute)
	c := r.lease.addCandidate()
	r.zit.set(c.ZitadelSubject, "USER_STATE_INACTIVE")
	r.lease.recordErr = errors.New("deadlock detected")
	r.poll(t)
	if !r.logs.has("recording failed") || !r.logs.has(c.UserID.String()) || !r.logs.has("recording_failures=1") {
		t.Errorf("no recording failed line naming the user:\n%s", r.logs.all())
	}
	r.lease.recordErr = fmt.Errorf("recording: %w: %w", repository.ErrIdentityOutcomeUnknown, errors.New("connection reset"))
	r.clock.Advance(time.Minute)
	r.poll(t)
	if !r.logs.has("recording outcome unknown") {
		t.Errorf("no recording outcome unknown line:\n%s", r.logs.all())
	}
	r.lease.recordErr = nil
	r.clock.Advance(time.Minute)
	r.poll(t)
	if got, _ := r.lease.State(t.Context(), c.UserID); got != models.IdentityStateDeactivated {
		t.Errorf("state %q after the retry", got)
	}
}

// TestIdentitySweep_RenewalFailureStopsTheToken: after a renewal that errors, runs into its deadline or
// finds the lease taken, no further read is dispatched and no recording starts under that token.
func TestIdentitySweep_RenewalFailureStopsTheToken(t *testing.T) {
	for _, mode := range []string{"error", "deadline", "lost"} {
		t.Run(mode, func(t *testing.T) {
			r := newSweepRig(t, time.Minute)
			for range 20 {
				c := r.lease.addCandidate()
				r.zit.set(c.ZitadelSubject, "USER_STATE_INACTIVE")
			}
			r.zit.block = make(chan struct{})
			done := r.sweep.poll(t.Context())
			if done == nil {
				t.Fatal("no sweep")
			}
			r.lease.mu.Lock()
			switch mode {
			case "error":
				r.lease.renewErr = errors.New("connection reset")
			case "deadline":
				// The renewal hangs until the repository's five-second deadline ends it.
				r.lease.renewDelay = 200 * time.Millisecond
				r.lease.renewErr = fmt.Errorf("renewing the identity sweep lease: %w", context.DeadlineExceeded)
			case "lost":
				// Another replica holds the lease now: the renewal finds no row of this token.
				r.lease.token, r.lease.expires = uuid.New(), r.clock.Now().Add(time.Hour)
			}
			r.lease.mu.Unlock()
			r.clock.Advance(identityPollEvery)
			r.sweep.poll(t.Context())
			readsAtFailure := r.zit.reads.Load()
			close(r.zit.block)
			<-done
			if got := r.zit.reads.Load(); got != readsAtFailure {
				t.Errorf("%d reads were dispatched after the renewal failed", got-readsAtFailure)
			}
			if r.lease.transitions != 0 {
				t.Errorf("%d recordings were made after the renewal failed", r.lease.transitions)
			}
		})
	}
}

// TestIdentitySweep_HandoffPausedRecordingWritesNothing: a recording admitted before its fence and held
// there until another replica takes the expired lease writes nothing.
func TestIdentitySweep_HandoffPausedRecordingWritesNothing(t *testing.T) {
	r := newSweepRig(t, time.Minute)
	c := r.lease.addCandidate()
	r.zit.set(c.ZitadelSubject, "USER_STATE_INACTIVE")
	r.lease.recordWait = make(chan struct{})
	done := r.sweep.poll(t.Context())
	if done == nil {
		t.Fatal("no sweep")
	}
	// The holder goes quiet past the lease; another replica takes over.
	r.clock.Advance(repository.DefaultIdentityLease + time.Second)
	if _, ok, err := r.lease.Acquire(t.Context()); !ok || err != nil {
		t.Fatalf("the takeover failed: %v %v", ok, err)
	}
	close(r.lease.recordWait)
	<-done
	if got, _ := r.lease.State(t.Context(), c.UserID); got != models.IdentityStateActive {
		t.Errorf("the paused recording wrote %q after the takeover", got)
	}
	if !r.logs.has("lease lost") {
		t.Errorf("no lease lost line:\n%s", r.logs.all())
	}
}

// personalKeys is an APIKeyVerifier that classes every key as personal, so the bound tests check the
// sweep's verdict through authentication's own identity decision.
type personalKeys struct{}

func (personalKeys) VerifyAPIKey(string) (*models.APIKey, error)     { return nil, errors.New("unused") }
func (personalKeys) UpdateLastUsed(uuid.UUID) error                  { return nil }
func (personalKeys) IsTeamMember(uuid.UUID, uuid.UUID) (bool, error) { return true, nil }
func (personalKeys) ActiveAPIKey(uuid.UUID) (*models.APIKey, error)  { return nil, errors.New("unused") }

func (personalKeys) KeyIsPersonal(context.Context, *models.APIKey) (bool, error) {
	return true, nil
}

// boundDriver runs the poll loop on the controlled clock: a poll every thirty seconds, also while a
// sweep runs (its reads advance the clock through tick), so renewals and the scheduling rule behave as
// in the real loop.
type boundDriver struct {
	t        *testing.T
	r        *sweepRig
	lastPoll time.Time
}

// tick advances the clock by d, running every poll that falls due on the way.
func (d *boundDriver) tick(by time.Duration) {
	target := d.r.clock.Now().Add(by)
	for !d.lastPoll.Add(identityPollEvery).After(target) {
		next := d.lastPoll.Add(identityPollEvery)
		d.r.clock.Advance(next.Sub(d.r.clock.Now()))
		d.lastPoll = next
		d.r.sweep.poll(d.t.Context()) // a poll during a sweep only renews
	}
	d.r.clock.Advance(target.Sub(d.r.clock.Now()))
}

// nextPoll moves to the next poll time, polls and waits for a sweep it starts.
func (d *boundDriver) nextPoll() {
	next := d.lastPoll.Add(identityPollEvery)
	if now := d.r.clock.Now(); next.After(now) {
		d.r.clock.Advance(next.Sub(now))
	}
	d.lastPoll = next
	if done := d.r.sweep.poll(d.t.Context()); done != nil {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			d.t.Fatal("a sweep did not finish")
		}
	}
}

// TestIdentitySweep_Bound drives the scheduler with the controlled clock: 200 candidates whose reads
// are paced so each sweep lasts the interval less five seconds, recordings of 20 ms, and the affected
// user last in candidate order. T, the moment Zitadel starts returning the new state, is placed just
// after a candidate query, just after a poll, and just after the user's recording in a running sweep;
// in each, authentication's identity decision refuses (or, for a reactivation, accepts) the user's
// personal key by T plus twice the interval plus thirty seconds. T is also the start of a renewed
// eligibility (a new key after all keys expired), an owner already eligible through an agent token is
// measured from that eligibility, and a sweep overrunning by forty seconds stretches the bound by that
// overrun (#1128, D4, AC-01, AC-02, AC-03).
func TestIdentitySweep_Bound(t *testing.T) {
	const interval = 5 * time.Minute
	const candidates = 200
	const record = 20 * time.Millisecond
	type tcase struct {
		place   string
		overrun time.Duration
	}
	cases := []tcase{
		{"after candidate query", 0},
		{"after poll", 0},
		{"after recording", 0},
		{"renewed eligibility", 0},
		{"eligible through an agent token", 0},
		{"after recording", 40 * time.Second},
	}
	for _, c := range cases {
		for _, to := range []string{"USER_STATE_INACTIVE", "USER_STATE_ACTIVE"} {
			name := fmt.Sprintf("%s/overrun %s/%s", c.place, c.overrun, to)
			t.Run(name, func(t *testing.T) {
				r := newSweepRig(t, interval)
				r.sweep.maxParallel = 1 // reads in candidate order, so the user is read last
				sweepLength := interval - 5*time.Second + c.overrun
				perRead := (sweepLength - candidates*record) / candidates
				d := &boundDriver{t: t, r: r, lastPoll: r.clock.Now().Add(-identityPollEvery)}
				r.zit.onRead = func(string) { d.tick(perRead) }

				var fillers []repository.IdentityCandidate
				for i := range candidates - 1 {
					fillers = append(fillers, repository.IdentityCandidate{UserID: uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-%012d", i+1)), ZitadelSubject: fmt.Sprintf("f%d", i)})
					r.zit.set(fillers[i].ZitadelSubject, "USER_STATE_ACTIVE")
				}
				user := repository.IdentityCandidate{UserID: uuid.MustParse("ffffffff-ffff-ffff-ffff-ffffffffffff"), ZitadelSubject: "user"}
				from, want := "USER_STATE_ACTIVE", models.IdentityStateDeactivated
				if to == "USER_STATE_ACTIVE" {
					from, want = "USER_STATE_INACTIVE", models.IdentityStateActive
				}
				r.zit.set(user.ZitadelSubject, from)
				eligibleFromStart := c.place != "renewed eligibility"
				r.lease.mu.Lock()
				r.lease.candidates = fillers
				if eligibleFromStart {
					r.lease.candidates = append(r.lease.candidates, user)
				} else if to == "USER_STATE_ACTIVE" {
					r.lease.states[user.UserID] = models.IdentityStateDeactivated
				}
				r.lease.mu.Unlock()

				var tAt time.Time
				change := func() {
					if !tAt.IsZero() {
						return
					}
					tAt = r.clock.Now()
					r.zit.set(user.ZitadelSubject, to)
					if !eligibleFromStart {
						r.lease.mu.Lock()
						r.lease.candidates = append(r.lease.candidates, user)
						r.lease.mu.Unlock()
					}
				}
				queries, recordings := 0, 0
				r.lease.onCandidates = func() {
					queries++
					if queries == 2 && (c.place == "after candidate query" || c.place == "renewed eligibility" || c.place == "eligible through an agent token") {
						change()
					}
				}
				r.lease.onRecorded = func(id uuid.UUID, _ string) {
					r.clock.Advance(record)
					if id == user.UserID {
						recordings++
						if recordings == 1 && c.place == "after recording" {
							change()
						}
					}
				}

				authSvc := &Service{}
				authSvc.SetAPIKeyService(personalKeys{})
				authSvc.SetIdentityStore(r.lease, testMaxStaleness)
				key := &models.APIKey{UserID: &user.UserID}
				bound := 2*interval + 30*time.Second + c.overrun
				for polls := 0; polls < 400; polls++ {
					d.nextPoll()
					if polls == 3 && c.place == "after poll" {
						change()
					}
					if tAt.IsZero() {
						continue
					}
					refused := authSvc.identityRefusal(t.Context(), key, user.UserID) != ""
					if refused == (want == models.IdentityStateDeactivated) {
						if took := r.clock.Now().Sub(tAt); took > bound {
							t.Fatalf("the change took effect %s after T, over the bound %s", took, bound)
						}
						return
					}
					if took := r.clock.Now().Sub(tAt); took > bound {
						t.Fatalf("no effect %s after T, over the bound %s", took, bound)
					}
				}
				t.Fatal("T never happened")
			})
		}
	}
}

// TestIdentitySweep_StopWaitsAndReleases: Stop stops new reads and recordings, waits for an admitted
// recording, then releases its token.
func TestIdentitySweep_StopWaitsAndReleases(t *testing.T) {
	r := newSweepRig(t, time.Minute)
	c := r.lease.addCandidate()
	r.zit.set(c.ZitadelSubject, "USER_STATE_INACTIVE")
	r.lease.recordWait = make(chan struct{})
	done := r.sweep.poll(t.Context())
	if done == nil {
		t.Fatal("no sweep")
	}
	// Wait until the recording is admitted.
	deadline := time.Now().Add(5 * time.Second)
	for r.zit.reads.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	stopped := make(chan struct{})
	go func() {
		r.sweep.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned before the admitted recording finished")
	case <-time.After(100 * time.Millisecond):
	}
	close(r.lease.recordWait)
	select {
	case <-stopped:
	case <-time.After(identityStopBudget):
		t.Fatal("Stop did not return")
	}
	if got, _ := r.lease.State(t.Context(), c.UserID); got != models.IdentityStateDeactivated {
		t.Errorf("the admitted recording did not complete: %q", got)
	}
	if len(r.lease.releases) != 1 {
		t.Errorf("releases = %d, want 1", len(r.lease.releases))
	}
	if again := r.sweep.poll(t.Context()); again != nil {
		t.Error("a poll after Stop started a sweep")
	}
}

// TestIdentitySweep_UnconfirmedAcquisitionReleasesNothing: an acquisition whose result is lost leaves
// the replica not holding a token: no sweep starts and Stop releases nothing.
func TestIdentitySweep_UnconfirmedAcquisitionReleasesNothing(t *testing.T) {
	r := newSweepRig(t, time.Minute)
	r.lease.addCandidate()
	r.lease.acquireErr = context.DeadlineExceeded
	if r.poll(t) {
		t.Fatal("a sweep started without a confirmed token")
	}
	r.sweep.Stop()
	if len(r.lease.releases) != 0 {
		t.Errorf("released %d tokens it never saw confirmed", len(r.lease.releases))
	}
}

// TestIdentitySweep_AuditOnTransitionOnly: the auditor runs inside a recording only when the stored
// state changes, with the sweep's run id.
func TestIdentitySweep_AuditOnTransitionOnly(t *testing.T) {
	r := newSweepRig(t, time.Minute)
	var calls atomic.Int64
	var runIDs sync.Map
	r.sweep.audit = func(_ context.Context, _ *gorm.DB, runID uuid.UUID, _ repository.IdentityVerdict) error {
		calls.Add(1)
		runIDs.Store(runID, true)
		return nil
	}
	c := r.lease.addCandidate()
	r.zit.set(c.ZitadelSubject, "USER_STATE_INACTIVE")
	r.poll(t)
	r.clock.Advance(time.Minute)
	r.poll(t)
	if calls.Load() != 1 {
		t.Errorf("audit calls = %d, want 1 (one transition)", calls.Load())
	}
}

// refused reports whether a personal key of the user is refused, through the request path's rule.
func (r *sweepRig) refused(t *testing.T, limit time.Duration, userID uuid.UUID) bool {
	t.Helper()
	s := &Service{}
	s.SetAPIKeyService(personalKeys{})
	s.SetIdentityStore(r.lease, limit)
	return s.identityRefusal(t.Context(), &models.APIKey{UserID: &userID}, userID) != ""
}

// sweepAfter moves the clock by d in polls, so the lease is renewed and due sweeps run.
func (r *sweepRig) sweepAfter(t *testing.T, d time.Duration) {
	t.Helper()
	for end := r.clock.Now().Add(d); r.clock.Now().Before(end); {
		r.clock.Advance(min(identityPollEvery, end.Sub(r.clock.Now())))
		r.poll(t)
	}
}

// TestIdentitySweep_OutageLimit: from the first read that Zitadel leaves unanswered, personal keys
// keep working for the limit and are then refused, each sweep saying so, until Zitadel answers that
// the user is active. With no limit they are never refused for an outage.
func TestIdentitySweep_OutageLimit(t *testing.T) {
	r := newSweepRig(t, 5*time.Minute)
	c := r.lease.addCandidate()
	r.zit.set(c.ZitadelSubject, "USER_STATE_ACTIVE")
	r.poll(t)
	r.zit.mu.Lock()
	r.zit.statuses[c.ZitadelSubject] = http.StatusServiceUnavailable
	r.zit.mu.Unlock()
	r.sweepAfter(t, 5*time.Minute) // the first unanswered read
	const warning = "personal tokens are refused"

	r.sweepAfter(t, testMaxStaleness-time.Minute)
	if r.refused(t, testMaxStaleness, c.UserID) || r.logs.has(warning) {
		t.Fatalf("refused before the limit:\n%s", r.logs.all())
	}
	r.sweepAfter(t, 10*time.Minute)
	if !r.refused(t, testMaxStaleness, c.UserID) {
		t.Error("the key still works past the limit")
	}
	if r.refused(t, 0, c.UserID) {
		t.Error("the key is refused although there is no limit")
	}
	if !r.logs.has("1 users' "+warning) || !r.logs.has("STACKWEAVER_IDENTITY_MAX_STALENESS") {
		t.Errorf("no sweep says that the limit has passed:\n%s", r.logs.all())
	}
	if st, _ := r.lease.State(t.Context(), c.UserID); st != models.IdentityStateActive {
		t.Errorf("the outage changed the stored state to %q", st)
	}

	r.zit.mu.Lock()
	delete(r.zit.statuses, c.ZitadelSubject)
	r.zit.mu.Unlock()
	r.sweepAfter(t, 5*time.Minute+identityPollEvery)
	if r.refused(t, testMaxStaleness, c.UserID) {
		t.Error("the key is still refused after Zitadel answered")
	}
}

// TestIdentitySweep_OutageLimitForReturningUser: a user who had no live key while the outage went on
// starts a new period with their new key.
func TestIdentitySweep_OutageLimitForReturningUser(t *testing.T) {
	r := newSweepRig(t, 5*time.Minute)
	c := r.lease.addCandidate()
	r.zit.fail[c.ZitadelSubject] = errors.New("connection refused")
	r.poll(t)
	r.lease.mu.Lock()
	r.lease.candidates = nil
	r.lease.mu.Unlock()
	r.sweepAfter(t, testMaxStaleness+time.Hour)
	r.lease.mu.Lock()
	r.lease.candidates = append(r.lease.candidates, c)
	r.lease.mu.Unlock()
	r.sweepAfter(t, 5*time.Minute)
	if r.refused(t, testMaxStaleness, c.UserID) {
		t.Error("a returning user is refused for an outage of an earlier period")
	}
}
