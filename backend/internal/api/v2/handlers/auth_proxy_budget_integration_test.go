// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The time team sync may add to a session request (AC-12), through a real HTTP server with a write
// timeout and a real client: no added call starts after the budget is spent or the cutoff has
// passed, and a database call that the deadline interrupts leaves nothing half done.
//
// The write timeout is nine units, so the budget is three and the cutoff six. A unit is half a
// second; SSO_TIMING_FULL=1 makes it a second, which gives the nine-second timeout the feature
// document names.

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func timingUnit() time.Duration {
	if os.Getenv("SSO_TIMING_FULL") == "1" {
		return time.Second
	}
	return 500 * time.Millisecond
}

func withWriteTimeout(d time.Duration) ssoRigOption {
	return func(c *ssoRigConfig) { c.writeTimeout = d }
}

// ssoProxyReply is what a real client got from the proxy behind a server with the rig's write timeout.
type ssoProxyReply struct {
	status  int
	body    []byte
	cookies []*http.Cookie
	err     error
	took    time.Duration
}

// post sends POST /auth/sessions through a real server and client. The client has its own
// deadline, well past the write timeout, as a browser has.
func (r *ssoRig) post(checks map[string]any) ssoProxyReply {
	r.t.Helper()
	engine := gin.New()
	engine.Use(middleware.MarkRequestOrigin())
	engine.POST("/auth/sessions", r.proxy.CreateSession)
	srv := httptest.NewUnstartedServer(engine)
	if r.writeTimeout > 0 {
		srv.Config.WriteTimeout = r.writeTimeout
	}
	srv.Start()
	defer srv.Close()

	raw, _ := json.Marshal(map[string]any{"checks": checks})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/auth/sessions", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://localhost:5173")
	client := &http.Client{Timeout: 15 * timingUnit()}
	start := time.Now()
	resp, err := client.Do(req)
	out := ssoProxyReply{err: err, took: time.Since(start)}
	if err != nil {
		return out
	}
	defer func() { _ = resp.Body.Close() }()
	out.status, out.cookies = resp.StatusCode, resp.Cookies()
	out.body, out.err = io.ReadAll(resp.Body)
	return out
}

// wantDelivered checks the client got Zitadel's answer with the session cookie.
func (r *ssoRig) wantDelivered(got ssoProxyReply) {
	r.t.Helper()
	if got.err != nil || got.status != http.StatusCreated {
		r.t.Fatalf("the client got status %d, error %v after %s; want Zitadel's 201", got.status, got.err, got.took)
	}
	var resp struct{ SessionID, SessionToken string }
	_ = json.Unmarshal(got.body, &resp)
	if s := r.z.sessions[resp.SessionID]; s == nil || s.token != resp.SessionToken {
		r.t.Errorf("the client got %s, which is not the session Zitadel created", got.body)
	}
	if len(got.cookies) == 0 {
		r.t.Error("the client got no session cookie")
	}
}

func (r *ssoRig) wantUntouched(user string, fences int64) {
	r.t.Helper()
	if !r.inTeam(user) {
		r.t.Error("the membership changed")
	}
	if n := r.fences(user); n != fences {
		r.t.Errorf("got %d fences, want %d", n, fences)
	}
	if n := r.events(); n != 0 {
		r.t.Errorf("got %d events, want none", n)
	}
}

func (r *ssoRig) emptyAnswer(user string) map[string]any {
	return map[string]any{"user": map[string]any{"userId": user}, "idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": []string{}})}
}

// lockFree reports whether the user's membership lock can be taken from a connection of its own.
func (r *ssoRig) lockFree(zitadelUser string) bool {
	r.t.Helper()
	free := false
	err := r.db.Transaction(func(tx *gorm.DB) error {
		return tx.Raw(`SELECT pg_try_advisory_xact_lock(hashtextextended('sso-membership:' || u.id::text, 0)) FROM users u WHERE u.zitadel_subject = ?`, zitadelUser).Scan(&free).Error
	})
	if err != nil {
		r.t.Fatal(err)
	}
	return free
}

// wantLockReleased waits for the cleanup of an interrupted transaction to end and the lock with it.
func (r *ssoRig) wantLockReleased(zitadelUser string) {
	r.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if r.lockFree(zitadelUser) {
			return
		}
	}
	r.t.Error("the user's membership lock is still held after the interrupted request ended")
}

// Each added stage, delayed past its deadline in turn, is cut there and nothing of the added work
// starts after it. The browser still gets Zitadel's answer.
func TestAuthProxyBudget_ADelayedStageStartsNothingAfterItsDeadline(t *testing.T) {
	u := timingUnit()
	t.Run("the intent read", func(t *testing.T) {
		r := newSSORig(t, withWriteTimeout(9*u))
		user := r.member()
		r.z.delay["POST /v2/idp_intents/"] = 4 * u

		got := r.post(r.emptyAnswer(user))

		r.wantDelivered(got)
		r.wantUntouched(user, 0)
		if n := r.z.called("GET /v2/users/"); n != 0 {
			t.Errorf("the user was read %d times after the intent read used the whole budget", n)
		}
		if got.took < 3*u || got.took > 4*u {
			t.Errorf("the request took %s, want the intent read cut at the budget of %s", got.took, 3*u)
		}
	})

	t.Run("the session read", func(t *testing.T) {
		r := newSSORig(t, withWriteTimeout(9*u))
		user := r.member()
		// The cookie binding reads the session first, without a budget; the sync's read then has
		// what is left before the cutoff.
		r.z.delay["GET /v2/sessions/"] = 4 * u

		got := r.post(r.emptyAnswer(user))

		r.wantDelivered(got)
		r.wantUntouched(user, 0)
		if n := r.z.called("GET /v2/users/"); n != 0 {
			t.Errorf("the user was read %d times after the session read was cut at the cutoff", n)
		}
		if got.took > 7*u {
			t.Errorf("the request took %s, want it answered soon after the cutoff of %s", got.took, 6*u)
		}
	})

	t.Run("the user read", func(t *testing.T) {
		r := newSSORig(t, withWriteTimeout(9*u))
		user := r.member()
		r.z.delay["GET /v2/users/"] = 4 * u

		got := r.post(r.emptyAnswer(user))

		r.wantDelivered(got)
		r.wantUntouched(user, 0)
	})

	t.Run("the user lock held", func(t *testing.T) {
		r := newSSORig(t, withWriteTimeout(9*u))
		user := r.member()
		holder := r.db.Begin()
		defer holder.Rollback()
		var platform models.User
		if err := r.db.Take(&platform, "zitadel_subject = ?", user).Error; err != nil {
			t.Fatal(err)
		}
		if err := repository.LockUserMemberships(holder, platform.ID); err != nil {
			t.Fatal(err)
		}

		got := r.post(r.emptyAnswer(user))

		r.wantDelivered(got)
		// The fence is its own transaction and takes no user lock: the answer is recorded as seen.
		r.wantUntouched(user, 1)
		if got.took > 5*u {
			t.Errorf("the request took %s, want the wait for the lock cut at the budget of %s", got.took, 3*u)
		}
		holder.Rollback()
		r.wantLockReleased(user)
		r.wantDelivered(r.post(r.emptyAnswer(user)))
		if r.inTeam(user) {
			t.Error("the next sign-in did not apply its answer after the lock was released")
		}
	})
}

// A forward that returns after the cutoff leaves the session and user reads and the apply unstarted,
// at the nine-unit timeout and at a short one.
func TestAuthProxyBudget_AForwardPastTheCutoffSkipsTheApply(t *testing.T) {
	u := timingUnit()
	for _, tc := range []struct {
		name           string
		write, forward time.Duration
	}{
		{"nine units", 9 * u, 7 * u},
		{"a short write timeout", 3 * u, 2*u + u/2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newSSORig(t, withWriteTimeout(tc.write))
			user := r.member()
			r.z.delay["POST /v2/sessions"] = tc.forward

			got := r.post(r.emptyAnswer(user))

			r.wantDelivered(got)
			r.wantUntouched(user, 0)
			if n := r.z.called("GET /v2/users/"); n != 0 {
				t.Errorf("the user was read %d times after the forward returned past the cutoff", n)
			}
			if n := r.z.called("GET /v2/sessions/"); n != 1 {
				t.Errorf("the session was read %d times, want only the cookie binding's read", n)
			}
		})
	}
}

// Without a write timeout the server sets no write deadline: the budget is ten seconds, there is no
// cutoff, and a slow forward does not cut the apply short.
func TestAuthProxyBudget_NoWriteTimeoutNoCutoff(t *testing.T) {
	u := timingUnit()
	for _, write := range []time.Duration{0, -time.Second} {
		r := newSSORig(t, withWriteTimeout(write))
		user := r.member()
		r.z.delay["POST /v2/sessions"] = 2 * u

		r.wantDelivered(r.post(r.emptyAnswer(user)))

		if r.inTeam(user) {
			t.Errorf("write timeout %s: the answer was not applied after a slow forward", write)
		}
	}
}

// The limit the feature document states: the intent read before the forward can use the whole
// budget, so a forward that would have fitted without team sync can miss the write deadline with it.
// The browser then sees a failed sign-in and tries again.
func TestAuthProxyBudget_ASlowIntentReadCanCostTheWriteDeadline(t *testing.T) {
	u := timingUnit()
	run := func(t *testing.T, enabled bool, forward time.Duration) (ssoProxyReply, *ssoRig, string) {
		r := newSSORig(t, withWriteTimeout(9*u), func(c *ssoRigConfig) { c.sync.Enabled = enabled })
		user := r.member()
		r.z.delay["POST /v2/idp_intents/"] = 4 * u // cut at the budget, three units
		r.z.delay["POST /v2/sessions"] = forward
		return r.post(r.emptyAnswer(user)), r, user
	}

	t.Run("three units of intent read and a five-unit forward are delivered", func(t *testing.T) {
		got, r, _ := run(t, true, 5*u)
		r.wantDelivered(got)
	})
	t.Run("with an eight-unit forward the client does not get the answer", func(t *testing.T) {
		got, r, user := run(t, true, 8*u)
		t.Logf("the client saw status %d, error %v after %s; the write deadline was %s", got.status, got.err, got.took, 9*u)
		if got.err == nil && got.status == http.StatusCreated && len(got.body) > 0 {
			t.Errorf("the client got Zitadel's answer %s after the write deadline had passed", got.body)
		}
		r.wantUntouched(user, 0)
	})
	t.Run("the same forward with team sync off is delivered", func(t *testing.T) {
		got, r, _ := run(t, false, 8*u)
		r.wantDelivered(got)
	})
}

// A deadline that ends a database call of the added work, during socket I/O or between two
// statements, leaves memberships as they were, releases the user's lock once the cleanup ends, and
// leaves the pool serving the next request. Here the call is user provisioning; the fence and the
// apply transactions have the same proof in the team_sync package.
func TestAuthProxyBudget_InterruptedProvisioningLeavesNothingBehind(t *testing.T) {
	u := timingUnit()
	t.Run("during socket I/O", func(t *testing.T) {
		r := newSSORig(t, withWriteTimeout(9*u), func(c *ssoRigConfig) { c.stallable = true })
		user := r.member()
		// The database stops answering just before provisioning starts.
		r.z.on["GET /v2/users/"] = r.stall.Stall

		got := r.post(r.emptyAnswer(user))
		r.stall.Resume()
		delete(r.z.on, "GET /v2/users/")

		r.wantDelivered(got)
		r.wantUntouched(user, 0)
		r.wantLockReleased(user)
		r.wantDelivered(r.post(r.emptyAnswer(user)))
		if r.inTeam(user) {
			t.Error("the pool did not serve the next sign-in's apply")
		}
	})

	t.Run("between two statements", func(t *testing.T) {
		r := newSSORig(t, withWriteTimeout(9*u))
		user := r.member()
		// The first statement of provisioning succeeds; the deadline passes before the next one.
		var armed atomic.Bool
		armed.Store(true)
		if err := r.pool.Callback().Query().After("gorm:query").Register("test:outlast_the_budget", func(tx *gorm.DB) {
			if tx.Statement.Table == "users" && armed.CompareAndSwap(true, false) {
				time.Sleep(3*u + u/2)
			}
		}); err != nil {
			t.Fatal(err)
		}

		got := r.post(r.emptyAnswer(user))

		r.wantDelivered(got)
		r.wantUntouched(user, 0)
		r.wantLockReleased(user)
		r.wantDelivered(r.post(r.emptyAnswer(user)))
		if r.inTeam(user) {
			t.Error("the pool did not serve the next sign-in's apply")
		}
	})
}
