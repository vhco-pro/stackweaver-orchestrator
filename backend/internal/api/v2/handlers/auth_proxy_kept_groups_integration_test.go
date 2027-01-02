// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/auth/authtest"
	teamsync "github.com/michielvha/stackweaver/backend/internal/services/team_sync"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/redis/go-redis/v9"
)

// storedSignIn finds or creates the platform user of a browser sign-in in the test's database.
type storedSignIn struct{ users *repository.UserRepository }

func (s storedSignIn) ProvisionBrowserUser(ctx context.Context, id auth.BrowserIdentity, _ string) (*models.User, error) {
	if !id.EmailVerified {
		return nil, auth.ErrEmailNotVerified
	}
	return s.users.WithContext(ctx).GetOrCreateByZitadelSubject(id.Subject, id.Email, id.Name)
}

// keptGroupsRig is an ssoRig whose proxy can also finish a browser sign-in, with a Redis.
type keptGroupsRig struct {
	*ssoRig
	signIn *signInZitadel
	txs    *memLoginTransactions
	redis  *miniredis.Miniredis
}

func newKeptGroupsRig(t *testing.T, opts ...ssoRigOption) *keptGroupsRig {
	t.Helper()
	r := &keptGroupsRig{ssoRig: newSSORig(t, opts...), txs: newMemLoginTransactions(), redis: miniredis.RunT(t)}
	r.signIn, _ = newSignInZitadel(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/oauth/") {
			r.signIn.handle(w, req)
			return
		}
		r.z.serve(w, req)
	}))
	t.Cleanup(srv.Close)

	cfg := bffProxyConfig(srv.URL, r.txs)
	cfg.ZitadelIssuer = signInIssuer
	cfg.ServerWriteTimeout = r.writeTimeout
	cfg.SignIn = storedSignIn{repository.NewUserRepository(r.pool)}
	cfg.BrowserSessions = auth.NewSessions(authtest.NewMemSessions(), auth.DefaultSessionLimits, time.Now)
	sync := r.proxy.teamSync
	r.proxy = NewAuthProxy(cfg)
	r.proxy.teamSync = sync
	t.Cleanup(r.proxy.StopDecoyOrgIDsSweeper)
	client := redis.NewClient(&redis.Options{Addr: r.redis.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	r.proxy.KeepSignInGroups(client)
	return r
}

// check runs the IdP check of a user with these groups, and returns the session and its cookie.
func (r *keptGroupsRig) check(user string, groups ...string) (string, *http.Cookie) {
	r.t.Helper()
	w := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": append([]string{}, groups...)})})
	r.wantZitadelAnswer(w, http.StatusCreated, "")
	for _, ck := range w.Result().Cookies() {
		if ck.Name == SessionCookieName {
			return sessionIDOf(r.t, w), ck
		}
	}
	r.t.Fatal("the check set no sign-in cookie")
	return "", nil
}

// finish ends the sign-in of a Zitadel session as user: the code exchange and the browser session.
func (r *keptGroupsRig) finish(user, sessionID string, cookie *http.Cookie) {
	r.t.Helper()
	r.signIn.idClaims = func(nonce string) map[string]any {
		claims := r.signIn.validIDClaims(nonce)
		claims["sub"], claims["sid"], claims["email"] = user, sessionID, r.z.users[user].email
		return claims
	}
	h := &signInHarness{z: r.signIn, proxy: r.proxy, txs: r.txs}
	binding, state := h.begin(r.t)
	if w := h.redeem(r.t, state, binding, cookie); w.Code != http.StatusCreated {
		r.t.Fatalf("the sign-in did not finish: %d %s", w.Code, w.Body.String())
	}
}

// A new user who verifies their email address during the sign-in is in the teams of their groups
// when that sign-in ends. The answer is then gone from Redis.
func TestAuthProxySSO_KeepsTheGroupsUntilTheEmailIsVerified(t *testing.T) {
	r := newKeptGroupsRig(t)
	user := r.zitadelUser(true)
	r.z.users[user].verified = false

	sid, cookie := r.check(user, "grp-team")
	var users int64
	if err := r.db.Model(&models.User{}).Where("zitadel_subject = ?", user).Count(&users).Error; err != nil || users != 0 {
		t.Fatalf("an unverified address got %d platform accounts (%v)", users, err)
	}
	keys := r.redis.Keys()
	if len(keys) != 1 {
		t.Fatalf("Redis holds %v, want one answer", keys)
	}
	if strings.Contains(keys[0], sid) || strings.Contains(keys[0], user) {
		t.Errorf("the key %q names the session or the user", keys[0])
	}
	if ttl := r.redis.TTL(keys[0]); ttl <= 0 || ttl > 10*time.Minute {
		t.Errorf("the answer stays for %s, want at most ten minutes", ttl)
	}

	// Entering the code updates the session, which renews the cookie.
	r.z.users[user].verified = true
	w := r.update(sid, []*http.Cookie{cookie}, map[string]any{"password": map[string]any{"password": "correct"}})
	r.wantZitadelAnswer(w, http.StatusOK, sid)
	for _, ck := range w.Result().Cookies() {
		if ck.Name == SessionCookieName {
			cookie = ck
		}
	}
	r.finish(user, sid, cookie)
	if !r.inTeam(user) {
		t.Error("the user is not in the team of their group")
	}
	if keys := r.redis.Keys(); len(keys) != 0 {
		t.Errorf("Redis still holds %v", keys)
	}

	// The same cookie gives nothing a second time.
	if err := r.db.Where("team_id = ?", r.team.ID).Delete(&models.TeamMember{}).Error; err != nil {
		t.Fatal(err)
	}
	r.finish(user, sid, cookie)
	if r.inTeam(user) {
		t.Error("the answer was applied twice")
	}
}

// An answer that removes a group counts as well.
func TestAuthProxySSO_KeptGroupsRemoveAMembership(t *testing.T) {
	r := newKeptGroupsRig(t)
	user := r.member()
	r.z.users[user].verified = false
	sid, cookie := r.check(user)
	if !r.inTeam(user) {
		t.Fatal("the membership went before the address was verified")
	}
	r.finish(user, sid, cookie)
	if r.inTeam(user) {
		t.Error("the user is still in the team")
	}
}

// Groups never reach a sign-in other than the one they came from, and a missing answer gives
// nothing. The sign-in succeeds in every case.
func TestAuthProxySSO_KeptGroupsGiveNoOtherSignInAnything(t *testing.T) {
	for name, finish := range map[string]func(r *keptGroupsRig, user, sid string, cookie *http.Cookie) (subject string){
		"another user": func(r *keptGroupsRig, _, sid string, cookie *http.Cookie) string {
			other := r.zitadelUser(true)
			r.finish(other, sid, cookie)
			return other
		},
		"another session, whose cookie entry names the key": func(r *keptGroupsRig, user, sid string, cookie *http.Cookie) string {
			c := cookieContext(cookie)
			entry := *r.proxy.findSessionEntry(c, sid)
			entry.ID = "sess-other"
			w := httptest.NewRecorder()
			r.finish(user, entry.ID, signedEntry(r.proxy, w, entry))
			return user
		},
		"a changed cookie": func(r *keptGroupsRig, user, sid string, cookie *http.Cookie) string {
			r.finish(user, sid, &http.Cookie{Name: cookie.Name, Value: "x" + cookie.Value, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			return user
		},
		"the time is over": func(r *keptGroupsRig, user, sid string, cookie *http.Cookie) string {
			r.redis.FastForward(11 * time.Minute)
			r.finish(user, sid, cookie)
			return user
		},
		"Redis is away": func(r *keptGroupsRig, user, sid string, cookie *http.Cookie) string {
			r.redis.Close()
			r.finish(user, sid, cookie)
			return user
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newKeptGroupsRig(t)
			user := r.zitadelUser(true)
			r.z.users[user].verified = false
			sid, cookie := r.check(user, "grp-team")
			if subject := finish(r, user, sid, cookie); r.inTeam(subject) || r.inTeam(user) {
				t.Error("somebody got the team")
			}
		})
	}
}

// A newer answer of another sign-in stays when the older sign-in ends after it.
func TestAuthProxySSO_KeptGroupsDoNotUndoANewerAnswer(t *testing.T) {
	r := newKeptGroupsRig(t)
	user := r.member()
	r.z.users[user].verified = false
	sid, cookie := r.check(user, "grp-team")
	r.z.users[user].verified = true
	r.check(user) // a later sign-in elsewhere, without the group
	if r.inTeam(user) {
		t.Fatal("the newer answer was not applied")
	}
	r.finish(user, sid, cookie)
	if r.inTeam(user) {
		t.Error("the older answer gave the team back")
	}
}

// Redis being away at the check leaves the sign-in as it is, and only an unverified address of an
// active user is a reason to keep an answer.
func TestAuthProxySSO_KeepsGroupsOnlyWhenTheyWait(t *testing.T) {
	for name, prepare := range map[string]func(r *keptGroupsRig, u *fakeZitadelUser){
		"verified":      func(_ *keptGroupsRig, u *fakeZitadelUser) { u.verified = true },
		"inactive":      func(_ *keptGroupsRig, u *fakeZitadelUser) { u.active = false },
		"Redis is away": func(r *keptGroupsRig, _ *fakeZitadelUser) { r.redis.SetError("away") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newKeptGroupsRig(t)
			user := r.zitadelUser(true)
			r.z.users[user].verified = false
			prepare(r, r.z.users[user])
			sid, cookie := r.check(user, "grp-team")
			r.redis.SetError("")
			if keys := r.redis.Keys(); len(keys) != 0 {
				t.Errorf("Redis holds %v", keys)
			}
			if entry := r.proxy.findSessionEntry(cookieContext(cookie), sid); entry == nil || entry.GroupsKey != "" {
				t.Errorf("the cookie entry is %+v, want one without a key", entry)
			}
		})
	}
	t.Run("team sync is off", func(t *testing.T) {
		r := newKeptGroupsRig(t, func(c *ssoRigConfig) { c.sync = teamsync.Config{} })
		user := r.zitadelUser(true)
		r.z.users[user].verified = false
		r.check(user, "grp-team")
		if keys := r.redis.Keys(); len(keys) != 0 {
			t.Errorf("Redis holds %v", keys)
		}
	})
}

func cookieContext(cookie *http.Cookie) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = newTestRequest(http.MethodGet, "/auth/session")
	c.Request.AddCookie(cookie)
	return c
}

// signedEntry is a sign-in cookie the proxy itself wrote with one entry.
func signedEntry(p *AuthProxy, w *httptest.ResponseRecorder, entry sessionEntry) *http.Cookie {
	c, _ := gin.CreateTestContext(w)
	c.Request = newTestRequest(http.MethodGet, "/auth/session")
	p.writeSessionCookie(c, []sessionEntry{entry})
	return w.Result().Cookies()[0]
}
