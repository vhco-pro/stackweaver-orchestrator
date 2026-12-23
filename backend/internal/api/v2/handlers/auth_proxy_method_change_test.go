// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// memMethodChanges is a method change lock within one process, as the database one is across them.
type memMethodChanges struct {
	mu   sync.Mutex
	held map[string]bool
	err  error
}

func (m *memMethodChanges) TryLock(_ context.Context, userID string) (release func(), ok bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil || m.held[userID] {
		return nil, false, m.err
	}
	if m.held == nil {
		m.held = map[string]bool{}
	}
	m.held[userID] = true
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.held, userID)
	}, true, nil
}

// newMethodChangingProxy is a proxy that may change sign-in methods at a Zitadel whose list of them
// the test fixes, so it does not wait long for a new one to appear.
func newMethodChangingProxy(zitadelURL string) *AuthProxy {
	proxy := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: zitadelURL, PAT: "pat", MethodChanges: &memMethodChanges{}})
	proxy.userReadyTimeout = 10 * time.Millisecond
	return proxy
}

// oneFactorSession is a session of user aaa that verified a password.
const oneFactorSession = `{"session":{"factors":{"user":{"id":"aaa","verifiedAt":"2026-01-01T00:00:00Z"},"password":{"verifiedAt":"2026-01-01T00:00:01Z"}}}}`

// enrollingZitadel holds one password session and enrols a TOTP on verification. Like Zitadel it
// lists a new method only some time after it answered the write that added it.
type enrollingZitadel struct {
	mu       sync.Mutex
	enrolled time.Time
	verified int
	lag      time.Duration
	arrived  chan struct{} // closed when the first verification arrives
	proceed  chan struct{} // the first verification waits for this
}

func (z *enrollingZitadel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasPrefix(r.URL.Path, "/v2/sessions/"):
		_, _ = w.Write([]byte(oneFactorSession))
	case strings.HasSuffix(r.URL.Path, "/authentication_methods"):
		z.mu.Lock()
		methods := `{"authMethodTypes":["AUTHENTICATION_METHOD_TYPE_PASSWORD"]}`
		if !z.enrolled.IsZero() && time.Since(z.enrolled) >= z.lag {
			methods = `{"authMethodTypes":["AUTHENTICATION_METHOD_TYPE_PASSWORD","AUTHENTICATION_METHOD_TYPE_TOTP"]}`
		}
		z.mu.Unlock()
		_, _ = w.Write([]byte(methods))
	default:
		z.mu.Lock()
		z.verified++
		first := z.verified == 1
		z.mu.Unlock()
		if first {
			close(z.arrived)
			<-z.proceed
			z.mu.Lock()
			z.enrolled = time.Now()
			z.mu.Unlock()
		}
		_, _ = w.Write([]byte(`{}`))
	}
}

// Without a second factor the password alone may set up the first one. Of two such changes at
// once only one may go through, and the next is held to the factor the first one added.
func TestUserScopedProxy_OneFirstFactorAtATime(t *testing.T) {
	z := &enrollingZitadel{lag: 300 * time.Millisecond, arrived: make(chan struct{}), proceed: make(chan struct{})}
	srv := httptest.NewServer(z)
	defer srv.Close()
	proxy := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: srv.URL, PAT: "pat", MethodChanges: &memMethodChanges{}})
	t.Cleanup(proxy.StopDecoyOrgIDsSweeper)
	cookies := seedCookie(t, proxy, []sessionEntry{{ID: "s1", Token: "t", UserID: "aaa"}})

	first := make(chan int, 1)
	go func() {
		first <- callUserScoped(proxy, proxy.VerifyTOTP, http.MethodPost, "aaa", "totp/verify", nil, cookies).Code
	}()
	<-z.arrived
	for _, route := range userScopedWriteRoutes {
		if w := callUserScoped(proxy, route.handler(proxy), http.MethodPost, "aaa", route.name, route.params, cookies); w.Code != http.StatusConflict {
			t.Errorf("%s during another change answered %d, want 409: %s", route.name, w.Code, w.Body.String())
		}
	}
	close(z.proceed)
	if code := <-first; code != http.StatusOK {
		t.Fatalf("the first enrolment answered %d, want 200", code)
	}

	if w := callUserScoped(proxy, proxy.VerifyTOTP, http.MethodPost, "aaa", "totp/verify", nil, cookies); w.Code != http.StatusForbidden {
		t.Errorf("the password alone after the enrolment answered %d, want 403: %s", w.Code, w.Body.String())
	}
	if z.verified != 1 {
		t.Errorf("%d changes reached Zitadel, want 1", z.verified)
	}
}

func TestUserScopedProxy_ChangesNothingWithoutTheLock(t *testing.T) {
	for name, lock := range map[string]methodChangeLock{"not configured": nil, "failing": &memMethodChanges{err: io.ErrUnexpectedEOF}} {
		t.Run(name, func(t *testing.T) {
			upstream := newUserScopedUpstream(withVerified(userOnlyFactors("aaa"), "password"))
			srv := httptest.NewServer(upstream.handler())
			defer srv.Close()
			proxy := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: srv.URL, PAT: "pat", MethodChanges: lock})
			t.Cleanup(proxy.StopDecoyOrgIDsSweeper)
			cookies := seedCookie(t, proxy, []sessionEntry{{ID: "s1", Token: "t", UserID: "aaa"}})
			if w := callUserScoped(proxy, proxy.RegisterTOTP, http.MethodPost, "aaa", "totp", nil, cookies); w.Code != http.StatusServiceUnavailable {
				t.Errorf("got %d, want 503: %s", w.Code, w.Body.String())
			}
			if upstream.received("POST ") {
				t.Error("a change reached Zitadel")
			}
		})
	}
}

// Zitadel answers an update with the session's new token and no session id, and stops accepting
// the token before it. A page that finishes the sign-in later finds the new one in the cookie.
func TestSession_TheCookieFollowsTheTokenZitadelRotates(t *testing.T) {
	var finalizedWith string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/sessions":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"details":{},"sessionId":"s1","sessionToken":"first"}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/v2/sessions/s1":
			_, _ = w.Write([]byte(`{"details":{},"sessionToken":"rotated"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v2/sessions/s1":
			_, _ = w.Write([]byte(oneFactorSession))
		case strings.HasSuffix(r.URL.Path, "/authentication_methods"), r.URL.Path == "/v2/settings/login":
			_, _ = w.Write([]byte(`{}`))
		case strings.HasPrefix(r.URL.Path, "/v2/oidc/auth_requests/"):
			var body struct {
				Session struct {
					SessionToken string `json:"sessionToken"`
				} `json:"session"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			finalizedWith = body.Session.SessionToken
			_, _ = w.Write([]byte(`{"callbackUrl":"https://app.example/auth/callback"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	proxy := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: srv.URL, PAT: "pat"})
	t.Cleanup(proxy.StopDecoyOrgIDsSweeper)

	var cookies []*http.Cookie
	call := func(handler gin.HandlerFunc, method, target, body string, params ...gin.Param) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = newTestRequestWithBody(method, target, body)
		c.Params = params
		for _, ck := range cookies {
			c.Request.AddCookie(ck)
		}
		handler(c)
		if set := w.Result().Cookies(); len(set) > 0 {
			cookies = set
		}
		return w
	}
	call(proxy.CreateSession, http.MethodPost, "/auth/sessions", `{"checks":{"user":{"loginName":"u@example.com"}}}`)
	call(proxy.UpdateSession, http.MethodPatch, "/auth/sessions/s1", `{"checks":{"password":{"password":"x"}}}`, gin.Param{Key: "id", Value: "s1"})
	w := call(proxy.FinalizeAuthRequest, http.MethodPost, "/auth/oidc/finalize", `{"authRequestId":"oidc_abc","sessionId":"s1"}`)
	if w.Code != http.StatusOK || finalizedWith != "rotated" {
		t.Fatalf("finalize answered %d with token %q, want 200 with the rotated one: %s", w.Code, finalizedWith, w.Body.String())
	}
}
