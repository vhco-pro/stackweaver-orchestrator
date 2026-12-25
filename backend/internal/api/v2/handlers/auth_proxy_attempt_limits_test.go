// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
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

const (
	alSession = "realsession1234567"
	alUser    = "395290138306936843"
)

// attemptZitadel stands in for Zitadel. It accepts the password "right" and the code "111111",
// rejects every other check with a 400, and records each call as "METHOD path body".
type attemptZitadel struct {
	mu     sync.Mutex
	calls  []string
	status int    // when set, answered to every call
	userID string // the user GET /v2/sessions/{id} names; "" answers 404
}

func (z *attemptZitadel) proxy(t *testing.T, threshold int) *AuthProxy {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		z.mu.Lock()
		z.calls = append(z.calls, r.Method+" "+r.URL.Path+" "+string(body))
		status, userID := z.status, z.userID
		z.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case status != 0:
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"code":13,"message":"refused"}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2/sessions/"):
			if userID == "" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"code":5,"message":"not found"}`))
				return
			}
			_, _ = w.Write([]byte(`{"session":{"factors":{"user":{"id":"` + userID + `"}}}}`))
		case strings.HasSuffix(r.URL.Path, "/password_reset"):
			_, _ = w.Write([]byte(`{"details":{"sequence":"7"}}`))
		case strings.Contains(string(body), `"right"`) || strings.Contains(string(body), `"111111"`):
			_, _ = w.Write([]byte(`{"details":{"sequence":"7"},"sessionToken":"next"}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":3,"message":"rejected","details":[]}`))
		}
	}))
	t.Cleanup(upstream.Close)
	proxy := NewAuthProxy(AuthProxyConfig{
		ZitadelInternalURL:        upstream.URL,
		PAT:                       "pat",
		LoginNameLockoutThreshold: threshold,
		LoginNameLockoutWindow:    15 * time.Minute,
	})
	t.Cleanup(proxy.LoginNameLimiter.Stop)
	return proxy
}

// forwarded counts the calls Zitadel received whose record contains every part.
func (z *attemptZitadel) forwarded(parts ...string) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	n := 0
	for _, call := range z.calls {
		all := true
		for _, part := range parts {
			all = all && strings.Contains(call, part)
		}
		if all {
			n++
		}
	}
	return n
}

func alCookies(proxy *AuthProxy, entries ...sessionEntry) []*http.Cookie {
	seed := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(seed)
	c.Request = newTestRequest(http.MethodGet, "/")
	proxy.writeSessionCookie(c, entries)
	return seed.Result().Cookies()
}

func alPatch(proxy *AuthProxy, cookies []*http.Cookie, sessionID, body string) int {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = newTestRequestWithBody(http.MethodPatch, "/auth/sessions/"+sessionID, body)
	c.Params = gin.Params{{Key: "id", Value: sessionID}}
	for _, ck := range cookies {
		c.Request.AddCookie(ck)
	}
	proxy.UpdateSession(c)
	return w.Code
}

func alCreate(proxy *AuthProxy, body string) int {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = newTestRequestWithBody(http.MethodPost, "/auth/sessions", body)
	proxy.CreateSession(c)
	return w.Code
}

// wantCodes sends the request n times and fails unless every answer is want.
func wantCodes(t *testing.T, what string, n, want int, send func() int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		if got := send(); got != want {
			t.Fatalf("%s, attempt %d = %d, want %d", what, i, got, want)
		}
	}
}

// Every session update that carries a password check claims an attempt of the session's user,
// whatever else the body holds.
func TestUpdateSession_EveryPasswordCheckClaimsAnAttempt(t *testing.T) {
	for name, body := range map[string]string{
		"a password alone":           `{"checks":{"password":{"password":"x"}}}`,
		"with a metadata sibling":    `{"checks":{"password":{"password":"x"}},"metadata":{}}`,
		"with a lifetime sibling":    `{"checks":{"password":{"password":"x"}},"lifetime":"3600s"}`,
		"with a challenge":           `{"checks":{"password":{"password":"x"}},"challenges":{"otpEmail":{}}}`,
		"with a second check":        `{"checks":{"password":{"password":"x"},"totp":{"code":"000000"}}}`,
		"with a WebAuthn check":      `{"checks":{"password":{"password":"x"},"webAuthN":{}}}`,
		"a whitespace-only password": `{"checks":{"password":{"password":"   "}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			z := &attemptZitadel{}
			proxy := z.proxy(t, 3)
			cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
			send := func() int { return alPatch(proxy, cookies, alSession, body) }
			wantCodes(t, "a wrong password", 3, http.StatusBadRequest, send)
			wantCodes(t, "past the limit", 3, http.StatusTooManyRequests, send)
			if got := z.forwarded("PATCH"); got != 3 {
				t.Errorf("Zitadel received %d updates, want the 3 within the limit", got)
			}
			// The limit is the user's: the plain password check is refused too.
			if got := alPatch(proxy, cookies, alSession, `{"checks":{"password":{"password":"right"}}}`); got != http.StatusTooManyRequests {
				t.Errorf("a plain password check on the limited user = %d, want 429", got)
			}
		})
	}
}

// Each kind of code a session can check has its own limit per user, under either spelling of its
// name.
func TestUpdateSession_CodeChecksAreLimitedPerUser(t *testing.T) {
	for name, bodies := range map[string][]string{
		"totp":         {`{"checks":{"totp":{"code":"000000"}}}`},
		"otpEmail":     {`{"checks":{"otpEmail":{"code":"000000"}}}`, `{"checks":{"otp_email":{"code":"000000"}}}`},
		"otpSms":       {`{"checks":{"otpSms":{"code":"000000"}}}`, `{"checks":{"otp_sms":{"code":"000000"}}}`},
		"recoveryCode": {`{"checks":{"recoveryCode":{"code":"abc"}}}`, `{"checks":{"recovery_code":{"code":"abc"}}}`},
	} {
		t.Run(name, func(t *testing.T) {
			z := &attemptZitadel{}
			proxy := z.proxy(t, 4)
			cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
			i := 0
			send := func() int {
				i++
				return alPatch(proxy, cookies, alSession, bodies[i%len(bodies)])
			}
			wantCodes(t, "a wrong code", 4, http.StatusBadRequest, send)
			wantCodes(t, "past the limit", 4, http.StatusTooManyRequests, send)
			if got := z.forwarded("PATCH"); got != 4 {
				t.Errorf("Zitadel received %d updates, want the 4 within the limit", got)
			}
		})
	}
}

// Different code kinds are counted apart: filling one kind's limit leaves another's untouched.
func TestUpdateSession_CodeKindsAreCountedApart(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
	totp := func() int { return alPatch(proxy, cookies, alSession, `{"checks":{"totp":{"code":"000000"}}}`) }
	otp := func() int { return alPatch(proxy, cookies, alSession, `{"checks":{"otpEmail":{"code":"000000"}}}`) }
	wantCodes(t, "totp to its limit", 3, http.StatusBadRequest, totp)
	wantCodes(t, "totp past its limit", 1, http.StatusTooManyRequests, totp)
	// The email code still has its own full budget.
	wantCodes(t, "the email code", 3, http.StatusBadRequest, otp)
	wantCodes(t, "the email code past its limit", 1, http.StatusTooManyRequests, otp)
}

// A verified password does not give back the attempts at a code, and a limited code does not
// stop the password check: someone who knows the password gets no more guesses at the code.
func TestUpdateSession_APasswordDoesNotRenewCodeAttempts(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
	password := func() int { return alPatch(proxy, cookies, alSession, `{"checks":{"password":{"password":"right"}}}`) }
	totp := func() int { return alPatch(proxy, cookies, alSession, `{"checks":{"totp":{"code":"000000"}}}`) }

	wantCodes(t, "a wrong code", 2, http.StatusBadRequest, totp)
	wantCodes(t, "the password", 1, http.StatusOK, password)
	wantCodes(t, "a wrong code", 1, http.StatusBadRequest, totp)
	wantCodes(t, "the password", 1, http.StatusOK, password)
	wantCodes(t, "a code past the limit", 2, http.StatusTooManyRequests, totp)
	wantCodes(t, "the password of a user whose code is limited", 1, http.StatusOK, password)

	// The right code ends the count once the window has passed; within it nothing is forwarded.
	if got := alPatch(proxy, cookies, alSession, `{"checks":{"totp":{"code":"111111"}}}`); got != http.StatusTooManyRequests {
		t.Errorf("the right code past the limit = %d, want 429", got)
	}
}

// Only a request in which Zitadel verifies the secret may clear its count. Zitadel reads a null
// or empty check, and a check under a name it does not know, as no check at all and answers 200,
// so the proxy refuses those bodies instead of forwarding them.
func TestUpdateSession_AnUnverifiedCheckIsNotForwarded(t *testing.T) {
	for _, kind := range []struct{ name, guess string }{
		{"password", `{"checks":{"password":{"password":"x"}}}`},
		{"totp", `{"checks":{"totp":{"code":"000000"}}}`},
	} {
		t.Run(kind.name, func(t *testing.T) {
			z := &attemptZitadel{}
			proxy := z.proxy(t, 3)
			cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
			guess := func() int { return alPatch(proxy, cookies, alSession, kind.guess) }
			wantCodes(t, "a wrong guess", 2, http.StatusBadRequest, guess)
			for _, body := range []string{
				`{"checks":{"` + kind.name + `":null}}`,
				`{"checks":{"` + kind.name + `":{}}}`,
				`{"checks":{"` + kind.name + `":{"password":"","code":""}}}`,
				`{"checks":{"` + kind.name + `":{"password":null,"code":null}}}`,
				`{"checks":{"` + kind.name + `":"right"}}`,
				`{"checks":{"` + strings.ToUpper(kind.name) + `":{"password":"right","code":"111111"}}}`,
				`{"checks":{"` + kind.name + `_":{"password":"right","code":"111111"}}}`,
				`{"checks":{"somethingNew":{"code":"111111"}}}`,
			} {
				before := z.forwarded("PATCH")
				if got := alPatch(proxy, cookies, alSession, body); got != http.StatusBadRequest {
					t.Errorf("%s = %d, want 400", body, got)
				}
				if z.forwarded("PATCH") != before {
					t.Errorf("%s was forwarded", body)
				}
			}
			wantCodes(t, "the third wrong guess", 1, http.StatusBadRequest, guess)
			wantCodes(t, "past the limit", 2, http.StatusTooManyRequests, guess)
		})
	}
}

// A right code clears the count, so a person who mistyped keeps their attempts.
func TestUpdateSession_ARightCodeClearsItsCount(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
	wrong := func() int { return alPatch(proxy, cookies, alSession, `{"checks":{"totp":{"code":"000000"}}}`) }
	right := func() int { return alPatch(proxy, cookies, alSession, `{"checks":{"totp":{"code":"111111"}}}`) }
	wantCodes(t, "a wrong code", 2, http.StatusBadRequest, wrong)
	wantCodes(t, "the right code", 1, http.StatusOK, right)
	wantCodes(t, "a wrong code after a right one", 3, http.StatusBadRequest, wrong)
}

// An outage is no verdict on the guess: it does not count.
func TestUpdateSession_AnOutageDoesNotCountAgainstACode(t *testing.T) {
	z := &attemptZitadel{status: http.StatusServiceUnavailable}
	proxy := z.proxy(t, 2)
	cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
	wantCodes(t, "during an outage", 5, http.StatusServiceUnavailable, func() int {
		return alPatch(proxy, cookies, alSession, `{"checks":{"totp":{"code":"000000"}}}`)
	})
}

// A WebAuthn assertion and a challenge request are not guesses and are never limited.
func TestUpdateSession_UnguessableBodiesAreNotLimited(t *testing.T) {
	for name, body := range map[string]string{
		"a WebAuthn check": `{"checks":{"webAuthN":{"credentialAssertionData":{}}}}`,
		"a challenge":      `{"challenges":{"otpEmail":{}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			z := &attemptZitadel{}
			proxy := z.proxy(t, 2)
			cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
			wantCodes(t, name, 6, http.StatusBadRequest, func() int { return alPatch(proxy, cookies, alSession, body) })
			if got := z.forwarded("PATCH"); got != 6 {
				t.Errorf("Zitadel received %d updates, want all 6 forwarded (never limited)", got)
			}
		})
	}
}

// The user of a session is set when it is created. An update that names a user is refused, so a
// check is never counted against one user and made against another.
func TestUpdateSession_RefusesAUserCheck(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
	for _, body := range []string{
		`{"checks":{"user":{"loginName":"someone@example.com"},"password":{"password":"x"}}}`,
		`{"checks":{"user":{"userId":"1"}}}`,
	} {
		wantCodes(t, body, 5, http.StatusBadRequest, func() int { return alPatch(proxy, cookies, alSession, body) })
	}
	if got := z.forwarded("PATCH"); got != 0 {
		t.Errorf("Zitadel received %d updates naming a user, want none", got)
	}
}

// A session whose user the cookie does not hold is asked of Zitadel before a check is counted,
// and a check on a session with no user to count against is not forwarded.
func TestUpdateSession_ChecksNeedTheSessionsUser(t *testing.T) {
	body := `{"checks":{"password":{"password":"x"}}}`

	t.Run("the user is read from Zitadel", func(t *testing.T) {
		z := &attemptZitadel{userID: alUser}
		proxy := z.proxy(t, 3)
		unnamed := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok"})
		wantCodes(t, "a wrong password", 3, http.StatusBadRequest, func() int { return alPatch(proxy, unnamed, alSession, body) })
		wantCodes(t, "past the limit", 2, http.StatusTooManyRequests, func() int { return alPatch(proxy, unnamed, alSession, body) })
		// Counted against the same user a named session counts against.
		named := alCookies(proxy, sessionEntry{ID: "anothersession12345", Token: "tok", UserID: alUser})
		if got := alPatch(proxy, named, "anothersession12345", body); got != http.StatusTooManyRequests {
			t.Errorf("the same user through another session = %d, want 429", got)
		}
	})

	t.Run("no user, no check", func(t *testing.T) {
		z := &attemptZitadel{}
		proxy := z.proxy(t, 3)
		unnamed := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok"})
		for i := 1; i <= 6; i++ {
			if got := alPatch(proxy, unnamed, alSession, body); got < 400 || got == http.StatusTooManyRequests {
				t.Fatalf("attempt %d = %d, want a refusal that is not the limit", i, got)
			}
		}
		if got := z.forwarded("PATCH"); got != 0 {
			t.Errorf("Zitadel received %d checks for a session with no user, want none", got)
		}
	})
}

// A sign-in with an unknown login name answers a code check as a real user's does: rejected up
// to the limit, then limited.
func TestUpdateSession_DecoyCodeChecksReachTheLimit(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	cookies := alCookies(proxy, sessionEntry{ID: "decoysession1234567", Token: "tok", LoginName: "Nobody@Example.com", Decoy: true})
	send := func() int {
		return alPatch(proxy, cookies, "decoysession1234567", `{"checks":{"totp":{"code":"000000"}}}`)
	}
	wantCodes(t, "a code on a decoy", 3, http.StatusBadRequest, send)
	wantCodes(t, "past the limit", 2, http.StatusTooManyRequests, send)
	if got := z.forwarded("PATCH"); got != 0 {
		t.Errorf("Zitadel received %d updates for a decoy, want none", got)
	}
}

// A session is created by naming its user, or by an identity provider's intent. A credential
// check in the same request would be a guess no limit sees, so it is refused before Zitadel.
func TestCreateSession_RefusesCredentialChecks(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	for _, body := range []string{
		`{"checks":{"user":{"loginName":"someone@example.com"},"password":{"password":"x"}}}`,
		`{"checks":{"user":{"userId":"1"},"totp":{"code":"000000"}}}`,
		`{"checks":{"user":{"userId":"1"},"otp_email":{"code":"000000"}}}`,
		`{"checks":{"user":{"userId":"1"},"webAuthN":{}}}`,
		`{"checks":{"user":{"userId":"1"},"somethingNew":{}}}`,
		`{"checks":{"password":{"password":"x"}}}`,
	} {
		wantCodes(t, body, 5, http.StatusBadRequest, func() int { return alCreate(proxy, body) })
	}
	if got := z.forwarded("POST /v2/sessions"); got != 0 {
		t.Errorf("Zitadel received %d creates with a credential check, want none", got)
	}
	for _, body := range []string{
		`{"checks":{"user":{"loginName":"someone@example.com"}}}`,
		`{"checks":{"user":{"userId":"1"},"idpIntent":{"idpIntentId":"i","idpIntentToken":"t"}}}`,
	} {
		before := z.forwarded("POST /v2/sessions")
		alCreate(proxy, body)
		if z.forwarded("POST /v2/sessions") != before+1 {
			t.Errorf("%s was not forwarded", body)
		}
	}
}

func alChangePassword(proxy *AuthProxy, userID, body string) int {
	return spCall(proxy.ChangePassword, "/auth/users/"+userID+"/password", userID, body, nil).Code
}

// A password change is a guess at the current password or at the reset code. Both are limited
// per user id, whether or not a user has the id.
func TestChangePassword_ProofsAreLimitedPerUser(t *testing.T) {
	const newPassword = `"newPassword":{"password":"NewPassword1!x"}`
	for name, proof := range map[string]string{
		"the current password": `"currentPassword":"wrong"`,
		"the reset code":       `"verificationCode":"WRONG"`,
	} {
		for _, userID := range []string{alUser, "999999999999999999"} {
			t.Run(name+" of "+userID, func(t *testing.T) {
				z := &attemptZitadel{}
				proxy := z.proxy(t, 3)
				send := func() int { return alChangePassword(proxy, userID, `{`+proof+`,`+newPassword+`}`) }
				wantCodes(t, "a wrong proof", 3, http.StatusBadRequest, send)
				wantCodes(t, "past the limit", 3, http.StatusTooManyRequests, send)
				if got := z.forwarded("/password"); got != 3 {
					t.Errorf("Zitadel received %d password changes, want the 3 within the limit", got)
				}
			})
		}
	}
}

// The current password is the secret a sign-in checks, so the two share one count.
func TestChangePassword_CurrentPasswordSharesTheSignInCount(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 4)
	cookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
	wantCodes(t, "a wrong password at sign-in", 2, http.StatusBadRequest, func() int {
		return alPatch(proxy, cookies, alSession, `{"checks":{"password":{"password":"x"}}}`)
	})
	change := func() int {
		return alChangePassword(proxy, alUser, `{"currentPassword":"wrong","newPassword":{"password":"NewPassword1!x"}}`)
	}
	wantCodes(t, "a wrong current password", 2, http.StatusBadRequest, change)
	wantCodes(t, "past the shared limit", 1, http.StatusTooManyRequests, change)
	if got := alPatch(proxy, cookies, alSession, `{"checks":{"password":{"password":"right"}}}`); got != http.StatusTooManyRequests {
		t.Errorf("sign-in past the shared limit = %d, want 429", got)
	}
	// The reset code has its own count.
	if got := alChangePassword(proxy, alUser, `{"verificationCode":"WRONG","newPassword":{"password":"NewPassword1!x"}}`); got != http.StatusBadRequest {
		t.Errorf("a reset code while the password is limited = %d, want 400", got)
	}
}

// An accepted proof clears its count, and an outage does not count.
func TestChangePassword_SuccessClearsAndAnOutageDoesNotCount(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	wrong := func() int {
		return alChangePassword(proxy, alUser, `{"currentPassword":"wrong","newPassword":{"password":"NewPassword1!x"}}`)
	}
	wantCodes(t, "a wrong password", 2, http.StatusBadRequest, wrong)
	if got := alChangePassword(proxy, alUser, `{"currentPassword":"right","newPassword":{"password":"NewPassword1!x"}}`); got != http.StatusOK {
		t.Fatalf("the right password = %d, want 200", got)
	}
	wantCodes(t, "a wrong password after a right one", 3, http.StatusBadRequest, wrong)

	outage := &attemptZitadel{status: http.StatusServiceUnavailable}
	down := outage.proxy(t, 2)
	wantCodes(t, "during an outage", 5, http.StatusServiceUnavailable, func() int {
		return alChangePassword(down, alUser, `{"currentPassword":"wrong","newPassword":{"password":"NewPassword1!x"}}`)
	})
}

// Only the new password and the one proof reach the call the service token authorises, so no
// second proof under another spelling rides along uncounted.
func TestChangePassword_ForwardsOnlyTheProofAndTheNewPassword(t *testing.T) {
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	alChangePassword(proxy, alUser, `{"verificationCode":"WRONG","current_password":"guess","newPassword":{"password":"NewPassword1!x"},"extra":true}`)
	z.mu.Lock()
	defer z.mu.Unlock()
	if len(z.calls) != 1 {
		t.Fatalf("Zitadel received %d calls, want 1: %q", len(z.calls), z.calls)
	}
	_, body, _ := strings.Cut(z.calls[0], "{")
	var sent map[string]any
	if err := json.Unmarshal([]byte("{"+body), &sent); err != nil {
		t.Fatalf("the forwarded body is not JSON: %v", err)
	}
	if len(sent) != 2 || sent["verificationCode"] != "WRONG" || sent["newPassword"] == nil {
		t.Errorf("forwarded %v, want only verificationCode and newPassword", sent)
	}
}

// A password reset mails a new code each time, so the requests are capped per user id, for an
// id no user has as well.
func TestPasswordReset_RequestsAreCappedPerUser(t *testing.T) {
	for _, userID := range []string{alUser, "999999999999999999"} {
		t.Run(userID, func(t *testing.T) {
			z := &attemptZitadel{}
			proxy := z.proxy(t, 3)
			send := func() int {
				return spCall(proxy.PasswordReset, "/auth/users/"+userID+"/password-reset", userID, "", nil).Code
			}
			wantCodes(t, "a reset request", 3, http.StatusOK, send)
			wantCodes(t, "past the cap", 3, http.StatusTooManyRequests, send)
			if got := z.forwarded("/password_reset"); got != 3 {
				t.Errorf("Zitadel received %d reset requests, want the 3 within the cap", got)
			}
		})
	}

	t.Run("an outage mails nothing and does not count", func(t *testing.T) {
		z := &attemptZitadel{status: http.StatusServiceUnavailable}
		proxy := z.proxy(t, 2)
		wantCodes(t, "during an outage", 5, http.StatusServiceUnavailable, func() int {
			return spCall(proxy.PasswordReset, "/auth/users/"+alUser+"/password-reset", alUser, "", nil).Code
		})
	})
}

// A decoy sign-in and a password change for the id its GetSession reports share one count, as a
// real user's do, so the password routes cannot tell a decoy from a real user after the limit.
func TestAttemptLimits_PasswordChangeSharesTheCountRealAndDecoy(t *testing.T) {
	run := func(t *testing.T, decoy bool) {
		z := &attemptZitadel{}
		proxy := z.proxy(t, 3)
		var cookies []*http.Cookie
		var changeID string
		if decoy {
			// A decoy entry stores its login name already lowercased (extractLoginNameFromCheck),
			// and its GetSession reports deriveDecoySnowflake("user:"+that stored name), which is
			// the id a caller sends to the password routes.
			const loginName = "nobody-attempt@example.com"
			cookies = alCookies(proxy, sessionEntry{ID: "decoysession1234567", Token: "tok", LoginName: loginName, Decoy: true})
			changeID = deriveDecoySnowflake(proxy.decoySecret, "user:"+loginName)
		} else {
			cookies = alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})
			changeID = alUser
		}
		sessionID := alSession
		if decoy {
			sessionID = "decoysession1234567"
		}
		signIn := func() int { return alPatch(proxy, cookies, sessionID, `{"checks":{"password":{"password":"x"}}}`) }
		// Three wrong sign-in passwords are rejected, the fourth is past the limit.
		wantCodes(t, "wrong sign-in password", 3, http.StatusBadRequest, signIn)
		wantCodes(t, "sign-in past the limit", 1, http.StatusTooManyRequests, signIn)
		// A password change for the same subject is already past the shared limit.
		if got := alChangePassword(proxy, changeID, `{"currentPassword":"wrong","newPassword":{"password":"NewPassword1!x"}}`); got != http.StatusTooManyRequests {
			t.Errorf("decoy=%v: password change after the sign-in limit = %d, want 429", decoy, got)
		}
	}
	t.Run("real user", func(t *testing.T) { run(t, false) })
	t.Run("decoy", func(t *testing.T) { run(t, true) })
}

// The user id in the password route's URL cannot spell another key: every key starts with its
// kind, so a crafted id fills only "password:<that id>" and leaves the real sign-in and code
// counts untouched.
func TestAttemptLimits_UrlIdCannotPoisonAnotherKey(t *testing.T) {
	const loginName = "victim-attempt@example.com"
	z := &attemptZitadel{}
	proxy := z.proxy(t, 3)
	decoyCookies := alCookies(proxy, sessionEntry{ID: "decoysession1234567", Token: "tok", LoginName: loginName, Decoy: true})
	realCookies := alCookies(proxy, sessionEntry{ID: alSession, Token: "tok", UserID: alUser})

	// Fill the count under the crafted ids "decoy:<login name>" and "totp:<user id>" through the
	// password route. Each lands under "password:<that string>", a key nothing else uses.
	for _, crafted := range []string{"decoy:" + loginName, "totp:" + alUser} {
		for i := 0; i < 5; i++ {
			alChangePassword(proxy, crafted, `{"currentPassword":"wrong","newPassword":{"password":"NewPassword1!x"}}`)
		}
	}

	// The decoy's own sign-in still has its full budget.
	wantCodes(t, "decoy sign-in after the crafted writes", 3, http.StatusBadRequest,
		func() int {
			return alPatch(proxy, decoyCookies, "decoysession1234567", `{"checks":{"password":{"password":"x"}}}`)
		})
	// The real user's TOTP check still has its full budget (not poisoned by "totp:<id>" on the password route).
	wantCodes(t, "real totp after the crafted writes", 3, http.StatusBadRequest,
		func() int { return alPatch(proxy, realCookies, alSession, `{"checks":{"totp":{"code":"000000"}}}`) })
}
