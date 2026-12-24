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

	"github.com/gin-gonic/gin"
)

// What Zitadel answers POST /v2/users/{id}/email/resend with when the user has no code waiting.
const answerResendNoCode = `{"code":9,"message":"Code is empty (EMAIL-5w5ilin4yt)","details":[]}`

const resendVerified = "395290138306936999" // a user whose address is verified, so no code is waiting

// resendZitadel stands in for Zitadel and records every call it receives as "path body".
type resendZitadel struct {
	mu     sync.Mutex
	calls  []string
	status int // when set, answered to every call
}

func (z *resendZitadel) proxy(t *testing.T, mode NotificationMode) *AuthProxy {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		z.mu.Lock()
		z.calls = append(z.calls, r.URL.Path+" "+string(body))
		status := z.status
		z.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case status != 0:
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"code":16,"message":"refused"}`))
		case strings.Contains(r.URL.Path, cpRealUser) && strings.Contains(string(body), "returnCode"):
			_, _ = w.Write([]byte(`{"details":{"sequence":"7","changeDate":"2026-12-24T00:00:00Z","resourceOwner":"42"},"verificationCode":"NEWCOD"}`))
		case strings.Contains(r.URL.Path, cpRealUser):
			_, _ = w.Write([]byte(`{"details":{"sequence":"7","changeDate":"2026-12-24T00:00:00Z","resourceOwner":"42"}}`))
		case strings.Contains(r.URL.Path, resendVerified):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(answerResendNoCode))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(answerVerifyUnknownUser))
		}
	}))
	t.Cleanup(upstream.Close)
	return NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: upstream.URL, PAT: "pat", NotificationMode: mode})
}

func (z *resendZitadel) received() []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	return append([]string(nil), z.calls...)
}

func spResend(proxy *AuthProxy, userID, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	return spCall(proxy.ResendEmailCode, "/auth/users/"+userID+"/email/resend", userID, body, cookies)
}

func resendAnswer(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var answer map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		t.Fatalf("answer is not JSON: %v (%s)", err, w.Body.String())
	}
	return answer
}

// Nothing in the caller's body reaches the call the service token authorises, and in email mode
// the answer carries no code.
func TestResendEmailCode_MailsANewCodeAndIgnoresTheCallersBody(t *testing.T) {
	z := &resendZitadel{}
	proxy := z.proxy(t, NotificationModeEmail)

	w := spResend(proxy, cpRealUser, `{"returnCode":{},"sendCode":{"urlTemplate":"https://elsewhere.example/{{.Code}}"}}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("asking for a new code = %d, want 200 (%s)", w.Code, w.Body.String())
	}
	if _, ok := resendAnswer(t, w)["verificationCode"]; ok {
		t.Errorf("the answer carries the code in email mode: %s", w.Body.String())
	}
	want := "/v2/users/" + cpRealUser + "/email/resend {}"
	if got := z.received(); len(got) != 1 || got[0] != want {
		t.Errorf("Zitadel received %q, want one %q", got, want)
	}
}

func TestResendEmailCode_ReturnCodeModeAnswersWithTheCode(t *testing.T) {
	z := &resendZitadel{}
	w := spResend(z.proxy(t, NotificationModeReturnCode), cpRealUser, "", nil)
	if w.Code != http.StatusOK || resendAnswer(t, w)["verificationCode"] != "NEWCOD" {
		t.Errorf("asking for a new code = %d %s, want 200 with the code", w.Code, w.Body.String())
	}
}

// The answer is the same whether or not a user has the id or has a code waiting.
func TestResendEmailCode_AnswerDoesNotDependOnTheUser(t *testing.T) {
	z := &resendZitadel{}
	proxy := z.proxy(t, NotificationModeEmail)
	for name, id := range map[string]string{"waiting for a code": cpRealUser, "already verified": resendVerified, "unknown id": cpUnknown} {
		w := spResend(proxy, id, "", nil)
		answer := resendAnswer(t, w)
		details, _ := answer["details"].(map[string]any)
		if w.Code != http.StatusOK || len(answer) != 1 || details["sequence"] != "1" || details["resourceOwner"] != "0" {
			t.Errorf("%s: %d %s, want the shared 200 answer", name, w.Code, w.Body.String())
		}
	}
}

func TestResendEmailCode_IsCappedPerUserWithoutTouchingVerification(t *testing.T) {
	for _, id := range []string{cpRealUser, cpUnknown} {
		z := &resendZitadel{}
		proxy := z.proxy(t, NotificationModeEmail)
		for i := range 5 {
			if w := spResend(proxy, id, "", nil); w.Code != http.StatusOK {
				t.Fatalf("request %d for %s = %d, want 200", i+1, id, w.Code)
			}
		}
		if w := spResend(proxy, id, "", nil); w.Code != http.StatusTooManyRequests {
			t.Errorf("request 6 for %s = %d, want 429", id, w.Code)
		}
		if got := len(z.received()); got != 5 {
			t.Errorf("Zitadel received %d requests for %s, want 5", got, id)
		}
		spVerify(proxy, id, "ABCDEF", nil)
		if got := z.received(); len(got) < 6 || !strings.Contains(got[5], "/email/verify") {
			t.Errorf("a code can no longer be checked for %s after too many new-code requests", id)
		}
	}
}

func TestResendEmailCode_SessionOfAnotherUserIsRefused(t *testing.T) {
	z := &resendZitadel{}
	proxy := z.proxy(t, NotificationModeEmail)
	cookie := func(e sessionEntry) []*http.Cookie {
		seed := httptest.NewRecorder()
		seedCtx, _ := gin.CreateTestContext(seed)
		seedCtx.Request = newTestRequest(http.MethodGet, "/")
		proxy.writeSessionCookie(seedCtx, []sessionEntry{e})
		return seed.Result().Cookies()
	}

	if w := spResend(proxy, cpRealUser, "", cookie(sessionEntry{ID: "s1", Token: "t", UserID: cpNoPassword})); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), codeSignInEnded) {
		t.Errorf("another user's session = %d %s, want 403 %s", w.Code, w.Body.String(), codeSignInEnded)
	}
	// A sign-in with an unknown login name gets the shared answer and causes no mail.
	decoyID := deriveDecoySnowflake(proxy.decoySecret, "user:ghost@example.com")
	if w := spResend(proxy, decoyID, "", cookie(sessionEntry{ID: "d1", Token: "t", LoginName: "ghost@example.com", Decoy: true})); w.Code != http.StatusOK {
		t.Errorf("a sign-in with an unknown login name = %d %s, want 200", w.Code, w.Body.String())
	}
	if got := z.received(); len(got) != 0 {
		t.Errorf("Zitadel received %q, want nothing", got)
	}
	if w := spResend(proxy, cpRealUser, "", cookie(sessionEntry{ID: "s1", Token: "t", UserID: cpRealUser})); w.Code != http.StatusOK || len(z.received()) != 1 {
		t.Errorf("the user's own session = %d with %q sent, want 200 and one call", w.Code, z.received())
	}
}

// Zitadel refusing the proxy's credential is an operator's problem, and an outage neither looks
// like success nor counts against the user.
func TestResendEmailCode_ProviderFailuresAreNotSuccess(t *testing.T) {
	z := &resendZitadel{status: http.StatusUnauthorized}
	if w := spResend(z.proxy(t, NotificationModeEmail), cpRealUser, "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("a refused proxy credential = %d, want 401", w.Code)
	}
	z = &resendZitadel{status: http.StatusServiceUnavailable}
	proxy := z.proxy(t, NotificationModeEmail)
	for i := range 7 {
		if w := spResend(proxy, cpRealUser, "", nil); w.Code != http.StatusBadGateway {
			t.Fatalf("request %d during an outage = %d, want 502", i+1, w.Code)
		}
	}
}
