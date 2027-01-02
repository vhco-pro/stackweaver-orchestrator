// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/crypto"
)

// cookieProxy returns a proxy that answers without an upstream.
func cookieProxy(t *testing.T, config AuthProxyConfig) *AuthProxy {
	t.Helper()
	config.PAT = "pat"
	if config.ZitadelInternalURL == "" {
		config.ZitadelInternalURL = "http://localhost:8080"
	}
	p := NewAuthProxy(config)
	t.Cleanup(p.StopDecoyOrgIDsSweeper)
	return p
}

// signInCookie returns the sign-in cookie an answer sets.
func signInCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	held := latestCookie(SessionCookieName, w.Result().Cookies())
	if len(held) == 0 {
		t.Fatal("the answer sets no sign-in cookie")
	}
	return held[0]
}

func writtenCookie(t *testing.T, p *AuthProxy, entries ...sessionEntry) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = newTestRequest(http.MethodGet, "/auth/")
	p.writeSessionCookie(c, entries)
	return signInCookie(t, w)
}

func entriesRead(p *AuthProxy, cookie *http.Cookie) []sessionEntry {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = newTestRequest(http.MethodGet, "/auth/")
	c.Request.AddCookie(cookie)
	return p.readSessionCookie(c)
}

// The cookie of a name that exists and of one that does not look alike to whoever receives them.
func TestSignInCookie_IsTheSameForEveryName(t *testing.T) {
	const known = "known@example.com"
	upstream := fakeUpstream(map[string]any{"ignoreUnknownUsernames": true}, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Checks struct {
				User struct {
					LoginName string `json:"loginName"`
				} `json:"user"`
			} `json:"checks"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"session":{"id":"312345678901234567","factors":{"user":{"id":"398765432109876543"}}}}`))
		case body.Checks.User.LoginName == known:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sessionId":"312345678901234567","sessionToken":"` + strings.Repeat("t", 93) + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":5,"message":"User not found"}`))
		}
	})
	defer upstream.Close()
	p := cookieProxy(t, AuthProxyConfig{ZitadelInternalURL: upstream.URL})

	for _, name := range []string{known, "ghost@example.com"} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = newTestRequestWithBody(http.MethodPost, "/auth/sessions", `{"checks":{"user":{"loginName":"`+name+`"}}}`)
		p.CreateSession(c)
		if w.Code != http.StatusCreated {
			t.Fatalf("%s: status %d: %s", name, w.Code, w.Body.String())
		}
		cookie := signInCookie(t, w)
		if len(cookie.Value) != SessionCookieMaxBytes {
			t.Errorf("%s: the cookie is %d bytes, want %d", name, len(cookie.Value), SessionCookieMaxBytes)
		}
		entries := entriesRead(p, cookie)
		if len(entries) != 1 || entries[0].Decoy != (name != known) {
			t.Fatalf("%s: the API reads %+v from its own cookie", name, entries)
		}
		wantUnreadable(t, cookie, entries[0].ID, entries[0].Token, name, "decoy", "userId", "398765432109876543")
	}
}

// wantUnreadable fails when the cookie shows one of words, as it is or decoded.
func wantUnreadable(t *testing.T, cookie *http.Cookie, words ...string) {
	t.Helper()
	plain, err := url.QueryUnescape(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	views := []string{cookie.Value, plain}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		for part := range strings.SplitSeq(plain, ".") {
			if raw, err := enc.DecodeString(part); err == nil {
				views = append(views, string(raw))
			}
		}
	}
	for _, view := range views {
		for _, word := range words {
			if strings.Contains(view, word) {
				t.Errorf("the cookie shows %q", word)
			}
		}
	}
}

// The length says nothing about what the cookie holds, and two cookies with the same content differ.
func TestSignInCookie_LengthAndContentSayNothing(t *testing.T) {
	p := cookieProxy(t, AuthProxyConfig{})
	entry := sessionEntry{ID: "1", Token: "t", UserID: "u", GroupsKey: "g"}
	for named, entries := range map[string][]sessionEntry{
		"no entry": {}, "one": {entry}, "three": {entry, entry, entry},
		"a long name": {{ID: "1", Token: "t", LoginName: strings.Repeat("n", 200)}},
	} {
		if got := len(writtenCookie(t, p, entries...).Value); got != SessionCookieMaxBytes {
			t.Errorf("%s: %d bytes, want %d", named, got, SessionCookieMaxBytes)
		}
	}
	first, second := writtenCookie(t, p, entry), writtenCookie(t, p, entry)
	if first.Value == second.Value {
		t.Error("two cookies with the same content are equal")
	}
}

// A changed cookie, one in the signed format of before and a broken one all count as no cookie.
func TestSignInCookie_RefusesWhatItDidNotSeal(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	p := cookieProxy(t, AuthProxyConfig{EncryptionKey: key})
	good := writtenCookie(t, p, sessionEntry{ID: "1", Token: "t"})
	if got := entriesRead(p, good); len(got) != 1 || got[0].ID != "1" {
		t.Fatalf("the cookie reads as %+v", got)
	}
	swap := byte('A')
	if good.Value[100] == swap {
		swap = 'B'
	}
	signed := `[{"id":"1","token":"t"}]`
	tag := p.sessionCookieKeys.Sign("stackweaver-session-cookie-v1:" + signed)
	for named, value := range map[string]string{
		"changed":   good.Value[:100] + string(swap) + good.Value[101:],
		"shortened": good.Value[:len(good.Value)-4],
		"signed":    url.QueryEscape(tag + "." + signed),
		"short":     "AAAA",
		"no base64": "%%%",
	} {
		if got := entriesRead(p, &http.Cookie{Name: SessionCookieName, Value: value}); len(got) != 0 { //nolint:gosec // G124: a request cookie of a test
			t.Errorf("%s: reads as %+v", named, got)
		}
	}
}

// While a new encryption key takes over, every replica reads the cookies sealed under the previous
// one, and not any more once that key is out of its window.
func TestSignInCookie_OutlivesAKeyChange(t *testing.T) {
	old, next := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	replica := func(active, previous []byte) *AuthProxy {
		return cookieProxy(t, AuthProxyConfig{EncryptionKey: active, SigningKeys: func() ([]byte, []byte) { return active, previous }})
	}
	before, during, after := replica(old, nil), replica(next, old), replica(next, nil)
	fromOld := writtenCookie(t, before, sessionEntry{ID: "1", Token: "t"})
	fromNext := writtenCookie(t, during, sessionEntry{ID: "1", Token: "t"})
	for _, tc := range []struct {
		named  string
		reader *AuthProxy
		cookie *http.Cookie
		want   int
	}{
		{"another replica, same key", replica(old, nil), fromOld, 1},
		{"previous key inside its window", during, fromOld, 1},
		{"new key on another replica", after, fromNext, 1},
		{"previous key after its window", after, fromOld, 0},
	} {
		if got := len(entriesRead(tc.reader, tc.cookie)); got != tc.want {
			t.Errorf("%s: %d entries, want %d", tc.named, got, tc.want)
		}
	}
}

// Without a usable key there is no cookie rather than a readable one.
func TestSignInCookie_NoKeyWritesNothing(t *testing.T) {
	var none crypto.SigningKeys = func() ([]byte, []byte) { return nil, nil }
	p := cookieProxy(t, AuthProxyConfig{SigningKeys: none})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = newTestRequest(http.MethodGet, "/auth/")
	p.writeSessionCookie(c, []sessionEntry{{ID: "1", Token: "t"}})
	if got := w.Result().Cookies(); len(got) != 0 {
		t.Errorf("set %v without a key", got)
	}
}
