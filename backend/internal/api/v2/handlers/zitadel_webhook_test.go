// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// AUD-041 Zitadel webhook replay protection. verifySignature authenticated the HMAC but
// never checked the signed timestamp for freshness, so a captured valid idp-sync /
// complement-token request could be replayed indefinitely to re-drive sso_groups/RBAC.
// These are plain unit tests (no build tag - they run in CI).

package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// signZitadel builds a valid "t=<ts>,v1=<hmac>" header for the given body/key/timestamp.
func signZitadel(body, key string, ts int64) string {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = fmt.Fprintf(mac, "%d.%s", ts, body)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func TestVerifySignature_TimestampFreshness(t *testing.T) {
	const key = "test-signing-key"
	const body = `{"aggregateID":"123","sso_groups":["admins"]}`
	now := time.Now().Unix()

	t.Run("fresh signed request is accepted", func(t *testing.T) {
		if !verifySignature(signZitadel(body, key, now), body, key, false) {
			t.Fatal("a correctly-signed, current request must be accepted")
		}
	})

	t.Run("replayed old request is rejected", func(t *testing.T) {
		stale := now - int64((10 * time.Minute).Seconds()) // 10 min old, valid HMAC
		if verifySignature(signZitadel(body, key, stale), body, key, false) {
			t.Fatal("a validly-signed but stale request must be rejected (replay) - AUD-041")
		}
	})

	t.Run("future timestamp beyond tolerance is rejected", func(t *testing.T) {
		future := now + int64((10 * time.Minute).Seconds())
		if verifySignature(signZitadel(body, key, future), body, key, false) {
			t.Fatal("a request timestamped far in the future must be rejected")
		}
	})

	t.Run("within-tolerance skew is accepted", func(t *testing.T) {
		recent := now - int64((2 * time.Minute).Seconds())
		if !verifySignature(signZitadel(body, key, recent), body, key, false) {
			t.Fatal("a request within the ±5m tolerance must be accepted")
		}
	})

	t.Run("non-numeric timestamp is rejected", func(t *testing.T) {
		// Valid HMAC over a non-numeric timestamp string - signature passes, freshness must not.
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte("notanumber." + body))
		hdr := "t=notanumber,v1=" + hex.EncodeToString(mac.Sum(nil))
		if verifySignature(hdr, body, key, false) {
			t.Fatal("an unparseable timestamp must be rejected")
		}
	})
}

// webhookCall sends body to handler with a signature made with key, and returns the answer.
func webhookCall(t *testing.T, handler gin.HandlerFunc, body, key string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = newTestRequestWithBody(http.MethodPost, "/zitadel/webhooks/x", body)
	c.Request.Header.Set("zitadel-signature", signZitadel(body, key, time.Now().Unix()))
	handler(c)
	return w
}

// The IdP sync action is retired: a Zitadel that still calls it gets the response it sent back,
// with no group read from it and nothing stored, and a call that is not signed is still refused.
func TestHandleIDPSync_ReturnsTheResponseUnchanged(t *testing.T) {
	h := &ZitadelWebhookHandler{idpSyncSigningKey: "idp-key", complementTokenSigningKey: "token-key", isProduction: true}
	const response = `{"details":{"sequence":"7","changeDate":"2026-12-01T10:00:00Z"},"idpInformation":{"idpId":"idp-1","rawInformation":{"groups":["admins"],"sub":"x"}},"userId":"u1","addHumanUser":{"username":"ada","metadata":[{"key":"k","value":"dg=="}]}}`
	body := `{"fullMethod":"/zitadel.user.v2.UserService/RetrieveIdentityProviderIntent","userID":"u1","response":` + response + `}`

	w := webhookCall(t, h.HandleIDPSync, body, "idp-key")
	if w.Code != http.StatusOK {
		t.Fatalf("a signed call answered %d, want 200", w.Code)
	}
	if got := w.Body.String(); got != response {
		t.Errorf("the handler answered\n%s\nwant the response as sent\n%s", got, response)
	}

	if w := webhookCall(t, h.HandleIDPSync, body, "another-key"); w.Code != http.StatusUnauthorized {
		t.Errorf("a call signed with another key answered %d, want 401", w.Code)
	}
}

// The complement-token action is retired: it adds no claim, whatever metadata the user carries,
// and still refuses a call that is not signed.
func TestHandleComplementToken_AddsNoClaim(t *testing.T) {
	h := &ZitadelWebhookHandler{idpSyncSigningKey: "idp-key", complementTokenSigningKey: "token-key", isProduction: true}
	// "WyJhZG1pbnMiXQ==" is ["admins"].
	body := `{"user":{"id":"u1"},"user_metadata":[{"key":"sso_groups","value":"WyJhZG1pbnMiXQ=="}]}`

	w := webhookCall(t, h.HandleComplementToken, body, "token-key")
	if w.Code != http.StatusOK {
		t.Fatalf("a signed call answered %d, want 200", w.Code)
	}
	if got := strings.TrimSpace(w.Body.String()); got != "{}" {
		t.Errorf("the handler answered %s, want {} with no claim", got)
	}

	if w := webhookCall(t, h.HandleComplementToken, body, "idp-key"); w.Code != http.StatusUnauthorized {
		t.Errorf("a call signed with another key answered %d, want 401", w.Code)
	}
}
