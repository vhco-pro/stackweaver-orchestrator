// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package logtoken

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMintVerify_CarriesTheCredential(t *testing.T) {
	SetSecret([]byte("test-secret-key-32-bytes-long!!!"))
	t.Cleanup(func() { SetSecret(nil) })

	runID := "run-abc123"
	for name, cred := range map[string]Credential{
		"api key":         {APIKeyID: uuid.New()},
		"browser session": {BrowserSessionID: uuid.New()},
	} {
		t.Run(name, func(t *testing.T) {
			tok := Mint(runID, cred)
			if tok == "" {
				t.Fatal("Mint returned empty")
			}
			got, ok := Verify(tok, runID)
			if !ok || got != cred {
				t.Fatalf("Verify = %+v, %v; want %+v, true", got, ok, cred)
			}
			// Bound to its run.
			if _, ok := Verify(tok, "run-other"); ok {
				t.Error("a token verified for another run")
			}
			// Tampered signature.
			if _, ok := Verify(tok+"x", runID); ok {
				t.Error("a tampered token verified")
			}
			// Forged payload with the real signature.
			sig := tok[strings.Index(tok, ".")+1:]
			if _, ok := Verify("YWFhYQ."+sig, runID); ok {
				t.Error("a forged payload verified")
			}
		})
	}
	if _, ok := Verify("not-a-token", runID); ok {
		t.Error("garbage verified")
	}
	if tok := Mint(runID, Credential{}); tok != "" {
		t.Error("a token was minted for no credential")
	}
}

func TestMintVerify_DisabledWithoutSecret(t *testing.T) {
	SetSecret(nil)
	if tok := Mint("run-x", Credential{BrowserSessionID: uuid.New()}); tok != "" {
		t.Error("minted a token without a secret")
	}
	if _, ok := Verify("anything", "run-x"); ok {
		t.Error("verified a token without a secret")
	}
}

// A token naming only a user, with no API key or browser session behind it, is refused even when
// correctly signed: nothing could end it before it expires.
func TestVerify_RefusesAUserOnlyToken(t *testing.T) {
	SetSecret([]byte("test-secret-key-32-bytes-long!!!"))
	t.Cleanup(func() { SetSecret(nil) })

	payload := fmt.Sprintf("run-abc:u:%s:%d", uuid.New(), time.Now().Add(TTL).Unix())
	tok := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sign(payload)
	if _, ok := Verify(tok, "run-abc"); ok {
		t.Fatal("a signed user-only token verified")
	}
}

func TestVerifyWithRun_RespectsEmbeddedExpiryAndRunCallback(t *testing.T) {
	SetSecret([]byte("test-secret-key-32-bytes-long!!!"))
	t.Cleanup(func() { SetSecret(nil) })

	start := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	cred := Credential{APIKeyID: uuid.New()}
	tok := MintAt("run-1", cred, start)

	calls := 0
	// Within embedded expiry: accepted without consulting runAlive.
	got, ok, err := VerifyWithRun(tok, "run-1", start.Add(TTL), func() (bool, error) {
		calls++
		return false, nil
	})
	if err != nil || !ok || got != cred || calls != 0 {
		t.Fatalf("within TTL: got (%+v, %v, %v, calls=%d), want (%+v, true, nil, 0)", got, ok, err, calls, cred)
	}

	// Past embedded expiry with nil callback: refused without error.
	if _, ok, err := VerifyWithRun(tok, "run-1", start.Add(TTL+time.Second), nil); ok || err != nil {
		t.Fatalf("past TTL with nil runAlive: got (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	// Past embedded expiry while runAlive reports true: accepted.
	got, ok, err = VerifyWithRun(tok, "run-1", start.Add(2*time.Hour), func() (bool, error) {
		calls++
		return true, nil
	})
	if err != nil || !ok || got != cred || calls != 1 {
		t.Fatalf("past TTL with live run: got (%+v, %v, %v, calls=%d), want (%+v, true, nil, 1)", got, ok, err, calls, cred)
	}

	// Past embedded expiry when runAlive reports false: refused without error.
	if _, ok, err := VerifyWithRun(tok, "run-1", start.Add(2*time.Hour), func() (bool, error) { return false, nil }); ok || err != nil {
		t.Fatalf("past TTL with finished run: got (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	// Past embedded expiry when runAlive returns an error: refused and error propagated.
	lookupErr := errors.New("db unavailable")
	if _, ok, err := VerifyWithRun(tok, "run-1", start.Add(2*time.Hour), func() (bool, error) {
		return false, lookupErr
	}); ok || !errors.Is(err, lookupErr) {
		t.Fatalf("past TTL with lookup error: got (ok=%v, err=%v), want (false, %v)", ok, err, lookupErr)
	}

	// Wrong-run and tampered tokens never invoke runAlive.
	sig := tok[strings.Index(tok, ".")+1:]
	for _, tc := range []struct {
		name  string
		token string
		runID string
	}{
		{"wrong run", tok, "run-other"},
		{"tampered signature", tok + "x", "run-1"},
		{"forged payload", "YWFhYQ." + sig, "run-1"},
	} {
		calls = 0
		if _, ok, err := VerifyWithRun(tc.token, tc.runID, start.Add(2*time.Hour), func() (bool, error) {
			calls++
			return true, nil
		}); ok || err != nil || calls != 0 {
			t.Fatalf("%s: got (ok=%v, err=%v, calls=%d), want (false, nil, 0)", tc.name, ok, err, calls)
		}
	}
}
