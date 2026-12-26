// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package logtoken mints and verifies the run-bound token in a run's log-read-url.
//
// The token is HMAC-signed and bound to one run, so a leaked URL reads only that run's logs. It
// names the credential that minted it, an API key or a browser session, and grants nothing itself:
// each read re-establishes that credential and authorizes it as of that moment, so revoking the
// API key, signing out, or removing workspace access stops the link on the next read.
//
// A token works for Grace from when it is issued, and beyond that while its run is unfinished and
// for Grace after the run ends (measured from completed_at).
//
// The token travels in the path of the log-read-url (/api/v2/runs/:id/logs/:phase/:token): go-tfe's
// log reader, which the Terraform CLI streams logs with, replaces the URL's query string with its
// own limit and offset on every request and sends no Authorization header, so the path is the only
// part of the URL that reaches the API.
package logtoken

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Grace is how long a minted token works on its own from when it is issued, and how long an older
// token keeps working after its run reaches a known final status.
const Grace = 15 * time.Minute

// TTL is the token's embedded expiry window from when it is issued.
const TTL = Grace

// Credential is what minted a log token: an API key, or a browser session. Exactly one of the two
// is set.
type Credential struct {
	APIKeyID         uuid.UUID
	BrowserSessionID uuid.UUID
}

// secret is the HMAC key, set once at startup.
var secret []byte

// SetSecret installs the signing key (the resolved ENCRYPTION_KEY). When empty, tokens are neither
// minted nor accepted, and a log-read-url carries none.
func SetSecret(key []byte) { secret = key }

// Mint returns a token for reading runID's logs as cred, or "" when signing is disabled or cred
// names nothing.
func Mint(runID string, cred Credential) string {
	return MintAt(runID, cred, time.Now())
}

// MintAt returns a token minted at now for reading runID's logs as cred, or "" when signing is
// disabled or cred names nothing.
func MintAt(runID string, cred Credential, now time.Time) string {
	if len(secret) == 0 {
		return ""
	}
	var kind, id string
	switch {
	case cred.APIKeyID != uuid.Nil:
		kind, id = "k", cred.APIKeyID.String()
	case cred.BrowserSessionID != uuid.Nil:
		kind, id = "s", cred.BrowserSessionID.String()
	default:
		return ""
	}
	payload := fmt.Sprintf("%s:%s:%s:%d", runID, kind, id, now.Add(TTL).Unix())
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sign(payload)
}

// Verify checks that token is a valid, unexpired, correctly signed token for runID and returns the
// credential it was minted for. The credential still has to be authorized for the read.
func Verify(token, runID string) (Credential, bool) {
	cred, ok, _ := VerifyWithRun(token, runID, time.Now(), nil)
	return cred, ok
}

// VerifyWithRun checks that token is a correctly signed token for runID and is still live at now:
// within its embedded expiry window, or allowed by runAlive once that window has passed. runAlive
// runs only after the signature, runID and credential format verify and the embedded window has
// passed; a nil runAlive refuses tokens past their embedded expiry. An error returned by runAlive
// is returned to the caller so transient lookup failures are not confused with invalid tokens.
func VerifyWithRun(token, runID string, now time.Time, runAlive func() (bool, error)) (Credential, bool, error) {
	if len(secret) == 0 {
		return Credential{}, false, nil
	}
	b64, sig, ok := strings.Cut(token, ".")
	if !ok {
		return Credential{}, false, nil
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return Credential{}, false, nil
	}
	payload := string(payloadBytes)
	if !hmac.Equal([]byte(sig), []byte(sign(payload))) {
		return Credential{}, false, nil
	}
	parts := strings.Split(payload, ":")
	if len(parts) != 4 || parts[0] != runID {
		return Credential{}, false, nil
	}
	exp, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil {
		return Credential{}, false, nil
	}
	id, err := uuid.Parse(parts[2])
	if err != nil || id == uuid.Nil {
		return Credential{}, false, nil
	}
	var cred Credential
	switch parts[1] {
	case "k":
		cred = Credential{APIKeyID: id}
	case "s":
		cred = Credential{BrowserSessionID: id}
	default:
		return Credential{}, false, nil
	}
	if now.Unix() > exp {
		if runAlive == nil {
			return Credential{}, false, nil
		}
		alive, err := runAlive()
		if err != nil {
			return Credential{}, false, err
		}
		if !alive {
			return Credential{}, false, nil
		}
	}
	return cred, true, nil
}

func sign(payload string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
