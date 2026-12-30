// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/core/crypto"
)

// AUD-155: the Azure DevOps OAuth `state` parameter carried a uuid nonce that was generated at
// initiate time but never persisted or validated on callback - the callback trusted whatever
// `state` the redirect delivered, so an attacker could craft a state pointing to any organization
// (CSRF / connection fixation). The flow is stateless (no session store is wired for it), so
// instead of persisting the nonce we sign the state with the deployment's ENCRYPTION_KEY: the
// callback recomputes the HMAC and rejects any state it did not mint. This makes the state
// unforgeable and, via the embedded expiry, replay-bounded - mirroring the AUD-045 log-token model.
//
// The GitHub App installation flow uses the same envelope. Each flow signs under its own
// purpose, so a state issued to start one flow is never accepted by the other.

const oauthStateTTL = 15 * time.Minute

// oauthStatePurpose names the flow a state was issued for. It is part of what is signed and is
// not carried in the state, so the verifier must name the flow it expects.
type oauthStatePurpose string

const (
	// stateAzureDevOpsInstall: payload "stackweaverOrg|adoOrg|returnPath|userID.nonce".
	stateAzureDevOpsInstall oauthStatePurpose = "azure-devops-install"
	// stateGitHubAppInstall: payload "stackweaverOrg|returnPath|userID|nonce".
	stateGitHubAppInstall oauthStatePurpose = "github-app-install"
	// stateGitHubAppAuthorize: payload "stackweaverOrg|returnPath|userID|installationID|nonce",
	// the state a person's authorization of the GitHub App comes back with.
	stateGitHubAppAuthorize oauthStatePurpose = "github-app-authorize"
	// stateGitHubAppChoose: payload "stackweaverOrg|returnPath|userID|choose|nonce", the state
	// an authorization that lists the person's installations comes back with.
	stateGitHubAppChoose oauthStatePurpose = "github-app-choose"
)

var oauthStateKeys crypto.SigningKeys

// SetOAuthStateSecret installs the signing key (the resolved ENCRYPTION_KEY). When empty, state
// verification fails closed (every callback is rejected) rather than silently trusting an
// unsigned state.
func SetOAuthStateSecret(key []byte) { SetOAuthStateSigningKeys(crypto.FixedSigningKey(key)) }

func SetOAuthStateSigningKeys(keys crypto.SigningKeys) { oauthStateKeys = keys }

// mintOAuthState wraps the business payload (e.g. "org|adoOrg|return|nonce") in a signed,
// expiring envelope for the given flow, safe to pass through an OAuth redirect. Returns "" when
// signing is disabled.
func mintOAuthState(purpose oauthStatePurpose, payload string) string {
	body := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		strconv.FormatInt(time.Now().Add(oauthStateTTL).Unix(), 10)
	tag := signOAuthState(purpose, body)
	if tag == "" {
		return ""
	}
	return body + "." + tag
}

// verifyOAuthState returns the original payload when state is a valid, unexpired, correctly-signed
// envelope minted by this deployment for the given flow; otherwise ok is false. Fails closed when
// no secret is set.
func verifyOAuthState(purpose oauthStatePurpose, state string) (string, bool) {
	body, sig, ok := cutLast(state, ".")
	if !ok {
		return "", false
	}
	if !oauthStateKeys.Verify(string(purpose)+"\x00"+body, sig) {
		return "", false
	}
	b64, expStr, ok := strings.Cut(body, ".")
	if !ok {
		return "", false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return "", false
	}
	return string(payload), true
}

// signOAuthState signs the purpose together with the body. The purposes are fixed constants
// and the separator cannot occur in one, so no two (purpose, body) pairs sign the same input.
func signOAuthState(purpose oauthStatePurpose, body string) string {
	return oauthStateKeys.Sign(string(purpose) + "\x00" + body)
}

// cutLast splits s on the final occurrence of sep (the signature is appended last, and the body
// itself contains a sep between the payload and the expiry).
func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}
