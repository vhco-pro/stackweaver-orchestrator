// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// decoyOrgIDEntry is the value stored in the bounded LRU. Round 25
// hardening (item 24 / R25c H-3).
type decoyOrgIDEntry struct {
	orgID  string
	expiry time.Time
}

// defaultDecoyOrgIDsCap bounds the decoyOrgIDs map. Round 25 hardening
// (item 24 / R25c H-3): caps the worst case at attack-rate-independent
// memory. 100k entries × ~64 bytes/entry ≈ <10MB.
const defaultDecoyOrgIDsCap = 100_000

// decoyOrgTTL is how long an issued decoy orgID stays in the
// `decoyOrgIDs` map. Should comfortably exceed a normal login flow's
// duration (CreateSession → GetLoginSettings) but not so long that a
// sustained attack accumulates unbounded memory. 30 minutes balances
// honest-user grace period vs attack-rate × memory.
const decoyOrgTTL = 30 * time.Minute

// storeDecoyOrgID inserts orgID with the given expiry, evicting the
// LRU entry on overflow. Idempotent: existing entries are refreshed
// (touched + new expiry).
func (p *AuthProxy) storeDecoyOrgID(orgID string, expiry time.Time) {
	if orgID == "" {
		return
	}
	p.decoyOrgIDsMu.Lock()
	defer p.decoyOrgIDsMu.Unlock()
	if el, ok := p.decoyOrgIDsEntries[orgID]; ok {
		el.Value.(*decoyOrgIDEntry).expiry = expiry
		p.decoyOrgIDsLRU.MoveToFront(el)
		return
	}
	entry := &decoyOrgIDEntry{orgID: orgID, expiry: expiry}
	el := p.decoyOrgIDsLRU.PushFront(entry)
	p.decoyOrgIDsEntries[orgID] = el
	if p.decoyOrgIDsLRU.Len() > p.decoyOrgIDsCap {
		victim := p.decoyOrgIDsLRU.Back()
		if victim != nil {
			p.decoyOrgIDsLRU.Remove(victim)
			delete(p.decoyOrgIDsEntries, victim.Value.(*decoyOrgIDEntry).orgID)
		}
	}
}

// loadDecoyOrgIDExpiry returns the expiry timestamp for orgID, or the
// zero time + false if not present. Touches the LRU on hit.
func (p *AuthProxy) loadDecoyOrgIDExpiry(orgID string) (time.Time, bool) {
	p.decoyOrgIDsMu.Lock()
	defer p.decoyOrgIDsMu.Unlock()
	el, ok := p.decoyOrgIDsEntries[orgID]
	if !ok {
		return time.Time{}, false
	}
	p.decoyOrgIDsLRU.MoveToFront(el)
	return el.Value.(*decoyOrgIDEntry).expiry, true
}

// deleteDecoyOrgID removes orgID from both the map and the LRU list.
func (p *AuthProxy) deleteDecoyOrgID(orgID string) {
	p.decoyOrgIDsMu.Lock()
	defer p.decoyOrgIDsMu.Unlock()
	if el, ok := p.decoyOrgIDsEntries[orgID]; ok {
		p.decoyOrgIDsLRU.Remove(el)
		delete(p.decoyOrgIDsEntries, orgID)
	}
}

// startDecoyOrgIDsSweeper launches the background goroutine that
// periodically prunes expired entries. Runs every decoyOrgTTL/2 so an
// expired entry never lives more than 1.5×decoyOrgTTL before reaping.
// Idempotent under sync.Once. Round 25 hardening (item 24 / R25c H-3).
func (p *AuthProxy) startDecoyOrgIDsSweeper() {
	p.decoyOrgIDsSweepOnce.Do(func() {
		p.decoyOrgIDsStop = make(chan struct{})
		interval := decoyOrgTTL / 2
		go func() {
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					p.sweepDecoyOrgIDs()
				case <-p.decoyOrgIDsStop:
					return
				}
			}
		}()
	})
}

// sweepDecoyOrgIDs walks the LRU list and removes expired entries. The
// map is bounded so this is O(N) but N ≤ defaultDecoyOrgIDsCap.
func (p *AuthProxy) sweepDecoyOrgIDs() {
	p.decoyOrgIDsMu.Lock()
	defer p.decoyOrgIDsMu.Unlock()
	now := time.Now()
	for el := p.decoyOrgIDsLRU.Back(); el != nil; {
		entry := el.Value.(*decoyOrgIDEntry)
		prev := el.Prev()
		if now.After(entry.expiry) {
			p.decoyOrgIDsLRU.Remove(el)
			delete(p.decoyOrgIDsEntries, entry.orgID)
		}
		el = prev
	}
}

// StopDecoyOrgIDsSweeper halts the background sweeper. Idempotent.
// Intended for graceful shutdown / test cleanup.
func (p *AuthProxy) StopDecoyOrgIDsSweeper() {
	if p.decoyOrgIDsStop != nil {
		select {
		case <-p.decoyOrgIDsStop:
		default:
			close(p.decoyOrgIDsStop)
		}
	}
}

// shouldFakeUnknownUser decides whether a 404 from Zitadel's
// createSession should be masked by a decoy session. Two conditions
// must both hold: (a) the request was a `checks.user.loginName` check
// (faking userId/sessionId checks would just delay a downstream error
// without hiding anything), and (b) the org's login policy has
// `ignoreUnknownUsernames: true`. Reads the policy via the cached
// settings proxy so per-request cost is amortized.
func (p *AuthProxy) shouldFakeUnknownUser(c *gin.Context, reqBody map[string]any) bool {
	// (a) only fake when the check was a loginName lookup. A userId
	// or sessionId-based createSession failing 404 is a different
	// shape of error that doesn't reveal user existence anyway.
	checks, ok := reqBody["checks"].(map[string]any)
	if !ok {
		return false
	}
	user, ok := checks["user"].(map[string]any)
	if !ok {
		return false
	}
	loginName, ok := user["loginName"].(string)
	if !ok || loginName == "" {
		return false
	}

	// (b) read the login policy. Unscoped - we don't know the org
	// because the user doesn't exist; the instance-default policy is
	// what applies in that case.
	//
	// Cache deliberately bypassed: this is a security-critical
	// decision and the only way the policy goes stale is operator
	// action, which is rare. A stale `false` cache hit while the
	// operator has switched the policy to `true` would leak existence
	// for up to 15 minutes - exactly the leak we're closing. The cost
	// is one extra Zitadel call per unknown-user 404, gated by the
	// per-IP rate limiter (so attacker-volume is bounded).
	fields, err := p.loginSettings(c.Request.Context(), "")
	return err == nil && fields.IgnoreUnknownUsernames
}

// buildDecoySessionResponse synthesizes a Zitadel-shaped createSession
// success response with a decoy id and token. Shape MUST match the
// real response (same JSON keys, same status code path) AND the id
// must look like a real Zitadel session id (numeric snowflake) so a
// client can't tell from the response that it got a fake. The decoy
// is tracked via the `Decoy` flag on the cookie's sessionEntry - that
// flag is internal to the proxy (httpOnly cookie scoped to /auth) and
// never leaves the wire. UpdateSession reads the flag to short-circuit
// the decoy with a canonical password-invalid response.
//
// Returns the body and the freshly-minted sessionId so the caller can
// stash it in the cookie with Decoy=true.
func buildDecoySessionResponse() ([]byte, string) {
	id := randomDecoySessionID() // pure-numeric, mirrors Zitadel's snowflake id format
	token := randomDecoyToken(70)
	type decoyDetails struct {
		Sequence      string `json:"sequence"`
		ChangeDate    string `json:"changeDate"`
		ResourceOwner string `json:"resourceOwner"`
	}
	type decoyBody struct {
		Details      decoyDetails `json:"details"`
		SessionID    string       `json:"sessionId"`
		SessionToken string       `json:"sessionToken"`
	}
	body := decoyBody{
		Details: decoyDetails{
			Sequence:      "1",
			ChangeDate:    time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z"),
			ResourceOwner: "0",
		},
		SessionID:    id,
		SessionToken: token,
	}
	// gosec G117: SessionToken is a fake (random bytes), not a real
	// credential - the whole point of the decoy is that there is no
	// secret to leak.
	out, err := json.Marshal(body) //nolint:gosec
	if err != nil {
		// Marshaling a fully-typed struct should never fail; if it
		// does, returning an empty body keeps callers from leaking a
		// half-formed response.
		return []byte{}, id
	}
	return out, id
}

// randomDecoySessionID returns an 18-digit numeric string that mirrors
// the shape of a real Zitadel snowflake-style session id. Using only
// digits removes any visible "decoy-" tell from the response wire.
func randomDecoySessionID() string {
	const digits = 18
	buf := make([]byte, digits)
	if _, err := cryptorand.Read(buf); err != nil {
		return ""
	}
	out := make([]byte, digits)
	for i, b := range buf {
		out[i] = '0' + (b % 10)
	}
	// Avoid a leading zero - Zitadel session ids never start with 0.
	if out[0] == '0' {
		out[0] = '1'
	}
	return string(out)
}

// buildDecoyGetSessionResponse mimics Zitadel's GET /v2/sessions/{id}
// response for a session that has only a loginName check (no password
// factor yet). Captured shape from a live Zitadel v4.13 instance:
//
//	{"session":{"id","creationDate","changeDate","sequence",
//	  "factors":{"user":{"verifiedAt","id","loginName","organizationId"}}}}
//
// Round 21 Finding 1 caught the previous version emitting an empty
// `factors: {}` - wire-distinguishable from the real shape, which
// fully populates `factors.user.{verifiedAt, id, loginName,
// organizationId}`. The fake user/org ids are derived deterministically
// from the cookie's captured loginName via HMAC(decoySecret) so two
// probes of the same unknown loginName produce the same ids - mirroring
// what real users do (their Zitadel ids are stable). The HMAC secret
// is per-process (rotated on restart) so an attacker can't precompute
// the fake-id space.
func buildDecoyGetSessionResponse(entry *sessionEntry, decoySecret []byte, lifetime time.Duration) []byte {
	type userFactor struct {
		VerifiedAt     string `json:"verifiedAt"`
		ID             string `json:"id"`
		LoginName      string `json:"loginName"`
		OrganizationID string `json:"organizationId"`
	}
	type factors struct {
		User userFactor `json:"user"`
	}
	type decoySession struct {
		ID             string  `json:"id"`
		CreationDate   string  `json:"creationDate"`
		ChangeDate     string  `json:"changeDate"`
		Sequence       string  `json:"sequence"`
		Factors        factors `json:"factors"`
		ExpirationDate string  `json:"expirationDate"`
	}
	type wrapper struct {
		Session decoySession `json:"session"`
	}
	const layout = "2006-01-02T15:04:05.000000000Z"
	created := time.Now().UTC()
	now := created.Format(layout)
	loginName := entry.LoginName
	body := wrapper{
		Session: decoySession{
			ID:           entry.ID,
			CreationDate: now,
			ChangeDate:   now,
			// Round 25 hardening (item 27 / R25b F6): HMAC-derived in
			// [1, 50] to defeat "always 1" statistical fingerprinting.
			// Determinism preserved per loginName.
			Sequence: deriveDecoySequence(decoySecret, loginName),
			// Real sessions carry the lifetime the proxy gives them (setSessionLifetime).
			ExpirationDate: created.Add(lifetime).Format(layout),
			Factors: factors{
				User: userFactor{
					VerifiedAt:     now,
					ID:             deriveDecoySnowflake(decoySecret, "user:"+loginName),
					LoginName:      loginName,
					OrganizationID: deriveDecoySnowflake(decoySecret, "org:"+loginName),
				},
			},
		},
	}
	out, err := json.Marshal(body)
	if err != nil {
		return []byte{}
	}
	return out
}

// deriveDecoySnowflake maps an arbitrary input string to a stable
// 18-digit numeric id that mirrors the shape of a Zitadel snowflake.
// Used by the F-sec-7 decoy machinery (Round 21 Finding 1) to ensure
// two probes of the same unknown loginName produce the same fake
// user/org id - without this stability, a real-vs-decoy comparison on
// repeated probes would diverge instantly. HMAC-SHA256 is overkill for
// the security needs (we just want unforgeable + deterministic) but
// matches the OWASP recipe.
//
// Round 22 Finding 5 (DEFERRED, documented at design-time): real
// Zitadel snowflakes encode a creation timestamp in the high bits
// (custom epoch). Hash-derived ids are uniformly distributed in
// [10^17, 10^18), so an attacker who has seen a legitimate snowflake
// from this Zitadel instance can fingerprint the "real" range and
// flag ids outside it as decoys. Mitigation would be to derive a
// Zitadel-shaped snowflake (timestamp = quantized now, machine-id =
// stable hash, sequence = remaining HMAC bytes). Deferred - the
// statistical detection requires many probes against the same
// instance, and the IPRateLimiter caps probe volume. Tradeoff vs
// the engineering cost of mirroring Zitadel's snowflake encoding.
func deriveDecoySnowflake(secret []byte, key string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(key))
	digest := mac.Sum(nil)
	// Take the first 8 bytes as a uint64; mod into the 18-digit
	// snowflake range (10^17 to 10^18-1) so leading-zero suppression
	// isn't needed and the shape is byte-indistinguishable from a
	// real snowflake.
	const lo uint64 = 100000000000000000  // 10^17
	const hi uint64 = 1000000000000000000 // 10^18
	n := binary.BigEndian.Uint64(digest[:8])
	n = lo + (n % (hi - lo))
	return fmt.Sprintf("%d", n)
}

// deriveDecoySequence maps an HMAC-derived value into [1, 50] for use
// as the `details.sequence` field on decoy session responses. Round 25
// hardening (item 27 / R25b F6): the previous implementation hardcoded
// `Sequence: "1"` on every decoy GET response, so an attacker who
// statistically samples real-vs-decoy session sequences can flag
// "always 1" as a decoy fingerprint. A real Zitadel session's
// `sequence` is a positive integer that increments per session-state
// write - fresh sessions carry low numbers (1-5 typical), older /
// MFA-touched sessions trend higher. [1, 50] is a realistic range for
// the loginName-only sessions the GetSession decoy mirrors.
//
// Determinism contract is preserved: same key → same sequence, so two
// probes of the same loginName never see divergent decoy responses.
func deriveDecoySequence(secret []byte, key string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("sequence:" + key))
	digest := mac.Sum(nil)
	// Use the next 8 bytes (offset 8) so this doesn't share entropy
	// with `deriveDecoySnowflake` - even though they take different
	// `key` prefixes already, separating the byte ranges keeps the
	// per-field derivations independent.
	n := binary.BigEndian.Uint64(digest[8:16])
	return fmt.Sprintf("%d", 1+(n%50))
}

// isIssuedDecoyOrgID reports whether `orgID` is a fake org id this
// proxy issued via a CreateSession decoy response within the TTL.
// Round 22 Finding 3: used by `settingsProxy` to strip `ctx.orgId`
// when the caller is probing a decoy org, so the upstream response
// is the unscoped instance-default rather than the wire-distinguishable
// "404" or "real-org policy" that would leak via shape divergence.
//
// Round 25 Wave 3 (item 24 / R25c H-3): expired entries are still
// pruned inline on lookup AS WELL AS by the background sweeper. The
// LRU cap and sweeper bound memory; inline pruning gives prompt
// cleanup on the hot path. Belt-and-braces.
func (p *AuthProxy) isIssuedDecoyOrgID(orgID string) bool {
	expiry, ok := p.loadDecoyOrgIDExpiry(orgID)
	if !ok {
		return false
	}
	if time.Now().After(expiry) {
		// Expired - prune inline.
		p.deleteDecoyOrgID(orgID)
		return false
	}
	return true
}

// extractLoginNameFromCheck pulls `checks.user.loginName` out of a
// `POST /auth/sessions` request body. Round 21 Finding 1: the decoy
// path needs the loginName to derive deterministic fake ids and to
// key the per-decoy lockout. Returns "" + false if the body shape
// doesn't carry a loginName check (e.g. userId-based check).
//
// Round 27 (CRITICAL, Round 27b): the returned value is lowercased
// to canonicalise. Wave 9 fixed the lockout-key derivation site
// only; the decoy SNOWFLAKE derivations (`deriveDecoySnowflake(secret,
// "user:"+loginName)` etc.) ALSO use this loginName - case-sensitive
// HMAC input meant `Alice@x.com` and `alice@x.com` produced
// DIFFERENT fake user/org ids while a real user with case-insensitive
// resolution returned the SAME real ids on both probes. Comparing
// the two probes' returned ids was a real-vs-decoy oracle that
// re-opened F-sec-7 from a different angle. Lowercasing at the
// extraction site is the single-source-of-truth fix: every
// downstream HMAC derivation, cookie storage, and lockout key sees
// the canonical value automatically. RFC 5321 §2.4 says the local
// part of an email address MAY be case-sensitive, but Zitadel
// itself resolves usernames case-insensitively, so the canonicalisation
// here matches Zitadel's behaviour.
func extractLoginNameFromCheck(reqBody map[string]any) (string, bool) {
	checks, ok := reqBody["checks"].(map[string]any)
	if !ok {
		return "", false
	}
	user, ok := checks["user"].(map[string]any)
	if !ok {
		return "", false
	}
	loginName, ok := user["loginName"].(string)
	if !ok || loginName == "" {
		return "", false
	}
	return strings.ToLower(loginName), true
}

// buildDecoyDeleteSessionResponse mimics Zitadel's DELETE response so
// an attacker probing `DELETE /auth/sessions/{decoyId}` can't distinguish
// the decoy from a real session by the deletion outcome (Audit Round 20).
// Zitadel returns 200 with a `details` envelope on successful delete.
func buildDecoyDeleteSessionResponse() []byte {
	type decoyDetails struct {
		Sequence      string `json:"sequence"`
		ChangeDate    string `json:"changeDate"`
		ResourceOwner string `json:"resourceOwner"`
	}
	type wrapper struct {
		Details decoyDetails `json:"details"`
	}
	body := wrapper{
		Details: decoyDetails{
			Sequence:      "2",
			ChangeDate:    time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z"),
			ResourceOwner: "0",
		},
	}
	out, err := json.Marshal(body)
	if err != nil {
		return []byte{}
	}
	return out
}

// buildDecoyFinalizePreconditionResponse mimics Zitadel's
// 412 PreconditionFailed shape for `POST /v2/oidc/auth_requests/{id}`
// when the supplied session lacks a password factor. A real
// loginName-only session hits this path; the decoy must mirror it
// rather than 404 from Zitadel (Audit Round 20).
func buildDecoyFinalizePreconditionResponse() []byte {
	type decoyError struct {
		Code    int      `json:"code"`
		Message string   `json:"message"`
		Details []string `json:"details"`
	}
	body := decoyError{
		// gRPC code 9 (FailedPrecondition) → HTTP 412.
		Code:    9,
		Message: "Errors.User.NotMatchingUserID (COMMAND-3M9fs)",
		Details: []string{},
	}
	out, err := json.Marshal(body)
	if err != nil {
		return []byte{}
	}
	return out
}

// isLikelyUnknownUserResponse heuristically detects a Zitadel
// response that indicates the requested user doesn't exist. Used by
// Round 23 Findings 2/3 (F-sec-7 from-a-different-angle) to canonicalize
// PasswordReset / ChangePassword / VerifyEmail responses so direct
// (non-SPA) probing can't enumerate user IDs derived from F-sec-7
// decoy sessions. Zitadel signals "unknown user" via gRPC code 5
// (NOT_FOUND) → HTTP 404 with a body containing `Errors.User.NotFound`.
//
// We match on both the status code AND the body to avoid swallowing
// legitimate 404s that happen to share the status (e.g. an unknown
// route - wouldn't carry the User.NotFound marker).
func isLikelyUnknownUserResponse(statusCode int, body []byte) bool {
	if statusCode != http.StatusNotFound {
		return false
	}
	return bytes.Contains(body, []byte("User.NotFound")) ||
		bytes.Contains(body, []byte("NOT_FOUND"))
}

// canonicalDetailsEnvelope returns a Zitadel-shaped `{"details":{
// "sequence","changeDate","resourceOwner"}}` body suitable for
// stand-in success responses on user-scoped endpoints. Used by the
// Round 23 unknown-user canonicalization to make a synthesized 200
// shape-indistinguishable from a real Zitadel success.
func canonicalDetailsEnvelope() []byte {
	type details struct {
		Sequence      string `json:"sequence"`
		ChangeDate    string `json:"changeDate"`
		ResourceOwner string `json:"resourceOwner"`
	}
	body := struct {
		Details details `json:"details"`
	}{
		Details: details{
			Sequence:      "1",
			ChangeDate:    time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z"),
			ResourceOwner: "0",
		},
	}
	out, err := json.Marshal(body)
	if err != nil {
		return []byte(`{"details":{}}`)
	}
	return out
}

// canonicalCodeInvalidResponse returns a Zitadel-shaped 4xx body that
// matches what Zitadel emits for a wrong verification code on a real
// user. Used by Round 23 unknown-user canonicalization on VerifyEmail
// and ChangePassword's reset-flow branch - a real user with a wrong
// code 4xxs with this shape, so an unknown user must produce the
// same shape to avoid enumeration.
func canonicalCodeInvalidResponse() []byte {
	type errBody struct {
		Code    int      `json:"code"`
		Message string   `json:"message"`
		Details []string `json:"details"`
	}
	body := errBody{
		Code:    9, // gRPC FailedPrecondition (= HTTP 400)
		Message: "Code is invalid (CODE-3M9fs)",
		Details: []string{},
	}
	out, err := json.Marshal(body)
	if err != nil {
		return []byte(`{"code":9,"message":"Code is invalid"}`)
	}
	return out
}

// buildDecoyPasswordInvalidResponse mimics Zitadel's password-failure
// response shape so a decoy session's PATCH rejection is byte-shape
// indistinguishable from a real password-mismatch on a known user.
// Zitadel returns gRPC code 7 (FailedPrecondition) → HTTP 400, with
// `code`, `message`, `details` keys. The message uses Zitadel's
// canonical error string + an alphanumeric suffix that real failures
// also carry (so a regex matcher in the SPA fires either way).
func buildDecoyPasswordInvalidResponse() []byte {
	type decoyError struct {
		Code    int      `json:"code"`
		Message string   `json:"message"`
		Details []string `json:"details"`
	}
	body := decoyError{
		Code:    7,
		Message: "Password is invalid (COMMAND-3M9fs)",
		Details: []string{},
	}
	out, err := json.Marshal(body)
	if err != nil {
		return []byte{}
	}
	return out
}

// randomDecoyToken returns a base64url-shaped string of approximately
// `n` characters. Uses crypto/rand under the hood (via the rand
// package's reader); the exact length is approximate because base64
// encoding rounds up. Good enough for "looks like a real Zitadel
// id/token" - an attacker examining the structure can't distinguish.
func randomDecoyToken(n int) string {
	// n bytes → ceil(n*4/3) base64 chars. We want ~n output chars,
	// so request 3n/4 bytes.
	byteCount := max((n*3)/4, 1)
	buf := make([]byte, byteCount)
	if _, err := cryptorand.Read(buf); err != nil {
		// crypto/rand failure is catastrophic; fallback to a
		// time-based seed isn't acceptable for a security-critical
		// surface. Bail and the caller's empty string is logged
		// upstream.
		return ""
	}
	return strings.TrimRight(base64.URLEncoding.EncodeToString(buf), "=")
}

// searchSessionsListDetails mirrors Zitadel's `ListDetails` envelope
// on `/v2/sessions/search`. Captured shape from a live tunnel:
//
//	{"details":{"totalResult":"1","timestamp":"<rfc3339>"},
//	 "sessions":[ ... ]}
//
// `processedSequence` exists in the proto but is omitted from the
// HTTP-JSON wire response when zero, so we don't include it here.
type searchSessionsListDetails struct {
	TotalResult string `json:"totalResult"`
	Timestamp   string `json:"timestamp"`
}

// extractDecoyRows builds the synthesized session rows for a list of
// decoy cookie entries. Returns the inner session objects (NOT the
// `{"session": ...}` wrapper) ready for splicing into a `sessions`
// array. Round 22 Finding 2: the previous splicer stripped Zitadel's
// `details` envelope; this helper is now reused by both the all-decoy
// and mixed paths so the envelope handling is consistent.
func extractDecoyRows(decoys []sessionEntry, secret []byte, lifetime time.Duration) []json.RawMessage {
	rows := make([]json.RawMessage, 0, len(decoys))
	for i := range decoys {
		body := buildDecoyGetSessionResponse(&decoys[i], secret, lifetime)
		var wrapped struct {
			Session json.RawMessage `json:"session"`
		}
		if err := json.Unmarshal(body, &wrapped); err != nil || len(wrapped.Session) == 0 {
			continue
		}
		rows = append(rows, wrapped.Session)
	}
	return rows
}

// buildDecoySearchSessionsResponse synthesizes a Zitadel-shaped
// SearchSessions response (including the `details` envelope) from a
// list of decoy cookie entries. Used when the cookie carries ONLY
// decoys (no real sessions to query upstream).
//
// Round 22 Finding 2: the prior version emitted just `{"sessions":
// [...]}`, dropping Zitadel's `details: {totalResult, timestamp}`
// envelope - wire-distinguishable from a real-only response.
func buildDecoySearchSessionsResponse(decoys []sessionEntry, secret []byte, lifetime time.Duration) []byte {
	rows := extractDecoyRows(decoys, secret, lifetime)
	body := struct {
		Details  searchSessionsListDetails `json:"details"`
		Sessions []json.RawMessage         `json:"sessions"`
	}{
		Details: searchSessionsListDetails{
			TotalResult: fmt.Sprintf("%d", len(rows)),
			Timestamp:   time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z"),
		},
		Sessions: rows,
	}
	out, err := json.Marshal(body)
	if err != nil {
		return []byte(`{"details":{"totalResult":"0","timestamp":"1970-01-01T00:00:00Z"},"sessions":[]}`)
	}
	return out
}

// spliceDecoyRowsIntoSearchResponse takes Zitadel's real search
// response and prepends synthesized decoy rows. Preserves the
// upstream `details` envelope but updates `totalResult` to reflect
// the merged row count (Round 22 Finding 2). Returns nil on
// unmarshal failure so the caller can fall back to the upstream
// response unchanged - but with the all-real `details` count
// preserved (the row-count divergence vs the cookie size IS still a
// secondary leak; reaching this branch requires an upstream JSON
// parse failure which would itself indicate a bigger problem).
func spliceDecoyRowsIntoSearchResponse(realBody []byte, decoys []sessionEntry, secret []byte, lifetime time.Duration) []byte {
	var parsed struct {
		Details  json.RawMessage   `json:"details"`
		Sessions []json.RawMessage `json:"sessions"`
	}
	if err := json.Unmarshal(realBody, &parsed); err != nil {
		return nil
	}
	decoyRows := extractDecoyRows(decoys, secret, lifetime)
	// Bound check the cap argument to `make` so CodeQL's
	// go/allocation-size-overflow query is satisfied and a malicious
	// upstream cannot trigger an oversized allocation (Wave 8 / D4).
	// 65536 rows is far more than any realistic session listing.
	const maxRows = 1 << 16
	if len(parsed.Sessions) > maxRows || len(decoyRows) > maxRows {
		return nil
	}
	merged := make([]json.RawMessage, 0, len(parsed.Sessions)+len(decoyRows))
	merged = append(merged, decoyRows...)
	merged = append(merged, parsed.Sessions...)

	// Update the `details.totalResult` to reflect the merged count
	// while preserving the upstream `timestamp` (and any other
	// fields Zitadel might add). If we can't parse `details`,
	// synthesize a fresh envelope rather than dropping it (dropping
	// would be the original Round 22 Finding 2 leak).
	var details map[string]any
	if len(parsed.Details) > 0 {
		_ = json.Unmarshal(parsed.Details, &details)
	}
	if details == nil {
		details = map[string]any{
			"timestamp": time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z"),
		}
	}
	details["totalResult"] = fmt.Sprintf("%d", len(merged))

	out, err := json.Marshal(map[string]any{
		"details":  details,
		"sessions": merged,
	})
	if err != nil {
		return nil
	}
	return out
}
