// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
)

// --- Session API Proxy (A4) ---

// CreateSession handles POST /auth/sessions.
// Creates a new Zitadel session (user check, challenges).
func (p *AuthProxy) CreateSession(c *gin.Context) {
	var reqBody map[string]any
	// A JSON null binds without error and leaves the map nil.
	if err := c.ShouldBindJSON(&reqBody); err != nil || reqBody == nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	// A session is created by naming its user, or with an identity provider's intent. Every
	// other check belongs in an update of the session, where it is counted against the
	// session's user: in the same request as the user it would be a guess no limit sees.
	kinds, ok := sessionCheckKinds(reqBody)
	if !ok || slices.ContainsFunc(kinds, func(kind string) bool { return kind != sessionCheckUser && kind != sessionCheckIntent }) {
		respondError(c, http.StatusBadRequest, "create the session with its user, then send its checks as updates")
		return
	}

	// Notification mode handling (P1/DR-6 + Wave 14):
	//
	//   - return_code mode: force `returnCode: {}` on OTP challenges so
	//     Zitadel echoes the code in the response (homelab/dev default;
	//     no SMTP required).
	//   - email mode: strip any `returnCode` the SPA sent so Zitadel
	//     delivers via the configured SMTP backend instead of echoing.
	//     Wave 14 caught this: the SPA's Otp.tsx unconditionally sends
	//     `returnCode: {}` because it doesn't know which mode the proxy
	//     is in - without the proxy stripping it, every email-mode
	//     challenge stays as "return-the-code" and no email is ever sent.
	switch p.config.NotificationMode {
	case NotificationModeReturnCode:
		p.injectReturnCodeFlags(reqBody)
	case NotificationModeEmail:
		p.stripReturnCodeFlags(reqBody)
	}

	p.setSessionLifetime(reqBody)

	// Team sync reads the sign-in's answer before the request is forwarded, and applies it below
	// once Zitadel has accepted the check.
	teamSync := p.beginIntentSync(c, reqBody)

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, "/v2/sessions", reqBody)
	if err != nil {
		logger.Errorf("Failed to create session: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to create session with identity provider")
		return
	}

	// Round 25 Wave 8 (item 3 / F-sec-8): timing parity. The unknown-
	// user branch (404 → shouldFakeUnknownUser) makes a SECOND
	// upstream call to `/v2/settings/login` to read
	// `ignoreUnknownUsernames`. The known-user (200) branch makes
	// only ONE call. Without balancing, paired-request medians
	// diverge at the network-RTT scale - observable as a username-
	// enumeration timing oracle. Issue the same `/v2/settings/login`
	// call sequentially on the known-user path so both branches
	// take ≈ 2 RTT. The result is discarded; the only purpose is
	// to balance work. Only fires on the success path because the
	// failure paths (transport error, 5xx) already short-circuit
	// before any decoy logic.
	if statusCode == http.StatusOK || statusCode == http.StatusCreated {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
		_, _, _ = p.proxyJSON(ctx, http.MethodGet, "/v2/settings/login", nil)
		cancel()
	}

	// F-sec-7: anti-enumeration. When the org's login policy has
	// `ignoreUnknownUsernames: true` AND the request is a loginName
	// check (not a userId / sessionId reference), Zitadel's 404 leaks
	// "this user does not exist" to anyone hitting the API directly.
	// The hosted Zitadel login UI hides this by routing everyone to
	// the password page; we replicate that defense at the api layer
	// by faking a successful session response with a `decoy-` prefixed
	// id. UpdateSession-with-password later detects the prefix and
	// fakes the canonical "Password is invalid" rejection without
	// forwarding (so an attacker can't distinguish the decoy by
	// observing the password response either).
	if statusCode == http.StatusNotFound && p.shouldFakeUnknownUser(c, reqBody) {
		// Capture the probed loginName so subsequent decoy responses
		// (GetSession, lockout key) can mirror real-user behaviour
		// deterministically - Round 21 Finding 1 / Finding 2.
		probedLoginName, _ := extractLoginNameFromCheck(reqBody)

		// Round 25 Wave 5 (item 25 / R25b F3): collision check between
		// the freshly-generated decoy id and any existing session id
		// in the cookie. The collision space is ~10^18 so this is
		// astronomically rare in practice (1 in 10^18 per generation),
		// but a bare upsertSessionEntry would silently mark an existing
		// real session as a decoy on collision and drop it from the
		// account picker. Retry up to 5 times; if every attempt
		// collides (probabilistically impossible) bail to upstream.
		existingIDs := make(map[string]bool)
		for _, e := range p.readSessionCookie(c) {
			existingIDs[e.ID] = true
		}
		var fakeBody []byte
		var decoyID string
		for range 5 {
			fakeBody, decoyID = buildDecoySessionResponse()
			if !existingIDs[decoyID] {
				break
			}
			fakeBody, decoyID = nil, ""
		}
		if decoyID == "" {
			logger.Warnf("auth proxy: 5 decoy-id collision retries exhausted (probabilistically impossible - investigate the cookie state) - falling through to upstream 404")
			c.Data(statusCode, "application/json", respBody)
			return
		}

		// Round 25 hardening (item 29 / R25b F8): build-then-publish.
		// `buildDecoySessionResponse` returns an empty body on marshal
		// failure - if we publish that we leak the decoy state via
		// the empty-body wire shape AND register a decoyOrg + cookie
		// for a session the client never received. Bail out to the
		// natural 404 path instead - the client sees Zitadel's real
		// 404 (a known F-sec-7 leak this anti-enumeration code path
		// is meant to mask, but a fail-closed degradation is better
		// than half-state).
		if len(fakeBody) == 0 {
			logger.Warnf("auth proxy: buildDecoySessionResponse returned empty body - falling through to upstream 404 (loginName=%q)", probedLoginName)
			c.Data(statusCode, "application/json", respBody)
			return
		}
		// Stage all derived state locally before publishing any of
		// it. `decoyOrgID` is HMAC-derived and infallible; the cookie
		// payload only depends on values we already have.
		var resp struct {
			SessionToken string `json:"sessionToken"`
		}
		_ = json.Unmarshal(fakeBody, &resp)
		entry := sessionEntry{
			ID:        decoyID,
			Token:     resp.SessionToken,
			LoginName: probedLoginName,
			Decoy:     true,
		}
		var decoyOrgID string
		if probedLoginName != "" {
			decoyOrgID = deriveDecoySnowflake(p.decoyKey(), "org:"+probedLoginName)
		}

		// Publish: cookie + decoyOrg registry + response body.
		// Store the decoy in the cookie so the SPA's follow-up
		// UpdateSession passes `requireOwningSession` (otherwise it
		// would 403, which is a different shape from a real session
		// hitting password-invalid). The Decoy flag stays inside the
		// httpOnly cookie - UpdateSession uses it to short-circuit
		// without forwarding upstream. UserID is intentionally empty,
		// so userScopedProxy refuses to forward calls bound to a
		// decoy (Round 21 ruled the userScoped surface out - the
		// 403-vs-Zitadel divergence is scoped to a follow-up).
		p.upsertSessionEntry(c, entry)
		// Round 22 Finding 3: register the decoy orgId so a follow-
		// up `GetLoginSettings ?ctx.orgId=<this>` doesn't leak via
		// Zitadel-404-vs-real-org-policy divergence.
		if decoyOrgID != "" {
			p.storeDecoyOrgID(decoyOrgID, time.Now().Add(decoyOrgTTL))
		}
		c.Data(http.StatusCreated, "application/json", fakeBody)
		return
	}

	// If session was created successfully, store it in the cookie
	if statusCode == http.StatusOK || statusCode == http.StatusCreated {
		p.storeSessionFromResponse(c, "", respBody, teamSync)
	}

	c.Data(statusCode, "application/json", respBody)
}

// UpdateSession handles PATCH /auth/sessions/:id.
// Updates a session (password check, MFA check, etc.).
func (p *AuthProxy) UpdateSession(c *gin.Context) {
	sessionID := c.Param("id")
	if sessionID == "" {
		respondError(c, http.StatusBadRequest, "session ID is required")
		return
	}

	// Verify the caller owns this session (DR-4)
	if !p.requireOwningSession(c, sessionID) {
		return
	}

	var reqBody map[string]any
	// A JSON null binds without error and leaves the map nil.
	if err := c.ShouldBindJSON(&reqBody); err != nil || reqBody == nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	// Verify session exists in cookie - fail-fast if not found
	entry := p.findSessionEntry(c, sessionID)
	if entry == nil {
		respondError(c, http.StatusForbidden, "session not found - please sign in again")
		return
	}
	// NOTE: sessionToken on PATCH is DEPRECATED in Zitadel v4.13+ and will be ignored.
	// The token is only needed for finalizeAuthRequest. We do NOT inject it here.

	// Notification mode handling (P1/DR-6 + Wave 14):
	//
	//   - return_code mode: force `returnCode: {}` on OTP challenges so
	//     Zitadel echoes the code in the response (homelab/dev default;
	//     no SMTP required).
	//   - email mode: strip any `returnCode` the SPA sent so Zitadel
	//     delivers via the configured SMTP backend instead of echoing.
	//     Wave 14 caught this: the SPA's Otp.tsx unconditionally sends
	//     `returnCode: {}` because it doesn't know which mode the proxy
	//     is in - without the proxy stripping it, every email-mode
	//     challenge stays as "return-the-code" and no email is ever sent.
	switch p.config.NotificationMode {
	case NotificationModeReturnCode:
		p.injectReturnCodeFlags(reqBody)
	case NotificationModeEmail:
		p.stripReturnCodeFlags(reqBody)
	}

	// The session's user is set when the session is created, and the attempts below are counted
	// against it. An update that names a user is refused, so a check is never counted against
	// one user and made against another.
	kinds, ok := sessionCheckKinds(reqBody)
	if !ok {
		respondError(c, http.StatusBadRequest, "invalid session check")
		return
	}
	if slices.Contains(kinds, sessionCheckUser) {
		respondError(c, http.StatusBadRequest, "the user of a session cannot be changed")
		return
	}

	// Every check a caller can try values of claims an attempt of the session's user before it
	// is forwarded, whatever else the body holds (auth_proxy_attempt_limits.go). Real and decoy
	// sessions are limited alike: a decoy that answered 400 for ever while a real user ran
	// into a 429 would tell the two apart.
	attempts, hasUser := p.sessionAttempts(c, entry, guessableChecks(kinds))
	if !hasUser {
		p.warnf("auth proxy: refusing a credential check on a session whose user could not be read")
		respondError(c, http.StatusBadGateway, "failed to update session with identity provider")
		return
	}
	if !p.claimAttempts(attempts) {
		tooManyAttempts(c)
		return
	}

	// F-sec-7: short-circuit decoy sessions. The decoy never forwards
	// to Zitadel (which would 404 the fake id and leak by status
	// divergence). Always return the canonical "Password is invalid"
	// 4xx - the limiter above already turned the threshold-th attempt
	// into a 429, mirroring the real path.
	if entry.Decoy {
		c.Data(http.StatusBadRequest, "application/json", buildDecoyPasswordInvalidResponse())
		return
	}

	p.setSessionLifetime(reqBody)

	// As in CreateSession: read the sign-in's answer first, apply it once Zitadel accepted the check.
	teamSync := p.beginIntentSync(c, reqBody)

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPatch, "/v2/sessions/"+url.PathEscape(sessionID), reqBody)
	if err != nil {
		// Transport-level error - no auth verdict. Give the attempts back so an outage
		// doesn't silently lock honest users on retry. (Round 20 Finding 5 documents the
		// budget-farming risk during sustained Zitadel outages - accepted tradeoff vs
		// locking honest users out.)
		p.settleAttempts(attempts, 0, true)
		logger.Errorf("Failed to update session: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to update session with identity provider")
		return
	}

	// Update the session token in the cookie. Zitadel issues a new one on every update and no
	// longer accepts the one before; its answer does not repeat the session id.
	if statusCode == http.StatusOK {
		// The session is the one the path names; Zitadel's answer to an update does not repeat it.
		p.storeSessionFromResponse(c, sessionID, respBody, teamSync)
	}

	// An accepted check clears its count, a rejected one keeps its attempt, and a 5xx gives it
	// back.
	p.settleAttempts(attempts, statusCode, false)

	c.Data(statusCode, "application/json", respBody)
}

// zitadelSessionLifetimeMargin is how much longer a Zitadel session lives than the browser session
// built on it. The browser session starts when the sign-in is redeemed, a little after the last
// Zitadel session step, and the liveness check ends a browser session whose Zitadel session is gone.
const zitadelSessionLifetimeMargin = 15 * time.Minute

// setSessionLifetime gives the Zitadel session a lifetime on every create and update the proxy
// forwards: the browser session's absolute limit plus a margin. Zitadel counts it from the request
// (reduceLifetimeSet), so each sign-in step restarts it and a session reused through the account
// picker outlives the browser session built on it, while an abandoned sign-in expires instead of
// staying in Zitadel. The browser cannot choose it.
func (p *AuthProxy) setSessionLifetime(reqBody map[string]any) {
	reqBody["lifetime"] = strconv.FormatInt(int64(p.zitadelSessionLifetime()/time.Second), 10) + "s"
}

// zitadelSessionLifetime is the lifetime setSessionLifetime gives a Zitadel session. Decoy sessions
// report the same expiry, so a decoy for an unknown login name stays indistinguishable.
func (p *AuthProxy) zitadelSessionLifetime() time.Duration {
	limits := auth.DefaultSessionLimits
	if p.config.BrowserSessions != nil {
		limits = p.config.BrowserSessions.Limits()
	}
	return limits.Absolute + zitadelSessionLifetimeMargin
}

// GetSession handles GET /auth/sessions/:id.
func (p *AuthProxy) GetSession(c *gin.Context) {
	sessionID := c.Param("id")
	if sessionID == "" {
		respondError(c, http.StatusBadRequest, "session ID is required")
		return
	}

	if !p.requireOwningSession(c, sessionID) {
		return
	}

	// F-sec-7 (Audit Round 20 + Round 21 Finding 1): a decoy GetSession
	// must mirror a real loginName-only session's full shape - the
	// divergence between a 404 and a populated 200 is what lets an
	// attacker enumerate users. The synthesized response carries a
	// fully-populated `factors.user.{id, loginName, organizationId}`
	// with deterministic hash-derived ids so repeated probes of the
	// same unknown loginName look identical to a real user.
	if entry := p.findSessionEntry(c, sessionID); entry != nil && entry.Decoy {
		c.Data(http.StatusOK, "application/json", buildDecoyGetSessionResponse(entry, p.decoyKey(), p.zitadelSessionLifetime()))
		return
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodGet, "/v2/sessions/"+url.PathEscape(sessionID), nil)
	if err != nil {
		logger.Errorf("Failed to get session: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to get session from identity provider")
		return
	}
	c.Data(statusCode, "application/json", respBody)
}

// DeleteSession handles DELETE /auth/sessions/:id.
func (p *AuthProxy) DeleteSession(c *gin.Context) {
	sessionID := c.Param("id")
	if sessionID == "" {
		respondError(c, http.StatusBadRequest, "session ID is required")
		return
	}

	if !p.requireOwningSession(c, sessionID) {
		return
	}

	// Get session token from cookie
	var sessionToken string
	cookieEntry := p.findSessionEntry(c, sessionID)
	if cookieEntry != nil {
		sessionToken = cookieEntry.Token
	}

	// F-sec-7 (Audit Round 20): a decoy DELETE must not 404 upstream.
	// Clear the cookie entry locally and synthesize a Zitadel-shaped
	// 200 with `details` so an attacker can't distinguish a decoy by
	// the delete-time error shape.
	if cookieEntry != nil && cookieEntry.Decoy {
		p.clearSessionEntry(c, sessionID)
		c.Data(http.StatusOK, "application/json", buildDecoyDeleteSessionResponse())
		return
	}

	reqBody := map[string]any{
		"sessionToken": sessionToken,
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodDelete, "/v2/sessions/"+url.PathEscape(sessionID), reqBody)
	if err != nil {
		logger.Errorf("Failed to delete session: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to delete session with identity provider")
		return
	}

	// Remove from cookie on Zitadel success - the canonical happy path.
	if statusCode == http.StatusOK {
		p.clearSessionEntry(c, sessionID)
		c.Data(statusCode, "application/json", respBody)
		return
	}

	// F20 multi-session UI: gracefully smooth over the case where Zitadel
	// rejects the cookie-stored sessionToken as invalid. The token gets
	// consumed by `finalizeAuthRequest` during normal login completion,
	// so by the time the user reaches `/login/logout` the stored token
	// can no longer prove ownership to Zitadel - but the user's intent
	// ("remove this session from my browser's session list") is still
	// valid from the cookie's perspective. We honour the local cleanup,
	// surface a 200, and leave the upstream session to expire on its
	// own TTL. Without this, the multi-session picker is stuck rendering
	// sessions the user can't actually remove (Round-22 RP-side parity
	// follow-up to F20).
	//
	// Narrowly scoped to "Session Token is invalid" (Zitadel COMMAND-sGr42
	// → 403) so genuine errors (network failures, real authorization
	// rejections) still bubble up. Any other 4xx/5xx returns Zitadel's
	// shape verbatim - the SPA's `data-testid="logout-session-remove"`
	// click handler swallows non-2xx and refetches the list, so honest
	// errors degrade into "the session stays and you can try again."
	if statusCode == http.StatusForbidden && bytes.Contains(respBody, []byte("Session Token is invalid")) {
		p.clearSessionEntry(c, sessionID)
		c.Data(http.StatusOK, "application/json", buildDecoyDeleteSessionResponse())
		return
	}

	c.Data(statusCode, "application/json", respBody)
}

// SearchSessions handles POST /auth/sessions/search.
//
// The proxy uses the service-account PAT, which Zitadel treats as privileged
// for session queries. To prevent a caller from enumerating sessions that
// don't belong to them, this handler hard-constrains the outgoing query to
// only the session IDs recorded in the caller's own sessions cookie. Any
// client-supplied sessionIds / userIds / creator queries are discarded.
//
// F-sec-7 (Round 21 Finding 3): if the cookie holds decoy entries, the
// upstream query MUST exclude them - Zitadel returns 0 rows for the fake
// ids, and the resulting row-count divergence (0 for decoy vs 1+ for a
// real session in the same loginName-only state) is itself an
// enumeration oracle. We forward only the real ids upstream, then
// splice synthesized decoy session rows back into the response so the
// client sees a row-count + per-row shape that mirrors a real result.
func (p *AuthProxy) SearchSessions(c *gin.Context) {
	var reqBody map[string]any
	if err := c.ShouldBindJSON(&reqBody); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	entries := p.readSessionCookie(c)
	if len(entries) == 0 {
		c.JSON(http.StatusOK, SessionsPassthroughResponse{Sessions: []any{}})
		return
	}

	realIDs := make([]string, 0, len(entries))
	decoyEntries := make([]sessionEntry, 0, len(entries))
	for _, e := range entries {
		if e.Decoy {
			decoyEntries = append(decoyEntries, e)
			continue
		}
		realIDs = append(realIDs, e.ID)
	}

	// All entries are decoys → no upstream call needed; synthesize the
	// whole response.
	if len(realIDs) == 0 {
		body := buildDecoySearchSessionsResponse(decoyEntries, p.decoyKey(), p.zitadelSessionLifetime())
		c.Data(http.StatusOK, "application/json", body)
		return
	}

	// Overwrite any caller-supplied filters with a single IdsQuery
	// scoped to the REAL cookie sessions (decoys excluded - Round 21).
	reqBody["queries"] = []map[string]any{
		{"idsQuery": map[string]any{"ids": realIDs}},
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, "/v2/sessions/search", reqBody)
	if err != nil {
		logger.Errorf("Failed to search sessions: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to search sessions with identity provider")
		return
	}

	// Splice decoy rows into the upstream result so the client sees
	// one row per cookie session, matching the row count + shape of a
	// real all-real result.
	if statusCode == http.StatusOK && len(decoyEntries) > 0 {
		spliced := spliceDecoyRowsIntoSearchResponse(respBody, decoyEntries, p.decoyKey(), p.zitadelSessionLifetime())
		if spliced != nil {
			c.Data(http.StatusOK, "application/json", spliced)
			return
		}
		// Fall through if splicing failed - better to return Zitadel's
		// real response than a half-formed mix.
	}

	c.Data(statusCode, "application/json", respBody)
}

// --- Notification mode helpers (DR-6) ---

// injectReturnCodeFlags modifies a session request body to use returnCode mode
// for OTP challenges so codes are returned in the API response instead of emailed/SMSed.
//
// Wave 14 (2026-05-11): Zitadel v4 changed the OTPEmailChallenge /
// OTPSMSChallenge oneof shape - `returnCode` is now a message type
// (`{}`), not a boolean. The old boolean shape blows up with
// `proto: syntax error (line 1:N): unexpected token true` at the
// grpc-gateway. Verified empirically against v4.12.3 while wiring
// up F16. The same fix is mirrored in `Otp.tsx` for the email-mode
// passthrough path.
func (p *AuthProxy) injectReturnCodeFlags(body map[string]any) {
	challenges, ok := body["challenges"].(map[string]any)
	if !ok {
		return
	}
	if _, hasOTPEmail := challenges["otpEmail"]; hasOTPEmail {
		challenges["otpEmail"] = map[string]any{"returnCode": map[string]any{}}
	}
	if _, hasOTPSMS := challenges["otpSms"]; hasOTPSMS {
		challenges["otpSms"] = map[string]any{"returnCode": map[string]any{}}
	}
}

// stripReturnCodeFlags removes any `returnCode` field from OTP challenges
// so Zitadel falls back to the default delivery channel - SMTP for email,
// the configured SMS provider for SMS. Used in email-notification mode
// (Wave 14): the SPA always sends `returnCode: {}` because it can't see
// the proxy's mode env, so the proxy strips it on the wire when running
// in email mode. An OTP challenge body with no oneof selector reduces to
// `{}` which Zitadel interprets as "use the default channel".
func (p *AuthProxy) stripReturnCodeFlags(body map[string]any) {
	challenges, ok := body["challenges"].(map[string]any)
	if !ok {
		return
	}
	for _, key := range []string{"otpEmail", "otpSms"} {
		if challenge, hasField := challenges[key].(map[string]any); hasField {
			delete(challenge, "returnCode")
			challenges[key] = challenge
		}
	}
}

// verifiedFactor is one entry of a Zitadel session's `factors`: a factor is
// verified when Zitadel has stamped it, and an entry that is present but
// unstamped is not.
type verifiedFactor struct {
	VerifiedAt string `json:"verifiedAt"`
}

// webAuthNFactor is a WebAuthn factor. UserVerified distinguishes a passkey (the authenticator
// verified the user, so it is a primary credential) from a presence-only security key (a second
// factor).
type webAuthNFactor struct {
	verifiedFactor
	UserVerified bool `json:"userVerified"`
}

// sessionFactors is the part of Zitadel's `GET /v2/sessions/{id}` the proxy
// reads: who the session names, and which credentials it has verified.
type sessionFactors struct {
	User struct {
		verifiedFactor
		ID             string `json:"id"`
		OrganizationID string `json:"organizationId"`
	} `json:"user"`
	Password verifiedFactor `json:"password"`
	WebAuthN webAuthNFactor `json:"webAuthN"`
	Intent   verifiedFactor `json:"intent"`
	TOTP     verifiedFactor `json:"totp"`
	OTPSMS   verifiedFactor `json:"otpSms"`
	OTPEmail verifiedFactor `json:"otpEmail"`
}

// credentialVerified reports whether the session has verified at least one
// credential factor. The user factor does not count: it only says a login
// name resolved.
func (f sessionFactors) credentialVerified() bool {
	for _, c := range []verifiedFactor{f.Password, f.WebAuthN.verifiedFactor, f.Intent, f.TOTP, f.OTPSMS, f.OTPEmail} {
		if c.VerifiedAt != "" {
			return true
		}
	}
	return false
}

// fetchSessionFactors reads a session's factors from Zitadel. The second
// return is false when Zitadel did not return the session (transport
// failure, non-200, or an unparseable body).
func (p *AuthProxy) fetchSessionFactors(ctx context.Context, sessionID string) (sessionFactors, bool) {
	respBody, statusCode, err := p.proxyJSON(ctx, http.MethodGet, "/v2/sessions/"+url.PathEscape(sessionID), nil)
	if err != nil || statusCode != http.StatusOK {
		return sessionFactors{}, false
	}
	var parsed struct {
		Session struct {
			Factors sessionFactors `json:"factors"`
		} `json:"session"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return sessionFactors{}, false
	}
	return parsed.Session.Factors, true
}

// fetchSessionUserID returns the user id bound to a Zitadel session, or
// "" on error / empty factor. Used exclusively by storeSessionFromResponse
// to populate the UserID field on cookie entries.
func (p *AuthProxy) fetchSessionUserID(ctx context.Context, sessionID string) string {
	factors, ok := p.fetchSessionFactors(ctx, sessionID)
	if !ok {
		return ""
	}
	return factors.User.ID
}

// anySessionVerifiedCredential reports whether at least one of the given
// cookie sessions has, according to Zitadel, verified a credential factor.
// Each session is asked in turn and the first proof ends the search, so a
// caller with one session costs one upstream call.
func (p *AuthProxy) anySessionVerifiedCredential(ctx context.Context, entries []sessionEntry) bool {
	for _, e := range entries {
		if factors, ok := p.fetchSessionFactors(ctx, e.ID); ok && factors.credentialVerified() {
			return true
		}
	}
	return false
}

// anySessionMayChangeMethods reports whether at least one of the given cookie sessions may change
// how userID signs in.
func (p *AuthProxy) anySessionMayChangeMethods(ctx context.Context, entries []sessionEntry, userID string) bool {
	ctx, cancel := context.WithTimeout(ctx, finalizeCheckTimeout)
	defer cancel()
	for _, e := range entries {
		if p.sessionMayChangeMethods(ctx, e.ID, userID) {
			return true
		}
	}
	return false
}
