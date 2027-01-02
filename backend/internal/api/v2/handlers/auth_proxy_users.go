// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
)

// PasswordReset handles POST /auth/users/:id/password-reset.
// This endpoint is public but rate-limited per DR-4.
func (p *AuthProxy) PasswordReset(c *gin.Context) {
	userID := c.Param("id")
	if userID == "" {
		respondError(c, http.StatusBadRequest, "user ID is required")
		return
	}

	// #829 AC7: the body is built here, never taken from the anonymous caller. A caller-supplied
	// returnCode would hand over the reset code, and a sendLink.urlTemplate would point the
	// genuine reset mail's link at the caller's host. In email mode Zitadel's default sends its
	// own link; in return_code mode (development only) the code is returned (DR-6).
	// CRITICAL: password_reset uses "returnCode": {} (empty object), NOT boolean true.
	// Using boolean true causes Zitadel to silently fall back to email delivery.
	reqBody := map[string]any{}
	if p.config.NotificationMode == NotificationModeReturnCode {
		reqBody["returnCode"] = map[string]any{}
	}

	// Each request mails the user a new code, so the requests are capped per user id, as
	// ResendEmailCode's are. The slot is kept on success: the cap is on mail sent, not on
	// failures. An id no user has is capped the same way, so the cap does not say which exist.
	rateLimitKey := "password-reset:" + userID
	if !p.LoginNameLimiter.BeginAttempt(rateLimitKey) {
		logger.Warnf("event=loginname_lockout_denied key=%q reason=too_many_password_resets_requested", rateLimitKey)
		jsonapi.WriteError(c, http.StatusTooManyRequests, http.StatusText(http.StatusTooManyRequests), "too many password resets requested - try again later")
		return
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, zitadelUserPath(userID)+"/password_reset", reqBody)
	if err != nil || statusCode >= http.StatusInternalServerError {
		// An outage mailed nothing, so it does not count against the user.
		p.LoginNameLimiter.RollbackAttempt(rateLimitKey)
	}
	if err != nil {
		logger.Errorf("Failed to request password reset: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to request password reset")
		return
	}
	// Round 23 Finding 2 (MODERATE): canonicalize unknown-user 404
	// to a 200 success shape so the F-sec-7 anti-enumeration shield
	// extends to direct (non-SPA) probing. The SPA's password-reset
	// flow goes loginName → createSession (decoy-aware) → getSession
	// → password_reset. With F-sec-7 the createSession step returns a
	// fake userId for unknown loginNames; without canonicalization
	// here, the password_reset call distinguishes real vs decoy via
	// 200 vs 404 - recreating the enumeration leak from a different
	// angle. The actual reset code is only emitted by Zitadel for
	// real users (in returnCode mode) or via SMTP (in email mode);
	// the canonical empty-success body for unknown users is harmless.
	if isLikelyUnknownUserResponse(statusCode, respBody) {
		statusCode = http.StatusOK
		respBody = canonicalDetailsEnvelope()
	}
	c.Data(statusCode, "application/json", respBody)
}

// ChangePassword handles POST /auth/users/:id/password.
//
// The request itself must carry proof: a non-empty `currentPassword` (the
// in-app change) or a non-empty `verificationCode` (the reset flow), and
// Zitadel then judges whether that proof is right. A body with neither is
// refused here and never forwarded, because the proxy's service token is
// what makes Zitadel honour an unverified password set: to Zitadel that is
// an administrator resetting a password, to the public it would be a
// password set on any user id. The one exception is a user's first
// password: the browser holds a fresh verification check this server signed
// for that same user id, and Zitadel confirms the user has no authentication
// method, so no existing password or factor can be replaced this way. Without
// such a check the refusal is decided before the user id is looked at, so it
// cannot say whether the id exists, and it uses the
// same status and body the unknown-user canonicalisation below produces,
// so a direct prober sees one shape whether the id is real, unknown, or
// the body was simply empty.
func (p *AuthProxy) ChangePassword(c *gin.Context) {
	userID := c.Param("id")
	if userID == "" {
		respondError(c, http.StatusBadRequest, "user ID is required")
		return
	}

	var reqBody map[string]any
	if err := c.ShouldBindJSON(&reqBody); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	if !passwordChangeCarriesProof(reqBody) {
		// The one exception is a user's first password, on the proof of an
		// email verification this browser just completed (see
		// auth_proxy_verification_check.go).
		if p.setFirstPassword(c, userID, reqBody) {
			return
		}
		c.Data(http.StatusBadRequest, "application/json", canonicalCodeInvalidResponse())
		return
	}

	// The proof is a guess at the user's password or at a reset code, so it claims an attempt
	// of the user id before Zitadel sees it (auth_proxy_attempt_limits.go). The current
	// password shares the count of the sign-in password check: it is the same secret. The
	// count is on the id in the URL, so an id no user has runs into the same limit.
	proof, kind := "verificationCode", "reset_code"
	if s, _ := reqBody["currentPassword"].(string); s != "" {
		proof, kind = "currentPassword", sessionCheckPassword
	}
	attempts := []attempt{newAttempt(kind, userID)}
	if !p.claimAttempts(attempts) {
		tooManyAttempts(c)
		return
	}

	// Only the new password and the one proof are forwarded: Zitadel reads a field under two
	// spellings, and a second proof under the other one would ride along uncounted.
	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, zitadelUserPath(userID)+"/password",
		map[string]any{"newPassword": reqBody["newPassword"], proof: reqBody[proof]})
	p.settleAttempts(attempts, statusCode, err != nil)
	if err != nil {
		logger.Errorf("Failed to change password: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to change password")
		return
	}
	// A rejected proof gets one fixed answer per kind of proof, whatever
	// Zitadel's reason was. Zitadel answers an unknown id, a user without a
	// password and a wrong password or code with different errors, so
	// forwarding them would tell a caller which ids exist.
	if s, _ := reqBody["currentPassword"].(string); s != "" {
		if passwordProofRejected(statusCode, respBody, currentPasswordRejections) {
			statusCode, respBody = http.StatusBadRequest, canonicalPasswordInvalidResponse()
		}
	} else if passwordProofRejected(statusCode, respBody, verificationCodeRejections) {
		statusCode, respBody = http.StatusBadRequest, canonicalCodeInvalidResponse()
	}
	c.Data(statusCode, "application/json", respBody)
}

// Zitadel's error identifiers (the `id` of an entry in the error's `details`)
// for a password change whose proof it did not accept, from SetPassword in
// Zitadel v4 (internal/command/user_human_password.go, internal/crypto/code.go).
// The user-state identifiers belong to both sets because Zitadel checks the
// user before it looks at the proof.
var (
	passwordChangeUserRejections = map[string]bool{
		"COMMAND-G8dh3": true, // no user with this id
		"COMMAND-M9dse": true, // the user has not been initialised
	}
	currentPasswordRejections = withUserRejections(map[string]bool{
		"COMMAND-3M0fs": true, // the current password is wrong
		"COMMAND-3nJ4t": true, // the user has no password
		"COMMAND-Fds3s": true, // the user has no password
		"COMMAND-3n77z": true, // no user with this id
		"COMMAND-JLK35": true, // the user is locked
	})
	verificationCodeRejections = withUserRejections(map[string]bool{
		"CODE-woT0xc":   true, // the code is wrong
		"CODE-QvUQ4P":   true, // the code has expired
		"COMMAND-2M9fs": true, // the user has no pending code
	})
)

func withUserRejections(ids map[string]bool) map[string]bool {
	for id := range passwordChangeUserRejections {
		ids[id] = true
	}
	return ids
}

// passwordProofRejected reports whether a SetPassword answer from Zitadel
// rejects the request's proof (or the user id) for one of the given reasons.
func passwordProofRejected(statusCode int, body []byte, rejections map[string]bool) bool {
	if isLikelyUnknownUserResponse(statusCode, body) {
		return true
	}
	if statusCode < http.StatusBadRequest || statusCode >= http.StatusInternalServerError {
		return false
	}
	var zitadelErr struct {
		Details []struct {
			ID string `json:"id"`
		} `json:"details"`
	}
	if err := json.Unmarshal(body, &zitadelErr); err != nil {
		return false
	}
	for _, d := range zitadelErr.Details {
		if rejections[d.ID] {
			return true
		}
	}
	return false
}

// canonicalPasswordInvalidResponse is the one answer to a password change
// whose current password was not accepted, for any user id. Its message says
// the password is invalid, which is what the password-change page shows its
// user, and it carries no internal identifier, which the page's error filter
// would replace with a generic failure.
func canonicalPasswordInvalidResponse() []byte {
	return []byte(`{"code":3,"message":"Password is invalid","details":[]}`)
}

// passwordChangeCarriesProof reports whether a SetPassword body names exactly
// one of `currentPassword` and `verificationCode` as a non-empty string.
// JSON null is "unset" to Zitadel's protobuf mapping and an empty string is
// rejected by its field validation, so neither counts; both present is a
// oneof violation Zitadel rejects before any lookup, and is refused here for
// the same reason.
func passwordChangeCarriesProof(body map[string]any) bool {
	nonEmptyString := func(key string) bool {
		s, ok := body[key].(string)
		return ok && s != ""
	}
	return nonEmptyString("currentPassword") != nonEmptyString("verificationCode")
}

// userScopedProxy is a generic handler for user-scoped endpoints that require session ownership.
// Used for TOTP, passkey, U2F, and OTP registration endpoints.
// Per DR-4: requires a valid session cookie before forwarding to Zitadel.
// Zitadel's server-side enforcement + the PAT ensures the session token is
// user-bound, but we validate at the proxy layer too to prevent cross-user access.
func (p *AuthProxy) userScopedProxy(c *gin.Context, zitadelPath string) {
	p.userScopedProxyWithMethod(c, http.MethodPost, zitadelPath)
}

// userScopedProxyWithMethod is the generalized form of userScopedProxy that
// honors the request's HTTP method. POST endpoints reuse `userScopedProxy`;
// GET endpoints (e.g. `/auth/users/{id}/authentication_methods`, used by
// `Password.tsx::checkForcedFlows` to discover user-level MFA enrollment)
// route through here so the body-binding path is skipped.
//
// Authorization has two parts, both applied to every method:
//
// Ownership: the URL `:id` (target user) MUST match at least one session's
// bound UserID in the caller's cookie. Round 17 (F-sec-9) added this -
// pre-fix, any logged-in user could mutate any other user's authenticators
// (TOTP, passkey, etc.) just by swapping the id in the URL. The `userId`
// URL parameter name comes from the route definition in `routes.go` (e.g.
// `users.GET("/:id/authentication_methods", ...)`).
//
// Proof: one of those sessions must have, per Zitadel's own session
// resource, at least one credential factor verified (password, passkey or
// security key, external identity provider intent, or a one-time code). A
// session that has only named a user has proven nothing about who is
// asking, and the login name is public knowledge, so ownership alone would
// let anyone enroll or verify authenticators on an account, or read its
// record, by typing its login name. A write additionally takes what signing in takes, a second
// factor or passkey once the user has one (sessionMayChangeMethods), and runs one at a time per
// user (changeMethods). The reads are held to the same proof
// because the login pages make them only after the password has been
// verified (Password.tsx::checkForcedFlows runs after the password PATCH
// succeeded). The verdict is fetched from Zitadel at request time rather
// than cached in the cookie: that costs one upstream GET per request, two
// per password login for the forced-flow reads and a handful per
// enrollment, and it cannot go stale across UpdateSession.
func (p *AuthProxy) userScopedProxyWithMethod(c *gin.Context, method, zitadelPath string) {
	entries := p.readSessionCookie(c)
	if len(entries) == 0 {
		respondError(c, http.StatusForbidden, "no valid session for this resource")
		return
	}

	// Bind the request to one of the caller's cookie sessions. If the
	// route doesn't carry an `:id` param (none of today's user-scoped
	// routes lack one, but the helper is generalized) we skip the
	// match check - the session-presence check above is sufficient
	// for those.
	//
	// Round 22 Finding 1 (F-sec-7 leak): a decoy session has UserID="",
	// so a plain ownership match always 403s decoys while a real
	// loginName-only session took a different path - a wire-distinguishable
	// divergence. Match decoys via their hash-derived fake user id: the
	// decoy's `factors.user.id` (returned by GetSession) equals
	// `deriveDecoySnowflake(secret, "user:"+entry.LoginName)`, and answer a
	// matched decoy exactly as a real session in the same state.
	if targetUserID := c.Param("id"); targetUserID != "" {
		var matchedReal []sessionEntry
		var matchedDecoy *sessionEntry
		for i := range entries {
			e := &entries[i]
			if !e.Decoy && e.UserID != "" && e.UserID == targetUserID {
				matchedReal = append(matchedReal, *e)
			}
			if e.Decoy && e.LoginName != "" {
				if deriveDecoySnowflake(p.decoyKey(), "user:"+e.LoginName) == targetUserID {
					matchedDecoy = e
				}
			}
		}
		if len(matchedReal) == 0 && matchedDecoy == nil {
			respondError(c, http.StatusForbidden, "session does not authorize this user")
			return
		}
		if matchedDecoy != nil {
			// A decoy can never have verified a credential (UpdateSession
			// answers it with the canonical password-invalid rejection), so
			// it gets the same refusal as a real session that has proven
			// nothing. The real path spends one upstream call on the session
			// lookup before refusing; spend one here too, so the two refusals
			// take the same time as well as the same shape.
			ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
			_, _, _ = p.proxyJSON(ctx, http.MethodGet, "/v2/settings/login", nil)
			cancel()
			respondError(c, http.StatusForbidden, "session has not verified a credential for this user")
			return
		}
		if !p.anySessionVerifiedCredential(c.Request.Context(), matchedReal) {
			respondError(c, http.StatusForbidden, "session has not verified a credential for this user")
			return
		}
		if method != http.MethodGet {
			p.changeMethods(c, targetUserID, zitadelPath, func() {
				if !p.anySessionMayChangeMethods(c.Request.Context(), matchedReal, targetUserID) {
					respondError(c, http.StatusForbidden, "sign in with your second factor or passkey before changing how you sign in")
					return
				}
				p.forwardUserScoped(c, method, zitadelPath)
			})
			return
		}
	}
	p.forwardUserScoped(c, method, zitadelPath)
}

// forwardUserScoped sends an authorized user-scoped request to Zitadel and answers with its answer.
func (p *AuthProxy) forwardUserScoped(c *gin.Context, method, zitadelPath string) {
	var reqBody map[string]any
	if method != http.MethodGet {
		if err := c.ShouldBindJSON(&reqBody); err != nil {
			reqBody = make(map[string]any)
		}
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), method, zitadelPath, reqBody)
	if err != nil {
		logger.Errorf("Failed to proxy user-scoped request on %s: %s", c.FullPath(), failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to complete request with identity provider")
		return
	}
	c.Data(statusCode, "application/json", respBody)
}

// GetUserByID handles GET /auth/users/:id - proxies Zitadel's
// `GET /v2/users/{id}` so the SPA can read flags it needs after
// authentication (notably `human.passwordChangeRequired` for F19).
//
// Routed through `userScopedProxyWithMethod` so the URL `:id` MUST
// match the cookie session's `UserID` (Round 17 cross-user gate).
// This keeps the endpoint a pure self-read - a logged-in user can
// only fetch their OWN record. Decoy sessions get a synthesized
// Zitadel-shaped response from the same Round-22 helper, so direct
// probes can't enumerate via this endpoint either.
func (p *AuthProxy) GetUserByID(c *gin.Context) {
	userID := c.Param("id")
	p.userScopedProxyWithMethod(c, http.MethodGet, zitadelUserPath(userID))
}

// ListAuthMethods handles GET /auth/users/:id/authentication_methods.
//
// Returns the list of authentication factors the user has enrolled (TOTP,
// passkey, U2F, OTP-email, OTP-sms, password). The SPA's password page
// reads this to decide whether to route the user to a second-factor prompt
// instead of finalizing the auth request on the password alone - without
// this hop, a TOTP-enrolled user would land on `/dashboard` with only a
// password verified, which silently breaks user-level MFA enforcement.
func (p *AuthProxy) ListAuthMethods(c *gin.Context) {
	userID := c.Param("id")
	p.userScopedProxyWithMethod(c, http.MethodGet, zitadelUserPath(userID)+"/authentication_methods")
}

// RegisterTOTP handles POST /auth/users/:id/totp.
func (p *AuthProxy) RegisterTOTP(c *gin.Context) {
	userID := c.Param("id")
	p.userScopedProxy(c, zitadelUserPath(userID)+"/totp")
}

// VerifyTOTP handles POST /auth/users/:id/totp/verify.
func (p *AuthProxy) VerifyTOTP(c *gin.Context) {
	userID := c.Param("id")
	p.userScopedProxy(c, zitadelUserPath(userID)+"/totp/verify")
}

// RegisterPasskey handles POST /auth/users/:id/passkeys. A user's first passkey may be started
// on the proof of a fresh verification check (firstPasskey); every other registration needs the
// session gate.
func (p *AuthProxy) RegisterPasskey(c *gin.Context) {
	userID := c.Param("id")
	path := zitadelUserPath(userID) + "/passkeys"
	if p.firstPasskey(c, userID, path, []string{"domain", "authenticator"}, false) {
		return
	}
	p.userScopedProxy(c, path)
}

// VerifyPasskey handles POST /auth/users/:id/passkeys/:pkId, gated as RegisterPasskey is.
func (p *AuthProxy) VerifyPasskey(c *gin.Context) {
	userID := c.Param("id")
	path := zitadelUserPath(userID) + "/passkeys/" + url.PathEscape(c.Param("pkId"))
	if p.firstPasskey(c, userID, path, []string{"publicKeyCredential", "passkeyName"}, true) {
		return
	}
	p.userScopedProxy(c, path)
}

// RegisterU2F handles POST /auth/users/:id/u2f.
func (p *AuthProxy) RegisterU2F(c *gin.Context) {
	userID := c.Param("id")
	p.userScopedProxy(c, zitadelUserPath(userID)+"/u2f")
}

// VerifyU2F handles POST /auth/users/:id/u2f/:u2fId.
func (p *AuthProxy) VerifyU2F(c *gin.Context) {
	userID := c.Param("id")
	u2fID := c.Param("u2fId")
	p.userScopedProxy(c, zitadelUserPath(userID)+"/u2f/"+url.PathEscape(u2fID))
}

// EnableOTPEmail handles POST /auth/users/:id/otp-email.
func (p *AuthProxy) EnableOTPEmail(c *gin.Context) {
	userID := c.Param("id")
	p.userScopedProxy(c, zitadelUserPath(userID)+"/otp_email")
}

// EnableOTPSMS handles POST /auth/users/:id/otp-sms.
func (p *AuthProxy) EnableOTPSMS(c *gin.Context) {
	userID := c.Param("id")
	p.userScopedProxy(c, zitadelUserPath(userID)+"/otp_sms")
}

// VerifyEmail handles POST /auth/users/:id/email.
// Verifies the user's email address with a verification code.
//
// Zitadel exposes two distinct endpoints on the email subresource:
//   - POST /v2/users/{id}/email          → SetEmail (set/update; needs `email`)
//   - POST /v2/users/{id}/email/verify   → VerifyEmail (consumes a code)
//
// The SPA uses the latter - the request body carries `verificationCode` only.
// Calling SetEmail by mistake makes Zitadel reject the request with
// "invalid SetEmailRequest.Email: value length must be between 1 and 200
// runes" because `email` is required there.
//
// Round 25 Wave 6 (item 20 / R25b F1): VerifyEmail previously bypassed
// the cross-user auth gate that `userScopedProxyWithMethod` enforces
// for every other user-scoped endpoint, leaving a timing oracle on
// email verification. Now the URL `:id` MUST match the caller's
// cookie session's UserID OR a decoy hash; mismatched callers get
// 403 (same as the rest of the user-scoped surface).
//
// Round 25 Wave 6 (item 30 / R25b F1 follow-on): per-userId rate cap
// on VerifyEmail attempts via the existing `LoginNameLimiter` keyed
// with a `verify-email:` prefix to prevent brute-force iteration of
// the verification code. The rate-limit-rejection branch adds a
// small randomised delay (jitter) so the timing of the rejection
// can't be used to probe whether the user is rate-limited (which
// would otherwise leak "this user is being attacked").
func (p *AuthProxy) VerifyEmail(c *gin.Context) {
	p.verifyUserCode(c, userCodeEmail)
}

// userCodeKind names a code Zitadel mails to a user: the Zitadel endpoint that checks it and the
// rate limiter namespace its attempts count under.
type userCodeKind struct {
	zitadelSuffix string // appended to /v2/users/{id}
	limiterPrefix string
	label         string // for logs and errors
}

var (
	userCodeEmail  = userCodeKind{zitadelSuffix: "/email/verify", limiterPrefix: "verify-email:", label: "email"}
	userCodeInvite = userCodeKind{zitadelSuffix: "/invite_code/verify", limiterPrefix: "verify-invite:", label: "invite code"}
)

// VerifyInviteCode handles POST /auth/users/:id/invite-code/verify.
//
// An invited user proves their address with the invite code Zitadel mailed them. Zitadel checks
// it only at its invite-code endpoint, which also marks the email verified; the email-verify
// endpoint does not accept it. It is gated exactly as VerifyEmail is, and a verified user with no
// authentication method gets the same verification check to set a first password or passkey.
func (p *AuthProxy) VerifyInviteCode(c *gin.Context) {
	p.verifyUserCode(c, userCodeInvite)
}

// codeSignInEnded names the refusal of a code whose user has no session in this browser. The login
// page offers a new sign-in on it, which would not help with any other refusal.
const codeSignInEnded = "sign_in_ended"

// gateUserCode decides whether the caller may act on the codes mailed to userID. It answers the
// request itself and returns ok false when a session cookie is present and belongs to someone
// else. decoy is true when the cookie holds a sign-in with an unknown login name whose stand-in
// user id is userID; the caller then answers without asking Zitadel.
func (p *AuthProxy) gateUserCode(c *gin.Context, userID string) (decoy, ok bool) {
	// Round 25 Wave 6 (item 20): cross-user gate. The previous unconditional
	// `requireUserScopedSession` call broke F7 self-registration - a freshly
	// registered user has NO session cookie yet (CreateUser doesn't mint one),
	// so verify-email-after-register always 403'd (Wave 14 fix, 2026-05-10).
	//
	// Apply the gate only when a session cookie IS present:
	//   - No cookie → fall through to Zitadel; security is provided by the
	//     short, single-use verification code and the per-userId rate cap
	//     below + Round 23 F3 canonical unknown-user response.
	//   - Cookie present and matches URL :id → real user verifying own email.
	//   - Cookie present and matches a decoy hash → decoy short-circuit.
	//   - Cookie present and matches NEITHER → 403 (cross-user attack).
	if entries := p.readSessionCookie(c); len(entries) > 0 {
		matchedReal, matchedDecoy := false, false
		for i := range entries {
			e := &entries[i]
			if !e.Decoy && e.UserID != "" && e.UserID == userID {
				matchedReal = true
				break
			}
			if e.Decoy && e.LoginName != "" {
				if deriveDecoySnowflake(p.decoyKey(), "user:"+e.LoginName) == userID {
					matchedDecoy = true
				}
			}
		}
		if !matchedReal && !matchedDecoy {
			jsonapi.WriteCodedError(c, http.StatusForbidden, codeSignInEnded, "Forbidden", "session does not authorize this user")
			return false, false
		}
		return !matchedReal, true
	}
	return false, true
}

// verifyUserCode checks an email or invite code for the user in :id. Both are gated the same
// way: the session cross-user gate when a session cookie is present, the decoy short-circuit,
// a per-user attempt limit, and one answer for every rejection. A verified user with no
// authentication method gets a verification check (auth_proxy_verification_check.go) and is
// told to set one up.
func (p *AuthProxy) verifyUserCode(c *gin.Context, kind userCodeKind) {
	userID := c.Param("id")
	if userID == "" {
		respondError(c, http.StatusBadRequest, "user ID is required")
		return
	}

	matchedDecoy, ok := p.gateUserCode(c, userID)
	if !ok {
		return
	}

	// Decoy short-circuit: synthesise the canonical "Code is invalid"
	// 4xx so an attacker can't distinguish a decoy from a real user
	// with a wrong code. Same shape used by the unknown-user
	// canonicalization in the real-Zitadel branch below (Round 23 F3).
	if matchedDecoy {
		c.Data(http.StatusBadRequest, "application/json", canonicalCodeInvalidResponse())
		return
	}

	var reqBody map[string]any
	if err := c.ShouldBindJSON(&reqBody); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	// Round 25 Wave 6 (item 30): per-userId rate cap. A captured
	// verification code is short and brute-forcible without this gate.
	// Reuse the existing LoginNameLimiter with a `verify-email:`
	// namespace so a flood of bad codes for a single user trips the
	// shared lockout machinery without crossing into the loginName
	// counter.
	rateLimitKey := kind.limiterPrefix + userID
	if !p.LoginNameLimiter.BeginAttempt(rateLimitKey) {
		// Wave 15 observability mirror of the password-attempt path.
		logger.Warnf("event=loginname_lockout_denied key=%q reason=too_many_failed_%s_verification_attempts", rateLimitKey, strings.ReplaceAll(kind.label, " ", "_"))
		// Add jitter (10-50ms) so the rate-limit branch isn't a
		// timing oracle for "this user is locked out".
		jitterMs := 10 + (time.Now().UnixNano() % 41) // 10..50 ms
		time.Sleep(time.Duration(jitterMs) * time.Millisecond)
		c.Data(http.StatusBadRequest, "application/json", canonicalCodeInvalidResponse())
		return
	}

	// Only the code is forwarded: nothing else in the caller's body reaches the call the
	// service token authorises.
	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, zitadelUserPath(userID)+kind.zitadelSuffix,
		map[string]any{"verificationCode": reqBody["verificationCode"]})
	if err != nil {
		// Roll back the rate-limit slot so honest users aren't penalised
		// for a Zitadel outage; a 5xx answer does the same below.
		p.LoginNameLimiter.RollbackAttempt(rateLimitKey)
		logger.Errorf("verifying %s: %s", kind.label, failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to verify "+kind.label+" with identity provider")
		return
	}
	if statusCode >= http.StatusInternalServerError {
		p.LoginNameLimiter.RollbackAttempt(rateLimitKey)
	}
	// Every rejection of the user or the code gets one answer. Zitadel answers an unknown id
	// with a 404 and a wrong, expired or missing code on a real user with a 400, each with its
	// own message, so forwarding them would tell a caller which ids exist. A 401 or 403 is
	// Zitadel refusing the proxy's own credential, which says nothing about the user and which
	// an operator needs to see, so it passes through.
	if statusCode == http.StatusBadRequest || statusCode == http.StatusNotFound {
		statusCode = http.StatusBadRequest
		respBody = canonicalCodeInvalidResponse()
	}
	// On confirmed success (200), clear the failure counter so an
	// honest user who fat-fingered a few codes isn't penalised after
	// they get it right.
	if statusCode == http.StatusOK {
		p.LoginNameLimiter.Reset(rateLimitKey)
		// A verified user with no way to sign in yet sets one up next. The
		// verification is recorded so the first password can be set without
		// a current password or reset code (auth_proxy_verification_check.go).
		if p.userHasNoAuthMethods(c.Request.Context(), userID) {
			p.setVerificationCheckCookie(c, userID)
			respBody = withAuthenticatorSetupRequired(respBody)
		}
	}
	c.Data(statusCode, "application/json", respBody)
}

// ResendEmailCode handles POST /auth/users/:id/email/resend.
//
// It has Zitadel issue a new email verification code to a user who has one waiting; the new code
// replaces the earlier one. A new account has no session yet, so the request is public, gated as
// VerifyEmail is and capped per user id. The body is built here and never taken from the caller,
// as in PasswordReset: in email mode Zitadel mails the code, in return_code mode (development
// only) the answer carries it.
//
// The answer is the same for an unknown id and for a user with no code waiting, so it does not
// say which ids exist or are verified.
func (p *AuthProxy) ResendEmailCode(c *gin.Context) {
	userID := c.Param("id")
	if userID == "" {
		respondError(c, http.StatusBadRequest, "user ID is required")
		return
	}
	decoy, ok := p.gateUserCode(c, userID)
	if !ok {
		return
	}

	// The slot is kept on success too: the cap is on mail sent, not on failures.
	rateLimitKey := "resend-email:" + userID
	if !p.LoginNameLimiter.BeginAttempt(rateLimitKey) {
		logger.Warnf("event=loginname_lockout_denied key=%q reason=too_many_email_codes_requested", rateLimitKey)
		jsonapi.WriteError(c, http.StatusTooManyRequests, http.StatusText(http.StatusTooManyRequests), "too many codes requested - try again later")
		return
	}
	if decoy {
		c.Data(http.StatusOK, "application/json", canonicalDetailsEnvelope())
		return
	}

	returnCode := p.config.NotificationMode == NotificationModeReturnCode
	reqBody := map[string]any{}
	if returnCode {
		reqBody["returnCode"] = map[string]any{}
	}
	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, zitadelUserPath(userID)+"/email/resend", reqBody)
	if err != nil || statusCode >= http.StatusInternalServerError {
		// An outage mailed nothing, so it does not count against the user.
		p.LoginNameLimiter.RollbackAttempt(rateLimitKey)
		if err != nil {
			logger.Errorf("requesting a new email code: %s", failure.Class(err))
		} else {
			logger.Errorf("requesting a new email code: the identity provider answered %d", statusCode)
		}
		respondError(c, http.StatusBadGateway, "failed to request a new code from identity provider")
		return
	}
	switch statusCode {
	case http.StatusOK:
		if !returnCode {
			respBody = canonicalDetailsEnvelope()
		}
	case http.StatusBadRequest, http.StatusNotFound:
		// An unknown id, or no code waiting.
		statusCode, respBody = http.StatusOK, canonicalDetailsEnvelope()
	}
	// Anything else is Zitadel refusing the proxy's own credential, which an operator needs to
	// see, so it passes through as it does for VerifyEmail.
	c.Data(statusCode, "application/json", respBody)
}
