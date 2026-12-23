// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// finalizeCheckTimeout bounds the Zitadel reads that decide whether a session may finalize.
const finalizeCheckTimeout = 10 * time.Second

// Second-factor authentication method types, as Zitadel's ListAuthenticationMethodTypes names
// them. Password and passkey are primary credentials and are not in this set.
var secondFactorMethods = map[string]bool{
	"AUTHENTICATION_METHOD_TYPE_TOTP":      true,
	"AUTHENTICATION_METHOD_TYPE_OTP_EMAIL": true,
	"AUTHENTICATION_METHOD_TYPE_OTP_SMS":   true,
	"AUTHENTICATION_METHOD_TYPE_U2F":       true,
}

// finalizeSession is the part of Zitadel's GET /v2/sessions/{id} the finalize check reads.
type finalizeSession struct {
	Factors        sessionFactors `json:"factors"`
	ExpirationDate string         `json:"expirationDate"`
}

// sessionMayFinalize reports whether a session has authenticated its user well enough to
// finish a sign-in, following the rule of Zitadel's own login UI (isSessionValid):
//
//   - the session names a user and has not expired;
//   - it has verified a primary credential: a password, a user-verified passkey, or an identity
//     provider;
//   - when the user has a second factor enrolled (TOTP, one-time code by email or SMS, or a
//     security key), one of those enrolled kinds is verified, unless the primary credential was
//     a passkey, which is multi-factor by itself;
//   - when nothing is enrolled but the login policy forces MFA (for every sign-in, or for local
//     ones and the user signed in with a password), some second factor is verified.
//
// It fails closed: if any of the reads fails, the session may not finalize. A refusal comes with
// the reason, for the log.
func (p *AuthProxy) sessionMayFinalize(ctx context.Context, sessionID string) (bool, string) {
	if sessionID == "" {
		return false, "no session id"
	}
	ctx, cancel := context.WithTimeout(ctx, finalizeCheckTimeout)
	defer cancel()

	session, ok := p.fetchFinalizeSession(ctx, sessionID)
	if !ok {
		return false, "reading the session failed"
	}
	f := session.Factors
	if f.User.VerifiedAt == "" || f.User.ID == "" {
		return false, "the session names no user"
	}
	if sessionExpired(session.ExpirationDate) {
		return false, "the session has expired"
	}
	if !f.primaryCredentialVerified() {
		return false, "no primary credential verified"
	}
	if f.passkeyVerified() {
		return true, ""
	}

	methods, ok := p.authenticationMethods(ctx, f.User.ID)
	if !ok {
		return false, "reading the user's authentication methods failed"
	}
	if hasSecondFactor(methods) {
		if f.enrolledSecondFactorVerified(methods) {
			return true, ""
		}
		return false, "an enrolled second factor is not verified"
	}

	forceMfa, forceMfaLocalOnly, ok := p.mfaPolicy(ctx, f.User.OrganizationID)
	if !ok {
		return false, "reading the login policy failed"
	}
	mfaRequired := forceMfa || (forceMfaLocalOnly && f.Intent.VerifiedAt == "" && f.Password.VerifiedAt != "")
	if !mfaRequired {
		return true, ""
	}
	if f.TOTP.VerifiedAt != "" || f.OTPEmail.VerifiedAt != "" || f.OTPSMS.VerifiedAt != "" || f.WebAuthN.VerifiedAt != "" {
		return true, ""
	}
	return false, "the login policy requires a second factor"
}

func (p *AuthProxy) fetchFinalizeSession(ctx context.Context, sessionID string) (finalizeSession, bool) {
	body, status, err := p.proxyJSON(ctx, http.MethodGet, "/v2/sessions/"+url.PathEscape(sessionID), nil)
	if err != nil || status != http.StatusOK {
		return finalizeSession{}, false
	}
	var parsed struct {
		Session finalizeSession `json:"session"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return finalizeSession{}, false
	}
	return parsed.Session, true
}

// passkeyMethod is a passkey, as Zitadel's ListAuthenticationMethodTypes names it.
const passkeyMethod = "AUTHENTICATION_METHOD_TYPE_PASSKEY"

// passkeyVerified reports whether the session verified a passkey, which is multi-factor by itself.
func (f sessionFactors) passkeyVerified() bool {
	return f.WebAuthN.VerifiedAt != "" && f.WebAuthN.UserVerified
}

// primaryCredentialVerified reports whether the session verified a credential a sign-in can start
// from: a password, an identity provider or a passkey.
func (f sessionFactors) primaryCredentialVerified() bool {
	return f.Password.VerifiedAt != "" || f.Intent.VerifiedAt != "" || f.passkeyVerified()
}

// enrolledSecondFactorVerified reports whether the session verified a second factor of a kind
// listed in methods.
func (f sessionFactors) enrolledSecondFactorVerified(methods map[string]bool) bool {
	return (methods["AUTHENTICATION_METHOD_TYPE_TOTP"] && f.TOTP.VerifiedAt != "") ||
		(methods["AUTHENTICATION_METHOD_TYPE_OTP_EMAIL"] && f.OTPEmail.VerifiedAt != "") ||
		(methods["AUTHENTICATION_METHOD_TYPE_OTP_SMS"] && f.OTPSMS.VerifiedAt != "") ||
		(methods["AUTHENTICATION_METHOD_TYPE_U2F"] && f.WebAuthN.VerifiedAt != "")
}

// hasSecondFactor reports whether methods lists a second factor.
func hasSecondFactor(methods map[string]bool) bool {
	for m := range methods {
		if secondFactorMethods[m] {
			return true
		}
	}
	return false
}

// sessionMayChangeMethods reports whether a session has authenticated its user well enough to
// change how that user signs in. It takes what signing in takes: a primary credential and, once
// the user has a second factor or a passkey, one of those as well. A user who has neither sets up
// the first one on the primary credential alone, which is what a login policy that requires MFA
// asks of them. It fails closed when a read fails.
func (p *AuthProxy) sessionMayChangeMethods(ctx context.Context, sessionID, userID string) bool {
	session, ok := p.fetchFinalizeSession(ctx, sessionID)
	if !ok || sessionExpired(session.ExpirationDate) {
		return false
	}
	f := session.Factors
	if f.User.ID != userID || !f.primaryCredentialVerified() {
		return false
	}
	if f.passkeyVerified() {
		return true
	}
	methods, ok := p.authenticationMethods(ctx, userID)
	if !ok {
		return false
	}
	if hasSecondFactor(methods) {
		return f.enrolledSecondFactorVerified(methods)
	}
	return !methods[passkeyMethod]
}

// authenticationMethods returns the authentication method types the user has enrolled.
func (p *AuthProxy) authenticationMethods(ctx context.Context, userID string) (map[string]bool, bool) {
	body, status, err := p.proxyJSON(ctx, http.MethodGet, zitadelUserPath(userID)+"/authentication_methods", nil)
	if err != nil || status != http.StatusOK {
		return nil, false
	}
	var parsed struct {
		AuthMethodTypes []string `json:"authMethodTypes"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, false
	}
	methods := map[string]bool{}
	for _, m := range parsed.AuthMethodTypes {
		methods[m] = true
	}
	return methods, true
}

// mfaPolicy reads the login policy that applies to the user's organization.
func (p *AuthProxy) mfaPolicy(ctx context.Context, orgID string) (forceMfa, forceMfaLocalOnly, ok bool) {
	path := "/v2/settings/login"
	if orgID != "" {
		path += "?" + url.Values{"ctx.orgId": {orgID}}.Encode()
	}
	body, status, err := p.proxyJSON(ctx, http.MethodGet, path, nil)
	if err != nil || status != http.StatusOK {
		return false, false, false
	}
	var parsed struct {
		Settings struct {
			ForceMfa          bool `json:"forceMfa"`
			ForceMfaLocalOnly bool `json:"forceMfaLocalOnly"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false, false, false
	}
	return parsed.Settings.ForceMfa, parsed.Settings.ForceMfaLocalOnly, true
}

// sessionExpired reports whether a session's expirationDate has passed. An absent or unparseable
// date means the session has no expiry set.
func sessionExpired(expirationDate string) bool {
	if expirationDate == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, expirationDate)
	if err != nil {
		return false
	}
	return !t.After(time.Now())
}
