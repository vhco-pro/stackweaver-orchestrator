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
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
)

// --- IdP Proxy (A5) ---

// StartIdP handles POST /auth/idp/start.
func (p *AuthProxy) StartIdP(c *gin.Context) {
	var reqBody map[string]any
	if err := c.ShouldBindJSON(&reqBody); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	// IdP success/failure pages live on the SPA, not the api. Build URLs from
	// the frontend base (config.PublicFrontendURL or, in same-origin
	// deployments, the api's own host) - using the api host directly here
	// would 404 the user when the SPA is on a different domain.
	frontendBase := p.getFrontendBaseURL(c)
	idpID, _ := reqBody["idpId"].(string)
	if idpID == "" {
		respondError(c, http.StatusBadRequest, "idpId is required")
		return
	}

	reqBody["urls"] = map[string]string{
		"successUrl": frontendBase + "/login/idp/" + idpID + "/process",
		"failureUrl": frontendBase + "/login/idp/" + idpID + "/failure",
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, "/v2/idp_intents", reqBody)
	if err != nil {
		logger.Errorf("Failed to start IdP flow: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to start identity provider flow")
		return
	}
	c.Data(statusCode, "application/json", respBody)
}

// CompleteIdP handles POST /auth/idp/complete/:intentId.
func (p *AuthProxy) CompleteIdP(c *gin.Context) {
	intentID := c.Param("intentId")
	if intentID == "" {
		respondError(c, http.StatusBadRequest, "intent ID is required")
		return
	}

	var reqBody map[string]any
	if err := c.ShouldBindJSON(&reqBody); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, "/v2/idp_intents/"+url.PathEscape(intentID), reqBody)
	if err != nil {
		logger.Errorf("Failed to complete IdP flow: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to complete identity provider flow")
		return
	}
	c.Data(statusCode, "application/json", respBody)
}

// ListIdpProviders handles GET /auth/idp/providers.
//
// Returns the set of identity providers that should be rendered as login buttons.
// Zitadel's canonical endpoint for this is GET /v2/settings/login/idps (part of
// the settings service) - it returns `{details, identityProviders:[...]}`. The
// earlier plan entry that targeted POST /v2/idps/search was wrong for v4 (that
// path returns 405). The response is adapted to `{result: [...]}` so the
// frontend reader (which expects a `result` array) doesn't need to track the
// Zitadel response-key naming.
func (p *AuthProxy) ListIdpProviders(c *gin.Context) {
	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodGet, "/v2/settings/login/idps", nil)
	if err != nil {
		logger.Errorf("Failed to list IdP providers: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to list identity providers")
		return
	}

	if statusCode != http.StatusOK {
		c.Data(statusCode, "application/json", respBody)
		return
	}

	// Rewrite {identityProviders:[...]} → {result:[...]} for the frontend.
	var wrapper struct {
		IdentityProviders json.RawMessage `json:"identityProviders"`
	}
	if err := json.Unmarshal(respBody, &wrapper); err != nil {
		// Unexpected shape - forward unchanged and let the frontend handle it.
		c.Data(statusCode, "application/json", respBody)
		return
	}
	if len(wrapper.IdentityProviders) == 0 {
		c.JSON(http.StatusOK, ResultPassthroughResponse{Result: []any{}})
		return
	}
	c.Data(http.StatusOK, "application/json",
		[]byte(`{"result":`+string(wrapper.IdentityProviders)+`}`))
}

// --- User Management Proxy (A6) ---

// CreateUser handles POST /auth/users.
// loginPolicyFields is the subset of Zitadel's login settings the proxy decides on.
type loginPolicyFields struct {
	AllowRegister          bool `json:"allowRegister"`
	AllowDomainDiscovery   bool `json:"allowDomainDiscovery"`
	IgnoreUnknownUsernames bool `json:"ignoreUnknownUsernames"`
}

// loginSettings reads the login policy, uncached, for orgID, or without an org context when
// orgID is empty, which Zitadel resolves to the login-service user's own org. Every caller makes
// a security decision on the answer, and a stale cached allow would keep a bypass open, so this
// never reads the settings cache.
func (p *AuthProxy) loginSettings(ctx context.Context, orgID string) (loginPolicyFields, error) {
	path := "/v2/settings/login"
	if orgID != "" {
		path += "?ctx.orgId=" + url.QueryEscape(orgID)
	}
	body, status, err := p.proxyJSON(ctx, http.MethodGet, path, nil)
	if err != nil {
		return loginPolicyFields{}, failure.Wrap("reading login settings", err)
	}
	if status != http.StatusOK {
		return loginPolicyFields{}, failure.Status("reading login settings: status", status)
	}
	// The settings response is wrapped in `{"settings": {...}}`.
	var wrapper struct {
		Settings json.RawMessage `json:"settings"`
	}
	if err := json.Unmarshal(body, &wrapper); err != nil || len(wrapper.Settings) == 0 {
		return loginPolicyFields{}, failure.New("reading login settings: missing settings envelope")
	}
	var fields loginPolicyFields
	if err := json.Unmarshal(wrapper.Settings, &fields); err != nil {
		return loginPolicyFields{}, failure.Wrap("decoding login settings", err)
	}
	return fields, nil
}

// registrationAllowed reports whether the login policy of orgID (empty: the login-service
// user's org) permits self-registration. Any error reading it yields false, so the public
// registration endpoint fails closed (AUD-120).
func (p *AuthProxy) registrationAllowed(ctx context.Context, orgID string) bool {
	fields, err := p.loginSettings(ctx, orgID)
	return err == nil && fields.AllowRegister
}

// errUnresolvableOrg means the registration body named an org the proxy cannot pin down.
var errUnresolvableOrg = failure.New("the organization in the registration request cannot be resolved")

// resolveRegistrationOrg returns the org a registration would create the user in (#829 D4), so
// the gate checks the same org Zitadel creates in. A body without `organization` returns "" (the
// login-service user's org, Zitadel's default). An `orgDomain` is resolved to exactly one active
// org whose primary domain it is (a primary domain is always verified), and the body is rewritten
// to that `orgId`, so the domain cannot resolve differently at creation. Anything else is
// errUnresolvableOrg.
func (p *AuthProxy) resolveRegistrationOrg(ctx context.Context, body map[string]any) (string, error) {
	raw, present := body["organization"]
	if !present {
		return "", nil
	}
	org, ok := raw.(map[string]any)
	if !ok {
		return "", errUnresolvableOrg
	}
	orgID, _ := org["orgId"].(string)
	orgDomain, _ := org["orgDomain"].(string)
	orgID, orgDomain = strings.TrimSpace(orgID), strings.ToLower(strings.TrimSpace(orgDomain))
	switch {
	case orgID != "" && orgDomain == "" && len(org) == 1:
		return orgID, nil
	case orgDomain != "" && orgID == "" && len(org) == 1:
		id, err := p.orgByPrimaryDomain(ctx, orgDomain)
		if err != nil {
			return "", err
		}
		body["organization"] = map[string]any{"orgId": id}
		return id, nil
	default:
		return "", errUnresolvableOrg
	}
}

// orgByPrimaryDomain finds the single active org whose primary domain is domain.
func (p *AuthProxy) orgByPrimaryDomain(ctx context.Context, domain string) (string, error) {
	query := map[string]any{"queries": []map[string]any{{"domainQuery": map[string]any{
		"domain": domain, "method": "TEXT_QUERY_METHOD_EQUALS",
	}}}}
	respBody, status, err := p.proxyJSON(ctx, http.MethodPost, "/v2/organizations/_search", query)
	if err != nil || status != http.StatusOK {
		return "", errUnresolvableOrg
	}
	var parsed struct {
		Result []struct {
			ID            string `json:"id"`
			State         string `json:"state"`
			PrimaryDomain string `json:"primaryDomain"`
		} `json:"result"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", errUnresolvableOrg
	}
	var match string
	for _, o := range parsed.Result {
		if o.State != "ORGANIZATION_STATE_ACTIVE" || !strings.EqualFold(o.PrimaryDomain, domain) {
			continue
		}
		if match != "" {
			return "", errUnresolvableOrg
		}
		match = o.ID
	}
	if match == "" {
		return "", errUnresolvableOrg
	}
	return match, nil
}

func (p *AuthProxy) CreateUser(c *gin.Context) {
	// AUD-120: this endpoint is on the unauthenticated /auth surface and forwards to Zitadel
	// with the admin PAT. Honor the operator's login policy - without this an operator who
	// disabled self-registration is bypassed (bounded only by the per-IP rate limiter).
	//
	// #829 D4: the policy checked is the one of the org the user would be created in, so a caller
	// cannot pass a permissive org for the check and create the user in a closed one.
	var reqBody map[string]any
	if err := c.ShouldBindJSON(&reqBody); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}
	if intentID, intentToken, ok := intentFields(reqBody); ok {
		// #829 D5 (Q8, Q9): an SSO account comes only from an IdP login the proxy redeems with
		// Zitadel. It bypasses the allowRegister gate, because the IdP being offered for login
		// with user creation allowed is the operator's consent.
		body, status, msg := p.registrationFromIntent(c.Request.Context(), intentID, intentToken)
		if status != 0 {
			respondError(c, status, msg)
			return
		}
		reqBody = body
	} else {
		orgID, err := p.resolveRegistrationOrg(c.Request.Context(), reqBody)
		if err != nil || !p.registrationAllowed(c.Request.Context(), orgID) {
			respondError(c, http.StatusForbidden, "self-registration is disabled")
			return
		}

		// #829 AC7: this endpoint is anonymous, so only allowlisted fields reach Zitadel. A
		// caller-supplied returnCode would hand over the verification code, isVerified would
		// verify an address nobody proved they own, a sendCode.urlTemplate would point the
		// verification link at the caller's host, and idpLinks, hashedPassword, totpSecret or
		// metadata would attach identity data. The email object keeps only the address, so
		// Zitadel's default branch delivers the code itself.
		reqBody = allowlistedRegistration(reqBody)

		// In return_code mode (development only), inject email.returnCode (DR-6). The
		// verification branch of SetHumanEmail is a proto oneof; the allowlist removed the others.
		if p.config.NotificationMode == NotificationModeReturnCode {
			if email, ok := reqBody["email"].(map[string]any); ok {
				email["returnCode"] = map[string]any{}
			}
		}
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, "/v2/users/human", reqBody)
	if err != nil {
		logger.Errorf("Failed to create user: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to create user with identity provider")
		return
	}
	if statusCode >= 200 && statusCode < 300 {
		var created struct {
			UserID string `json:"userId"`
		}
		if json.Unmarshal(respBody, &created) == nil && created.UserID != "" {
			if err := p.waitForUserActive(c.Request.Context(), created.UserID); err != nil {
				logger.Warnf("Created user %s but it is not yet active on the read side: %s", failure.ID(created.UserID), failure.Class(err))
			}
		}
	}
	c.Data(statusCode, "application/json", respBody)
}

// defaultUserReadyTimeout is how long CreateUser waits for a new user to be
// readable and active. Zitadel projects writes asynchronously; under load the
// lag has been observed past one second.
const defaultUserReadyTimeout = 5 * time.Second

// waitForUserActive blocks until Zitadel's read side reports userID as
// USER_STATE_ACTIVE, or the timeout passes.
//
// Zitadel is event-sourced: POST /v2/users/human returns once the events are
// written, but every later read (session checks, the token endpoint's user
// lookup) goes through projections that catch up asynchronously. A caller that
// creates a user and immediately signs it in races those projections and sees
// "User could not be found" or "Errors.User.NotActive" at whichever step reads
// first. Waiting here gives every caller read-your-write semantics once,
// instead of each step retrying its own read.
func (p *AuthProxy) waitForUserActive(ctx context.Context, userID string) error {
	ctx, cancel := context.WithTimeout(ctx, p.userReadyTimeout)
	defer cancel()

	delay := 50 * time.Millisecond
	for {
		body, status, err := p.proxyJSON(ctx, http.MethodGet, zitadelUserPath(userID), nil)
		if err == nil && status == http.StatusOK {
			var got struct {
				User struct {
					State string `json:"state"`
				} `json:"user"`
			}
			if json.Unmarshal(body, &got) == nil && got.User.State == "USER_STATE_ACTIVE" {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return failure.Wrap("waiting for the user to become active", ctx.Err())
		case <-time.After(delay):
		}
		delay = min(delay*2, 400*time.Millisecond)
	}
}

// intentFields returns the IdP intent a registration body names, if it names one.
func intentFields(body map[string]any) (id, token string, ok bool) {
	id, _ = body["idpIntentId"].(string)
	token, _ = body["idpIntentToken"].(string)
	id, token = strings.TrimSpace(id), strings.TrimSpace(token)
	return id, token, id != "" || token != ""
}

// registrationFromIntent builds the user to create from a redeemed IdP intent (#829 D5). The
// whole user comes from Zitadel's own `addHumanUser` suggestion; nothing from the request body is
// used, so a caller cannot pair their own IdP login with someone else's email, links or org. It
// returns a non-zero status and message when the intent must not create a user. Retrieving an
// intent does not consume it; the SPA's later createSession idpIntent check does.
func (p *AuthProxy) registrationFromIntent(ctx context.Context, intentID, intentToken string) (map[string]any, int, string) {
	if intentID == "" || intentToken == "" {
		return nil, http.StatusForbidden, "the identity provider login could not be confirmed"
	}
	respBody, status, err := p.proxyJSON(ctx, http.MethodPost, "/v2/idp_intents/"+url.PathEscape(intentID), map[string]any{"idpIntentToken": intentToken})
	if err != nil || status != http.StatusOK {
		return nil, http.StatusForbidden, "the identity provider login could not be confirmed"
	}
	var intent struct {
		UserID         string `json:"userId"`
		IDPInformation struct {
			IDPID    string `json:"idpId"`
			UserName string `json:"userName"`
		} `json:"idpInformation"`
		AddHumanUser map[string]any `json:"addHumanUser"`
	}
	if err := json.Unmarshal(respBody, &intent); err != nil {
		return nil, http.StatusForbidden, "the identity provider login could not be confirmed"
	}
	if intent.UserID != "" {
		return nil, http.StatusConflict, "this identity provider account is already linked to a user; sign in instead"
	}
	if !p.idpAllowsCreation(ctx, intent.IDPInformation.IDPID) {
		return nil, http.StatusForbidden, "this identity provider does not allow creating accounts"
	}
	email, _ := intent.AddHumanUser["email"].(map[string]any)
	address, _ := email["email"].(string)
	if strings.TrimSpace(address) == "" {
		return nil, http.StatusUnprocessableEntity, "the identity provider did not supply an email address"
	}
	exists, err := p.userWithEmailExists(ctx, address)
	if err != nil {
		return nil, http.StatusBadGateway, "failed to check for an existing account"
	}
	if exists {
		return nil, http.StatusConflict, "an account with this email already exists; sign in with your password first"
	}

	// The address is verified only when Zitadel reports that the provider vouched for it.
	// Otherwise Zitadel mails a code to it (its default), or in return_code mode (development only)
	// hands the code back, and the account cannot sign in until the code is entered.
	createEmail := map[string]any{"email": address}
	if vouched, _ := email["isVerified"].(bool); vouched {
		createEmail["isVerified"] = true
	} else if p.config.NotificationMode == NotificationModeReturnCode {
		createEmail["returnCode"] = map[string]any{}
	}
	body := map[string]any{"email": createEmail}
	for _, key := range []string{"username", "profile", "idpLinks"} {
		if v, ok := intent.AddHumanUser[key]; ok {
			body[key] = v
		}
	}
	// Zitadel requires IDPLink.userName (1-200 characters) but leaves it out of the suggestion
	// for some IdP types; fill it from the IdP's user name, else the email.
	linkName := intent.IDPInformation.UserName
	if linkName == "" {
		linkName = address
	}
	if links, ok := body["idpLinks"].([]any); ok {
		for _, l := range links {
			if link, ok := l.(map[string]any); ok {
				if name, _ := link["userName"].(string); strings.TrimSpace(name) == "" {
					link["userName"] = linkName
				}
			}
		}
	}
	return body, 0, ""
}

// idpAllowsCreation reports whether idpID is offered for login and allowed to create users, in
// the login-service user's org, which is where an intent-bound user is created.
func (p *AuthProxy) idpAllowsCreation(ctx context.Context, idpID string) bool {
	if idpID == "" {
		return false
	}
	respBody, status, err := p.proxyJSON(ctx, http.MethodGet, "/v2/settings/login/idps?creationAllowed=true", nil)
	if err != nil || status != http.StatusOK {
		return false
	}
	var list struct {
		IdentityProviders []struct {
			ID string `json:"id"`
		} `json:"identityProviders"`
	}
	if err := json.Unmarshal(respBody, &list); err != nil {
		return false
	}
	for _, idp := range list.IdentityProviders {
		if idp.ID == idpID {
			return true
		}
	}
	return false
}

// userWithEmailExists reports whether any user already has this email (#829 Q13).
func (p *AuthProxy) userWithEmailExists(ctx context.Context, address string) (bool, error) {
	query := map[string]any{"queries": []map[string]any{{"emailQuery": map[string]any{
		"emailAddress": address, "method": "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE",
	}}}}
	respBody, status, err := p.proxyJSON(ctx, http.MethodPost, "/v2/users", query)
	if err != nil {
		return false, failure.Wrap("searching users by email", err)
	}
	if status != http.StatusOK {
		return false, failure.Status("searching users by email: status", status)
	}
	var found struct {
		Result []json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(respBody, &found); err != nil {
		return false, failure.Wrap("decoding the user search", err)
	}
	return len(found.Result) > 0, nil
}

// allowlistedRegistration keeps the registration fields the SPA sends (Register.tsx): username,
// the names, the email address, the chosen password, and the organization (already resolved to
// an orgId by resolveRegistrationOrg). Everything else is dropped.
func allowlistedRegistration(in map[string]any) map[string]any {
	out := map[string]any{}
	if v, ok := in["username"].(string); ok && v != "" {
		out["username"] = v
	}
	if profile := pickFields(in["profile"], "givenName", "familyName", "displayName"); profile != nil {
		out["profile"] = profile
	}
	if email, ok := in["email"].(map[string]any); ok {
		if addr, ok := email["email"].(string); ok {
			out["email"] = map[string]any{"email": addr}
		}
	}
	if password := pickFields(in["password"], "password", "changeRequired"); password != nil {
		out["password"] = password
	}
	if org, ok := in["organization"]; ok {
		out["organization"] = org
	}
	return out
}

// pickFields returns the named keys of an object, or nil when it is not an object or has none.
func pickFields(v any, keys ...string) map[string]any {
	obj, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	for _, k := range keys {
		if val, ok := obj[k]; ok {
			out[k] = val
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
