// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"github.com/michielvha/stackweaver/core/models"
)

// --- OIDC Proxy Endpoints (A2) ---

// Authorize handles GET /auth/oidc/authorize.
// Intercepts Zitadel's 302 redirect, extracts the authRequest ID, and returns JSON (DR-2 Option A).
func (p *AuthProxy) Authorize(c *gin.Context) {
	if !p.browserSignInConfigured() {
		respondError(c, http.StatusServiceUnavailable, "browser sign-in is not configured")
		return
	}

	// The API runs the code flow as the BFF client: the request Zitadel receives carries the
	// BFF's client id, redirect URI, state, nonce and PKCE challenge, whatever the caller sent.
	// Only the caller's prompt, login hint, locale and organization scope pass through.
	callerParams := c.Request.URL.Query()
	binding, errBinding := randomURLToken()
	state, errState := randomURLToken()
	nonce, errNonce := randomURLToken()
	verifier, errVerifier := randomURLToken()
	if errBinding != nil || errState != nil || errNonce != nil || errVerifier != nil {
		respondError(c, http.StatusInternalServerError, "could not start sign-in")
		return
	}
	params := url.Values{
		"client_id":             {p.config.BFFClientID},
		"redirect_uri":          {p.signInRedirectURI()},
		"response_type":         {"code"},
		"scope":                 {bffScope(callerParams.Get("scope"))},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {pkceChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	for _, key := range []string{"prompt", "login_hint", "ui_locales"} {
		if v := callerParams.Get(key); v != "" {
			params.Set(key, v)
		}
	}
	// max_age asks for a recent authentication. It is kept with the transaction, so the ID token's
	// auth_time can be held to it at redemption.
	var maxAge *int
	if v := callerParams.Get("max_age"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			respondError(c, http.StatusBadRequest, "max_age must be a non-negative number of seconds")
			return
		}
		maxAge = &n
		params.Set("max_age", v)
	}

	// Dispatch on auth-request ID prefix (A2.1) happens after Zitadel returns the redirect.
	zitadelPath := "/oauth/v2/authorize?" + params.Encode()
	_, statusCode, respHeaders, err := p.proxyRequest(c.Request.Context(), http.MethodGet, zitadelPath, nil, "")
	if err != nil {
		logger.Errorf("Failed to proxy authorize request: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to reach identity provider")
		return
	}

	// DR-2: Intercept the 302 redirect from Zitadel
	if statusCode == http.StatusFound || statusCode == http.StatusSeeOther {
		location := respHeaders.Get("Location")
		if location == "" {
			respondError(c, http.StatusBadGateway, "identity provider returned redirect without Location header")
			return
		}

		parsedLocation, err := url.Parse(location)
		if err != nil {
			respondError(c, http.StatusBadGateway, "identity provider returned invalid redirect URL")
			return
		}

		authRequestID := parsedLocation.Query().Get("authRequest")
		if authRequestID == "" {
			// Might be an error redirect or an unsupported flow
			respondError(c, http.StatusBadRequest, "no auth request ID in redirect")
			return
		}

		// A2.1: Prefix dispatch - reject SAML and Device flows
		if strings.HasPrefix(authRequestID, "saml_") {
			respondError(c, http.StatusBadRequest, "SAML authentication is not supported by this login UI")
			return
		}
		if strings.HasPrefix(authRequestID, "device_") {
			respondError(c, http.StatusBadRequest, "Device Authorization Grant is not supported by this login UI")
			return
		}

		// Keep the sign-in's secrets server-side until its code comes back, bound to this browser.
		now := time.Now()
		if err := p.config.LoginTransactions.CreateLoginTransaction(&models.LoginTransaction{
			MaxAgeSeconds:  maxAge,
			State:          state,
			Nonce:          nonce,
			CodeVerifier:   verifier,
			BrowserBinding: binding,
			CreatedAt:      now,
			ExpiresAt:      now.Add(loginTransactionTTL),
		}); err != nil {
			logger.Errorf("auth proxy: storing login transaction: %s", failure.Class(err))
			respondError(c, http.StatusInternalServerError, "could not start sign-in")
			return
		}
		setLoginBindingCookie(c, state, binding, int(loginTransactionTTL.Seconds()))

		// Extract OIDC parameters from the original request to return to the SPA
		response := AuthorizeParamsResponse{
			AuthRequest: authRequestID,
		}

		// Pass through relevant parameters the SPA needs
		if loginHint := params.Get("login_hint"); loginHint != "" {
			response.LoginHint = loginHint
		}
		if prompt := params.Get("prompt"); prompt != "" {
			response.Prompt = prompt
		}
		if scope := params.Get("scope"); scope != "" {
			response.Scope = scope
		}

		// Parse org scope from scope parameter or organization query param
		if org := callerParams.Get("organization"); org != "" {
			response.Organization = org
		} else if scope := params.Get("scope"); scope != "" {
			// Check for urn:zitadel:iam:org:id: or urn:zitadel:iam:org:domain:primary: scopes
			for s := range strings.FieldsSeq(scope) {
				if orgID, found := strings.CutPrefix(s, "urn:zitadel:iam:org:id:"); found {
					response.OrganizationID = orgID
				} else if domain, found := strings.CutPrefix(s, "urn:zitadel:iam:org:domain:primary:"); found {
					response.OrganizationDomain = domain
				}
			}
		}

		c.JSON(http.StatusOK, response)
		return
	}

	// If Zitadel returned something other than a redirect, return a sanitized error.
	// Don't pass through raw Zitadel responses - they may contain internal hostnames or HTML.
	respondError(c, statusCode, "authorization request failed")
}

// JWKSProxy handles GET /auth/oidc/keys.
// Proxies the JWKS endpoint from Zitadel.
func (p *AuthProxy) JWKSProxy(c *gin.Context) {
	respBody, statusCode, _, err := p.proxyRequest(c.Request.Context(), http.MethodGet, "/oauth/v2/keys", nil, "")
	if err != nil {
		logger.Errorf("Failed to proxy JWKS: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to fetch keys from identity provider")
		return
	}
	c.Data(statusCode, "application/json", respBody)
}

// EndSession handles both GET and POST /auth/oidc/end-session.
// GET: OIDC RP-Initiated Logout (browser redirect with query params - per OIDC spec).
// POST: either form-encoded RP-initiated logout, OR OIDC Back-Channel Logout 1.0
// when the body contains a `logout_token` (A6.1, AC-38). Back-channel logouts
// are verified locally against Zitadel's JWKS and do NOT get forwarded upstream;
// the OP is telling the RP to invalidate its own session state.
func (p *AuthProxy) EndSession(c *gin.Context) {
	var formData url.Values

	if c.Request.Method == http.MethodGet {
		// OIDC spec uses GET with query params for RP-initiated logout
		formData = c.Request.URL.Query()
	} else {
		if err := c.Request.ParseForm(); err != nil {
			respondError(c, http.StatusBadRequest, "invalid form data")
			return
		}
		formData = c.Request.PostForm

		// Backchannel logout path: presence of logout_token signals the OP is
		// notifying the RP that a session was terminated server-side. Verify
		// the JWT locally; do not forward to Zitadel.
		if token := formData.Get("logout_token"); token != "" {
			p.handleBackchannelLogout(c, token)
			return
		}
	}

	respBody, statusCode, location, err := p.endSessionAtZitadel(c.Request.Context(), formData)
	if err != nil {
		logger.Errorf("Failed to proxy end session: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to end session with identity provider")
		return
	}

	// If Zitadel returns a redirect (302), follow it (redirect the browser).
	// Round 25 Wave 5 (item 5 / Round 23 Finding 5): defense-in-depth
	// host allowlist. The primary control is Zitadel's
	// `post_logout_redirect_uri` allowlist, but a misconfigured
	// allowlist (wildcard / accidentally permissive) would let an
	// attacker craft a logout URL that bounces the browser to an
	// arbitrary host with our origin as the redirect issuer. We
	// validate the host before forwarding.
	if location != "" {
		if p.allowPostLogoutRedirect(location) {
			c.Redirect(statusCode, location)
			return
		}
		// Refuse the redirect - return a benign success body so
		// the SPA can render its own logout-done page.
		logger.Warnf("EndSession: refusing a post-logout redirect to a host the proxy does not allow")
		c.JSON(http.StatusOK, LoggedOutResponse{LoggedOut: true})
		return
	}

	c.Data(statusCode, "application/json", respBody)
}

// endSessionAtZitadel sends an RP-initiated logout to Zitadel's end_session endpoint and returns
// its answer, with the redirect Zitadel sent the browser to (empty when it did not redirect). It
// sends no PAT: the request names the session by id_token_hint or the client by client_id, not the
// service account.
func (p *AuthProxy) endSessionAtZitadel(ctx context.Context, form url.Values) (body []byte, status int, location string, err error) {
	reqURL := p.zitadelURL("/oidc/v1/end_session")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, "", failure.Wrap("building the end session request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range p.parsedHeaders() {
		req.Header.Set(k, v)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, "", failure.Wrap("sending the end session request", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		location = resp.Header.Get("Location")
	}
	return body, resp.StatusCode, location, nil
}

// allowPostLogoutRedirect reports whether the given absolute or
// relative URL is on the post-logout host allowlist. Relative paths
// are always allowed (same-origin). Absolute URLs must match either
// PublicFrontendURL's host or a host listed in PostLogoutAllowedHosts.
// Round 25 Wave 5 (item 5 / Round 23 Finding 5).
func (p *AuthProxy) allowPostLogoutRedirect(location string) bool {
	if location == "" {
		return false
	}
	// Round 27 (HIGH-4 / Round 26 HIGH-4 re-confirmed): reject any
	// Location containing backslash, leading `//`, or other shape that
	// browsers normalise to a scheme-relative cross-origin redirect.
	// `url.Parse("/\\evil.com/x")` returns Scheme="" Host="" so the
	// relative-path branch below would accept it; browsers (Chrome,
	// Firefox) then collapse `\` → `/` in the Location header and
	// navigate to `//evil.com/...` which is scheme-relative cross-origin.
	// Same hazard for `///foo` (three or more leading slashes):
	// browsers may treat the first two slashes as protocol-relative.
	if strings.ContainsRune(location, '\\') {
		return false
	}
	if strings.HasPrefix(location, "//") {
		return false
	}
	parsed, err := url.Parse(location)
	if err != nil {
		return false
	}
	// Relative path (no scheme + no host) is always same-origin.
	if parsed.Scheme == "" && parsed.Host == "" {
		return true
	}
	target := strings.ToLower(parsed.Host)
	if target == "" {
		return false
	}
	// Allowed: PublicFrontendURL's host.
	if pf := strings.TrimRight(p.config.PublicFrontendURL, "/"); pf != "" {
		if pfu, err := url.Parse(pf); err == nil && pfu.Host != "" {
			if strings.ToLower(pfu.Host) == target {
				return true
			}
		}
	}
	// Allowed: anything in the configured extra-hosts list.
	for _, h := range p.config.PostLogoutAllowedHosts {
		if strings.ToLower(strings.TrimSpace(h)) == target {
			return true
		}
	}
	return false
}

// OIDCDiscovery handles GET /.well-known/openid-configuration for the auth proxy.
// Rewrites Zitadel's discovery document to point to the proxy endpoints.
func (p *AuthProxy) OIDCDiscovery(c *gin.Context) {
	respBody, statusCode, _, err := p.proxyRequest(c.Request.Context(), http.MethodGet, "/.well-known/openid-configuration", nil, "")
	if err != nil {
		logger.Errorf("Failed to proxy OIDC discovery: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to fetch OIDC configuration from identity provider")
		return
	}

	if statusCode != http.StatusOK {
		c.Data(statusCode, "application/json", respBody)
		return
	}

	// Rewrite the issuer and endpoint URLs to point to the proxy
	var discovery map[string]any
	if err := json.Unmarshal(respBody, &discovery); err != nil {
		c.Data(statusCode, "application/json", respBody)
		return
	}

	// AUD-113: the discovery document advertises this api's OIDC endpoints to
	// every client that fetches it, so its base must never come from a forgeable
	// header. Use the configured PublicAPIBaseURL unconditionally when set; only
	// fall back to the (now allowlist-gated) request-derived base in dev.
	publicBase := strings.TrimRight(p.config.PublicAPIBaseURL, "/")
	if publicBase == "" {
		publicBase = p.getPublicBaseURL(c)
	}
	discovery["issuer"] = publicBase
	discovery["authorization_endpoint"] = publicBase + "/auth/oidc/authorize"
	discovery["jwks_uri"] = publicBase + "/auth/oidc/keys"
	// The proxy redeems no code and answers no userinfo for a browser: the API is the only
	// client, redeeming at Zitadel itself, so those endpoints are not advertised.
	delete(discovery, "token_endpoint")
	delete(discovery, "userinfo_endpoint")
	discovery["end_session_endpoint"] = publicBase + "/auth/oidc/end-session"

	c.JSON(http.StatusOK, discovery)
}

// --- Auth Request Endpoints (A3) ---

// GetAuthRequest handles GET /auth/oidc/auth-requests/:id.
// Returns the auth request details from Zitadel.
func (p *AuthProxy) GetAuthRequest(c *gin.Context) {
	authRequestID := c.Param("id")
	if authRequestID == "" {
		respondError(c, http.StatusBadRequest, "auth request ID is required")
		return
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodGet, "/v2/oidc/auth_requests/"+url.PathEscape(authRequestID), nil)
	if err != nil {
		logger.Errorf("Failed to get auth request: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to get auth request from identity provider")
		return
	}
	c.Data(statusCode, "application/json", respBody)
}

// FinalizeAuthRequest handles POST /auth/oidc/finalize.
// Links a session to an auth request and returns the callback URL.
func (p *AuthProxy) FinalizeAuthRequest(c *gin.Context) {
	var req struct {
		AuthRequestID string `json:"authRequestId"`
		SessionID     string `json:"sessionId"`
		SessionToken  string `json:"sessionToken"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	// If session token not provided in body, try to get it from the cookie
	cookieEntry := p.findSessionEntry(c, req.SessionID)
	if req.SessionToken == "" && cookieEntry != nil {
		req.SessionToken = cookieEntry.Token
	}

	if req.SessionToken == "" {
		respondError(c, http.StatusBadRequest, "session token is required")
		return
	}

	// F-sec-7 (Audit Round 20): a decoy session must not progress
	// through finalize. Forwarding to Zitadel would 404 (the decoy id
	// has no real session), and that 404 is distinguishable from a
	// real session-without-password's 412 PreconditionFailed - an
	// attacker who skipped UpdateSession and called finalize directly
	// could enumerate users by status divergence. Mirror Zitadel's
	// "session not authenticated" precondition shape.
	if cookieEntry != nil && cookieEntry.Decoy {
		c.Data(http.StatusPreconditionFailed, "application/json", buildDecoyFinalizePreconditionResponse())
		return
	}

	// Zitadel finalizes any session the login client presents and leaves it to the client to
	// decide whether the session is authenticated enough. This login client runs in the browser,
	// so the decision is made here: a session that has not proven who the user is gets the same
	// answer a decoy session does.
	if ok, reason := p.sessionMayFinalize(c.Request.Context(), req.SessionID); !ok {
		p.warnf("auth proxy: refusing to finalize an auth request: %s", reason)
		c.Data(http.StatusPreconditionFailed, "application/json", buildDecoyFinalizePreconditionResponse())
		return
	}

	zitadelReq := map[string]any{
		"session": map[string]any{
			"sessionId":    req.SessionID,
			"sessionToken": req.SessionToken,
		},
	}

	respBody, statusCode, err := p.proxyJSON(c.Request.Context(), http.MethodPost, "/v2/oidc/auth_requests/"+url.PathEscape(req.AuthRequestID), zitadelReq)
	if err != nil {
		logger.Errorf("Failed to finalize auth request: %s", failure.Class(err))
		respondError(c, http.StatusBadGateway, "failed to finalize auth request with identity provider")
		return
	}
	c.Data(statusCode, "application/json", respBody)
}
