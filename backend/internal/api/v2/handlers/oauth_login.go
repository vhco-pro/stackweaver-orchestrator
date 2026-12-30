// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/redis/go-redis/v9"
)

// OAuth login (login.v1) - implements the `terraform login <host>` flow.
//
// Terraform discovers `login.v1` via /.well-known/terraform.json, opens the
// system browser at the SPA `authz` page (/oauth/authorize), and binds a
// loopback listener. The SPA - using the authenticated in-browser session -
// calls MintCode (POST /api/v2/oauth/authorize, Bearer) to obtain a one-time
// authorization code, then redirects the browser to Terraform's loopback
// `redirect_uri`. Terraform then exchanges that code at the public Token
// endpoint (POST /api/v2/oauth/token) using PKCE, receiving a TFE-style API
// token.
//
// PKCE (S256) binds the browser-issued code to the CLI process that started
// the flow, so an intercepted code is useless without the matching verifier.
const (
	// oauthClientID is the client identifier advertised in discovery. Terraform
	// echoes it back; we reject anything else.
	oauthClientID = "terraform-cli"

	// oauthLoopbackMinPort / oauthLoopbackMaxPort bound the loopback redirect
	// ports advertised in discovery ("ports": [10000, 10010]).
	oauthLoopbackMinPort = 10000
	oauthLoopbackMaxPort = 10010

	// oauthCodeTTL is how long a minted authorization code stays valid before
	// it must be exchanged. Short by design - the CLI exchanges immediately.
	oauthCodeTTL = 60 * time.Second

	// oauthCodeKeyPrefix namespaces authorization codes in Redis.
	oauthCodeKeyPrefix = "oauth:authcode:"

	// oauthTokenName is the description applied to tokens minted via CLI login.
	oauthTokenName = "terraform login"
)

// userTokenCreator mints the API token an exchanged code is answered with. *apikey.Service is it.
type userTokenCreator interface {
	CreateUserToken(userID uuid.UUID, name string, expiresAt *time.Time) (*models.APIKey, string, error)
}

// OAuthLoginHandler serves the login.v1 endpoints.
type OAuthLoginHandler struct {
	apiKeyService userTokenCreator
	authService   *auth.Service
	redis         *redis.Client
	codeKeys      crypto.SigningKeys
}

// NewOAuthLoginHandler constructs the handler. `redisClient` backs the
// short-lived one-time authorization-code store; the entries are signed with a key derived from
// the installation's signing keys.
func NewOAuthLoginHandler(apiKeyService *apikey.Service, authService *auth.Service, redisClient *redis.Client, encryptionKey []byte, signingKeys crypto.SigningKeys) *OAuthLoginHandler {
	var keys crypto.SigningKeys
	if signingKeys == nil {
		keys = crypto.FixedSigningKey(loginCodeKey(encryptionKey))
	} else {
		keys = deriveSigningKeys(signingKeys, loginCodeKeyLabel, randomProxyKey())
	}
	return &OAuthLoginHandler{
		apiKeyService: apiKeyService,
		authService:   authService,
		redis:         redisClient,
		codeKeys:      keys,
	}
}

// mintCodeRequest is the JSON body the SPA sends to MintCode.
type mintCodeRequest struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	State               string `json:"state"`
}

// MintCode handles POST /api/v2/oauth/authorize.
//
// Authenticated (Bearer) - registered on the root router with an explicit
// AuthMiddleware so it bypasses the org-resolution wall (the flow is
// org-agnostic; the resulting token is user-bound), followed by
// InteractiveOnly so that only a signed-in session, never an API token, can
// start it. Validates the PKCE
// challenge and loopback redirect, mints a single-use code bound to the
// caller's user, stores it signed in Redis with a short TTL, and returns it.
func (h *OAuthLoginHandler) MintCode(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "User not authenticated")
		return
	}

	var req mintCodeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid request body")
		return
	}

	if req.ClientID != oauthClientID {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Unsupported client_id")
		return
	}

	if req.CodeChallengeMethod != "S256" || req.CodeChallenge == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "code_challenge_method must be S256 with a non-empty code_challenge")
		return
	}

	if !validLoopbackRedirect(req.RedirectURI) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "redirect_uri must be a loopback address on an advertised port")
		return
	}

	code, err := generateAuthCode()
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to generate authorization code")
		return
	}

	payload, err := sealLoginCode(h.codeKeys, storedAuthCode{
		Code:          code,
		UserID:        user.ID.String(),
		CodeChallenge: req.CodeChallenge,
		RedirectURI:   req.RedirectURI,
		ClientID:      req.ClientID,
		ExpiresAt:     time.Now().Add(oauthCodeTTL).Unix(),
	})
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to encode authorization code")
		return
	}

	if err := h.redis.Set(c.Request.Context(), oauthCodeKeyPrefix+code, payload, oauthCodeTTL).Err(); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to persist authorization code")
		return
	}

	c.JSON(http.StatusOK, AuthorizationCodeResponse{Code: code, State: req.State})
}

// Token handles POST /api/v2/oauth/token.
//
// Public (no Bearer) - the CLI has no session yet. Authentication is provided
// by the one-time code plus the PKCE verifier. Errors use the RFC 6749 OAuth
// shape (`{"error": "..."}`). On success returns a TFE-style API token.
func (h *OAuthLoginHandler) Token(c *gin.Context) {
	grantType := c.PostForm("grant_type")
	code := c.PostForm("code")
	verifier := c.PostForm("code_verifier")
	redirectURI := c.PostForm("redirect_uri")

	if grantType != "authorization_code" {
		writeOAuthError(c, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	if code == "" || verifier == "" {
		writeOAuthError(c, http.StatusBadRequest, "invalid_request")
		return
	}

	raw, err := h.takeLoginCode(c.Request.Context(), code)
	if errors.Is(err, redis.Nil) {
		writeOAuthError(c, http.StatusBadRequest, "invalid_grant")
		return
	}
	if err != nil {
		logger.Errorf("terraform login: reading the authorization code from Redis: %s", loginStoreFailure(err))
		writeOAuthError(c, http.StatusInternalServerError, "server_error")
		return
	}

	stored, err := openLoginCode(h.codeKeys, code, raw, time.Now())
	if err != nil {
		writeOAuthError(c, http.StatusBadRequest, "invalid_grant")
		return
	}

	if redirectURI != stored.RedirectURI {
		writeOAuthError(c, http.StatusBadRequest, "invalid_grant")
		return
	}

	if !verifyPKCE(verifier, stored.CodeChallenge) {
		writeOAuthError(c, http.StatusBadRequest, "invalid_grant")
		return
	}

	userID, err := uuid.Parse(stored.UserID)
	if err != nil {
		writeOAuthError(c, http.StatusBadRequest, "invalid_grant")
		return
	}

	_, tokenString, err := h.apiKeyService.CreateUserToken(userID, oauthTokenName, nil)
	if err != nil {
		writeOAuthError(c, http.StatusInternalServerError, "server_error")
		return
	}

	c.JSON(http.StatusOK, AccessTokenResponse{AccessToken: tokenString, TokenType: "bearer"})
}

// takeLoginCode reads and deletes the entry of a code in one Redis command, so only one exchange ever
// gets it.
func (h *OAuthLoginHandler) takeLoginCode(ctx context.Context, code string) (string, error) {
	cmd := sentOnce{redis.NewStringCmd(ctx, "getdel", oauthCodeKeyPrefix+code)}
	if err := h.redis.Process(ctx, cmd); err != nil {
		return "", err
	}
	return cmd.Result()
}

// sentOnce is a command the client does not send again after a failure. When Redis has deleted the
// entry and only the answer is lost, a second try would report that the code does not exist.
type sentOnce struct{ *redis.StringCmd }

func (sentOnce) NoRetry() bool { return true }

// loginStoreFailure names the kind of Redis failure for the log. The error's own text stays out of
// it: a server reply can quote the command, which carries the code.
func loginStoreFailure(err error) string {
	var reply redis.Error
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "request canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &reply):
		return "error reply"
	default:
		return "connection failed"
	}
}

// validLoopbackRedirect reports whether raw is an http loopback URL on an
// advertised port. Terraform binds 127.0.0.1/localhost on one of the ports
// from discovery; restricting to those prevents the minted code being
// redirected to an attacker-controlled host.
func validLoopbackRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return false
	}
	if host := u.Hostname(); host != "localhost" && host != "127.0.0.1" {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return false
	}
	return port >= oauthLoopbackMinPort && port <= oauthLoopbackMaxPort
}

// verifyPKCE reports whether the S256 transform of verifier equals challenge.
// Comparison is constant-time to avoid leaking the challenge via timing.
func verifyPKCE(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// generateAuthCode returns a 256-bit cryptographically random, URL-safe code.
func generateAuthCode() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// writeOAuthError emits the RFC 6749 error body, {"error": "..."}.
//
// This is the ONE surface deliberately exempt from the #757 convergence: the OAuth error
// shape is fixed by the specification and `terraform login` parses it, so wrapping these in
// the JSON:API envelope would break every OAuth client. The helper is local to this file on
// purpose - nothing else should reach for this shape.
func writeOAuthError(c *gin.Context, code int, message string) {
	c.JSON(code, struct {
		Error string `json:"error"`
	}{Error: message})
}

// AuthorizationCodeResponse returns a one-time code to the `terraform login` flow.
type AuthorizationCodeResponse struct {
	Code  string `json:"code"`
	State string `json:"state"`
}

// AccessTokenResponse is the RFC 6749 token response. The member names are fixed by the
// specification, so this shape is not ours to normalise.
type AccessTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
}
