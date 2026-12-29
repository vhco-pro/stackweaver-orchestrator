// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

// webhookTolerance is the maximum allowed skew between the signed timestamp and now
// for a Zitadel webhook to be accepted. The timestamp is covered by the HMAC so it
// cannot be forged, but without a freshness window a captured valid request replays
// forever (AUD-041). Zitadel emits `t=<unix_seconds>`; 5 minutes matches the
// Stripe-style tolerance the signature scheme is modeled on.
const webhookTolerance = 5 * time.Minute

// ZitadelWebhookHandler handles Zitadel Actions V2 webhook callbacks.
// Actions V2 uses external HTTP endpoints (webhooks) instead of embedded JavaScript.
// See: https://zitadel.com/docs/guides/integrate/actions/usage
type ZitadelWebhookHandler struct {
	idpSyncSigningKey         string
	complementTokenSigningKey string
	isProduction              bool
}

// NewZitadelWebhookHandler creates a new handler for Zitadel Actions V2 webhooks.
func NewZitadelWebhookHandler() *ZitadelWebhookHandler {
	return &ZitadelWebhookHandler{
		idpSyncSigningKey:         os.Getenv("ZITADEL_WEBHOOK_IDP_SYNC_KEY"),
		complementTokenSigningKey: os.Getenv("ZITADEL_WEBHOOK_COMPLEMENT_TOKEN_KEY"),
		isProduction:              os.Getenv("GIN_MODE") == "release",
	}
}

// verifySignature validates the HMAC-SHA256 signature from Zitadel's webhook call.
// The signature header format is: "t=<timestamp>,v1=<hex-encoded-hmac>"
// The signed payload is: "<timestamp>.<raw-body>".
//
// Round 25d Finding C-1 (CRITICAL): the previous implementation
// returned `true` on signature mismatch (only logged a warning) and
// also returned `true` when no signing key was configured. The
// /zitadel/webhooks/{idp-sync,complement-token} endpoints are on the
// public API surface - anyone could POST forged IdP claims (e.g.
// fake group membership) and the team-syncer would honour them,
// bypassing RBAC. Now we hard-reject on either condition. In
// production, missing signing key is also a fatal misconfiguration.
func verifySignature(sigHeader, rawBody, signingKey string, isProduction bool) bool {
	if signingKey == "" {
		if isProduction {
			logger.Errorf("Zitadel webhook: signing key MISSING in production - refusing webhook (set ZITADEL_WEBHOOK_*_KEY)")
		} else {
			logger.Warnf("Zitadel webhook: no signing key configured - refusing webhook (set ZITADEL_WEBHOOK_*_KEY to enable)")
		}
		return false
	}

	if sigHeader == "" {
		logger.Warnf("Zitadel webhook: missing zitadel-signature header - refusing webhook")
		return false
	}

	// Parse "t=<timestamp>,v1=<signature>"
	var timestamp, signature string
	for _, part := range strings.Split(sigHeader, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "t=") {
			timestamp = strings.TrimPrefix(part, "t=")
		} else if strings.HasPrefix(part, "v1=") {
			signature = strings.TrimPrefix(part, "v1=")
		}
	}

	if timestamp == "" || signature == "" {
		logger.Warnf("Zitadel webhook: malformed signature header: %s", sigHeader)
		return false
	}

	// Compute HMAC: sign("<timestamp>.<body>")
	signedPayload := timestamp + "." + rawBody
	mac := hmac.New(sha256.New, []byte(signingKey))
	mac.Write([]byte(signedPayload))
	computed := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(computed), []byte(signature)) {
		logger.Warnf("Zitadel webhook: signature mismatch - refusing webhook")
		return false
	}

	// AUD-041: the signature proves the request is authentic but not that it is recent.
	// The timestamp is inside the HMAC (so it cannot be altered without the key), yet a
	// captured valid request could be replayed indefinitely - re-driving sso_groups/RBAC
	// sync. Reject when the signed timestamp is outside ±5 minutes of now.
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		logger.Warnf("Zitadel webhook: unparseable timestamp %q - refusing webhook", timestamp)
		return false
	}
	if age := time.Since(time.Unix(ts, 0)); age > webhookTolerance || age < -webhookTolerance {
		logger.Warnf("Zitadel webhook: timestamp outside tolerance (age %s) - refusing replay", age.Round(time.Second))
		return false
	}

	return true
}

// The two webhooks below served the first SSO group sync: one stored a user's groups as Zitadel
// metadata at the identity provider sign-in, the other copied that metadata into the access token.
// Groups now reach team sync from the provider's own answer at the identity provider check (the
// auth proxy's team sync), and zitadel-init deletes both actions. The routes stay for a Zitadel
// that still calls them, an external one in particular: they verify the signature and change
// nothing, so sign-in works the same with the actions installed or removed.

// HandleIDPSync answers the response webhook on RetrieveIdentityProviderIntent with the response
// it was sent, byte for byte. Zitadel fails the sign-in when a field of it is missing.
func (h *ZitadelWebhookHandler) HandleIDPSync(c *gin.Context) {
	rawBody, err := io.ReadAll(c.Request.Body)
	if err != nil {
		logger.Errorf("Zitadel IDP sync webhook: failed to read body: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "failed to read body")
		return
	}

	sigHeader := c.GetHeader("zitadel-signature")
	if !verifySignature(sigHeader, string(rawBody), h.idpSyncSigningKey, h.isProduction) {
		jsonapi.WriteError(c, http.StatusUnauthorized, jsonapi.TitleUnauthorized, "invalid signature")
		return
	}

	var payload struct {
		Response json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		logger.Errorf("Zitadel IDP sync webhook: failed to parse body: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "invalid JSON")
		return
	}
	if len(payload.Response) == 0 || string(payload.Response) == "null" {
		// Nothing to return but what came in, as before.
		c.Data(http.StatusOK, "application/json", rawBody)
		return
	}
	c.Data(http.StatusOK, "application/json", payload.Response)
}

// complementTokenResponse is the answer to the preaccesstoken function webhook. It carries
// nothing: the webhook appends no claim and sets no metadata.
type complementTokenResponse struct{}

// HandleComplementToken answers the preaccesstoken function webhook with no claim to append.
func (h *ZitadelWebhookHandler) HandleComplementToken(c *gin.Context) {
	rawBody, err := io.ReadAll(c.Request.Body)
	if err != nil {
		logger.Errorf("Zitadel complement token webhook: failed to read body: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "failed to read body")
		return
	}

	sigHeader := c.GetHeader("zitadel-signature")
	if !verifySignature(sigHeader, string(rawBody), h.complementTokenSigningKey, h.isProduction) {
		jsonapi.WriteError(c, http.StatusUnauthorized, jsonapi.TitleUnauthorized, "invalid signature")
		return
	}

	if !json.Valid(rawBody) {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "invalid JSON")
		return
	}
	c.JSON(http.StatusOK, complementTokenResponse{})
}
