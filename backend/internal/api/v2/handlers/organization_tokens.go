// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// OrganizationTokenHandlerV2 serves the TFE-compatible organization authentication token endpoints
// (`/api/v2/organizations/:name/authentication-token`). Each org has at most one such token - the
// org-admin credential CI/automation uses (tfe_organization_token). It is backed by the unified
// api_keys table (an org-scoped key flagged IsOrgToken) via the shared apikey.Service.
type OrganizationTokenHandlerV2 struct {
	apiKeyService *apikey.Service
	authService   *auth.Service
	rbacService   *rbac.Service
	orgRepo       *repository.OrganizationRepository
}

func NewOrganizationTokenHandlerV2(
	apiKeyService *apikey.Service,
	authService *auth.Service,
	rbacService *rbac.Service,
	orgRepo *repository.OrganizationRepository,
) *OrganizationTokenHandlerV2 {
	return &OrganizationTokenHandlerV2{
		apiKeyService: apiKeyService,
		authService:   authService,
		rbacService:   rbacService,
		orgRepo:       orgRepo,
	}
}

// jsonAPIError writes a single-error JSON:API error response (status as the numeric code string).
func jsonAPIError(c *gin.Context, status int, title, detail string) {
	jsonapi.WriteError(c, status, title, detail)
}

// auditTrailTokenType is the value of the `?token=` query param that selects the audit-trail token
// variant (tfe_audit_trail_token) instead of the default organization token. go-tfe sends it via
// OrganizationToken{Create,Read,Delete}Options.TokenType. Both share this endpoint but are distinct
// per-org singletons.
const auditTrailTokenType = "audit-trails"

// isAuditRequest reports whether the request targets the audit-trail token variant.
func isAuditRequest(c *gin.Context) bool {
	return c.Query("token") == auditTrailTokenType
}

// orgTokenCreateRequest is the JSON:API body go-tfe sends: an optional iso8601 `expired-at`.
type orgTokenCreateRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			ExpiredAt *time.Time `json:"expired-at"`
		} `json:"attributes"`
	} `json:"data"`
}

// resolveOrgOwner loads the org named in the URL and verifies the caller is an org owner. On any
// failure it writes the JSON:API error and returns ok=false.
func (h *OrganizationTokenHandlerV2) resolveOrgOwner(c *gin.Context) (*models.Organization, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonAPIError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}

	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonAPIError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil, false
	}

	owner, err := h.rbacService.IsOrgOwner(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, false
	}
	if !owner {
		jsonAPIError(c, http.StatusForbidden, "Forbidden", "Only organization owners can manage the organization token")
		return nil, false
	}
	return org, true
}

// mayManageTokens holds an organization key that asks to mint or revoke one of the organization's
// authentication tokens to the admin level, beside the owner check: the tokens it manages act for
// the whole organization or a whole team, which a key of a lower level does not. The organization
// token and the owners team token hold that level, as terraform-provider-tfe expects. It writes
// the refusal and returns false.
func mayManageTokens(c *gin.Context, orgID uuid.UUID) bool {
	if middleware.TokenHoldsOrgAdmin(c, orgID) {
		return true
	}
	jsonAPIError(c, http.StatusForbidden, "Forbidden", "Managing authentication tokens takes a token with the admin level")
	return false
}

// refuseExpired refuses an expiry that has already passed. Such a token never works, and minting it
// would replace the working one. It writes the refusal and returns true.
func refuseExpired(c *gin.Context, attribute string, expiresAt *time.Time) bool {
	if expiresAt == nil || expiresAt.After(time.Now()) {
		return false
	}
	jsonAPIError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", attribute+" must be in the future")
	return true
}

// mayMintUntil refuses a token that has already expired, and one that would outlive the organization key asking for it: a key that
// expires mints only tokens that expire no later than it does. Sessions, user tokens and keys
// without an expiry are not limited. It writes the refusal and returns false.
func mayMintUntil(c *gin.Context, expiresAt *time.Time) bool {
	if refuseExpired(c, "expired-at", expiresAt) {
		return false
	}
	raw, _ := c.Get("api_key")
	key, ok := raw.(*models.APIKey)
	if !ok || key.Kind != models.APIKeyKindOrg || key.ExpiresAt == nil {
		return true
	}
	if expiresAt != nil && !expiresAt.After(*key.ExpiresAt) {
		return true
	}
	jsonAPIError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
		"expired-at is required and must not be later than the expiry of the token making the request ("+jsonapi.FormatTime(*key.ExpiresAt)+")")
	return false
}

// orgTokenResource builds the JSON:API resource for an org token. token is the plaintext, included only
// on create (empty on read).
func orgTokenResource(key *models.APIKey, token string) jsonapi.Document {
	attrs := OrgTokenAttributes{
		CreatedAt:  jsonapi.FormatTime(key.CreatedAt),
		LastUsedAt: jsonapi.FormatTimePtr(key.LastUsedAt),
		ExpiredAt:  jsonapi.FormatTimePtr(key.ExpiresAt),
	}
	if token != "" {
		attrs.Token = token
	}
	return jsonapi.Document{
		Data: jsonapi.Resource[OrgTokenAttributes]{
			ID:         key.ID.String(),
			Type:       "authentication-tokens",
			Attributes: attrs,
		},
	}
}

// Create mints (or regenerates) the organization token.
// POST /api/v2/organizations/:name/authentication-token
func (h *OrganizationTokenHandlerV2) Create(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonAPIError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	org, ok := h.resolveOrgOwner(c)
	if !ok || !mayManageTokens(c, org.ID) {
		return
	}

	// Body is optional; a bare POST (no body) mints a non-expiring token.
	unknown, ok := jsonapi.ReadUnknownMembers(c, "expired-at")
	if !ok {
		return
	}
	var req orgTokenCreateRequest
	if c.Request.ContentLength != 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			jsonAPIError(c, http.StatusBadRequest, "Bad Request", err.Error())
			return
		}
	}
	if unknown.Refuse(c) {
		return
	}
	if !mayMintUntil(c, req.Data.Attributes.ExpiredAt) {
		return
	}

	var key *models.APIKey
	var token string
	if isAuditRequest(c) {
		key, token, err = h.apiKeyService.CreateAuditTrailToken(user.ID, org.ID, req.Data.Attributes.ExpiredAt)
	} else {
		key, token, err = h.apiKeyService.CreateOrganizationToken(user.ID, org.ID, req.Data.Attributes.ExpiredAt)
	}
	if err != nil {
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create organization token")
		return
	}

	jsonapi.WriteDoc(c, http.StatusCreated, orgTokenResource(key, token))
}

// Read returns the organization token's metadata (no plaintext).
// GET /api/v2/organizations/:name/authentication-token
func (h *OrganizationTokenHandlerV2) Read(c *gin.Context) {
	org, ok := h.resolveOrgOwner(c)
	if !ok {
		return
	}

	var key *models.APIKey
	var err error
	if isAuditRequest(c) {
		key, err = h.apiKeyService.GetAuditTrailToken(org.ID)
	} else {
		key, err = h.apiKeyService.GetOrganizationToken(org.ID)
	}
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonAPIError(c, http.StatusNotFound, "Not Found", "Token not found")
			return
		}
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read token")
		return
	}

	jsonapi.WriteDoc(c, http.StatusOK, orgTokenResource(key, ""))
}

// Delete revokes the organization token.
// DELETE /api/v2/organizations/:name/authentication-token
func (h *OrganizationTokenHandlerV2) Delete(c *gin.Context) {
	org, ok := h.resolveOrgOwner(c)
	if !ok || !mayManageTokens(c, org.ID) {
		return
	}

	var err error
	if isAuditRequest(c) {
		err = h.apiKeyService.DeleteAuditTrailToken(org.ID)
	} else {
		err = h.apiKeyService.DeleteOrganizationToken(org.ID)
	}
	if err != nil {
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete token")
		return
	}

	c.Status(http.StatusNoContent)
}
