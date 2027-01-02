// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// AgentTokenHandlerV2 serves the TFE-compatible agent token endpoints (tfe_agent_token): pool-scoped
// registration credentials an agent presents to register into an agent pool. A pool may have many.
// They are backed by the unified api_keys table (a Kind=org key carrying org:<id>:runner:register,
// bound to AgentPoolID and flagged IsAgentToken) via the shared apikey.Service, so a minted token is a
// real credential the runner registration path already understands.
type AgentTokenHandlerV2 struct {
	apiKeyService *apikey.Service
	authService   *auth.Service
	rbacService   *rbac.Service
	poolRepo      *repository.AgentPoolRepository
}

func NewAgentTokenHandlerV2(
	apiKeyService *apikey.Service,
	authService *auth.Service,
	rbacService *rbac.Service,
	poolRepo *repository.AgentPoolRepository,
) *AgentTokenHandlerV2 {
	return &AgentTokenHandlerV2{
		apiKeyService: apiKeyService,
		authService:   authService,
		rbacService:   rbacService,
		poolRepo:      poolRepo,
	}
}

// agentTokenCreateRequest is the JSON:API body go-tfe sends: a required `description`.
type agentTokenCreateRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Description string `json:"description"`
		} `json:"attributes"`
	} `json:"data"`
}

// requireManageAgentPools verifies the caller may manage the org's agent pools (the same permission
// that gates agent-pool CRUD). On failure it writes the JSON:API error and returns false.
func (h *AgentTokenHandlerV2) requireManageAgentPools(c *gin.Context, orgID uuid.UUID, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonAPIError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	ok, err := h.rbacService.CheckOrgManageAgentPools(c.Request.Context(), user.ID, orgID)
	if err != nil {
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !ok {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, "You do not have permission to manage agent pools", missing)
		return false
	}
	return true
}

// resolvePool loads the pool named by the :id path param. On failure it writes the JSON:API error.
func (h *AgentTokenHandlerV2) resolvePool(c *gin.Context) (*models.AgentPool, bool) {
	poolID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonAPIError(c, http.StatusNotFound, "Not Found", "Agent pool not found")
		return nil, false
	}
	pool, err := h.poolRepo.GetCustomerByID(poolID, false)
	if err != nil {
		jsonAPIError(c, http.StatusNotFound, "Not Found", "Agent pool not found")
		return nil, false
	}
	return pool, true
}

// agentTokenResource builds the JSON:API resource for an agent token. token is the plaintext, included
// only on create (empty on read). The description is stored as the key name.
func agentTokenResource(key *models.APIKey, token string) jsonapi.Resource[AgentTokenAttributes] {
	attrs := AgentTokenAttributes{
		CreatedAt:   jsonapi.FormatTime(key.CreatedAt),
		LastUsedAt:  jsonapi.FormatTimePtr(key.LastUsedAt),
		ExpiredAt:   jsonapi.FormatTimePtr(key.ExpiresAt),
		Description: key.Name,
	}
	if token != "" {
		attrs.Token = token
	}
	return jsonapi.Resource[AgentTokenAttributes]{
		ID:         key.ID.String(),
		Type:       "authentication-tokens",
		Attributes: attrs,
	}
}

// Create mints a new agent token for a pool.
// POST /api/v2/agent-pools/:id/authentication-tokens
func (h *AgentTokenHandlerV2) Create(c *gin.Context) {
	pool, ok := h.resolvePool(c)
	if !ok {
		return
	}
	if !h.requireManageAgentPools(c, pool.OrganizationID, "Agent pool not found") {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonAPIError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	unknown, ok := jsonapi.ReadUnknownMembers(c, "description")
	if !ok {
		return
	}
	var req agentTokenCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonAPIError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if unknown.Refuse(c) {
		return
	}
	description := strings.TrimSpace(req.Data.Attributes.Description)
	if description == "" {
		jsonAPIError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "description is required")
		return
	}

	if tokenDescriptionTooLong(c, description) {
		return
	}

	key, token, err := h.apiKeyService.CreateAgentToken(user.ID, pool.ID, pool.OrganizationID, description)
	if err != nil {
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create agent token")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, agentTokenResource(key, token))
}

// List returns a pool's agent tokens (metadata only).
// GET /api/v2/agent-pools/:id/authentication-tokens
func (h *AgentTokenHandlerV2) List(c *gin.Context) {
	pool, ok := h.resolvePool(c)
	if !ok {
		return
	}
	if !h.requireManageAgentPools(c, pool.OrganizationID, "Agent pool not found") {
		return
	}

	keys, err := h.apiKeyService.ListAgentTokens(pool.ID)
	if err != nil {
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list agent tokens")
		return
	}

	data := make([]jsonapi.Resource[AgentTokenAttributes], 0, len(keys))
	for _, k := range keys {
		data = append(data, agentTokenResource(k, ""))
	}
	// Not paginated: agent tokens are few and returned whole, so this reports a single page
	// rather than omitting the block, which would leave a client unable to tell "one page" from
	// "this endpoint does not page".
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(1, len(keys), int64(len(keys))))
}

// ReadByID returns a single agent token's metadata.
// GET /api/v2/authentication-tokens/:id
func (h *AgentTokenHandlerV2) ReadByID(c *gin.Context) {
	key, ok := h.resolveTokenByID(c)
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, agentTokenResource(key, ""))
}

// DeleteByID revokes a single agent token.
// DELETE /api/v2/authentication-tokens/:id
func (h *AgentTokenHandlerV2) DeleteByID(c *gin.Context) {
	key, ok := h.resolveTokenByID(c)
	if !ok {
		return
	}
	deleted, err := h.apiKeyService.DeleteAgentToken(key.ID)
	if err != nil {
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete agent token")
		return
	}
	if !deleted {
		jsonAPIError(c, http.StatusNotFound, "Not Found", "Agent token not found")
		return
	}
	c.Status(http.StatusNoContent)
}

// agentTokenRotateRequest is the optional body of the rotate action. GracePeriodHours is how long
// the old token keeps working; nil means apikey.DefaultAgentTokenRotationGrace.
type agentTokenRotateRequest struct {
	Data struct {
		Attributes struct {
			GracePeriodHours *int `json:"grace-period-hours"`
		} `json:"attributes"`
	} `json:"data"`
}

// errGracePeriodRange is the validation error for a grace window outside the allowed bounds.
var errGracePeriodRange = errors.New("grace-period-hours must be between 0 and 168")

// rotateGrace reads the grace window from the optional rotate body. An absent body or attribute
// selects the default; a value outside 0..MaxAgentTokenRotationGrace is a validation error.
func rotateGrace(c *gin.Context) (time.Duration, error) {
	if c.Request.ContentLength == 0 {
		return apikey.DefaultAgentTokenRotationGrace, nil
	}
	var req agentTokenRotateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		return 0, err
	}
	hours := req.Data.Attributes.GracePeriodHours
	if hours == nil {
		return apikey.DefaultAgentTokenRotationGrace, nil
	}
	if *hours < 0 || time.Duration(*hours)*time.Hour > apikey.MaxAgentTokenRotationGrace {
		return 0, errGracePeriodRange
	}
	return time.Duration(*hours) * time.Hour, nil
}

// agentTokenRotateMeta names the token a rotation retired and when it stops working.
type agentTokenRotateMeta struct {
	RotatedFrom          string  `json:"rotated-from"`
	RotatedFromExpiredAt *string `json:"rotated-from-expired-at"`
}

// Rotate replaces an agent token: it mints a new token for the same pool and description, returns
// its plaintext once, and schedules the old token to expire after the grace window so running
// agents can be switched over without a registration gap. It is a Stackweaver extension (the TFE
// agent-token API has no rotate action), so it adds a route rather than altering a TFE one. The
// document's meta names the retired token and its expiry.
// POST /api/v2/authentication-tokens/:id/actions/rotate
func (h *AgentTokenHandlerV2) Rotate(c *gin.Context) {
	old, ok := h.resolveTokenByID(c)
	if !ok {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonAPIError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	unknown, ok := jsonapi.ReadUnknownMembers(c, "grace-period-hours")
	if !ok {
		return
	}
	grace, err := rotateGrace(c)
	if err != nil {
		jsonAPIError(c, http.StatusUnprocessableEntity, "Invalid Attribute", err.Error())
		return
	}
	if unknown.Refuse(c) {
		return
	}

	key, token, err := h.apiKeyService.RotateAgentToken(user.ID, old, grace)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonAPIError(c, http.StatusNotFound, "Not Found", "Agent token not found")
			return
		}
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to rotate agent token")
		return
	}

	retired, err := h.apiKeyService.GetAgentToken(old.ID)
	if err != nil {
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read rotated agent token")
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusCreated, agentTokenResource(key, token), agentTokenRotateMeta{
		RotatedFrom:          retired.ID.String(),
		RotatedFromExpiredAt: jsonapi.FormatTimePtr(retired.ExpiresAt),
	})
}

// resolveTokenByID loads the agent token named by the :id path param and enforces manage-agent-pools
// on its organization. On any failure it writes the JSON:API error and returns false.
func (h *AgentTokenHandlerV2) resolveTokenByID(c *gin.Context) (*models.APIKey, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonAPIError(c, http.StatusNotFound, "Not Found", "Agent token not found")
		return nil, false
	}
	key, err := h.apiKeyService.GetAgentToken(id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonAPIError(c, http.StatusNotFound, "Not Found", "Agent token not found")
			return nil, false
		}
		jsonAPIError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read agent token")
		return nil, false
	}
	if key.OrganizationID == nil || !h.requireManageAgentPools(c, *key.OrganizationID, "Agent token not found") {
		return nil, false
	}
	return key, true
}
