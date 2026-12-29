// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// awsOIDCConfigType is the JSON:API resource type expected by go-tfe/terraform-provider-tfe.
const awsOIDCConfigType = "aws-oidc-configurations"

// AWSOIDCConfigurationHandlerV2 handles TFE-compatible AWS OIDC configuration API.
// Reference: go-tfe/aws_oidc_configuration.go. It shares the /oidc-configurations routes with the
// other providers via OIDCConfigDispatchHandler (dispatch by data.type on create, by ID prefix on
// the by-id routes).
type AWSOIDCConfigurationHandlerV2 struct {
	configRepo  *repository.AWSOIDCConfigurationRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
	// recorder writes the configuration's create, update and delete events; nil records nothing.
	recorder coreaudit.Recorder
}

// SetRecorder sets the audit recorder the configuration's writers use.
func (h *AWSOIDCConfigurationHandlerV2) SetRecorder(r coreaudit.Recorder) { h.recorder = r }

// NewAWSOIDCConfigurationHandlerV2 creates an AWSOIDCConfigurationHandlerV2.
func NewAWSOIDCConfigurationHandlerV2(
	configRepo *repository.AWSOIDCConfigurationRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *AWSOIDCConfigurationHandlerV2 {
	return &AWSOIDCConfigurationHandlerV2{
		configRepo:  configRepo,
		orgRepo:     orgRepo,
		authService: authService,
		rbacService: rbacService,
	}
}

// CreateAWSOIDCConfigRequest is the JSON:API request for creating an AWS OIDC configuration.
type CreateAWSOIDCConfigRequest struct {
	Data struct {
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			RoleARN string `json:"role-arn"`
		} `json:"attributes" binding:"required"`
	} `json:"data" binding:"required"`
}

// UpdateAWSOIDCConfigRequest is the JSON:API request for updating an AWS OIDC configuration.
type UpdateAWSOIDCConfigRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			RoleARN *string `json:"role-arn,omitempty"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// formatAWSOIDCConfigResponse formats an AWS OIDC configuration as a JSON:API response.
func formatAWSOIDCConfigResponse(config *models.AWSOIDCConfiguration) jsonapi.Resource[AWSOIDCConfigAttributes] {
	orgName := ""
	if config.Organization != nil {
		orgName = config.Organization.Name
	}

	return jsonapi.Resource[AWSOIDCConfigAttributes]{
		ID:   config.ID,
		Type: awsOIDCConfigType,
		Attributes: AWSOIDCConfigAttributes{
			RoleARN: config.RoleARN,
		},
		Relationships: WorkspaceOnlyRelationshipsNamed{
			Organization: jsonapi.ToOne(orgName, "organizations"),
		},
		Links: jsonapi.SelfLink{
			Self: "/api/v2/oidc-configurations/" + config.ID,
		},
	}
}

// Create creates a new AWS OIDC configuration.
// POST /api/v2/organizations/:name/oidc-configurations (dispatched by data.type)
func (h *AWSOIDCConfigurationHandlerV2) Create(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	if !authorizeOIDCConfig(c, h.authService, h.rbacService, org.ID) {
		return
	}

	var req CreateAWSOIDCConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Type != awsOIDCConfigType {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be '"+awsOIDCConfigType+"'")
		return
	}

	if !validateOIDCRegistrationField(c, "role-arn", req.Data.Attributes.RoleARN) {
		return
	}

	config := &models.AWSOIDCConfiguration{
		RoleARN:        req.Data.Attributes.RoleARN,
		OrganizationID: org.ID,
	}

	if err := h.configRepo.Create(config, func(tx *gorm.DB) error {
		return recordOIDCConfigChange(c, h.recorder, tx, "create", awsOIDCConfigType, config.ID, org.ID, map[string]any{"role_arn": config.RoleARN})
	}); err != nil {
		writeOIDCConfigCreateError(c, "an AWS", err)
		return
	}

	config.Organization = org
	jsonapi.WriteDocument(c, http.StatusCreated, formatAWSOIDCConfigResponse(config))
}

// Read returns an AWS OIDC configuration by ID.
// GET /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *AWSOIDCConfigurationHandlerV2) Read(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatAWSOIDCConfigResponse(config))
}

// Update updates an AWS OIDC configuration (partial update).
// PATCH /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *AWSOIDCConfigurationHandlerV2) Update(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}

	var req UpdateAWSOIDCConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Type != awsOIDCConfigType {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be '"+awsOIDCConfigType+"'")
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, c.Param("id"), "resource") {
		return
	}

	updates := make(map[string]any)
	if req.Data.Attributes.RoleARN != nil {
		if !validateOIDCRegistrationField(c, "role-arn", *req.Data.Attributes.RoleARN) {
			return
		}
		updates["role_arn"] = *req.Data.Attributes.RoleARN
	}

	if len(updates) > 0 {
		updated, err := h.configRepo.Update(config.ID, updates, func(tx *gorm.DB) error {
			return recordOIDCConfigChange(c, h.recorder, tx, "update", awsOIDCConfigType, config.ID, config.OrganizationID, updates)
		})
		if err != nil {
			writeOIDCConfigChangeError(c, "update", err)
			return
		}
		config = updated
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatAWSOIDCConfigResponse(config))
}

// Delete deletes an AWS OIDC configuration.
// DELETE /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *AWSOIDCConfigurationHandlerV2) Delete(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}
	if err := h.configRepo.Delete(config.ID, func(tx *gorm.DB) error {
		return recordOIDCConfigChange(c, h.recorder, tx, "delete", awsOIDCConfigType, config.ID, config.OrganizationID, nil)
	}); err != nil {
		writeOIDCConfigChangeError(c, "delete", err)
		return
	}
	c.Status(http.StatusNoContent)
}

// loadAuthorized fetches the config by :id and checks permissions on its organization. It writes the
// error response and returns ok=false on any failure.
func (h *AWSOIDCConfigurationHandlerV2) loadAuthorized(c *gin.Context) (*models.AWSOIDCConfiguration, bool) {
	config, err := h.configRepo.GetByID(c.Param("id"))
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "OIDC configuration not found")
			return nil, false
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get OIDC configuration")
		return nil, false
	}
	if !authorizeOIDCConfig(c, h.authService, h.rbacService, config.OrganizationID) {
		return nil, false
	}
	return config, true
}

// listData returns the org's AWS OIDC configs formatted as JSON:API resource objects (used by the
// dispatcher's merged List).
func (h *AWSOIDCConfigurationHandlerV2) listData(orgID uuid.UUID) ([]jsonapi.Resource[AWSOIDCConfigAttributes], error) {
	configs, err := h.configRepo.GetByOrganization(orgID)
	if err != nil {
		return nil, err
	}
	out := make([]jsonapi.Resource[AWSOIDCConfigAttributes], 0, len(configs))
	for i := range configs {
		out = append(out, formatAWSOIDCConfigResponse(&configs[i]))
	}
	return out, nil
}
