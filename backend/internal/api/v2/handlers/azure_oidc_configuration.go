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

// azureOIDCConfigType is the JSON:API resource type expected by go-tfe/terraform-provider-tfe.
const azureOIDCConfigType = "azure-oidc-configurations"

// AzureOIDCConfigurationHandlerV2 handles TFE-compatible Azure OIDC configuration API.
// Reference: go-tfe/azure_oidc_configuration.go
type AzureOIDCConfigurationHandlerV2 struct {
	configRepo  *repository.AzureOIDCConfigurationRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
	// recorder writes the configuration's create, update and delete events; nil records nothing.
	recorder coreaudit.Recorder
}

// SetRecorder sets the audit recorder the configuration's writers use.
func (h *AzureOIDCConfigurationHandlerV2) SetRecorder(r coreaudit.Recorder) { h.recorder = r }

// NewAzureOIDCConfigurationHandlerV2 creates an AzureOIDCConfigurationHandlerV2.
func NewAzureOIDCConfigurationHandlerV2(
	configRepo *repository.AzureOIDCConfigurationRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *AzureOIDCConfigurationHandlerV2 {
	return &AzureOIDCConfigurationHandlerV2{
		configRepo:  configRepo,
		orgRepo:     orgRepo,
		authService: authService,
		rbacService: rbacService,
	}
}

// CreateAzureOIDCConfigRequest is the JSON:API request for creating an Azure OIDC configuration.
type CreateAzureOIDCConfigRequest struct {
	Data struct {
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			ClientID       string `json:"client-id"`
			SubscriptionID string `json:"subscription-id"`
			TenantID       string `json:"tenant-id"`
		} `json:"attributes" binding:"required"`
	} `json:"data" binding:"required"`
}

// UpdateAzureOIDCConfigRequest is the JSON:API request for updating an Azure OIDC configuration.
type UpdateAzureOIDCConfigRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			ClientID       *string `json:"client-id,omitempty"`
			SubscriptionID *string `json:"subscription-id,omitempty"`
			TenantID       *string `json:"tenant-id,omitempty"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// formatAzureOIDCConfigResponse formats an Azure OIDC configuration as a JSON:API response.
func formatAzureOIDCConfigResponse(config *models.AzureOIDCConfiguration) jsonapi.Resource[AzureOIDCConfigAttributes] {
	orgName := ""
	if config.Organization != nil {
		orgName = config.Organization.Name
	}

	return jsonapi.Resource[AzureOIDCConfigAttributes]{
		ID:   config.ID,
		Type: azureOIDCConfigType,
		Attributes: AzureOIDCConfigAttributes{
			ClientID:       config.ClientID,
			SubscriptionID: config.SubscriptionID,
			TenantID:       config.TenantID,
		},
		Relationships: WorkspaceOnlyRelationshipsNamed{
			Organization: jsonapi.ToOne(orgName, "organizations"),
		},
		Links: jsonapi.SelfLink{
			Self: "/api/v2/oidc-configurations/" + config.ID,
		},
	}
}

// listData returns the org's Azure OIDC configs formatted as JSON:API resource objects (used by the
// dispatcher's merged List across providers).
func (h *AzureOIDCConfigurationHandlerV2) listData(orgID uuid.UUID) ([]jsonapi.Resource[AzureOIDCConfigAttributes], error) {
	configs, err := h.configRepo.GetByOrganization(orgID)
	if err != nil {
		return nil, err
	}
	out := make([]jsonapi.Resource[AzureOIDCConfigAttributes], 0, len(configs))
	for i := range configs {
		out = append(out, formatAzureOIDCConfigResponse(&configs[i]))
	}
	return out, nil
}

// Create creates a new Azure OIDC configuration.
// POST /api/v2/organizations/:name/oidc-configurations
func (h *AzureOIDCConfigurationHandlerV2) Create(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	if !authorizeOIDCConfig(c, h.authService, h.rbacService, org.ID) {
		return
	}

	var req CreateAzureOIDCConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Type != azureOIDCConfigType {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'azure-oidc-configurations'")
		return
	}

	// Validate required fields
	if !validateOIDCRegistrationField(c, "client-id", req.Data.Attributes.ClientID) {
		return
	}
	if !validateOIDCRegistrationField(c, "subscription-id", req.Data.Attributes.SubscriptionID) {
		return
	}
	if !validateOIDCRegistrationField(c, "tenant-id", req.Data.Attributes.TenantID) {
		return
	}

	config := &models.AzureOIDCConfiguration{
		ClientID:       req.Data.Attributes.ClientID,
		SubscriptionID: req.Data.Attributes.SubscriptionID,
		TenantID:       req.Data.Attributes.TenantID,
		OrganizationID: org.ID,
	}

	if err := h.configRepo.Create(config, func(tx *gorm.DB) error {
		return recordOIDCConfigChange(c, h.recorder, tx, "create", azureOIDCConfigType, config.ID, org.ID, map[string]any{"client_id": config.ClientID, "subscription_id": config.SubscriptionID, "tenant_id": config.TenantID})
	}); err != nil {
		writeOIDCConfigCreateError(c, "an Azure", err)
		return
	}

	config.Organization = org
	jsonapi.WriteDocument(c, http.StatusCreated, formatAzureOIDCConfigResponse(config))
}

// Read returns an Azure OIDC configuration by ID.
// GET /api/v2/oidc-configurations/:id
func (h *AzureOIDCConfigurationHandlerV2) Read(c *gin.Context) {
	configID := c.Param("id")

	config, err := h.configRepo.GetByID(configID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "OIDC configuration not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get OIDC configuration")
		return
	}

	if !authorizeOIDCConfig(c, h.authService, h.rbacService, config.OrganizationID) {
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatAzureOIDCConfigResponse(config))
}

// Update updates an Azure OIDC configuration (partial update).
// PATCH /api/v2/oidc-configurations/:id
func (h *AzureOIDCConfigurationHandlerV2) Update(c *gin.Context) {
	configID := c.Param("id")

	config, err := h.configRepo.GetByID(configID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "OIDC configuration not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get OIDC configuration")
		return
	}

	if !authorizeOIDCConfig(c, h.authService, h.rbacService, config.OrganizationID) {
		return
	}

	var req UpdateAzureOIDCConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Type != azureOIDCConfigType {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'azure-oidc-configurations'")
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, configID, "resource") {
		return
	}

	// Build update map with only non-nil fields (partial update)
	updates := make(map[string]interface{})
	if req.Data.Attributes.ClientID != nil {
		if !validateOIDCRegistrationField(c, "client-id", *req.Data.Attributes.ClientID) {
			return
		}
		updates["client_id"] = *req.Data.Attributes.ClientID
	}
	if req.Data.Attributes.SubscriptionID != nil {
		if !validateOIDCRegistrationField(c, "subscription-id", *req.Data.Attributes.SubscriptionID) {
			return
		}
		updates["subscription_id"] = *req.Data.Attributes.SubscriptionID
	}
	if req.Data.Attributes.TenantID != nil {
		if !validateOIDCRegistrationField(c, "tenant-id", *req.Data.Attributes.TenantID) {
			return
		}
		updates["tenant_id"] = *req.Data.Attributes.TenantID
	}

	if len(updates) > 0 {
		updated, err := h.configRepo.Update(configID, updates, func(tx *gorm.DB) error {
			return recordOIDCConfigChange(c, h.recorder, tx, "update", azureOIDCConfigType, config.ID, config.OrganizationID, updates)
		})
		if err != nil {
			writeOIDCConfigChangeError(c, "update", err)
			return
		}
		config = updated
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatAzureOIDCConfigResponse(config))
}

// Delete deletes an Azure OIDC configuration.
// DELETE /api/v2/oidc-configurations/:id
func (h *AzureOIDCConfigurationHandlerV2) Delete(c *gin.Context) {
	configID := c.Param("id")

	config, err := h.configRepo.GetByID(configID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "OIDC configuration not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get OIDC configuration")
		return
	}

	if !authorizeOIDCConfig(c, h.authService, h.rbacService, config.OrganizationID) {
		return
	}

	if err := h.configRepo.Delete(configID, func(tx *gorm.DB) error {
		return recordOIDCConfigChange(c, h.recorder, tx, "delete", azureOIDCConfigType, config.ID, config.OrganizationID, nil)
	}); err != nil {
		writeOIDCConfigChangeError(c, "delete", err)
		return
	}
	c.Status(http.StatusNoContent)
}
