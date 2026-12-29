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

// gcpOIDCConfigType is the JSON:API resource type expected by go-tfe/terraform-provider-tfe.
const gcpOIDCConfigType = "gcp-oidc-configurations"

// GCPOIDCConfigurationHandlerV2 handles TFE-compatible GCP OIDC configuration API.
// Reference: go-tfe/gcp_oidc_configuration.go. It shares the /oidc-configurations routes with the
// other providers via OIDCConfigDispatchHandler (dispatch by data.type on create, by ID prefix on
// the by-id routes).
type GCPOIDCConfigurationHandlerV2 struct {
	configRepo  *repository.GCPOIDCConfigurationRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
	// recorder writes the configuration's create, update and delete events; nil records nothing.
	recorder coreaudit.Recorder
}

// SetRecorder sets the audit recorder the configuration's writers use.
func (h *GCPOIDCConfigurationHandlerV2) SetRecorder(r coreaudit.Recorder) { h.recorder = r }

// NewGCPOIDCConfigurationHandlerV2 creates a GCPOIDCConfigurationHandlerV2.
func NewGCPOIDCConfigurationHandlerV2(
	configRepo *repository.GCPOIDCConfigurationRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *GCPOIDCConfigurationHandlerV2 {
	return &GCPOIDCConfigurationHandlerV2{
		configRepo:  configRepo,
		orgRepo:     orgRepo,
		authService: authService,
		rbacService: rbacService,
	}
}

// CreateGCPOIDCConfigRequest is the JSON:API request for creating a GCP OIDC configuration.
type CreateGCPOIDCConfigRequest struct {
	Data struct {
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			ServiceAccountEmail  string `json:"service-account-email"`
			ProjectNumber        string `json:"project-number"`
			WorkloadProviderName string `json:"workload-provider-name"`
		} `json:"attributes" binding:"required"`
	} `json:"data" binding:"required"`
}

// UpdateGCPOIDCConfigRequest is the JSON:API request for updating a GCP OIDC configuration.
type UpdateGCPOIDCConfigRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			ServiceAccountEmail  *string `json:"service-account-email,omitempty"`
			ProjectNumber        *string `json:"project-number,omitempty"`
			WorkloadProviderName *string `json:"workload-provider-name,omitempty"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// formatGCPOIDCConfigResponse formats a GCP OIDC configuration as a JSON:API response.
func formatGCPOIDCConfigResponse(config *models.GCPOIDCConfiguration) jsonapi.Resource[GCPOIDCConfigAttributes] {
	orgName := ""
	if config.Organization != nil {
		orgName = config.Organization.Name
	}

	return jsonapi.Resource[GCPOIDCConfigAttributes]{
		ID:   config.ID,
		Type: gcpOIDCConfigType,
		Attributes: GCPOIDCConfigAttributes{
			ServiceAccountEmail:  config.ServiceAccountEmail,
			ProjectNumber:        config.ProjectNumber,
			WorkloadProviderName: config.WorkloadProviderName,
		},
		Relationships: WorkspaceOnlyRelationshipsNamed{
			Organization: jsonapi.ToOne(orgName, "organizations"),
		},
		Links: jsonapi.SelfLink{
			Self: "/api/v2/oidc-configurations/" + config.ID,
		},
	}
}

// Create creates a new GCP OIDC configuration.
// POST /api/v2/organizations/:name/oidc-configurations (dispatched by data.type)
func (h *GCPOIDCConfigurationHandlerV2) Create(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	if !authorizeOIDCConfig(c, h.authService, h.rbacService, org.ID) {
		return
	}

	var req CreateGCPOIDCConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Type != gcpOIDCConfigType {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be '"+gcpOIDCConfigType+"'")
		return
	}

	if !validateOIDCRegistrationField(c, "service-account-email", req.Data.Attributes.ServiceAccountEmail) {
		return
	}
	if !validateOIDCRegistrationField(c, "project-number", req.Data.Attributes.ProjectNumber) {
		return
	}
	if !validateOIDCRegistrationField(c, "workload-provider-name", req.Data.Attributes.WorkloadProviderName) {
		return
	}

	config := &models.GCPOIDCConfiguration{
		ServiceAccountEmail:  req.Data.Attributes.ServiceAccountEmail,
		ProjectNumber:        req.Data.Attributes.ProjectNumber,
		WorkloadProviderName: req.Data.Attributes.WorkloadProviderName,
		OrganizationID:       org.ID,
	}

	if err := h.configRepo.Create(config, func(tx *gorm.DB) error {
		return recordOIDCConfigChange(c, h.recorder, tx, "create", gcpOIDCConfigType, config.ID, org.ID, map[string]any{"service_account_email": config.ServiceAccountEmail, "project_number": config.ProjectNumber, "workload_provider_name": config.WorkloadProviderName})
	}); err != nil {
		writeOIDCConfigCreateError(c, "a GCP", err)
		return
	}

	config.Organization = org
	jsonapi.WriteDocument(c, http.StatusCreated, formatGCPOIDCConfigResponse(config))
}

// Read returns a GCP OIDC configuration by ID.
// GET /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *GCPOIDCConfigurationHandlerV2) Read(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatGCPOIDCConfigResponse(config))
}

// Update updates a GCP OIDC configuration (partial update).
// PATCH /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *GCPOIDCConfigurationHandlerV2) Update(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}

	var req UpdateGCPOIDCConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Type != gcpOIDCConfigType {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be '"+gcpOIDCConfigType+"'")
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, c.Param("id"), "resource") {
		return
	}

	updates := make(map[string]any)
	if req.Data.Attributes.ServiceAccountEmail != nil {
		if !validateOIDCRegistrationField(c, "service-account-email", *req.Data.Attributes.ServiceAccountEmail) {
			return
		}
		updates["service_account_email"] = *req.Data.Attributes.ServiceAccountEmail
	}
	if req.Data.Attributes.ProjectNumber != nil {
		if !validateOIDCRegistrationField(c, "project-number", *req.Data.Attributes.ProjectNumber) {
			return
		}
		updates["project_number"] = *req.Data.Attributes.ProjectNumber
	}
	if req.Data.Attributes.WorkloadProviderName != nil {
		if !validateOIDCRegistrationField(c, "workload-provider-name", *req.Data.Attributes.WorkloadProviderName) {
			return
		}
		updates["workload_provider_name"] = *req.Data.Attributes.WorkloadProviderName
	}

	if len(updates) > 0 {
		updated, err := h.configRepo.Update(config.ID, updates, func(tx *gorm.DB) error {
			return recordOIDCConfigChange(c, h.recorder, tx, "update", gcpOIDCConfigType, config.ID, config.OrganizationID, updates)
		})
		if err != nil {
			writeOIDCConfigChangeError(c, "update", err)
			return
		}
		config = updated
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatGCPOIDCConfigResponse(config))
}

// Delete deletes a GCP OIDC configuration.
// DELETE /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *GCPOIDCConfigurationHandlerV2) Delete(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}
	if err := h.configRepo.Delete(config.ID, func(tx *gorm.DB) error {
		return recordOIDCConfigChange(c, h.recorder, tx, "delete", gcpOIDCConfigType, config.ID, config.OrganizationID, nil)
	}); err != nil {
		writeOIDCConfigChangeError(c, "delete", err)
		return
	}
	c.Status(http.StatusNoContent)
}

// loadAuthorized fetches the config by :id and checks permissions on its organization. It writes the
// error response and returns ok=false on any failure.
func (h *GCPOIDCConfigurationHandlerV2) loadAuthorized(c *gin.Context) (*models.GCPOIDCConfiguration, bool) {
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

// listData returns the org's GCP OIDC configs formatted as JSON:API resource objects (used by the
// dispatcher's merged List).
func (h *GCPOIDCConfigurationHandlerV2) listData(orgID uuid.UUID) ([]jsonapi.Resource[GCPOIDCConfigAttributes], error) {
	configs, err := h.configRepo.GetByOrganization(orgID)
	if err != nil {
		return nil, err
	}
	out := make([]jsonapi.Resource[GCPOIDCConfigAttributes], 0, len(configs))
	for i := range configs {
		out = append(out, formatGCPOIDCConfigResponse(&configs[i]))
	}
	return out, nil
}
