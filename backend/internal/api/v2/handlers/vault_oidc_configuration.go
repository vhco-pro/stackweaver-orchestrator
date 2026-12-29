// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"maps"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	executoridentity "github.com/michielvha/stackweaver/backend/internal/executor/identity"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// vaultOIDCConfigType is the JSON:API resource type expected by go-tfe/terraform-provider-tfe.
const vaultOIDCConfigType = "vault-oidc-configurations"

// VaultOIDCConfigurationHandlerV2 handles TFE-compatible Vault OIDC configuration API.
// Reference: go-tfe/vault_oidc_configuration.go. It shares the /oidc-configurations routes with the
// other providers via OIDCConfigDispatchHandler (dispatch by data.type on create, by ID prefix on
// the by-id routes).
type VaultOIDCConfigurationHandlerV2 struct {
	configRepo  *repository.VaultOIDCConfigurationRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
	// recorder writes the configuration's create, update and delete events; nil records nothing.
	recorder coreaudit.Recorder
}

// SetRecorder sets the audit recorder the configuration's writers use.
func (h *VaultOIDCConfigurationHandlerV2) SetRecorder(r coreaudit.Recorder) { h.recorder = r }

// NewVaultOIDCConfigurationHandlerV2 creates a VaultOIDCConfigurationHandlerV2.
func NewVaultOIDCConfigurationHandlerV2(
	configRepo *repository.VaultOIDCConfigurationRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *VaultOIDCConfigurationHandlerV2 {
	return &VaultOIDCConfigurationHandlerV2{
		configRepo:  configRepo,
		orgRepo:     orgRepo,
		authService: authService,
		rbacService: rbacService,
	}
}

// CreateVaultOIDCConfigRequest is the JSON:API request for creating a Vault OIDC configuration.
type CreateVaultOIDCConfigRequest struct {
	Data struct {
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			Address       string `json:"address"`
			RoleName      string `json:"role"`
			Namespace     string `json:"namespace"`
			JWTAuthPath   string `json:"auth-path"`
			EncodedCACert string `json:"encoded-cacert"`
		} `json:"attributes" binding:"required"`
	} `json:"data" binding:"required"`
}

// UpdateVaultOIDCConfigRequest is the JSON:API request for updating a Vault OIDC configuration.
type UpdateVaultOIDCConfigRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			Address       *string `json:"address,omitempty"`
			RoleName      *string `json:"role,omitempty"`
			Namespace     *string `json:"namespace,omitempty"`
			JWTAuthPath   *string `json:"auth-path,omitempty"`
			EncodedCACert *string `json:"encoded-cacert,omitempty"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// formatVaultOIDCConfigResponse formats a Vault OIDC configuration as a JSON:API response.
func formatVaultOIDCConfigResponse(config *models.VaultOIDCConfiguration) jsonapi.Resource[VaultOIDCConfigAttributes] {
	orgName := ""
	if config.Organization != nil {
		orgName = config.Organization.Name
	}

	return jsonapi.Resource[VaultOIDCConfigAttributes]{
		ID:   config.ID,
		Type: vaultOIDCConfigType,
		Attributes: VaultOIDCConfigAttributes{
			Address:       config.Address,
			Role:          config.RoleName,
			Namespace:     config.Namespace,
			AuthPath:      config.JWTAuthPath,
			EncodedCACert: config.TLSCACertificate,
		},
		Relationships: WorkspaceOnlyRelationshipsNamed{
			Organization: jsonapi.ToOne(orgName, "organizations"),
		},
		Links: jsonapi.SelfLink{
			Self: "/api/v2/oidc-configurations/" + config.ID,
		},
	}
}

// Create creates a new Vault OIDC configuration.
// POST /api/v2/organizations/:name/oidc-configurations (dispatched by data.type)
func (h *VaultOIDCConfigurationHandlerV2) Create(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	if !authorizeOIDCConfig(c, h.authService, h.rbacService, org.ID) {
		return
	}

	var req CreateVaultOIDCConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Type != vaultOIDCConfigType {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be '"+vaultOIDCConfigType+"'")
		return
	}

	if !validateOIDCRegistrationField(c, "address", req.Data.Attributes.Address) {
		return
	}
	if !validVaultAddress(req.Data.Attributes.Address) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", vaultAddressRefusal)
		return
	}
	if !validateOIDCRegistrationField(c, "role", req.Data.Attributes.RoleName) ||
		!validateVaultCACert(c, req.Data.Attributes.EncodedCACert) {
		return
	}

	config := &models.VaultOIDCConfiguration{
		Address:          req.Data.Attributes.Address,
		RoleName:         req.Data.Attributes.RoleName,
		Namespace:        req.Data.Attributes.Namespace,
		JWTAuthPath:      req.Data.Attributes.JWTAuthPath,
		TLSCACertificate: req.Data.Attributes.EncodedCACert,
		OrganizationID:   org.ID,
	}

	if err := h.configRepo.Create(config, func(tx *gorm.DB) error {
		return recordOIDCConfigChange(c, h.recorder, tx, "create", vaultOIDCConfigType, config.ID, org.ID, map[string]any{
			"address": config.Address, "role_name": config.RoleName, "namespace": config.Namespace, "jwt_auth_path": config.JWTAuthPath,
		})
	}); err != nil {
		writeOIDCConfigCreateError(c, "a Vault", err)
		return
	}

	config.Organization = org
	jsonapi.WriteDocument(c, http.StatusCreated, formatVaultOIDCConfigResponse(config))
}

// Read returns a Vault OIDC configuration by ID.
// GET /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *VaultOIDCConfigurationHandlerV2) Read(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatVaultOIDCConfigResponse(config))
}

// Update updates a Vault OIDC configuration (partial update).
// PATCH /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *VaultOIDCConfigurationHandlerV2) Update(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}

	var req UpdateVaultOIDCConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Type != vaultOIDCConfigType {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be '"+vaultOIDCConfigType+"'")
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, c.Param("id"), "resource") {
		return
	}

	updates := make(map[string]any)
	if req.Data.Attributes.Address != nil {
		if !validVaultAddress(*req.Data.Attributes.Address) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", vaultAddressRefusal)
			return
		}
		updates["address"] = *req.Data.Attributes.Address
	}
	if req.Data.Attributes.RoleName != nil {
		if !validateOIDCRegistrationField(c, "role", *req.Data.Attributes.RoleName) {
			return
		}
		updates["role_name"] = *req.Data.Attributes.RoleName
	}
	if req.Data.Attributes.Namespace != nil {
		updates["namespace"] = *req.Data.Attributes.Namespace
	}
	if req.Data.Attributes.JWTAuthPath != nil {
		updates["jwt_auth_path"] = *req.Data.Attributes.JWTAuthPath
	}
	if req.Data.Attributes.EncodedCACert != nil {
		if !validateVaultCACert(c, *req.Data.Attributes.EncodedCACert) {
			return
		}
		updates["tls_ca_certificate"] = *req.Data.Attributes.EncodedCACert
	}

	if len(updates) > 0 {
		updated, err := h.configRepo.Update(config.ID, updates, func(tx *gorm.DB) error {
			return recordOIDCConfigChange(c, h.recorder, tx, "update", vaultOIDCConfigType, config.ID, config.OrganizationID, vaultAuditAttributes(updates))
		})
		if err != nil {
			writeOIDCConfigChangeError(c, "update", err)
			return
		}
		config = updated
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatVaultOIDCConfigResponse(config))
}

// Delete deletes a Vault OIDC configuration.
// DELETE /api/v2/oidc-configurations/:id (dispatched by ID prefix)
func (h *VaultOIDCConfigurationHandlerV2) Delete(c *gin.Context) {
	config, ok := h.loadAuthorized(c)
	if !ok {
		return
	}
	if err := h.configRepo.Delete(config.ID, func(tx *gorm.DB) error {
		return recordOIDCConfigChange(c, h.recorder, tx, "delete", vaultOIDCConfigType, config.ID, config.OrganizationID, nil)
	}); err != nil {
		writeOIDCConfigChangeError(c, "delete", err)
		return
	}
	c.Status(http.StatusNoContent)
}

// loadAuthorized fetches the config by :id and checks permissions on its organization. It writes the
// error response and returns ok=false on any failure.
func (h *VaultOIDCConfigurationHandlerV2) loadAuthorized(c *gin.Context) (*models.VaultOIDCConfiguration, bool) {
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

// listData returns the org's Vault OIDC configs formatted as JSON:API resource objects (used by the
// dispatcher's merged List).
func (h *VaultOIDCConfigurationHandlerV2) listData(orgID uuid.UUID) ([]jsonapi.Resource[VaultOIDCConfigAttributes], error) {
	configs, err := h.configRepo.GetByOrganization(orgID)
	if err != nil {
		return nil, err
	}
	out := make([]jsonapi.Resource[VaultOIDCConfigAttributes], 0, len(configs))
	for i := range configs {
		out = append(out, formatVaultOIDCConfigResponse(&configs[i]))
	}
	return out, nil
}

// vaultAuditAttributes leaves the CA certificate's text out of the audit event and says only that it
// changed.
func vaultAuditAttributes(updates map[string]any) map[string]any {
	out := maps.Clone(updates)
	if _, changed := out["tls_ca_certificate"]; changed {
		out["tls_ca_certificate"] = "changed"
	}
	return out
}

func validateVaultCACert(c *gin.Context, encoded string) bool {
	if executoridentity.ValidVaultCACert(encoded) {
		return true
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
		"encoded-cacert must contain a usable PEM certificate, either as text or base64-encoded")
	return false
}
