// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// AdminOrganizationsHandlerV2 serves the platform administrator's organization API. It lists
// organizations across the deployment and edits the settings reserved for platform administrators.
// TFE API docs: https://developer.hashicorp.com/terraform/enterprise/api-docs/admin/organizations
type AdminOrganizationsHandlerV2 struct {
	orgs   *repository.OrganizationRepository
	admins *platformadmin.Service
}

// NewAdminOrganizationsHandlerV2 creates the handler.
func NewAdminOrganizationsHandlerV2(orgs *repository.OrganizationRepository, admins *platformadmin.Service) *AdminOrganizationsHandlerV2 {
	return &AdminOrganizationsHandlerV2{orgs: orgs, admins: admins}
}

// AdminOrganizationAttributes is TFE's admin organization resource as far as Stackweaver has it,
// with member-count and workspace-count as Stackweaver extensions.
type AdminOrganizationAttributes struct {
	Name                 string `json:"name"`
	ExternalID           string `json:"external-id"`
	NotificationEmail    string `json:"notification-email"`
	IsDisabled           bool   `json:"is-disabled"`
	CreatedAt            string `json:"created-at"`
	MemberCount          int64  `json:"member-count"`
	WorkspaceCount       int64  `json:"workspace-count"`
	RegistryStorageLimit int64  `json:"registry-storage-limit"`
}

const adminOrgNotFound = "Organization not found, or client is not an administrator."

func (h *AdminOrganizationsHandlerV2) resources(c *gin.Context, orgs []models.Organization) ([]jsonapi.Resource[AdminOrganizationAttributes], bool) {
	ids := make([]uuid.UUID, 0, len(orgs))
	for _, o := range orgs {
		ids = append(ids, o.ID)
	}
	members, workspaces, err := h.orgs.MemberAndWorkspaceCounts(ids)
	if err != nil {
		logger.Errorf("admin organizations: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to list organizations")
		return nil, false
	}
	out := make([]jsonapi.Resource[AdminOrganizationAttributes], 0, len(orgs))
	for _, o := range orgs {
		out = append(out, jsonapi.Resource[AdminOrganizationAttributes]{
			ID:   o.Name,
			Type: "organizations",
			Attributes: AdminOrganizationAttributes{
				Name:                 o.Name,
				ExternalID:           o.ID.String(),
				NotificationEmail:    o.Email,
				CreatedAt:            jsonapi.FormatTime(o.CreatedAt),
				MemberCount:          members[o.ID],
				WorkspaceCount:       workspaces[o.ID],
				RegistryStorageLimit: o.RegistryStorageLimit,
			},
		})
	}
	return out, true
}

// List returns every organization on the installation.
// GET /api/v2/admin/organizations?q=&q[name]=&q[email]=
func (h *AdminOrganizationsHandlerV2) List(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	page, pageSize := jsonapi.PageParams(c, 20, 100)
	orgs, total, err := h.orgs.ListMatching(repository.OrganizationSearch{
		Query: c.Query("q"),
		Name:  c.Query("q[name]"),
		Email: c.Query("q[email]"),
	}, pageSize, jsonapi.Offset(page, pageSize))
	if err != nil {
		logger.Errorf("admin organizations: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to list organizations")
		return
	}
	data, ok := h.resources(c, orgs)
	if !ok {
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, pageSize, total))
}

// Show returns one organization.
// GET /api/v2/admin/organizations/:name
func (h *AdminOrganizationsHandlerV2) Show(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	org, err := h.orgs.GetByName(c.Param("name"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", adminOrgNotFound)
		return
	}
	if err != nil {
		logger.Errorf("admin organizations: reading %q: %v", c.Param("name"), err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to read the organization")
		return
	}
	data, ok := h.resources(c, []models.Organization{*org})
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, data[0])
}

const invalidRegistryStorageLimit = "registry-storage-limit must be zero (the deployment's) or a positive number of bytes"

// AdminOrganizationUpdateRequest is the set of fields the platform administrator may edit.
type AdminOrganizationUpdateRequest struct {
	Data *struct {
		Type       string                            `json:"type"`
		Attributes adminOrganizationUpdateAttributes `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *AdminOrganizationUpdateRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

type adminOrganizationUpdateAttributes struct {
	RegistryStorageLimit *int64 `json:"registry-storage-limit" doc:"Storage limit in bytes. Zero uses the deployment default."`
	unsupported          bool
}

func (a *adminOrganizationUpdateAttributes) UnmarshalJSON(data []byte) error {
	var attributes map[string]json.RawMessage
	if err := json.Unmarshal(data, &attributes); err != nil {
		return err
	}
	if raw, ok := attributes["registry-storage-limit"]; ok {
		if err := json.Unmarshal(raw, &a.RegistryStorageLimit); err != nil {
			return err
		}
		delete(attributes, "registry-storage-limit")
	}
	a.unsupported = len(attributes) > 0
	return nil
}

// Update edits an organization's registry storage limit.
// PATCH /api/v2/admin/organizations/:name
func (h *AdminOrganizationsHandlerV2) Update(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	orgs := h.orgs.WithContext(c.Request.Context())
	org, err := orgs.GetByName(c.Param("name"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", adminOrgNotFound)
		return
	}
	var req AdminOrganizationUpdateRequest
	if !jsonapi.BindDocument(c, &req, organizationsType) {
		return
	}
	attrs := req.Data.Attributes
	if attrs.unsupported {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "Only registry-storage-limit can be updated here")
		return
	}
	if attrs.RegistryStorageLimit != nil && *attrs.RegistryStorageLimit < 0 {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", invalidRegistryStorageLimit)
		return
	}

	if err == nil && attrs.RegistryStorageLimit != nil {
		loaded := *org
		err = orgs.UpdateSettings(&loaded, org, repository.OrganizationEdit{RegistryStorageLimit: attrs.RegistryStorageLimit})
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", adminOrgNotFound)
		return
	}
	if err != nil {
		logger.Errorf("updating the registry storage limit for organization %q: %v", c.Param("name"), err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	data, ok := h.resources(c, []models.Organization{*org})
	if ok {
		jsonapi.WriteDocument(c, http.StatusOK, data[0])
	}
}
