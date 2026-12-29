// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// AnsibleConfigHandler handles ansible config API endpoints
type AnsibleConfigHandler struct {
	configRepo  *repository.AnsibleConfigRepository
	orgRepo     *repository.OrganizationRepository
	projectRepo *repository.ProjectRepository
	rbacService *rbac.Service
	db          *gorm.DB
}

// NewAnsibleConfigHandler creates a new ansible config handler
func NewAnsibleConfigHandler(
	configRepo *repository.AnsibleConfigRepository,
	orgRepo *repository.OrganizationRepository,
	projectRepo *repository.ProjectRepository,
	rbacService *rbac.Service,
	db *gorm.DB,
) *AnsibleConfigHandler {
	return &AnsibleConfigHandler{
		configRepo:  configRepo,
		orgRepo:     orgRepo,
		projectRepo: projectRepo,
		rbacService: rbacService,
		db:          db,
	}
}

// AnsibleConfigRequest is the JSON:API request body for upserting an ansible
// config (#608): { data: { type, attributes: { "config-content": "..." } } },
// matching the envelope every other /api/v2 write endpoint accepts.
type AnsibleConfigRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			ConfigContent string `json:"config-content" binding:"required"`
		} `json:"attributes" binding:"required"`
	} `json:"data" binding:"required"`
}

const ansibleConfigType = "ansible-configs"

// buildAnsibleConfigResponse renders the standard JSON:API resource object
// (#608): attributes nested and dasherized, scope parents expressed as
// relationships rather than flat *_id attributes.
func buildAnsibleConfigResponse(config *models.AnsibleConfig) jsonapi.Resource[AnsibleConfigAttributes] {
	resp := jsonapi.Resource[AnsibleConfigAttributes]{
		ID:   config.ID.String(),
		Type: ansibleConfigType,
		Attributes: AnsibleConfigAttributes{
			Scope:         config.Scope(),
			ConfigContent: config.ConfigContent,
			CreatedAt:     jsonapi.FormatTime(config.CreatedAt),
			UpdatedAt:     jsonapi.FormatTime(config.UpdatedAt),
		},
	}
	var relationships AnsibleConfigRelationships
	var hasScope bool
	if config.OrganizationID != nil {
		r := jsonapi.ToOne(config.OrganizationID.String(), "organizations")
		relationships.Organization = &r
		hasScope = true
	}
	if config.ProjectID != nil {
		r := jsonapi.ToOne(config.ProjectID.String(), "projects")
		relationships.Project = &r
		hasScope = true
	}
	if config.WorkspaceID != nil {
		r := jsonapi.ToOne(*config.WorkspaceID, "workspaces")
		relationships.Workspace = &r
		hasScope = true
	}
	if hasScope {
		resp.Relationships = relationships
	}
	return resp
}

// authorizeConfigRead gates a read of an Ansible configuration. An ansible.cfg can hold
// credentials, so reading one requires reading the organization's Ansible resources or managing
// its workspaces, which is what writing one requires. For a project's configuration (projectID
// set), Ansible read access in that project is also enough. A signed-in session is not held by
// the org wall, so this is the only check it meets. It writes the error response and returns
// false when the caller may not read.
func (h *AnsibleConfigHandler) authorizeConfigRead(c *gin.Context, orgID uuid.UUID, projectID *uuid.UUID) bool {
	userVal, exists := c.Get("user_id")
	userID, ok := userVal.(uuid.UUID)
	if !exists || !ok {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return false
	}
	ctx := c.Request.Context()
	allowed, err := h.rbacService.CheckOrgReadAnsible(ctx, userID, orgID)
	if err == nil && !allowed {
		allowed, err = h.rbacService.CheckOrgManageWorkspaces(ctx, userID, orgID)
	}
	if err == nil && !allowed && projectID != nil {
		allowed, err = h.rbacService.CheckAnsibleResourcePermission(
			ctx, userID, rbac.ResourceTypeAnsibleJobTemplate, "", rbac.PermissionAnsibleJobTemplateRead, projectID,
		)
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	if !allowed {
		missing := "Organization not found"
		if projectID != nil {
			missing = "Project not found"
		}
		apierror.RefuseInOrganization(c, h.rbacService, userID, orgID, "Ansible read permission required", missing)
		return false
	}
	return true
}

// GetByOrganization returns the org-level ansible config
// GET /api/v2/organizations/:name/ansible-config
func (h *AnsibleConfigHandler) GetByOrganization(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if !h.authorizeConfigRead(c, org.ID, nil) {
		return
	}

	config, err := h.configRepo.GetByOrganization(org.ID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Ansible config not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, buildAnsibleConfigResponse(config))
}

// UpsertByOrganization creates or updates the org-level ansible config
// PUT /api/v2/organizations/:name/ansible-config
func (h *AnsibleConfigHandler) UpsertByOrganization(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	// Check permissions
	userID, exists := c.Get("user_id")
	if !exists {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}
	// The auth middleware stores user_id as uuid.UUID (auth/service.go
	// c.Set("user_id", user.ID)). The pre-#608 string assertion here panicked
	// on every write - unreachable until the request binding was fixed, since
	// the old body shape 400'd first.
	userUUID, ok := userID.(uuid.UUID)
	if !ok {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Require org manage-workspaces permission (ansible configs affect workspace execution)
	hasAccess, err := h.rbacService.CheckOrgManageWorkspaces(c.Request.Context(), userUUID, org.ID)
	if err != nil || !hasAccess {
		apierror.RefuseInOrganization(c, h.rbacService, userUUID, org.ID, "Organization manage-workspaces permission required", "Organization not found")
		return
	}

	var req AnsibleConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != ansibleConfigType {
		jsonapi.WriteWrongType(c, ansibleConfigType, req.Data.Type)
		return
	}
	if _, err := ansible.SplitStoredCfg(req.Data.Attributes.ConfigContent); err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "The Galaxy settings cannot be used: "+err.Error())
		return
	}

	config := &models.AnsibleConfig{
		OrganizationID: &org.ID,
		ConfigContent:  req.Data.Attributes.ConfigContent,
		CreatedByID:    userUUID,
		UpdatedByID:    userUUID,
	}

	if err := h.configRepo.Upsert(config); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	// Fetch the updated config
	config, _ = h.configRepo.GetByOrganization(org.ID)

	jsonapi.WriteDocument(c, http.StatusOK, buildAnsibleConfigResponse(config))
}

// DeleteByOrganization deletes the org-level ansible config
// DELETE /api/v2/organizations/:name/ansible-config
func (h *AnsibleConfigHandler) DeleteByOrganization(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	// Check permissions
	userID, exists := c.Get("user_id")
	if !exists {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}
	// The auth middleware stores user_id as uuid.UUID (auth/service.go
	// c.Set("user_id", user.ID)). The pre-#608 string assertion here panicked
	// on every write - unreachable until the request binding was fixed, since
	// the old body shape 400'd first.
	userUUID, ok := userID.(uuid.UUID)
	if !ok {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Require org manage-workspaces permission
	hasAccess, err := h.rbacService.CheckOrgManageWorkspaces(c.Request.Context(), userUUID, org.ID)
	if err != nil || !hasAccess {
		apierror.RefuseInOrganization(c, h.rbacService, userUUID, org.ID, "Organization manage-workspaces permission required", "Organization not found")
		return
	}

	config, err := h.configRepo.GetByOrganization(org.ID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Ansible config not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if err := h.configRepo.Delete(config.ID); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	c.Status(http.StatusNoContent)
}

// GetByProject returns the project-level ansible config
// GET /api/v2/projects/:id/ansible-config
func (h *AnsibleConfigHandler) GetByProject(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid project ID")
		return
	}

	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if !h.authorizeConfigRead(c, project.OrganizationID, &project.ID) {
		return
	}

	config, err := h.configRepo.GetByProject(projectID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Ansible config not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, buildAnsibleConfigResponse(config))
}

// UpsertByProject creates or updates the project-level ansible config
// PUT /api/v2/projects/:id/ansible-config
func (h *AnsibleConfigHandler) UpsertByProject(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid project ID")
		return
	}

	// Get project to verify it exists
	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	// Check permissions
	userID, exists := c.Get("user_id")
	if !exists {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}
	// The auth middleware stores user_id as uuid.UUID (auth/service.go
	// c.Set("user_id", user.ID)). The pre-#608 string assertion here panicked
	// on every write - unreachable until the request binding was fixed, since
	// the old body shape 400'd first.
	userUUID, ok := userID.(uuid.UUID)
	if !ok {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Require org manage-workspaces permission (project ansible configs affect workspace execution)
	hasAccess, err := h.rbacService.CheckOrgManageWorkspaces(c.Request.Context(), userUUID, project.OrganizationID)
	if err != nil || !hasAccess {
		apierror.RefuseInOrganization(c, h.rbacService, userUUID, project.OrganizationID, "Organization manage-workspaces permission required", "Project not found")
		return
	}

	var req AnsibleConfigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != ansibleConfigType {
		jsonapi.WriteWrongType(c, ansibleConfigType, req.Data.Type)
		return
	}
	if _, err := ansible.SplitStoredCfg(req.Data.Attributes.ConfigContent); err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "The Galaxy settings cannot be used: "+err.Error())
		return
	}

	config := &models.AnsibleConfig{
		ProjectID:     &projectID,
		ConfigContent: req.Data.Attributes.ConfigContent,
		CreatedByID:   userUUID,
		UpdatedByID:   userUUID,
	}

	if err := h.configRepo.Upsert(config); err != nil {
		if apierror.ProjectNotFound(c, err) {
			return
		}
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	// Fetch the updated config
	config, _ = h.configRepo.GetByProject(projectID)

	jsonapi.WriteDocument(c, http.StatusOK, buildAnsibleConfigResponse(config))
}

// DeleteByProject deletes the project-level ansible config
// DELETE /api/v2/projects/:id/ansible-config
func (h *AnsibleConfigHandler) DeleteByProject(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid project ID")
		return
	}

	// Get project to verify it exists
	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	// Check permissions
	userID, exists := c.Get("user_id")
	if !exists {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}
	// The auth middleware stores user_id as uuid.UUID (auth/service.go
	// c.Set("user_id", user.ID)). The pre-#608 string assertion here panicked
	// on every write - unreachable until the request binding was fixed, since
	// the old body shape 400'd first.
	userUUID, ok := userID.(uuid.UUID)
	if !ok {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Require org manage-workspaces permission
	hasAccess, err := h.rbacService.CheckOrgManageWorkspaces(c.Request.Context(), userUUID, project.OrganizationID)
	if err != nil || !hasAccess {
		apierror.RefuseInOrganization(c, h.rbacService, userUUID, project.OrganizationID, "Organization manage-workspaces permission required", "Project not found")
		return
	}

	config, err := h.configRepo.GetByProject(projectID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Ansible config not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if err := h.configRepo.Delete(config.ID); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	c.Status(http.StatusNoContent)
}

// GetEffective returns the effective ansible config for a given scope
// GET /api/v2/organizations/:name/ansible-config/effective?project_id=...&workspace_id=...
func (h *AnsibleConfigHandler) GetEffective(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if !h.authorizeConfigRead(c, org.ID, nil) {
		return
	}

	projectIDStr := c.Query("project_id")
	workspaceID := c.Query("workspace_id")

	var projectID uuid.UUID
	if projectIDStr != "" {
		projectID, _ = uuid.Parse(projectIDStr)
	}

	// The configuration is resolved within the organization the route names, which is the one
	// the caller was authorized for: a project or workspace of another organization is not
	// found here.
	if projectID != uuid.Nil {
		if project, err := h.projectRepo.GetByID(projectID); err != nil || project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
			return
		}
	}
	if workspaceID != "" {
		var inOrg int64
		if err := h.db.Model(&models.Workspace{}).
			Joins("JOIN projects ON projects.id = workspaces.project_id AND projects.deleted_at IS NULL").
			Where("workspaces.id = ? AND projects.organization_id = ?", workspaceID, org.ID).
			Count(&inOrg).Error; err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if inOrg == 0 {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Workspace not found")
			return
		}
	}

	config, err := h.configRepo.GetForWorkspace(workspaceID, projectID, org.ID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "No ansible config found at any scope")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, buildAnsibleConfigResponse(config))
}
