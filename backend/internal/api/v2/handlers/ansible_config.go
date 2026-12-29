// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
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
			ConfigContent: string(config.ConfigContent),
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

func configCaller(c *gin.Context) (uuid.UUID, bool) {
	value, _ := c.Get("user_id")
	userID, ok := value.(uuid.UUID)
	if !ok {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
	}
	return userID, ok
}

func (h *AnsibleConfigHandler) authorizeConfigRead(c *gin.Context, orgID uuid.UUID, projectID *uuid.UUID) (uuid.UUID, bool) {
	userID, ok := configCaller(c)
	if !ok {
		return uuid.Nil, false
	}
	ctx := c.Request.Context()
	allowed, err := h.rbacService.CheckOrgReadAnsible(ctx, userID, orgID)
	if err == nil && !allowed && projectID != nil {
		allowed, err = h.rbacService.CheckAnsibleResourcePermission(
			ctx, userID, rbac.ResourceTypeAnsibleJobTemplate, "", rbac.PermissionAnsibleJobTemplateRead, projectID,
		)
	}
	return userID, h.configAccessDecided(c, orgID, projectID, userID, allowed, err, "Ansible read permission required")
}

func (h *AnsibleConfigHandler) authorizeConfigWrite(c *gin.Context, orgID uuid.UUID, projectID *uuid.UUID) (uuid.UUID, bool) {
	userID, ok := configCaller(c)
	if !ok {
		return uuid.Nil, false
	}
	allowed, err := h.mayWriteConfig(c, userID, orgID, projectID)
	return userID, h.configAccessDecided(c, orgID, projectID, userID, allowed, err, "Ansible manage permission required")
}

func (h *AnsibleConfigHandler) configAccessDecided(c *gin.Context, orgID uuid.UUID, projectID *uuid.UUID, userID uuid.UUID, allowed bool, err error, detail string) bool {
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	if !allowed {
		missing := "Organization not found"
		if projectID != nil {
			missing = "Project not found"
		}
		apierror.RefuseInOrganization(c, h.rbacService, userID, orgID, detail, missing)
	}
	return allowed
}

// A stored file applies to all jobs and their dependency installs in its scope. A project grant
// must cover both the jobs' templates and their credentials.
func (h *AnsibleConfigHandler) mayWriteConfig(c *gin.Context, userID, orgID uuid.UUID, projectID *uuid.UUID) (bool, error) {
	if !middleware.TokenMayWriteOrg(c, orgID) {
		return false, nil
	}
	ctx := c.Request.Context()
	allowed, err := h.rbacService.CheckOrgManageAnsible(ctx, userID, orgID)
	if err != nil || allowed || projectID == nil {
		return allowed, err
	}
	allowed, err = h.rbacService.CheckAnsibleResourcePermission(
		ctx, userID, rbac.ResourceTypeAnsibleJobTemplate, "", rbac.PermissionAnsibleJobTemplateWrite, projectID,
	)
	if err != nil || !allowed {
		return false, err
	}
	return h.rbacService.CheckAnsibleResourcePermission(
		ctx, userID, rbac.ResourceTypeAnsibleCredential, "", rbac.PermissionAnsibleCredentialWrite, projectID,
	)
}

func (h *AnsibleConfigHandler) writeConfig(c *gin.Context, userID, orgID uuid.UUID, config *models.AnsibleConfig) {
	mayWrite, err := h.mayWriteConfig(c, userID, orgID, config.ProjectID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	resource := buildAnsibleConfigResponse(config)
	if !mayWrite {
		resource.Attributes.ConfigContent = maskAnsibleConfig(resource.Attributes.ConfigContent)
		resource.Attributes.Masked = true
	}
	jsonapi.WriteDocument(c, http.StatusOK, resource)
}

func (h *AnsibleConfigHandler) writeMissingConfig(c *gin.Context, userID, orgID uuid.UUID, projectID *uuid.UUID) {
	mayWrite, err := h.mayWriteConfig(c, userID, orgID, projectID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	jsonapi.WriteErrorMeta(c, http.StatusNotFound, "Ansible config not found", "No configuration is saved for this scope.",
		map[string]bool{"can-write": mayWrite})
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

	userID, ok := h.authorizeConfigRead(c, org.ID, nil)
	if !ok {
		return
	}

	config, err := h.configRepo.GetByOrganization(org.ID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			h.writeMissingConfig(c, userID, org.ID, nil)
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	h.writeConfig(c, userID, org.ID, config)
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

	userUUID, ok := h.authorizeConfigWrite(c, org.ID, nil)
	if !ok {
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
	if hasMaskedConfigValue(req.Data.Attributes.ConfigContent) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Replace the masked values before saving the configuration.")
		return
	}
	if _, err := ansible.SplitStoredCfg(req.Data.Attributes.ConfigContent); err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "The Galaxy settings cannot be used: "+err.Error())
		return
	}

	config := &models.AnsibleConfig{
		OrganizationID: &org.ID,
		ConfigContent:  models.AnsibleConfigContent(req.Data.Attributes.ConfigContent),
		CreatedByID:    userUUID,
		UpdatedByID:    userUUID,
	}

	if err := h.configRepo.Upsert(config); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	// Fetch the updated config
	config, err = h.configRepo.GetByOrganization(org.ID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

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

	_, ok := h.authorizeConfigWrite(c, org.ID, nil)
	if !ok {
		return
	}

	if err := h.configRepo.DeleteByOrganization(org.ID); err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Ansible config not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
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

	userID, ok := h.authorizeConfigRead(c, project.OrganizationID, &project.ID)
	if !ok {
		return
	}

	config, err := h.configRepo.GetByProject(projectID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			h.writeMissingConfig(c, userID, project.OrganizationID, &project.ID)
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	h.writeConfig(c, userID, project.OrganizationID, config)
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

	userUUID, ok := h.authorizeConfigWrite(c, project.OrganizationID, &project.ID)
	if !ok {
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
	if hasMaskedConfigValue(req.Data.Attributes.ConfigContent) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Replace the masked values before saving the configuration.")
		return
	}
	if _, err := ansible.SplitStoredCfg(req.Data.Attributes.ConfigContent); err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "The Galaxy settings cannot be used: "+err.Error())
		return
	}

	config := &models.AnsibleConfig{
		ProjectID:     &projectID,
		ConfigContent: models.AnsibleConfigContent(req.Data.Attributes.ConfigContent),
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
	config, err = h.configRepo.GetByProject(projectID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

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

	_, ok := h.authorizeConfigWrite(c, project.OrganizationID, &project.ID)
	if !ok {
		return
	}

	if err := h.configRepo.DeleteByProject(projectID); err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Ansible config not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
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

	var requestedProject uuid.UUID
	var invalidProject bool
	if project, supplied := c.GetQuery("project_id"); supplied {
		requestedProject, err = uuid.Parse(project)
		invalidProject = err != nil || requestedProject == uuid.Nil
	}
	workspaceID := c.Query("workspace_id")

	// A workspace names its own fallback project. Resolve it in the requested organization first.
	var readScope *uuid.UUID
	var missing string
	if workspaceID != "" {
		var projects []uuid.UUID
		if err := h.db.WithContext(c.Request.Context()).Model(&models.Workspace{}).
			Joins("JOIN projects ON projects.id = workspaces.project_id AND projects.deleted_at IS NULL").
			Where("workspaces.id = ? AND projects.organization_id = ?", workspaceID, org.ID).
			Pluck("workspaces.project_id", &projects).Error; err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if len(projects) == 0 {
			missing = "Workspace not found"
		} else {
			readScope = &projects[0]
		}
	} else if !invalidProject && requestedProject != uuid.Nil {
		if project, err := h.projectRepo.GetByID(requestedProject); err != nil || project.OrganizationID != org.ID {
			missing = "Project not found"
		} else {
			readScope = &requestedProject
		}
	}

	userID, ok := h.authorizeConfigRead(c, org.ID, readScope)
	if !ok {
		return
	}
	if invalidProject {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid project ID")
		return
	}
	if missing != "" {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, missing)
		return
	}
	var projectID uuid.UUID
	if readScope != nil {
		projectID = *readScope
		if requestedProject != uuid.Nil && requestedProject != projectID {
			jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "The workspace does not belong to the requested project")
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

	h.writeConfig(c, userID, org.ID, config)
}
