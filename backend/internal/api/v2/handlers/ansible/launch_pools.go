// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// launchPoolsType is the JSON:API type of one pool a launch may use.
const launchPoolsType = "ansible-launch-pools"

// LaunchPoolAttributes describe one pool an Ansible launch in a project may use (#1376).
type LaunchPoolAttributes struct {
	Name string `json:"name"`
	// Kind is hosted for the organization's hosted capacity and customer for an agent pool.
	Kind string `json:"kind"`
	// Default marks the pool a launch with no pool and no template runs on.
	Default bool `json:"default"`
}

// LaunchPoolsMeta carries the collection's pagination, always one full page, and the setting the
// default pool came from: project, organization or hosted.
type LaunchPoolsMeta struct {
	jsonapi.PaginationMeta
	DefaultSource models.AgentPoolSource `json:"default-source"`
}

// LaunchPoolsHandler answers which pools an Ansible launch in a project may use (#1376): the
// organization's hosted pool and every agent pool whose policy lets the project use it, with the
// default marked. It is open to anyone who may launch jobs, run ad hoc commands or manage job
// templates in the project, so a launch dialog can show its choices without pool management.
type LaunchPoolsHandler struct {
	db          *gorm.DB
	authService *auth.Service
	rbacService *rbac.Service
}

// NewLaunchPoolsHandler builds the launch-pools read.
func NewLaunchPoolsHandler(db *gorm.DB, authService *auth.Service, rbacService *rbac.Service) *LaunchPoolsHandler {
	return &LaunchPoolsHandler{db: db, authService: authService, rbacService: rbacService}
}

// ForProject is GET /api/v2/projects/:id/ansible/launch-pools.
func (h *LaunchPoolsHandler) ForProject(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}
	h.answer(c, id, "Project not found")
}

// ForInventory is GET /api/v2/ansible/inventories/:id/launch-pools: the pools for the project a Run
// Command on the inventory runs under when it names none.
func (h *LaunchPoolsHandler) ForInventory(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}
	inventory, err := repository.NewAnsibleInventoryRepository(h.db.WithContext(c.Request.Context())).GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return
	}
	projectID, err := adHocLaunchProject(repository.NewProjectRepository(h.db.WithContext(c.Request.Context())), inventory)
	if errors.Is(err, errNoDefaultProject) {
		// There is no project whose permissions decide, so only someone who manages the
		// organization's Ansible resources learns why there is no answer.
		user, uerr := h.authService.GetUserFromContext(c)
		if uerr != nil {
			jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
			return
		}
		manages, cerr := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, inventory.OrganizationID)
		if cerr != nil {
			apierror.Internal(c, "Failed to check permissions", cerr)
			return
		}
		if !manages {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, inventory.OrganizationID, "You don't have permission to launch Ansible jobs in this project", "Inventory not found")
			return
		}
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to resolve the inventory's project", err)
		return
	}
	h.answer(c, projectID, "Inventory not found")
}

// answer writes the launch pools of a project after checking the caller may launch in it. missing is the
// answer to a caller outside the project's organization: what the route answers for an ID that names
// nothing.
func (h *LaunchPoolsHandler) answer(c *gin.Context, projectID uuid.UUID, missing string) {
	ctx := c.Request.Context()
	db := h.db.WithContext(ctx)
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	var project models.Project
	if err := db.Preload("Organization").First(&project, "id = ?", projectID).Error; err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}
	allowed := false
	for _, check := range []struct {
		resource   rbac.ResourceType
		permission rbac.Permission
	}{
		{rbac.ResourceTypeAnsibleJob, rbac.PermissionAnsibleJobExecute},
		{rbac.ResourceTypeAnsibleJob, rbac.PermissionAnsibleAdHocExecute},
		{rbac.ResourceTypeAnsibleJobTemplate, rbac.PermissionAnsibleJobTemplateWrite},
	} {
		ok, err := h.rbacService.CheckAnsibleResourcePermission(ctx, user.ID, check.resource, "", check.permission, &projectID)
		if err != nil {
			apierror.Internal(c, "Failed to check permissions", err)
			return
		}
		if ok {
			allowed = true
			break
		}
	}
	if !allowed {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You don't have permission to launch Ansible jobs in this project", missing)
		return
	}

	defaultID, source, err := ansible.DefaultLaunchPool(db, &project)
	if err != nil {
		apierror.Internal(c, "Failed to resolve the project's default pool", err)
		return
	}
	hostedID, _, err := repository.HostedPoolOf(db, project.OrganizationID)
	if err != nil {
		apierror.Internal(c, "Failed to read the organization's hosted pool", err)
		return
	}
	var pools []models.AgentPool
	if err := db.Preload("AllowedProjects").
		Where("organization_id = ? AND kind = ?", project.OrganizationID, models.AgentPoolKindCustomer).
		Order("name").Find(&pools).Error; err != nil {
		apierror.Internal(c, "Failed to list the organization's agent pools", err)
		return
	}

	out := []jsonapi.Resource[LaunchPoolAttributes]{{
		ID: hostedID.String(), Type: launchPoolsType,
		Attributes: LaunchPoolAttributes{Name: "Hosted capacity", Kind: models.AgentPoolKindHosted, Default: hostedID == defaultID},
	}}
	for i := range pools {
		if !pools[i].AllowsInventory(&projectID) {
			continue
		}
		out = append(out, jsonapi.Resource[LaunchPoolAttributes]{
			ID: pools[i].ID.String(), Type: launchPoolsType,
			Attributes: LaunchPoolAttributes{Name: pools[i].Name, Kind: models.AgentPoolKindCustomer, Default: pools[i].ID == defaultID},
		})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, out, LaunchPoolsMeta{PaginationMeta: jsonapi.NewFullPageMeta(len(out)), DefaultSource: source})
}
