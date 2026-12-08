// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

// workspacePermissionResolver answers the caller-dependent flags of a workspace response's
// permissions block from the checks the matching actions make:
//
//   - can-queue-run: run create, the runs permission and write access;
//   - can-queue-destroy: the same, and the workspace allows destroy plans (run create refuses a
//     destroy otherwise);
//   - can-update-variable: variable writes, the variables permission and write access;
//   - can-read-settings: workspace read, membership of the organization;
//   - can-update and can-destroy: workspace update and delete, "Manage workspaces" in the
//     organization or write access to the workspace;
//   - can-lock and can-unlock: the lock permission Lock and Unlock check;
//   - can-force-unlock: ForceUnlock's admin check.
//
// The caller's grants are loaded once per organization per request (rbac.WorkspaceGrants), and
// every workspace is answered in memory, so a list costs the same queries as one workspace. A
// caller the request does not identify, or grants that fail to load, get false.
//
// The caller is the principal the actions judge: a scoped organization token is answered as its
// team or project (rbac.Subject, carried by the request context), never as its owner. Every flag
// but can-read-settings names a write, so a token whose scope the org wall caps at read gets
// false for them (middleware.TokenMayWriteOrg).
type workspacePermissionResolver struct {
	h          *WorkspaceHandlerV2
	c          *gin.Context
	userID     uuid.UUID
	known      bool
	grants     map[uuid.UUID]*rbac.WorkspaceGrants // organization -> the caller's grants
	projectOrg map[uuid.UUID]uuid.UUID             // project -> organization
}

// workspaceResponse is formatWorkspaceResponse with the permissions block answered for the caller
// and terraform-version rendered as the workspace's effective version.
func (h *WorkspaceHandlerV2) workspaceResponse(c *gin.Context, ws *models.Workspace) *WorkspaceResource {
	res := formatWorkspaceResponse(ws, h.vcsConnectionRepo)
	res.Attributes.TerraformVersion = h.versionRenderer().version(ws)
	h.permissionResolver(c).apply(res, ws)
	return res
}

// workspaceVersionRenderer renders terraform-version on the wire as the workspace's effective
// OpenTofu version (#1069, D2): its own, else its project's, else its organization's, else the
// installation default. TFE clients therefore always read a concrete version, and the forked
// provider's Optional+Computed terraform_version reads back what a configuration that omits it
// runs. The store keeps "" for a workspace that inherits; that is what a PATCH with null writes.
type workspaceVersionRenderer struct {
	h            *WorkspaceHandlerV2
	installation string
	projects     map[uuid.UUID]*models.Project
}

func (h *WorkspaceHandlerV2) versionRenderer() *workspaceVersionRenderer {
	return &workspaceVersionRenderer{h: h, installation: repository.InstallationTofuVersion(h.db), projects: map[uuid.UUID]*models.Project{}}
}

// version is ws's effective OpenTofu version. A workspace loaded without its project and the
// project's organization has them read once per project, into a copy, so the caller's model is
// never changed (a later Save would otherwise write the associations).
func (r *workspaceVersionRenderer) version(ws *models.Workspace) string {
	w := *ws
	if w.Project.ID != w.ProjectID || w.Project.Organization.ID != w.Project.OrganizationID || w.Project.OrganizationID == uuid.Nil {
		p, ok := r.projects[w.ProjectID]
		if !ok {
			p = &models.Project{}
			if r.h.db == nil || r.h.db.Preload("Organization").First(p, "id = ?", w.ProjectID).Error != nil {
				p = nil
			}
			r.projects[w.ProjectID] = p
		}
		if p != nil {
			w.Project = *p
		}
	}
	return settings.EffectiveTofuVersion(&w, r.installation).Value
}

func (h *WorkspaceHandlerV2) permissionResolver(c *gin.Context) *workspacePermissionResolver {
	r := &workspacePermissionResolver{
		h: h, c: c,
		grants: map[uuid.UUID]*rbac.WorkspaceGrants{}, projectOrg: map[uuid.UUID]uuid.UUID{},
	}
	if h.authService == nil || h.rbacService == nil {
		return r
	}
	if user, err := h.authService.GetUserFromContext(c); err == nil && user != nil {
		r.userID, r.known = user.ID, true
	}
	return r
}

// withOrganization records that the workspaces about to be answered belong to orgID, which
// saves looking their projects up.
func (r *workspacePermissionResolver) withOrganization(orgID uuid.UUID, workspaces []models.Workspace) *workspacePermissionResolver {
	for i := range workspaces {
		r.projectOrg[workspaces[i].ProjectID] = orgID
	}
	return r
}

// apply sets the caller-dependent flags of a workspace response.
func (r *workspacePermissionResolver) apply(res *WorkspaceResource, ws *models.Workspace) {
	p := &res.Attributes.Permissions
	p.CanQueueRun, p.CanQueueDestroy, p.CanUpdateVariable, p.CanReadSettings = false, false, false, false
	p.CanUpdate, p.CanDestroy, p.CanLock, p.CanUnlock, p.CanForceUnlock = false, false, false, false, false
	g, orgID := r.grantsFor(ws.ProjectID)
	if g == nil {
		return
	}
	p.CanReadSettings = g.InOrganization()
	if !middleware.TokenMayWriteOrg(r.c, orgID) {
		return
	}
	has := func(perm rbac.Permission) bool { return g.Has(ws.ProjectID, ws.ID, perm) }

	write := has(rbac.PermissionWorkspaceWrite)
	p.CanQueueRun = has(rbac.PermissionRuns) && write
	p.CanQueueDestroy = p.CanQueueRun && ws.AllowDestroyPlan
	p.CanUpdateVariable = has(rbac.PermissionVariables) && write
	p.CanUpdate = g.ManagesWorkspaces() || write
	p.CanDestroy = p.CanUpdate
	p.CanLock = has(rbac.PermissionWorkspaceLocking)
	p.CanUnlock = p.CanLock
	p.CanForceUnlock = g.IsWorkspaceAdmin(ws.ProjectID, ws.ID)
}

// grantsFor returns the caller's grants in the organization that owns the project, loading them
// on first use, and that organization.
func (r *workspacePermissionResolver) grantsFor(projectID uuid.UUID) (*rbac.WorkspaceGrants, uuid.UUID) {
	if !r.known {
		return nil, uuid.Nil
	}
	orgID, ok := r.projectOrg[projectID]
	if !ok {
		if r.h.projectRepo == nil {
			return nil, uuid.Nil
		}
		project, err := r.h.projectRepo.GetByID(projectID)
		if err != nil {
			return nil, uuid.Nil
		}
		orgID = project.OrganizationID
		r.projectOrg[projectID] = orgID
	}
	if g, ok := r.grants[orgID]; ok {
		return g, orgID
	}
	g, err := r.h.rbacService.LoadWorkspaceGrants(r.c.Request.Context(), r.userID, orgID)
	if err != nil {
		logger.Warnf("Workspace permissions: loading the grants of %s in %s: %v", r.userID, orgID, err)
		g = nil
	}
	r.grants[orgID] = g
	return g, orgID
}
