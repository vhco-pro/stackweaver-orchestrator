// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

// workspacePermissionResolver answers the caller-dependent flags of a workspace response's
// permissions block from the checks the matching actions make:
//
//   - can-queue-run uses the Plan right checked by run and configuration creation.
//   - can-queue-apply uses the Apply right checked by run confirmation.
//   - can-queue-destroy requires the Apply right and a workspace that allows destroy plans.
//   - can-update-variable: variable writes, the variables permission and write access;
//   - can-read-settings: workspace read, membership of the organization;
//   - can-update and can-destroy: workspace update and delete, "Manage workspaces" in the
//     organization or write access to the workspace;
//   - can-lock and can-unlock: the lock permission Lock and Unlock check;
//   - can-force-unlock: ForceUnlock's admin check;
//   - can-move: administration of the workspace's project;
//   - can-manage-team-access: organization team management and workspace admin.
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
	h           *WorkspaceHandlerV2
	c           *gin.Context
	userID      uuid.UUID
	known       bool
	grants      map[uuid.UUID]*rbac.WorkspaceGrants // organization -> the caller's grants
	manageTeams map[uuid.UUID]bool
	projectOrg  map[uuid.UUID]uuid.UUID // project -> organization
}

// workspaceResponse is formatWorkspaceResponse with the permissions block answered for the caller
// and terraform-version rendered as the stored setting or inherited version.
func (h *WorkspaceHandlerV2) workspaceResponse(c *gin.Context, ws *models.Workspace, latestChangeAt time.Time) *WorkspaceResource {
	res := formatWorkspaceResponse(ws, h.vcsConnectionRepo)
	res.Attributes.LatestChangeAt = jsonapi.FormatTime(latestChangeAt)
	if h.db != nil {
		tagRepo := repository.NewTagBindingRepository(h.db).WithContext(c.Request.Context())
		if own, err := tagRepo.ListByWorkspaceInProject(ws); err == nil {
			res.Attributes.TagNames = workspaceTagNames(ws, own)
		} else {
			logger.Errorf("Reading workspace tag names: %v", err)
		}
	}
	res.Attributes.TerraformVersion = h.versionRenderer().version(ws)
	h.permissionResolver(c).apply(res, ws)
	return res
}

func workspaceTagNames(ws *models.Workspace, own []models.TagBinding) []string {
	tags := repository.WorkspaceTags(ws, own)
	names := make([]string, 0, len(tags))
	for _, tag := range tags {
		names = append(names, tag.Key)
	}
	return names
}

// workspaceVersionRenderer returns the workspace's own version setting verbatim.
// A workspace that inherits reads its project's version, its organization's
// default or the installation default.
type workspaceVersionRenderer struct {
	h            *WorkspaceHandlerV2
	installation string
	projects     map[uuid.UUID]*models.Project
}

func (h *WorkspaceHandlerV2) versionRenderer() *workspaceVersionRenderer {
	return &workspaceVersionRenderer{h: h, installation: repository.InstallationTofuVersion(h.db), projects: map[uuid.UUID]*models.Project{}}
}

// For an inheriting workspace loaded without its project and the
// project's organization has them read once per project, into a copy, so the caller's model is
// never changed (a later Save would otherwise write the associations).
func (r *workspaceVersionRenderer) version(ws *models.Workspace) string {
	if ws.TofuVersion != "" {
		return ws.TofuVersion
	}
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
		manageTeams: map[uuid.UUID]bool{},
	}
	if h.authService == nil || h.rbacService == nil {
		return r
	}
	if user, err := h.authService.GetUserFromContext(c); err == nil && user != nil {
		r.userID, r.known = user.ID, true
	}
	return r
}

// apply sets the caller-dependent flags of a workspace response.
func (r *workspacePermissionResolver) apply(res *WorkspaceResource, ws *models.Workspace) {
	p := &res.Attributes.Permissions
	p.CanQueueRun, p.CanQueueApply, p.CanQueueDestroy = false, false, false
	p.CanUpdateVariable, p.CanReadSettings = false, false
	p.CanUpdate, p.CanDestroy, p.CanLock, p.CanUnlock, p.CanForceUnlock = false, false, false, false, false
	p.CanMove, p.CanManageTeamAccess = false, false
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
	p.CanQueueRun = has(rbac.PermissionRuns)
	p.CanQueueApply = has(rbac.PermissionRunWrite)
	p.CanQueueDestroy = p.CanQueueApply && ws.AllowDestroyPlan
	p.CanUpdateVariable = has(rbac.PermissionVariables) && write
	p.CanUpdate = g.IsWorkspaceAdmin(ws.ProjectID, ws.ID)
	p.CanDestroy = p.CanUpdate
	p.CanLock = has(rbac.PermissionWorkspaceLocking)
	p.CanUnlock = p.CanLock
	p.CanForceUnlock = p.CanUpdate
	p.CanMove = g.IsProjectAdmin(ws.ProjectID)
	if p.CanUpdate {
		p.CanManageTeamAccess = r.canManageTeams(orgID)
	}
}

// canManageTeams runs the write-side check once per organization, including the key's admin level.
func (r *workspacePermissionResolver) canManageTeams(orgID uuid.UUID) bool {
	if allowed, ok := r.manageTeams[orgID]; ok {
		return allowed
	}
	allowed, err := r.h.rbacService.CheckOrgManageTeams(rbac.DescribingChange(r.c.Request.Context()), r.userID, orgID)
	if err != nil {
		logger.Warnf("Workspace permissions: checking team management in %s: %v", orgID, err)
		allowed = false
	}
	r.manageTeams[orgID] = allowed
	return allowed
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
