// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// WorkspaceGrants is one user's access in one organization, loaded with a fixed number of
// queries, from which the user's permissions on any of the organization's workspaces are
// answered in memory. It applies the rules of CheckResourcePermission (organization membership,
// the owners team, and the union of every team's organization, project and workspace access),
// of checkOrgPermission for "Manage workspaces", and of CheckWorkspaceAdminPermission, through
// the same mapping helpers, so a list of workspaces costs the same queries as one workspace.
//
// It is a snapshot for one request: grants changed after it was loaded are not seen.
//
// A request authenticated by a scoped organization token is answered for the subject the checks
// judge it as (see Subject): a team token by its team alone, and a project-scoped key by its
// owner's grants within its project and level, with no organization-level permission.
type WorkspaceGrants struct {
	organizationToken bool
	s                 *Service
	inOrg             bool
	owner             bool
	project           *Subject                                 // a project-scoped key's cap, nil otherwise
	orgPerms          map[Permission]bool                      // from the teams' organization access
	projects          map[uuid.UUID][]models.TeamProjectAccess // project id -> the teams' rows
	workspace         map[string][]models.TeamWorkspaceAccess  // workspace id -> the teams' rows
}

// LoadWorkspaceGrants loads the caller's grants in the organization: the user's, or the scoped
// token's subject carried by ctx.
func (s *Service) LoadWorkspaceGrants(ctx context.Context, userID, organizationID uuid.UUID) (*WorkspaceGrants, error) {
	g := &WorkspaceGrants{
		organizationToken: IsOrganizationToken(ctx),
		s:                 s, orgPerms: map[Permission]bool{},
		projects: map[uuid.UUID][]models.TeamProjectAccess{}, workspace: map[string][]models.TeamWorkspaceAccess{},
	}
	if subj, ok := subjectFrom(ctx); ok && subj.kind == subjectProject {
		g.project = &subj
	}
	inOrg, err := s.inOrg(ctx, userID, organizationID)
	if err != nil {
		return nil, fmt.Errorf("checking membership of %s: %w", organizationID, err)
	}
	if !inOrg {
		return g, nil
	}
	g.inOrg = true
	if s.teamRepo == nil {
		return nil, fmt.Errorf("team repository not available")
	}
	repo := s.teamRepo.WithContext(ctx)
	teams, err := s.teamsOf(ctx, userID, organizationID)
	if err != nil {
		return nil, fmt.Errorf("getting teams of user %s: %w", userID, err)
	}
	if memberOfOwnersTeam(teams) {
		g.owner = true
		return g, nil
	}
	teamIDs := make([]uuid.UUID, 0, len(teams))
	for i := range teams {
		teamIDs = append(teamIDs, teams[i].ID)
		if teams[i].OrganizationAccess != nil {
			for p := range s.getPermissionsFromOrganizationAccess(teams[i].OrganizationAccess) {
				g.orgPerms[p] = true
			}
		}
	}
	projectRows, err := repo.ListProjectAccessForTeams(teamIDs)
	if err != nil {
		return nil, fmt.Errorf("getting project access of user %s: %w", userID, err)
	}
	for _, pa := range projectRows {
		g.projects[pa.ProjectID] = append(g.projects[pa.ProjectID], pa)
	}
	workspaceRows, err := repo.ListWorkspaceAccessForTeams(teamIDs)
	if err != nil {
		return nil, fmt.Errorf("getting workspace access of user %s: %w", userID, err)
	}
	for _, wa := range workspaceRows {
		g.workspace[wa.WorkspaceID] = append(g.workspace[wa.WorkspaceID], wa)
	}
	return g, nil
}

// InOrganization reports whether the user belongs to the organization.
func (g *WorkspaceGrants) InOrganization() bool { return g.inOrg }

// ownerManagesWorkspaces reports "Manage all workspaces" of the user, before a project-scoped
// key's cap.
func (g *WorkspaceGrants) ownerManagesWorkspaces() bool {
	return g.inOrg && (g.owner || g.orgPerms[PermissionOrgManageWorkspaces])
}

// Has answers CheckWorkspacePermission for a workspace of the organization.
func (g *WorkspaceGrants) Has(projectID uuid.UUID, workspaceID string, permission Permission) bool {
	if !g.inOrg {
		return false
	}
	if g.organizationToken && (permission == PermissionRuns || permission == PermissionRunWrite) {
		return false
	}
	if g.project != nil && !g.project.projectScopeAllows(permission, &projectID) {
		return false
	}
	if g.owner || g.orgPerms[permission] {
		return true
	}
	for i := range g.projects[projectID] {
		if g.s.getPermissionsFromProjectAccess(&g.projects[projectID][i], ResourceTypeTerraformWorkspace)[permission] {
			return true
		}
	}
	for i := range g.workspace[workspaceID] {
		if g.s.getPermissionsFromWorkspaceAccess(&g.workspace[workspaceID][i])[permission] {
			return true
		}
	}
	return false
}

// IsWorkspaceAdmin answers CheckWorkspaceAdminPermission for a workspace of the organization.
// A project-scoped key reaches it only through an admin scope on the project, and then holds what
// its owner holds, as CheckWorkspaceAdminPermission judges it.
func (g *WorkspaceGrants) IsWorkspaceAdmin(projectID uuid.UUID, workspaceID string) bool {
	if g.project != nil && (g.project.projectID != projectID || g.project.level != "admin") {
		return false
	}
	if g.ownerManagesWorkspaces() {
		return true
	}
	for _, pa := range g.projects[projectID] {
		if pa.Access != nil && (*pa.Access == "admin" || *pa.Access == "maintain") {
			return true
		}
	}
	for _, wa := range g.workspace[workspaceID] {
		if wa.Access != nil && *wa.Access == "admin" {
			return true
		}
	}
	return false
}

// IsProjectAdmin answers CheckProjectAdminPermission for a project of the organization.
func (g *WorkspaceGrants) IsProjectAdmin(projectID uuid.UUID) bool {
	if !g.inOrg || g.project != nil {
		return false
	}
	if g.owner || g.orgPerms[PermissionOrgManageProjects] {
		return true
	}
	for i := range g.projects[projectID] {
		if grantsProjectAdmin(&g.projects[projectID][i]) {
			return true
		}
	}
	return false
}
