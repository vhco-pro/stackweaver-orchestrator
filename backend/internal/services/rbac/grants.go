// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// teamGrants is what a caller's teams hold in one organization: each team's organization access
// (preloaded on the team) and the project and workspace access rows bearing on the resources
// judged. CheckResourcePermission loads the rows for one resource; a listing loads every row of
// the teams once. Both judge through permits, so a listing and a check of one of its
// items cannot disagree.
type teamGrants struct {
	teams     []models.Team
	project   map[uuid.UUID]map[uuid.UUID]*models.TeamProjectAccess // team, then project
	workspace map[uuid.UUID]map[string]*models.TeamWorkspaceAccess  // team, then workspace
}

func newTeamGrants(teams []models.Team) *teamGrants {
	return &teamGrants{
		teams:     teams,
		project:   make(map[uuid.UUID]map[uuid.UUID]*models.TeamProjectAccess, len(teams)),
		workspace: make(map[uuid.UUID]map[string]*models.TeamWorkspaceAccess, len(teams)),
	}
}

func (g *teamGrants) addProject(a *models.TeamProjectAccess) {
	if g.project[a.TeamID] == nil {
		g.project[a.TeamID] = map[uuid.UUID]*models.TeamProjectAccess{}
	}
	g.project[a.TeamID][a.ProjectID] = a
}

func (g *teamGrants) addWorkspace(a *models.TeamWorkspaceAccess) {
	if g.workspace[a.TeamID] == nil {
		g.workspace[a.TeamID] = map[string]*models.TeamWorkspaceAccess{}
	}
	g.workspace[a.TeamID][a.WorkspaceID] = a
}

// grantsFor loads the teams' grants bearing on one resource of one project.
func (s *Service) grantsFor(ctx context.Context, teams []models.Team, projectID uuid.UUID, resourceType ResourceType, resourceID string) (*teamGrants, error) {
	g := newTeamGrants(teams)
	repo := s.teamRepo
	for _, team := range teams {
		pa, err := projectGrant(ctx, repo, team.ID, projectID)
		if err != nil {
			return nil, err
		}
		if pa != nil {
			g.addProject(pa)
		}
		if resourceID == "" || resourceType != ResourceTypeTerraformWorkspace {
			continue
		}
		wa, err := workspaceGrant(ctx, repo, team.ID, resourceID)
		if err != nil {
			return nil, err
		}
		if wa != nil {
			g.addWorkspace(wa)
		}
	}
	return g, nil
}

// allGrants loads every project and workspace grant the teams hold.
func (s *Service) allGrants(ctx context.Context, teams []models.Team) (*teamGrants, error) {
	g := newTeamGrants(teams)
	for _, team := range teams {
		full, err := readTeam(ctx, s.teamRepo, team.ID)
		if err != nil {
			return nil, fmt.Errorf("getting grants of team %s: %w", team.ID, err)
		}
		for i := range full.ProjectAccess {
			g.addProject(&full.ProjectAccess[i])
		}
		for i := range full.WorkspaceAccess {
			g.addWorkspace(&full.WorkspaceAccess[i])
		}
	}
	return g, nil
}

// permits reports whether the teams' grants allow permission on one resource of projectID. The
// owners team holds every permission whatever access rows it has, judged by memberOfOwnersTeam as
// the organization-level check judges it. CheckResourcePermission and a listing both decide here.
func (s *Service) permits(g *teamGrants, resourceType ResourceType, resourceID string, projectID uuid.UUID, permission Permission) bool {
	if memberOfOwnersTeam(g.teams) {
		return true
	}
	return s.resourcePermissions(g, resourceType, resourceID, projectID)[permission]
}

// resourcePermissions is the union of what the teams' organization, project and workspace access
// grant on one resource of projectID. The workspace leg applies to a workspace only.
func (s *Service) resourcePermissions(g *teamGrants, resourceType ResourceType, resourceID string, projectID uuid.UUID) map[Permission]bool {
	all := make(map[Permission]bool)
	for _, team := range g.teams {
		if orgAccess := team.OrganizationAccess; orgAccess != nil {
			for perm := range s.getPermissionsFromOrganizationAccess(orgAccess) {
				all[perm] = true
			}
		}
		if pa := g.project[team.ID][projectID]; pa != nil {
			for perm := range s.getPermissionsFromProjectAccess(pa, resourceType) {
				all[perm] = true
			}
		}
		if resourceID != "" && resourceType == ResourceTypeTerraformWorkspace {
			if wa := g.workspace[team.ID][resourceID]; wa != nil {
				for perm := range s.getPermissionsFromWorkspaceAccess(wa) {
					all[perm] = true
				}
			}
		}
	}
	return all
}

// callerGrants is what one caller holds in one organization, loaded once and judged for as many kinds
// of resource as a listing needs.
type callerGrants struct {
	s      *Service
	orgID  uuid.UUID
	inOrg  bool
	key    *Subject // a project-scoped key's cap, nil otherwise
	grants *teamGrants
}

// callerGrants follows CheckResourcePermission up to the permission itself: a project-scoped key's
// cap, the membership check, then the teams with every grant they hold.
func (s *Service) callerGrants(ctx context.Context, userID, orgID uuid.UUID) (*callerGrants, error) {
	c := &callerGrants{s: s, orgID: orgID}
	if subj, ok := subjectFrom(ctx); ok && subj.kind == subjectProject {
		c.key = &subj
		ctx = withoutSubject(ctx)
	}
	in, err := s.inOrg(ctx, userID, orgID)
	if err != nil || !in {
		return c, err
	}
	teams, err := s.teamsOf(ctx, userID, orgID)
	if err != nil {
		return nil, fmt.Errorf("getting teams of user %s: %w", userID, err)
	}
	if c.grants, err = s.allGrants(ctx, teams); err != nil {
		return nil, err
	}
	c.inOrg = true
	return c, nil
}

// scope is what the caller holds permission on, for resources of resourceType. It takes the grants
// apart where resourcePermissions adds them up for one resource, through the same mappings, so a
// listing holds exactly what its single reads return.
func (c *callerGrants) scope(resourceType ResourceType, permission Permission) repository.ReadScope {
	out := repository.ReadScope{OrganizationID: c.orgID}
	if !c.inOrg {
		return out
	}
	if c.key != nil {
		if !c.key.projectScopeAllows(permission, &c.key.projectID) {
			return out
		}
		out.Within = &c.key.projectID
	}
	out.All = memberOfOwnersTeam(c.grants.teams)
	for _, team := range c.grants.teams {
		if access := team.OrganizationAccess; access != nil && c.s.getPermissionsFromOrganizationAccess(access)[permission] {
			out.All = true
		}
	}
	if out.All {
		return out
	}
	for _, projects := range c.grants.project {
		for id, access := range projects {
			if c.s.getPermissionsFromProjectAccess(access, resourceType)[permission] {
				out.ProjectIDs = append(out.ProjectIDs, id)
			}
		}
	}
	if resourceType != ResourceTypeTerraformWorkspace {
		return out
	}
	for _, workspaces := range c.grants.workspace {
		for id, access := range workspaces {
			if c.s.getPermissionsFromWorkspaceAccess(access)[permission] {
				out.WorkspaceIDs = append(out.WorkspaceIDs, id)
			}
		}
	}
	return out
}

// WorkspaceReadScope is the scope of the workspaces of orgID on which the caller holds permission, for a
// list to filter on. It applies to every caller, a user, a team token or a project token.
func (s *Service) WorkspaceReadScope(ctx context.Context, userID, orgID uuid.UUID, permission Permission) (repository.ReadScope, error) {
	c, err := s.callerGrants(ctx, userID, orgID)
	if err != nil {
		return repository.ReadScope{}, err
	}
	return c.scope(ResourceTypeTerraformWorkspace, permission), nil
}

// ProjectReadScope is WorkspaceReadScope for the read of projects.
func (s *Service) ProjectReadScope(ctx context.Context, userID, orgID uuid.UUID) (repository.ReadScope, error) {
	c, err := s.callerGrants(ctx, userID, orgID)
	if err != nil {
		return repository.ReadScope{}, err
	}
	return c.scope(ResourceTypeProject, PermissionProjectRead), nil
}

// VariableSetCreateProjectScope lists projects on which CheckVariableSetPermission allows creation.
func (s *Service) VariableSetCreateProjectScope(ctx context.Context, userID, orgID uuid.UUID) (repository.ReadScope, error) {
	c, err := s.callerGrants(ctx, userID, orgID)
	if err != nil {
		return repository.ReadScope{}, err
	}
	return c.scope(ResourceTypeVariableSet, PermissionVariableSets), nil
}

// PlaybookReadScope returns the projects whose playbooks the caller can read.
func (s *Service) PlaybookReadScope(ctx context.Context, userID, orgID uuid.UUID) (repository.ReadScope, error) {
	c, err := s.callerGrants(ctx, userID, orgID)
	if err != nil {
		return repository.ReadScope{}, err
	}
	return c.scope(ResourceTypeAnsiblePlaybook, PermissionAnsiblePlaybookRead), nil
}

// ProjectAdminScope lists the projects a caller administers under CheckProjectAdminPermission.
func (s *Service) ProjectAdminScope(ctx context.Context, userID, orgID uuid.UUID) (repository.ReadScope, error) {
	out := repository.ReadScope{OrganizationID: orgID}
	if isProjectSubject(ctx) {
		return out, nil
	}
	all, err := s.CheckOrgManageProjects(ctx, userID, orgID)
	if err != nil || all {
		out.All = all
		return out, err
	}
	teams, err := s.teamsOf(ctx, userID, orgID)
	if err != nil {
		return out, fmt.Errorf("getting teams of user %s: %w", userID, err)
	}
	teamIDs := make([]uuid.UUID, 0, len(teams))
	for _, team := range teams {
		teamIDs = append(teamIDs, team.ID)
	}
	rows, err := s.teamRepo.WithContext(ctx).ListProjectAccessForTeams(teamIDs)
	if err != nil {
		return out, fmt.Errorf("getting project access of user %s: %w", userID, err)
	}
	for i := range rows {
		if grantsProjectAdmin(&rows[i]) {
			out.ProjectIDs = append(out.ProjectIDs, rows[i].ProjectID)
		}
	}
	return out, nil
}

// InventoryReadScope is WorkspaceReadScope for the read of inventories: the projects whose inventories
// the caller may read, and whether they may read those that belong to no project, which take the
// organization-level Ansible read.
func (s *Service) InventoryReadScope(ctx context.Context, userID, orgID uuid.UUID) (projects repository.ReadScope, orgInventories bool, err error) {
	c, err := s.callerGrants(ctx, userID, orgID)
	if err != nil {
		return repository.ReadScope{}, false, err
	}
	orgInventories, err = s.CheckOrgReadAnsible(ctx, userID, orgID)
	return c.scope(ResourceTypeAnsibleInventory, PermissionAnsibleInventoryRead), orgInventories, err
}

// ReadableWorkspaces returns the candidate workspaces, all of orgID, on which the caller holds
// permission. It is for a few workspaces already loaded; a list filters on WorkspaceReadScope.
func (s *Service) ReadableWorkspaces(ctx context.Context, userID, orgID uuid.UUID, candidates []models.Workspace, permission Permission) ([]models.Workspace, error) {
	scope, err := s.WorkspaceReadScope(ctx, userID, orgID, permission)
	if err != nil {
		return nil, err
	}
	out := make([]models.Workspace, 0, len(candidates))
	for i := range candidates {
		if scope.HasWorkspace(candidates[i].ID, candidates[i].ProjectID) {
			out = append(out, candidates[i])
		}
	}
	return out, nil
}

// ReadableProjects is ReadableWorkspaces for the read of projects.
func (s *Service) ReadableProjects(ctx context.Context, userID, orgID uuid.UUID, candidates []models.Project) ([]models.Project, error) {
	scope, err := s.ProjectReadScope(ctx, userID, orgID)
	if err != nil {
		return nil, err
	}
	out := make([]models.Project, 0, len(candidates))
	for i := range candidates {
		if scope.HasProject(candidates[i].ID) {
			out = append(out, candidates[i])
		}
	}
	return out, nil
}

// WorkItemVisibility is what the caller can read of orgID's work items, each target judged as its own
// read is. An owner reads them all.
func (s *Service) WorkItemVisibility(ctx context.Context, userID, orgID uuid.UUID) (v repository.WorkItemVisibility, err error) {
	if v.All, err = s.isOrgOwner(ctx, userID, orgID); err != nil || v.All {
		return v, err
	}
	c, err := s.callerGrants(ctx, userID, orgID)
	if err != nil {
		return v, err
	}
	v.PlaybookProjects = c.scope(ResourceTypeAnsiblePlaybook, PermissionAnsiblePlaybookRead)
	v.InventoryProjects = c.scope(ResourceTypeAnsibleInventory, PermissionAnsibleInventoryRead)
	v.RunWorkspaces = c.scope(ResourceTypeTerraformWorkspace, PermissionRunRead)
	v.OrgInventories, err = s.CheckOrgReadAnsible(ctx, userID, orgID)
	return v, err
}

// ReadsWholeOrganization reports whether organization-level permissions, as
// OrgPermissionsForOrganizations resolves them, read every workspace, project and Ansible resource
// of the organization, so that a roll-up of it need not be narrowed. It agrees with
// resourcePermissions: each permission it requires grants its read on every resource of the
// organization.
func ReadsWholeOrganization(perms map[Permission]bool) bool {
	for _, p := range []Permission{
		PermissionOrgReadWorkspaces, PermissionOrgReadProjects, PermissionOrgReadAnsible,
		PermissionAnsiblePlaybookRead, PermissionAnsibleJobRead, PermissionAnsibleJobTemplateRead, PermissionAnsibleInventoryRead,
	} {
		if !perms[p] {
			return false
		}
	}
	return true
}

// AddDashboardScope adds to scope what the caller can read in orgID, as the dashboard counts it:
// the workspaces and projects it can read, and for each Ansible kind the projects it can read that
// kind in, each judged as a single read is, so the counts cannot disagree with the listings.
func (s *Service) AddDashboardScope(ctx context.Context, userID, orgID uuid.UUID, scope *repository.DashboardScope) error {
	c, err := s.callerGrants(ctx, userID, orgID)
	if err != nil {
		return err
	}
	for _, kind := range []struct {
		resourceType ResourceType
		permission   Permission
		into         *[]repository.ReadScope
	}{
		{ResourceTypeTerraformWorkspace, PermissionWorkspaceRead, &scope.Workspaces},
		{ResourceTypeProject, PermissionProjectRead, &scope.Projects},
		{ResourceTypeAnsiblePlaybook, PermissionAnsiblePlaybookRead, &scope.PlaybookProjects},
		{ResourceTypeAnsibleJob, PermissionAnsibleJobRead, &scope.JobProjects},
		{ResourceTypeAnsibleJobTemplate, PermissionAnsibleJobTemplateRead, &scope.TemplateProjects},
		{ResourceTypeAnsibleInventory, PermissionAnsibleInventoryRead, &scope.InventoryProjects},
	} {
		*kind.into = append(*kind.into, c.scope(kind.resourceType, kind.permission))
	}
	// An inventory that belongs to no project is read on the organization-level Ansible read.
	orgInventories, err := s.CheckOrgReadAnsible(ctx, userID, orgID)
	if err != nil {
		return err
	}
	if orgInventories {
		scope.OrgInventoryOrgIDs = append(scope.OrgInventoryOrgIDs, orgID)
	}
	return nil
}
