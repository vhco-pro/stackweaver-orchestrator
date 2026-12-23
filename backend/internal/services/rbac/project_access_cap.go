// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// CheckProjectAccessGrant reports whether the user may give a team the access in result, a full
// project access row that is about to be stored. A project admin may give any. Whoever sets access
// through custom access with team management "manage" gives at most what they hold on the project
// themselves, or leaves the team what it already has, so nobody raises their own access. Terraform
// Enterprise documents no such limit.
//
// It says nothing about whether the user may change team access at all; CheckProjectAdminPermission
// does.
func (s *Service) CheckProjectAccessGrant(ctx context.Context, userID uuid.UUID, result *models.TeamProjectAccess) (bool, error) {
	project, err := s.projectByID(ctx, result.ProjectID)
	if err != nil {
		return false, fmt.Errorf("getting project %s: %w", result.ProjectID, err)
	}
	if manageAll, err := s.CheckOrgManageProjects(ctx, userID, project.OrganizationID); err != nil || manageAll {
		return manageAll, err
	}
	if isProjectSubject(ctx) {
		return false, nil
	}
	teams, err := s.teamsOf(ctx, userID, project.OrganizationID)
	if err != nil {
		return false, fmt.Errorf("getting teams of user %s: %w", userID, err)
	}

	allowed := projectReach{perms: map[Permission]bool{}}
	for _, team := range teams {
		orgAccess := team.OrganizationAccess
		if orgAccess == nil {
			if orgAccess, err = s.organizationAccess(ctx, team.ID); err != nil {
				return false, err
			}
		}
		if orgAccess != nil {
			allowed.add(s.reachOfOrganizationAccess(orgAccess))
		}
		access, err := projectGrant(ctx, s.teamRepo, team.ID, result.ProjectID)
		if err != nil {
			return false, err
		}
		if access == nil {
			continue
		}
		if access.Access != nil && *access.Access == "admin" {
			return true, nil
		}
		allowed.add(s.reachOfProjectAccess(access))
	}

	// The stored row, not the caller's edited copy of it.
	stored, err := s.teamRepo.WithContext(ctx).GetProjectAccessByTeamAndProject(result.TeamID, result.ProjectID)
	switch {
	case err == nil:
		allowed.add(s.reachOfProjectAccess(stored))
	case !errors.Is(err, gorm.ErrRecordNotFound):
		return false, fmt.Errorf("reading the access of team %s: %w", result.TeamID, err)
	}
	return allowed.covers(s.reachOfProjectAccess(result)), nil
}

// projectReach is what access gives on a project: the permissions the checks use, and the level of
// each custom permission, which tells apart what one permission covers, such as planning a run and
// applying it.
type projectReach struct {
	perms  map[Permission]bool
	levels [reachLevels]int
}

const (
	reachSettings = iota
	reachTeams
	reachVariableSets
	reachRuns
	reachMocks
	reachState
	reachVariables
	reachCreate
	reachLocking
	reachMove
	reachDelete
	reachRunTasks
	// What only a fixed access gives, so that no combination of other access adds up to it:
	// administering the workspaces (CheckWorkspaceAdminPermission) and the project itself.
	reachWorkspaceAdmin
	reachProjectAdmin
	reachLevels
)

func (r *projectReach) add(other projectReach) {
	maps.Copy(r.perms, other.perms)
	for i, level := range other.levels {
		r.levels[i] = max(r.levels[i], level)
	}
}

func (r *projectReach) covers(other projectReach) bool {
	for perm, granted := range other.perms {
		// The levels decide on mocks: the permission sets give them to "read" and not to "write".
		if granted && !r.perms[perm] && perm != PermissionSentinelMocks {
			return false
		}
	}
	for i, level := range other.levels {
		if level > r.levels[i] {
			return false
		}
	}
	return true
}

// The levels a fixed access stands for, as the custom permissions spell them out.
var (
	readReach = [reachLevels]int{
		reachSettings: 1, reachVariableSets: 1, reachRuns: 1, reachMocks: 1, reachState: 2, reachVariables: 1,
	}
	writeReach = [reachLevels]int{
		reachSettings: 1, reachVariableSets: 2, reachRuns: 3, reachMocks: 1, reachState: 3, reachVariables: 2,
		reachLocking: 1, reachRunTasks: 1,
	}
	maintainReach = [reachLevels]int{
		reachSettings: 1, reachVariableSets: 2, reachRuns: 3, reachMocks: 1, reachState: 3, reachVariables: 2,
		reachCreate: 1, reachLocking: 1, reachDelete: 1, reachRunTasks: 1, reachWorkspaceAdmin: 1,
	}
	adminReach = [reachLevels]int{
		reachSettings: 3, reachTeams: 2, reachVariableSets: 2, reachRuns: 3, reachMocks: 1, reachState: 3, reachVariables: 2,
		reachCreate: 1, reachLocking: 1, reachMove: 1, reachDelete: 1, reachRunTasks: 1,
		reachWorkspaceAdmin: 1, reachProjectAdmin: 1,
	}
)

func (s *Service) reachOfProjectAccess(access *models.TeamProjectAccess) projectReach {
	reach := projectReach{perms: s.getPermissionsFromProjectAccess(access, ResourceTypeTerraformWorkspace)}
	if access.Access == nil {
		return reach
	}
	switch *access.Access {
	case "read":
		reach.levels = readReach
	case "write":
		reach.levels = writeReach
	case "maintain":
		reach.levels = maintainReach
	case "admin":
		reach.levels = adminReach
	case "custom":
		reach.levels = [reachLevels]int{
			reachSettings:     rank(access.ProjectSettings, "read", "update", "delete"),
			reachTeams:        rank(access.ProjectTeams, "read", "manage"),
			reachVariableSets: rank(access.ProjectVariableSets, "read", "write"),
			reachRuns:         rank(access.WorkspaceRuns, "read", "plan", "apply"),
			reachMocks:        rank(access.WorkspaceSentinelMocks, "read"),
			reachState:        rank(access.WorkspaceStateVersions, "read-outputs", "read", "write"),
			reachVariables:    rank(access.WorkspaceVariables, "read", "write"),
			reachCreate:       flag(access.WorkspaceCreate),
			reachLocking:      flag(access.WorkspaceLocking),
			reachMove:         flag(access.WorkspaceMove),
			reachDelete:       flag(access.WorkspaceDelete),
			reachRunTasks:     flag(access.WorkspaceRunTasks),
		}
	}
	return reach
}

// reachOfOrganizationAccess is what organization-wide access gives on each project. "Manage all
// projects" is not here, because it makes its holder an admin of every project.
func (s *Service) reachOfOrganizationAccess(access *models.TeamOrganizationAccess) projectReach {
	reach := projectReach{perms: s.getPermissionsFromOrganizationAccess(access)}
	if access.ReadProjects {
		reach.levels[reachSettings], reach.levels[reachVariableSets] = 1, 1
	}
	workspaces := [reachLevels]int{}
	switch {
	case access.ManageWorkspaces:
		workspaces = adminReach
	case access.ReadWorkspaces:
		workspaces = readReach
	}
	for i := reachRuns; i < reachProjectAdmin; i++ {
		reach.levels[i] = max(reach.levels[i], workspaces[i])
	}
	return reach
}

// rank is the position of a level among a permission's levels, the least first, and 0 when it is not
// granted: nil, "none" or a value the API does not accept.
func rank(level *string, levels ...string) int {
	if level == nil {
		return 0
	}
	return slices.Index(levels, *level) + 1
}

func flag(granted *bool) int {
	if granted != nil && *granted {
		return 1
	}
	return 0
}
