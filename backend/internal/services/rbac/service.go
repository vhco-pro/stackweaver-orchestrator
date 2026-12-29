// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type Service struct {
	orgRepo     *repository.OrganizationRepository
	teamRepo    *repository.TeamRepository
	projectRepo *repository.ProjectRepository
}

// NewServiceWithTeams creates a new RBAC service with team support
func NewServiceWithTeams(orgRepo *repository.OrganizationRepository, teamRepo *repository.TeamRepository, projectRepo *repository.ProjectRepository) *Service {
	return &Service{
		orgRepo:     orgRepo,
		teamRepo:    teamRepo,
		projectRepo: projectRepo,
	}
}

// On returns the service over tx, for a check inside a transaction.
func (s *Service) On(tx *gorm.DB) *Service {
	return NewServiceWithTeams(repository.NewOrganizationRepository(tx), repository.NewTeamRepository(tx), repository.NewProjectRepository(tx))
}

// ResourceType represents the type of resource being checked
type ResourceType string

const (
	ResourceTypeTerraformWorkspace ResourceType = "terraform:workspace"
	ResourceTypeAnsiblePlaybook    ResourceType = "ansible:playbook"
	ResourceTypeAnsibleInventory   ResourceType = "ansible:inventory"
	ResourceTypeAnsibleCredential  ResourceType = "ansible:credential" //nolint:gosec // false positive: string constant, not actual credential
	ResourceTypeAnsibleJobTemplate ResourceType = "ansible:job-template"
	ResourceTypeAnsibleJob         ResourceType = "ansible:job"
	ResourceTypeAnsibleSchedule    ResourceType = "ansible:schedule"
	ResourceTypeVariableSet        ResourceType = "terraform:variable-set"
	ResourceTypeProject            ResourceType = "project"
)

type Permission string

const (
	// Organization permissions (legacy - kept for backward compatibility)
	PermissionOrgRead  Permission = "org:read"
	PermissionOrgWrite Permission = "org:write"
	PermissionOrgAdmin Permission = "org:admin"

	// Fine-grained organization permissions (TFE-compatible)
	PermissionOrgManageMembership         Permission = "org:manage-membership"          // Manage organization memberships (add/remove users, change roles)
	PermissionOrgManageTeams              Permission = "org:manage-teams"               // Create/update/delete teams
	PermissionOrgManageOrganizationAccess Permission = "org:manage-organization-access" // Manage team organization access permissions
	PermissionOrgManageProjects           Permission = "org:manage-projects"            // Create/update/delete projects
	PermissionOrgManageWorkspaces         Permission = "org:manage-workspaces"          // Create/update/delete workspaces
	PermissionOrgReadWorkspaces           Permission = "org:read-workspaces"            // Read workspaces
	PermissionOrgReadProjects             Permission = "org:read-projects"              // Read projects
	PermissionOrgManageVCSSettings        Permission = "org:manage-vcs-settings"        // Manage VCS connections
	PermissionOrgManageWorkloadIdentity   Permission = "org:manage-workload-identity"   // Manage OIDC configurations, the cloud identities of every job; held by the owners team only
	PermissionOrgManageProviders          Permission = "org:manage-providers"           // Manage provider registrations
	PermissionOrgManageModules            Permission = "org:manage-modules"             // Manage module registrations
	PermissionOrgManagePolicies           Permission = "org:manage-policies"            // Manage Sentinel policies
	PermissionOrgManagePolicyOverrides    Permission = "org:manage-policy-overrides"    // Manage policy overrides
	PermissionOrgManageRunTasks           Permission = "org:manage-run-tasks"           // Manage run tasks
	PermissionOrgAccessSecretTeams        Permission = "org:access-secret-teams"        //nolint:gosec // false positive: string constant, not actual credential
	PermissionOrgManageAgentPools         Permission = "org:manage-agent-pools"         // Manage agent pools
	PermissionOrgManageAnsible            Permission = "org:manage-ansible"             // Manage all Ansible resources (playbooks, inventories, credentials, job templates, jobs, schedules)
	PermissionOrgReadAnsible              Permission = "org:read-ansible"               // Read all Ansible resources

	// Project permissions
	PermissionProjectRead  Permission = "project:read"
	PermissionProjectWrite Permission = "project:write"

	// Terraform workspace permissions
	PermissionWorkspaceRead  Permission = "workspace:read"
	PermissionWorkspaceWrite Permission = "workspace:write"
	PermissionRunRead        Permission = "run:read"
	PermissionRunWrite       Permission = "run:write"

	// Terraform granular permissions (from team access)
	PermissionStateVersions    Permission = "state_versions"
	PermissionFullStateRead    Permission = "full_state_read"
	PermissionFullStateWrite   Permission = "full_state_write"
	PermissionVariables        Permission = "variables"
	PermissionRuns             Permission = "runs"
	PermissionSentinelMocks    Permission = "sentinel_mocks"
	PermissionWorkspaceLocking Permission = "workspace_locking"
	PermissionRunTasks         Permission = "run_tasks"
	// Variable set permissions mirror TFE's project "Manage variable sets" (none/read/write).
	PermissionVariableSetsRead Permission = "variable_sets_read"
	PermissionVariableSets     Permission = "variable_sets" // write/manage

	// Ansible permissions (StackWeaver-specific)
	PermissionAnsiblePlaybookRead     Permission = "ansible:playbook:read"
	PermissionAnsiblePlaybookWrite    Permission = "ansible:playbook:write"
	PermissionAnsibleInventoryRead    Permission = "ansible:inventory:read"
	PermissionAnsibleInventoryWrite   Permission = "ansible:inventory:write"
	PermissionAnsibleCredentialRead   Permission = "ansible:credential:read"  //nolint:gosec // false positive: string constant, not actual credential
	PermissionAnsibleCredentialWrite  Permission = "ansible:credential:write" //nolint:gosec // false positive: string constant, not actual credential
	PermissionAnsibleJobTemplateRead  Permission = "ansible:job-template:read"
	PermissionAnsibleJobTemplateWrite Permission = "ansible:job-template:write"
	PermissionAnsibleJobRead          Permission = "ansible:job:read"
	PermissionAnsibleJobExecute       Permission = "ansible:job:execute"
	PermissionAnsibleAdHocExecute     Permission = "ansible:adhoc:execute" // Run ad hoc commands against inventories (AWX adhoc_role)
	PermissionAnsibleScheduleRead     Permission = "ansible:schedule:read"
	PermissionAnsibleScheduleWrite    Permission = "ansible:schedule:write"
)

// CheckResourcePermission checks if a user has permission for a specific resource
// NEW MODEL: Pure team-based additive permission resolution
// Resolution: Org membership check → Collect ALL permissions from ALL teams → Union (additive)
func (s *Service) CheckResourcePermission(
	ctx context.Context,
	userID uuid.UUID,
	resourceType ResourceType,
	resourceID string, // Can be workspace ID (string) or UUID for other resources
	permission Permission,
	projectID *uuid.UUID, // Optional: project ID if resource belongs to a project
) (bool, error) {
	// Get organization ID from project
	var organizationID uuid.UUID
	if projectID == nil {
		// For resources without projects, we need to get org from resource
		// This will be implemented per resource type as needed
		return false, fmt.Errorf("project ID required for resource permission check")
	}
	// A project-scoped key holds, within its project and level, what its owner holds.
	if subj, ok := subjectFrom(ctx); ok && subj.kind == subjectProject {
		if !subj.projectScopeAllows(permission, projectID) {
			return false, nil
		}
		ctx = withoutSubject(ctx)
	}

	project, err := s.projectByID(ctx, *projectID)
	if err != nil {
		return false, fmt.Errorf("failed to get project: %w", err)
	}
	organizationID = project.OrganizationID

	// 1. Tenant isolation: User must have at least one team in the org (team-based access)
	inOrg, err := s.inOrg(ctx, userID, organizationID)
	if err != nil || !inOrg {
		return false, err
	}

	if s.teamRepo == nil {
		return false, fmt.Errorf("team repository not available")
	}

	// 2. Collect ALL permissions from ALL team memberships (additive model): the teams'
	// organization access, their access to the project, and to the workspace itself.
	teams, err := s.teamsOf(ctx, userID, organizationID)
	if err != nil {
		return false, fmt.Errorf("failed to get user teams: %w", err)
	}
	if memberOfOwnersTeam(teams) {
		return true, nil
	}
	grants, err := s.grantsFor(ctx, teams, *projectID, resourceType, resourceID)
	if err != nil {
		return false, err
	}

	// 3. Check if permission is in union
	return s.permits(grants, resourceType, resourceID, *projectID, permission), nil
}

// TeamAnsibleTemplateAccess summarizes one team's effective permissions on an
// Ansible job template (org-level access merged with project-level access).
type TeamAnsibleTemplateAccess struct {
	TeamID   uuid.UUID `json:"team_id"`
	TeamName string    `json:"team_name"`
	Read     bool      `json:"read"`
	Write    bool      `json:"write"`
	Execute  bool      `json:"execute"`
}

// GetTeamAccessForAnsibleTemplate returns every team in the org that has any
// effective permission on a job template in the given project. Read-only
// visibility for the template Access tab; enforcement stays in the Check*
// methods (see RBAC_MASTER_PLAN for per-resource grants).
// TeamWithWorkspaceAccess identifies a team that can reach a given workspace.
type TeamWithWorkspaceAccess struct {
	TeamID   uuid.UUID
	TeamName string
}

// ListTeamsWithWorkspaceAccess returns every team in the organization that can reach the given
// workspace, which is the audience for a change_request:created notification
// (tfe_team_notification_configuration applies "to all workspaces that the configured team has access
// to").
//
// Access is a UNION of four independent sources, and there is no table whose rows ARE the answer:
//
//  1. the owners team, which bypasses permission checks by name
//  2. org-wide access (TeamOrganizationAccess manage/read workspaces), which reaches EVERY workspace
//  3. project access on the workspace's parent project, which reaches every workspace in it
//  4. a direct TeamWorkspaceAccess grant on the workspace itself
//
// Missing any leg silently under-notifies. In particular TeamRepository.GetWorkspaceAccess covers only
// leg 4, so using it alone would miss the project-level grants that are the common case in TFE-style
// setups. The per-leg permission mapping is delegated to the same helpers the permission checks use, so
// this cannot drift from what access actually means.
//
// There is no table to join for the verdict, but there is one to narrow by: a team that is not named
// owners and holds no access row at all cannot reach anything. So the database returns the candidates
// (ListWithAnyAccess) and the mapping below still decides. This used to ask List for a page of 1000
// and treat it as the whole organization, which silently dropped teams past the thousandth by name in
// exactly the installations large enough to care (#800).
//
// Note leg 2 is deliberately broad: a team with org-wide read is notified about every change request in
// the organization. That is TFE's semantics, not an accident.
func (s *Service) ListTeamsWithWorkspaceAccess(ctx context.Context, orgID, projectID uuid.UUID, workspaceID string) ([]TeamWithWorkspaceAccess, error) {
	if s.teamRepo == nil {
		return nil, fmt.Errorf("team repository not available")
	}
	teams, err := s.teamRepo.WithContext(ctx).ListWithAnyAccess(orgID, projectID, workspaceID)
	progress.Report(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing teams: %w", err)
	}
	out := make([]TeamWithWorkspaceAccess, 0, len(teams))
	for i := range teams {
		team := &teams[i]
		reaches, err := s.teamReachesWorkspace(ctx, team, projectID, workspaceID)
		progress.Report(ctx)
		if err != nil {
			return nil, err
		}
		if reaches {
			out = append(out, TeamWithWorkspaceAccess{TeamID: team.ID, TeamName: team.Name})
		}
	}
	return out, nil
}

// teamReachesWorkspace reports whether any of the four access legs gives this team read or write on the
// workspace. Ordered cheapest-first: the owners check and the preloaded org access need no query.
func (s *Service) teamReachesWorkspace(ctx context.Context, team *models.Team, projectID uuid.UUID, workspaceID string) (bool, error) {
	reaches := func(perms map[Permission]bool) bool {
		return perms[PermissionWorkspaceRead] || perms[PermissionWorkspaceWrite]
	}

	// 1. owners bypass (same by-name rule checkOrgPermission and IsOrgOwner use).
	if team.Name == "owners" {
		return true, nil
	}

	// 2. org-wide access. OrganizationAccess is preloaded by TeamRepository.List.
	if team.OrganizationAccess != nil && reaches(s.getPermissionsFromOrganizationAccess(team.OrganizationAccess)) {
		return true, nil
	}

	// 3. project access on the workspace's parent project.
	projectAccess, err := projectGrant(ctx, s.teamRepo, team.ID, projectID)
	if err != nil {
		return false, err
	}
	if projectAccess != nil && reaches(s.getPermissionsFromProjectAccess(projectAccess, ResourceTypeTerraformWorkspace)) {
		return true, nil
	}

	// 4. a direct grant on the workspace.
	progress.Report(ctx)
	workspaceAccess, err := workspaceGrant(ctx, s.teamRepo, team.ID, workspaceID)
	if err != nil {
		return false, err
	}
	return workspaceAccess != nil && reaches(s.getPermissionsFromWorkspaceAccess(workspaceAccess)), nil
}

func (s *Service) GetTeamAccessForAnsibleTemplate(ctx context.Context, orgID, projectID uuid.UUID) ([]TeamAnsibleTemplateAccess, error) {
	if s.teamRepo == nil {
		return nil, fmt.Errorf("team repository not available")
	}
	// Candidates only, then the same mapping as before - see ListTeamsWithWorkspaceAccess for why the
	// verdict stays in Go. This path has no workspace leg, so it passes an empty workspace id.
	teams, err := s.teamRepo.WithContext(ctx).ListWithAnyAccess(orgID, projectID, "")
	if err != nil {
		return nil, fmt.Errorf("failed to list teams: %w", err)
	}
	result := make([]TeamAnsibleTemplateAccess, 0, len(teams))
	for i := range teams {
		access, err := s.ansibleTemplateAccessFor(ctx, &teams[i], projectID)
		if err != nil {
			return nil, err
		}
		if access.Read || access.Write || access.Execute {
			result = append(result, access)
		}
	}
	return result, nil
}

// ansibleTemplateAccessFor maps one team's access rows to its permissions on an ansible job template
// in the given project. Two legs, and no owners bypass - unlike the workspace path above, which is
// why the two cannot share a predicate.
//
// Extracted so the differential test for #800 can compute the expected answer with the same code the
// production path uses, rather than a second copy of the mapping that would drift from it.
func (s *Service) ansibleTemplateAccessFor(ctx context.Context, team *models.Team, projectID uuid.UUID) (TeamAnsibleTemplateAccess, error) {
	perms := map[Permission]bool{}
	if team.OrganizationAccess != nil {
		for perm := range s.getPermissionsFromOrganizationAccess(team.OrganizationAccess) {
			perms[perm] = true
		}
	}
	projectAccess, err := projectGrant(ctx, s.teamRepo, team.ID, projectID)
	if err != nil {
		return TeamAnsibleTemplateAccess{}, err
	}
	if projectAccess != nil {
		for perm := range s.getPermissionsFromProjectAccess(projectAccess, ResourceTypeAnsibleJobTemplate) {
			perms[perm] = true
		}
	}
	return TeamAnsibleTemplateAccess{
		TeamID:   team.ID,
		TeamName: team.Name,
		Read:     perms[PermissionAnsibleJobTemplateRead],
		Write:    perms[PermissionAnsibleJobTemplateWrite],
		Execute:  perms[PermissionAnsibleJobExecute],
	}, nil
}

// getPermissionsFromOrganizationAccess extracts all permissions from team organization access
func (s *Service) getPermissionsFromOrganizationAccess(orgAccess *models.TeamOrganizationAccess) map[Permission]bool {
	perms := make(map[Permission]bool)

	// Map organization access fields to permissions
	if orgAccess.ManagePolicies {
		perms[PermissionOrgManagePolicies] = true
	}
	if orgAccess.ManagePolicyOverrides {
		perms[PermissionOrgManagePolicyOverrides] = true
	}
	if orgAccess.ManageWorkspaces {
		perms[PermissionOrgManageWorkspaces] = true
		// ManageWorkspaces implies all workspace-level permissions (TFE-compatible: "Manage all workspaces" grants full access)
		// This matches the behavior described in TFE docs: "Manage all workspaces" is the most permissive level
		perms[PermissionOrgReadWorkspaces] = true
		perms[PermissionWorkspaceRead] = true
		perms[PermissionWorkspaceWrite] = true
		perms[PermissionRunRead] = true
		perms[PermissionRunWrite] = true
		perms[PermissionVariables] = true
		perms[PermissionStateVersions] = true
		perms[PermissionFullStateRead] = true
		perms[PermissionFullStateWrite] = true
		perms[PermissionRuns] = true
		perms[PermissionSentinelMocks] = true
		perms[PermissionWorkspaceLocking] = true
		perms[PermissionRunTasks] = true
	}
	if orgAccess.ManageVCSSettings {
		perms[PermissionOrgManageVCSSettings] = true
	}
	if orgAccess.ManageProviders {
		perms[PermissionOrgManageProviders] = true
	}
	if orgAccess.ManageModules {
		perms[PermissionOrgManageModules] = true
	}
	if orgAccess.ManageRunTasks {
		perms[PermissionOrgManageRunTasks] = true
	}
	if orgAccess.ManageProjects {
		perms[PermissionOrgManageProjects] = true
		// ManageProjects implies ReadProjects (if you can manage projects, you can read them)
		perms[PermissionOrgReadProjects] = true
		perms[PermissionProjectRead] = true
		// TFE: "Manage all projects" also manages project-owned variable sets.
		perms[PermissionVariableSets] = true
		perms[PermissionVariableSetsRead] = true
	}
	if orgAccess.ReadWorkspaces {
		// TFE "View all workspaces": read access to every workspace, which is the workspace "read"
		// level: the workspace itself, its runs, state versions and variables.
		perms[PermissionOrgReadWorkspaces] = true
		perms[PermissionWorkspaceRead] = true
		perms[PermissionRunRead] = true
		perms[PermissionStateVersions] = true
		perms[PermissionFullStateRead] = true
		perms[PermissionVariables] = true
		perms[PermissionSentinelMocks] = true
	}
	if orgAccess.ReadProjects {
		perms[PermissionOrgReadProjects] = true
		perms[PermissionProjectRead] = true // Implies project read
		perms[PermissionVariableSetsRead] = true
	}
	// As in TFE each of these includes the ones before it: managing teams includes managing
	// membership, and managing organization access includes both.
	if orgAccess.ManageMembership || orgAccess.ManageTeams || orgAccess.ManageOrganizationAccess {
		perms[PermissionOrgManageMembership] = true
	}
	if orgAccess.ManageTeams || orgAccess.ManageOrganizationAccess {
		perms[PermissionOrgManageTeams] = true
	}
	if orgAccess.ManageOrganizationAccess {
		perms[PermissionOrgManageOrganizationAccess] = true
	}
	if orgAccess.AccessSecretTeams {
		perms[PermissionOrgAccessSecretTeams] = true
	}
	if orgAccess.ManageAgentPools {
		perms[PermissionOrgManageAgentPools] = true
	}
	if orgAccess.ManageAnsible {
		// Parent toggle: ManageAnsible grants ALL Ansible resource permissions
		perms[PermissionOrgManageAnsible] = true
		perms[PermissionOrgReadAnsible] = true
		perms[PermissionAnsiblePlaybookRead] = true
		perms[PermissionAnsiblePlaybookWrite] = true
		perms[PermissionAnsibleInventoryRead] = true
		perms[PermissionAnsibleInventoryWrite] = true
		perms[PermissionAnsibleCredentialRead] = true
		perms[PermissionAnsibleCredentialWrite] = true
		perms[PermissionAnsibleJobTemplateRead] = true
		perms[PermissionAnsibleJobTemplateWrite] = true
		perms[PermissionAnsibleJobRead] = true
		perms[PermissionAnsibleJobExecute] = true
		perms[PermissionAnsibleAdHocExecute] = true
		perms[PermissionAnsibleScheduleRead] = true
		perms[PermissionAnsibleScheduleWrite] = true
	}
	if orgAccess.ReadAnsible {
		// Parent toggle: ReadAnsible grants ALL Ansible read permissions
		perms[PermissionOrgReadAnsible] = true
		perms[PermissionAnsiblePlaybookRead] = true
		perms[PermissionAnsibleInventoryRead] = true
		perms[PermissionAnsibleCredentialRead] = true
		perms[PermissionAnsibleJobTemplateRead] = true
		perms[PermissionAnsibleJobRead] = true
		perms[PermissionAnsibleScheduleRead] = true
	}

	// Fine-grained per-resource Ansible permissions
	// These are independent of the parent toggles above - a team can have
	// ManageAnsible=false but ManageAnsiblePlaybooks=true to only manage playbooks.
	if orgAccess.ManageAnsiblePlaybooks {
		perms[PermissionAnsiblePlaybookRead] = true
		perms[PermissionAnsiblePlaybookWrite] = true
		perms[PermissionOrgReadAnsible] = true // implied: can list org-scoped playbooks
	}
	if orgAccess.ReadAnsiblePlaybooks {
		perms[PermissionAnsiblePlaybookRead] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ManageAnsibleInventories {
		perms[PermissionAnsibleInventoryRead] = true
		perms[PermissionAnsibleInventoryWrite] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ReadAnsibleInventories {
		perms[PermissionAnsibleInventoryRead] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ManageAnsibleCredentials {
		perms[PermissionAnsibleCredentialRead] = true
		perms[PermissionAnsibleCredentialWrite] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ReadAnsibleCredentials {
		perms[PermissionAnsibleCredentialRead] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ManageAnsibleJobTemplates {
		perms[PermissionAnsibleJobTemplateRead] = true
		perms[PermissionAnsibleJobTemplateWrite] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ReadAnsibleJobTemplates {
		perms[PermissionAnsibleJobTemplateRead] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ManageAnsibleJobs {
		perms[PermissionAnsibleJobRead] = true
		perms[PermissionAnsibleJobExecute] = true
		perms[PermissionAnsibleAdHocExecute] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ReadAnsibleJobs {
		perms[PermissionAnsibleJobRead] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ManageAnsibleSchedules {
		perms[PermissionAnsibleScheduleRead] = true
		perms[PermissionAnsibleScheduleWrite] = true
		perms[PermissionOrgReadAnsible] = true
	}
	if orgAccess.ReadAnsibleSchedules {
		perms[PermissionAnsibleScheduleRead] = true
		perms[PermissionOrgReadAnsible] = true
	}

	return perms
}

// getPermissionsFromProjectAccess extracts all permissions from team project access
func (s *Service) getPermissionsFromProjectAccess(projectAccess *models.TeamProjectAccess, resourceType ResourceType) map[Permission]bool {
	perms := make(map[Permission]bool)

	if projectAccess.Access != nil {
		accessLevel := *projectAccess.Access
		switch accessLevel {
		case "admin":
			// Admin has all permissions
			perms[PermissionProjectRead] = true
			perms[PermissionProjectWrite] = true
			perms[PermissionWorkspaceRead] = true
			perms[PermissionWorkspaceWrite] = true
			perms[PermissionRunRead] = true
			perms[PermissionRunWrite] = true
			perms[PermissionVariables] = true
			perms[PermissionStateVersions] = true
			perms[PermissionFullStateRead] = true
			perms[PermissionFullStateWrite] = true
			perms[PermissionRuns] = true
			perms[PermissionSentinelMocks] = true
			perms[PermissionWorkspaceLocking] = true
			perms[PermissionRunTasks] = true
			// Ansible permissions: admin gets full access to all Ansible resources in the project
			perms[PermissionAnsiblePlaybookRead] = true
			perms[PermissionAnsiblePlaybookWrite] = true
			perms[PermissionAnsibleInventoryRead] = true
			perms[PermissionAnsibleInventoryWrite] = true
			perms[PermissionAnsibleCredentialRead] = true
			perms[PermissionAnsibleCredentialWrite] = true
			perms[PermissionAnsibleJobTemplateRead] = true
			perms[PermissionAnsibleJobTemplateWrite] = true
			perms[PermissionAnsibleJobRead] = true
			perms[PermissionAnsibleJobExecute] = true
			perms[PermissionAnsibleAdHocExecute] = true
			perms[PermissionAnsibleScheduleRead] = true
			perms[PermissionAnsibleScheduleWrite] = true
		case "maintain", "write":
			// Write has write permissions. Maintain administers the project's workspaces, which includes
			// their run tasks; write does not (TFE's implied custom permission levels).
			if accessLevel == "maintain" {
				perms[PermissionRunTasks] = true
			}
			perms[PermissionProjectRead] = true
			perms[PermissionProjectWrite] = true
			perms[PermissionWorkspaceRead] = true
			perms[PermissionWorkspaceWrite] = true
			perms[PermissionRunRead] = true
			perms[PermissionRunWrite] = true
			perms[PermissionVariables] = true
			perms[PermissionStateVersions] = true
			perms[PermissionFullStateRead] = true
			perms[PermissionFullStateWrite] = true
			perms[PermissionRuns] = true
			perms[PermissionWorkspaceLocking] = true
			// Ansible permissions: write/maintain gets full access to Ansible resources in the project
			perms[PermissionAnsiblePlaybookRead] = true
			perms[PermissionAnsiblePlaybookWrite] = true
			perms[PermissionAnsibleInventoryRead] = true
			perms[PermissionAnsibleInventoryWrite] = true
			perms[PermissionAnsibleCredentialRead] = true
			perms[PermissionAnsibleCredentialWrite] = true
			perms[PermissionAnsibleJobTemplateRead] = true
			perms[PermissionAnsibleJobTemplateWrite] = true
			perms[PermissionAnsibleJobRead] = true
			perms[PermissionAnsibleJobExecute] = true
			perms[PermissionAnsibleAdHocExecute] = true
			perms[PermissionAnsibleScheduleRead] = true
			perms[PermissionAnsibleScheduleWrite] = true
		case "read":
			// Read has read-only permissions (PermissionRuns NOT included - that's for creating/planning)
			perms[PermissionProjectRead] = true
			perms[PermissionWorkspaceRead] = true
			perms[PermissionRunRead] = true
			perms[PermissionStateVersions] = true // Granular permission (level checked separately)
			perms[PermissionFullStateRead] = true
			perms[PermissionVariables] = true // Granular permission (level checked separately)
			perms[PermissionSentinelMocks] = true
			// Ansible permissions: read gets read-only access to Ansible resources in the project
			perms[PermissionAnsiblePlaybookRead] = true
			perms[PermissionAnsibleInventoryRead] = true
			perms[PermissionAnsibleCredentialRead] = true
			perms[PermissionAnsibleJobTemplateRead] = true
			perms[PermissionAnsibleJobRead] = true
			perms[PermissionAnsibleScheduleRead] = true
		}

		// Variable sets: TFE grants project-owned variable-set management to
		// write/maintain/admin, and read visibility to read (mirrors the project
		// "Manage variable sets" permission).
		switch accessLevel {
		case "admin", "maintain", "write":
			perms[PermissionVariableSets] = true
			perms[PermissionVariableSetsRead] = true
		case "read":
			perms[PermissionVariableSetsRead] = true
		}
	}

	// Add custom permissions if access is "custom" or custom fields are set
	if projectAccess.Access != nil && *projectAccess.Access == "custom" {
		if projectAccess.WorkspaceRuns != nil {
			grantCustomRunPermissions(perms, *projectAccess.WorkspaceRuns)
		}
		if projectAccess.WorkspaceVariables != nil {
			level := *projectAccess.WorkspaceVariables
			if level == "read" || level == "write" {
				perms[PermissionVariables] = true
			}
		}
		if projectAccess.WorkspaceStateVersions != nil {
			level := *projectAccess.WorkspaceStateVersions
			if level == "write" {
				perms[PermissionFullStateWrite] = true
			}
			if level == "read" || level == "read-outputs" || level == "write" {
				perms[PermissionStateVersions] = true
			}
			if level == "read" || level == "write" {
				perms[PermissionFullStateRead] = true
			}
		}
		if projectAccess.WorkspaceSentinelMocks != nil {
			level := *projectAccess.WorkspaceSentinelMocks
			if level == "read" {
				perms[PermissionSentinelMocks] = true
			}
		}
		if projectAccess.WorkspaceLocking != nil && *projectAccess.WorkspaceLocking {
			perms[PermissionWorkspaceLocking] = true
		}
		if projectAccess.WorkspaceRunTasks != nil && *projectAccess.WorkspaceRunTasks {
			perms[PermissionRunTasks] = true
		}
		// Project "Manage variable sets" granular permission: none / read / write.
		if projectAccess.ProjectVariableSets != nil {
			switch *projectAccess.ProjectVariableSets {
			case "read":
				perms[PermissionVariableSetsRead] = true
			case "write":
				perms[PermissionVariableSetsRead] = true
				perms[PermissionVariableSets] = true
			}
		}
	}

	return perms
}

// getPermissionsFromWorkspaceAccess extracts all permissions from team workspace access
func (s *Service) getPermissionsFromWorkspaceAccess(workspaceAccess *models.TeamWorkspaceAccess) map[Permission]bool {
	perms := make(map[Permission]bool)

	if workspaceAccess.Access != nil {
		accessLevel := *workspaceAccess.Access
		switch accessLevel {
		case "admin":
			// Admin has all permissions
			perms[PermissionWorkspaceRead] = true
			perms[PermissionWorkspaceWrite] = true
			perms[PermissionRunRead] = true
			perms[PermissionRunWrite] = true
			perms[PermissionVariables] = true
			perms[PermissionStateVersions] = true
			perms[PermissionFullStateRead] = true
			perms[PermissionFullStateWrite] = true
			perms[PermissionRuns] = true
			perms[PermissionSentinelMocks] = true
			perms[PermissionWorkspaceLocking] = true
			perms[PermissionRunTasks] = true
		case "write":
			// Write has write permissions. As in TFE, managing run tasks takes admin.
			perms[PermissionWorkspaceRead] = true
			perms[PermissionWorkspaceWrite] = true
			perms[PermissionRunRead] = true
			perms[PermissionRunWrite] = true
			perms[PermissionVariables] = true
			perms[PermissionStateVersions] = true
			perms[PermissionFullStateRead] = true
			perms[PermissionFullStateWrite] = true
			perms[PermissionRuns] = true
			perms[PermissionWorkspaceLocking] = true
		case "plan":
			// Plan has read and plan permissions
			perms[PermissionWorkspaceRead] = true
			perms[PermissionRunRead] = true
			perms[PermissionStateVersions] = true
			perms[PermissionFullStateRead] = true
			perms[PermissionVariables] = true
			perms[PermissionRuns] = true // plan level allows planning
		case "read":
			// Read has read-only permissions (PermissionRuns NOT included)
			perms[PermissionWorkspaceRead] = true
			perms[PermissionRunRead] = true
			perms[PermissionStateVersions] = true // Granular permission (level checked separately)
			perms[PermissionFullStateRead] = true
			perms[PermissionVariables] = true // Granular permission (level checked separately)
			perms[PermissionSentinelMocks] = true
		}
	}

	// Add custom permissions if custom fields are set
	if workspaceAccess.Runs != nil && (workspaceAccess.Access == nil || *workspaceAccess.Access == "custom") {
		grantCustomRunPermissions(perms, *workspaceAccess.Runs)
	}
	if workspaceAccess.Variables != nil {
		level := *workspaceAccess.Variables
		if level == "read" || level == "write" {
			perms[PermissionVariables] = true
		}
	}
	if workspaceAccess.StateVersions != nil {
		level := *workspaceAccess.StateVersions
		if level == "write" {
			perms[PermissionFullStateWrite] = true
		} else {
			delete(perms, PermissionFullStateWrite)
		}
		if level == "read" || level == "read-outputs" || level == "write" {
			perms[PermissionStateVersions] = true
		}
		if level == "read" || level == "write" {
			perms[PermissionFullStateRead] = true
		} else {
			delete(perms, PermissionFullStateRead)
		}
	}
	if workspaceAccess.SentinelMocks != nil {
		level := *workspaceAccess.SentinelMocks
		if level == "read" {
			perms[PermissionSentinelMocks] = true
		}
	}
	if workspaceAccess.WorkspaceLocking != nil && *workspaceAccess.WorkspaceLocking {
		perms[PermissionWorkspaceLocking] = true
	}
	if workspaceAccess.RunTasks != nil && *workspaceAccess.RunTasks {
		perms[PermissionRunTasks] = true
	}

	return perms
}

func grantCustomRunPermissions(perms map[Permission]bool, level string) {
	switch level {
	case "read":
		perms[PermissionRunRead] = true
	case "plan":
		perms[PermissionRunRead] = true
		perms[PermissionRuns] = true
	case "apply":
		perms[PermissionRunRead] = true
		perms[PermissionRuns] = true
		perms[PermissionRunWrite] = true
	}
}

// CheckWorkspacePermission is a convenience method for checking workspace permissions
// It uses CheckResourcePermission internally with the workspace resource type
func (s *Service) CheckWorkspacePermission(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID string,
	permission Permission,
	projectID uuid.UUID,
) (bool, error) {
	return s.CheckResourcePermission(
		ctx,
		userID,
		ResourceTypeTerraformWorkspace,
		workspaceID,
		permission,
		&projectID,
	)
}

// CheckStateVersionPermission checks if user can access state versions
// Granular permission: none, read, read-outputs, write
func (s *Service) CheckStateVersionPermission(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID string,
	projectID uuid.UUID,
	level string, // "none", "read", "read-outputs", "write"
) (bool, error) {
	switch level {
	case "none":
		return false, nil
	case "read", "read-outputs":
		return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionStateVersions, projectID)
	case "write":
		// The level of its own that custom access names, as in TFE: it takes no workspace write.
		return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionFullStateWrite, projectID)
	default:
		return false, fmt.Errorf("invalid state version permission level: %s", level)
	}
}

// CheckVariablePermission checks if user can access variables
// Granular permission: none, read, write
func (s *Service) CheckVariablePermission(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID string,
	projectID uuid.UUID,
	level string, // "none", "read", "write"
) (bool, error) {
	switch level {
	case "none":
		return false, nil
	case "read":
		return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionVariables, projectID)
	case "write":
		// Write requires both variables permission and workspace write
		hasVariables, err := s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionVariables, projectID)
		if err != nil || !hasVariables {
			return false, err
		}
		return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionWorkspaceWrite, projectID)
	default:
		return false, fmt.Errorf("invalid variable permission level: %s", level)
	}
}

// CheckVariableSetPermission gates access to a variable set, mirroring TFE's model
// (see docs: managing-variables / go-tfe ProjectVariableSetsPermissionType):
//
//   - Owners always manage everything in their org.
//   - Organization-owned sets (ProjectID == nil): any org member may read; writes
//     require "Manage all workspaces" or "Manage all projects".
//   - Project-owned sets (ProjectID != nil): resolved through the project's team
//     access - read requires PermissionVariableSetsRead, write requires
//     PermissionVariableSets - which also picks up org "Manage all projects" via the
//     org-access mapping.
//
// level is "read" or "write".
func (s *Service) CheckVariableSetPermission(ctx context.Context, userID uuid.UUID, variableSet *models.VariableSet, level string) (bool, error) {
	// Owners team shortcut: an organization-owned set below is judged without CheckResourcePermission.
	if owner, err := s.isOrgOwner(ctx, userID, variableSet.OrganizationID); err != nil {
		return false, err
	} else if owner {
		return true, nil
	}

	switch level {
	case "read":
		if variableSet.ProjectID != nil {
			return s.CheckResourcePermission(ctx, userID, ResourceTypeVariableSet, variableSet.ID, PermissionVariableSetsRead, variableSet.ProjectID)
		}
		// Organization-owned: any member of the org may view (sensitive values are masked).
		// A project-scoped key is not a member beyond its project.
		if isProjectSubject(ctx) {
			return false, nil
		}
		return s.inOrg(ctx, userID, variableSet.OrganizationID)
	case "write":
		if variableSet.ProjectID != nil {
			return s.CheckResourcePermission(ctx, userID, ResourceTypeVariableSet, variableSet.ID, PermissionVariableSets, variableSet.ProjectID)
		}
		// Organization-owned: "Manage all workspaces" or "Manage all projects".
		if ok, err := s.checkOrgPermission(ctx, userID, variableSet.OrganizationID, PermissionOrgManageWorkspaces); err != nil || ok {
			return ok, err
		}
		return s.checkOrgPermission(ctx, userID, variableSet.OrganizationID, PermissionOrgManageProjects)
	default:
		return false, fmt.Errorf("invalid variable set permission level: %s", level)
	}
}

// CheckRunPermission checks if user can access runs
// Granular permission: read, plan, apply
func (s *Service) CheckRunPermission(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID string,
	projectID uuid.UUID,
	level string, // "read", "plan", "apply"
) (bool, error) {
	if (level == "plan" || level == "apply") && IsOrganizationToken(ctx) {
		return false, nil
	}
	switch level {
	case "read":
		// Read level: Can view runs, but NOT create/plan them
		return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionRunRead, projectID)
	case "plan":
		return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionRuns, projectID)
	case "apply":
		return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionRunWrite, projectID)
	default:
		return false, fmt.Errorf("invalid run permission level: %s", level)
	}
}

// CheckWorkspaceLockingPermission checks if user can lock/unlock workspaces
func (s *Service) CheckWorkspaceLockingPermission(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID string,
	projectID uuid.UUID,
) (bool, error) {
	return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionWorkspaceLocking, projectID)
}

// CheckWorkspaceAdminPermission reports whether the user holds admin access on a workspace,
// which TFE requires to force-unlock it. Admin access comes from the owners team, a team with
// "Manage all workspaces", admin or maintain access on the workspace's project, or admin access
// on the workspace itself. The lock permission alone, which plan and write access also carry,
// is not enough: it lets a user lock and unlock, not remove a lock someone else holds.
func (s *Service) CheckWorkspaceAdminPermission(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID string,
	projectID uuid.UUID,
) (bool, error) {
	// A project-scoped key reaches admin access only through an admin scope on this project,
	// and then holds what its owner holds.
	if subj, ok := subjectFrom(ctx); ok && subj.kind == subjectProject {
		if subj.projectID != projectID || subj.level != "admin" {
			return false, nil
		}
		ctx = withoutSubject(ctx)
	}
	project, err := s.projectByID(ctx, projectID)
	if err != nil {
		return false, fmt.Errorf("getting project %s: %w", projectID, err)
	}
	// Covers the owners team and "Manage all workspaces", within the organization only.
	if manageAll, err := s.CheckOrgManageWorkspaces(ctx, userID, project.OrganizationID); err != nil || manageAll {
		return manageAll, err
	}
	teams, err := s.teamsOf(ctx, userID, project.OrganizationID)
	if err != nil {
		return false, fmt.Errorf("getting teams of user %s: %w", userID, err)
	}
	repo := s.teamRepo
	for _, team := range teams {
		pa, err := projectGrant(ctx, repo, team.ID, projectID)
		if err != nil {
			return false, err
		}
		if pa != nil && pa.Access != nil && (*pa.Access == "admin" || *pa.Access == "maintain") {
			return true, nil
		}
		wa, err := workspaceGrant(ctx, repo, team.ID, workspaceID)
		if err != nil {
			return false, err
		}
		if wa != nil && wa.Access != nil && *wa.Access == "admin" {
			return true, nil
		}
	}
	return false, nil
}

// CheckProjectAdminPermission reports whether the user administers a project, which includes
// setting other teams' access to it: through the owners team, a team with "Manage all projects",
// admin access on the project, or custom access whose team management is "manage".
func (s *Service) CheckProjectAdminPermission(ctx context.Context, userID, projectID uuid.UUID) (bool, error) {
	project, err := s.projectByID(ctx, projectID)
	if err != nil {
		return false, fmt.Errorf("getting project %s: %w", projectID, err)
	}
	// Covers the owners team too. A project-scoped key holds no team, so it is refused below.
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
	for _, team := range teams {
		access, err := projectGrant(ctx, s.teamRepo, team.ID, projectID)
		if err != nil {
			return false, err
		}
		if grantsProjectAdmin(access) {
			return true, nil
		}
	}
	return false, nil
}

func grantsProjectAdmin(access *models.TeamProjectAccess) bool {
	return access != nil && access.Access != nil &&
		(*access.Access == "admin" || (*access.Access == "custom" && access.ProjectTeams != nil && *access.ProjectTeams == "manage"))
}

// SameOrganizationAccess reports whether two organization access rows grant the same permissions,
// which rows with different flags do when one flag includes another.
func (s *Service) SameOrganizationAccess(a, b *models.TeamOrganizationAccess) bool {
	return maps.Equal(s.getPermissionsFromOrganizationAccess(a), s.getPermissionsFromOrganizationAccess(b))
}

// CheckOrgManageOrganizationAccess checks if user can change what a team may do in the organization.
// Managing teams does not include it.
func (s *Service) CheckOrgManageOrganizationAccess(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageOrganizationAccess)
}

// CheckRunTasksPermission checks if user can manage run tasks
func (s *Service) CheckRunTasksPermission(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID string,
	projectID uuid.UUID,
) (bool, error) {
	return s.CheckWorkspacePermission(ctx, userID, workspaceID, PermissionRunTasks, projectID)
}

// CheckAnsibleResourcePermission is a convenience method for checking Ansible resource permissions
func (s *Service) CheckAnsibleResourcePermission(
	ctx context.Context,
	userID uuid.UUID,
	resourceType ResourceType,
	resourceID string,
	permission Permission,
	projectID *uuid.UUID,
) (bool, error) {
	return s.CheckResourcePermission(ctx, userID, resourceType, resourceID, permission, projectID)
}

// CheckOrgAnsiblePermission checks an Ansible resource that belongs to no project: the user's teams
// must hold the permission through their organization access.
func (s *Service) CheckOrgAnsiblePermission(ctx context.Context, userID, organizationID uuid.UUID, permission Permission) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, permission)
}

// CheckOrgManageMembership checks if user can manage organization memberships (add/remove users)
// Team-based: User must be in "owners" team OR have team with manage-membership permission, which
// manage-teams and manage-organization-access include
func (s *Service) CheckOrgManageMembership(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	may, err := s.mayManageMembership(ctx, userID, organizationID)
	return heldToKeyLevel(ctx, "CheckOrgManageMembership", may), err
}

func (s *Service) mayManageMembership(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	// A project-scoped key holds no organization-level permission.
	if isProjectSubject(ctx) {
		return false, nil
	}
	// Tenant isolation: user must have at least one team in the org (team-based access)
	inOrg, err := s.inOrg(ctx, userID, organizationID)
	if err != nil || !inOrg {
		return false, err
	}

	if s.teamRepo == nil {
		return false, fmt.Errorf("team repository not available")
	}

	// Get all teams user is member of
	teams, err := s.teamsOf(ctx, userID, organizationID)
	if err != nil {
		return false, err
	}

	// Check if user is in "owners" team (always has full permissions)
	for _, team := range teams {
		if team.Name == "owners" {
			return true, nil
		}

		// GetTeamsByUserID already preloads OrganizationAccess, so use it directly
		if team.OrganizationAccess != nil && s.getPermissionsFromOrganizationAccess(team.OrganizationAccess)[PermissionOrgManageMembership] {
			return true, nil
		}
	}

	return false, nil
}

// CheckOrgManageTeams checks if user can manage teams (create/update/delete teams)
// Team-based: User must be in "owners" team OR have team with manage-teams permission, which
// manage-organization-access includes
func (s *Service) CheckOrgManageTeams(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	may, err := s.mayManageTeams(ctx, userID, organizationID)
	return heldToKeyLevel(ctx, "CheckOrgManageTeams", may), err
}

func (s *Service) mayManageTeams(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	// A project-scoped key holds no organization-level permission.
	if isProjectSubject(ctx) {
		return false, nil
	}
	// Tenant isolation: user must have at least one team in the org (team-based access)
	inOrg, err := s.inOrg(ctx, userID, organizationID)
	if err != nil || !inOrg {
		return false, err
	}

	if s.teamRepo == nil {
		return false, fmt.Errorf("team repository not available")
	}

	// Get all teams user is member of
	teams, err := s.teamsOf(ctx, userID, organizationID)
	if err != nil {
		return false, err
	}

	// Check if user is in "owners" team (always has full permissions)
	for _, team := range teams {
		if team.Name == "owners" {
			return true, nil
		}

		// GetTeamsByUserID already preloads OrganizationAccess, so use it directly
		if team.OrganizationAccess != nil && s.getPermissionsFromOrganizationAccess(team.OrganizationAccess)[PermissionOrgManageTeams] {
			return true, nil
		}
	}

	return false, nil
}

// VisibleTeamIDs reports which of an organization's team ids the caller may know exist. seesAll is
// true when the caller sees every team (an owner, or the secret-teams permission with a team
// management permission); ids is then nil. Otherwise ids holds the visible teams and the caller's
// own, by the same rule as SeesTeam.
func (s *Service) VisibleTeamIDs(ctx context.Context, userID, orgID uuid.UUID) (seesAll bool, ids map[uuid.UUID]bool, err error) {
	all, err := s.SeesSecretTeams(ctx, userID, orgID)
	if err != nil || all {
		return all, nil, err
	}
	if s.teamRepo == nil {
		return false, nil, fmt.Errorf("team repository not available")
	}
	mine, err := s.TeamsInOrg(ctx, userID, orgID)
	if err != nil {
		return false, nil, err
	}
	memberOf := make([]uuid.UUID, 0, len(mine))
	for i := range mine {
		memberOf = append(memberOf, mine[i].ID)
	}
	list, err := s.teamRepo.WithContext(ctx).VisibleTeamIDs(orgID, memberOf)
	if err != nil {
		return false, nil, err
	}
	ids = make(map[uuid.UUID]bool, len(list))
	for _, id := range list {
		ids[id] = true
	}
	return false, ids, nil
}

// SeesTeam reports whether the caller may know team exists, by Terraform Enterprise's rule for
// secret teams: a visible team is seen by every member of its organization, and a secret team
// only by its members, by owners, and by callers who see every secret team (SeesSecretTeams).
// Someone outside the organization sees none of its teams.
// It is the single source the handlers and the notification settings share.
func (s *Service) SeesTeam(ctx context.Context, userID uuid.UUID, team *models.Team) (bool, error) {
	if team == nil {
		return false, nil
	}
	// Inside its organization only: to anyone else also a visible team does not exist.
	inOrg, err := s.UserInOrg(ctx, userID, team.OrganizationID)
	if err != nil || !inOrg {
		return false, err
	}
	if strings.EqualFold(strings.TrimSpace(team.Visibility), "organization") {
		return true, nil
	}
	all, err := s.SeesSecretTeams(ctx, userID, team.OrganizationID)
	if err != nil || all {
		return all, err
	}
	teams, err := s.TeamsInOrg(ctx, userID, team.OrganizationID)
	if err != nil {
		return false, err
	}
	for i := range teams {
		if teams[i].ID == team.ID {
			return true, nil
		}
	}
	return false, nil
}

// SeesSecretTeams reports whether the caller sees every secret team of the organization, by
// Terraform Enterprise's rule: the secret teams permission extends a team management permission
// to secret teams and grants nothing by itself, and managing teams, membership or organization
// access without it reaches visible teams only. Owners hold all of them. Everyone else sees
// the visible teams and the secret teams they belong to.
func (s *Service) SeesSecretTeams(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	byOrg, err := s.OrgPermissionsForOrganizations(ctx, userID, []uuid.UUID{organizationID})
	if err != nil {
		return false, err
	}
	perms := byOrg[organizationID]
	return perms[PermissionOrgAccessSecretTeams] &&
		(perms[PermissionOrgManageTeams] || perms[PermissionOrgManageMembership] || perms[PermissionOrgManageOrganizationAccess]), nil
}

// IsOrgOwner checks if the user is a member of the organization's "owners" team.
// Some operations must be restricted to owners even when the caller holds ManageTeams
// or ManageMembership grants - e.g. managing the owners team's own membership, where
// anything weaker allows privilege escalation to owner (AUD-003).
func (s *Service) IsOrgOwner(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	may, err := s.isOrgOwner(ctx, userID, organizationID)
	return heldToKeyLevel(ctx, "IsOrgOwner", may), err
}

// isOrgOwner is IsOrgOwner without the level of the request's key, for a check that accepts an owner
// among others and doesn't administer the organization.
func (s *Service) isOrgOwner(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	// A project-scoped key holds no organization-level permission.
	if isProjectSubject(ctx) {
		return false, nil
	}
	// Tenant isolation: user must have at least one team in the org (team-based access)
	inOrg, err := s.inOrg(ctx, userID, organizationID)
	if err != nil || !inOrg {
		return false, err
	}

	if s.teamRepo == nil {
		return false, fmt.Errorf("team repository not available")
	}

	teams, err := s.teamsOf(ctx, userID, organizationID)
	if err != nil {
		return false, err
	}

	for _, team := range teams {
		if team.Name == "owners" {
			return true, nil
		}
	}

	return false, nil
}

// ownerPermissions is everything the owners team carries. Extracted so the per-organization and
// cross-organization resolvers cannot drift: an owner who is all-powerful on one path and not on
// the other is the kind of gap nobody notices until it matters.
func ownerPermissions() map[Permission]bool {
	return map[Permission]bool{
		PermissionOrgAdmin:                    true,
		PermissionOrgManageAnsible:            true,
		PermissionOrgReadAnsible:              true,
		PermissionOrgManageProjects:           true,
		PermissionOrgReadProjects:             true,
		PermissionOrgManageWorkspaces:         true,
		PermissionOrgReadWorkspaces:           true,
		PermissionOrgManageTeams:              true,
		PermissionOrgManageMembership:         true,
		PermissionOrgManageVCSSettings:        true,
		PermissionOrgManageWorkloadIdentity:   true,
		PermissionOrgManageProviders:          true,
		PermissionOrgManageModules:            true,
		PermissionOrgManagePolicies:           true,
		PermissionOrgManagePolicyOverrides:    true,
		PermissionOrgManageRunTasks:           true,
		PermissionOrgManageAgentPools:         true,
		PermissionOrgAccessSecretTeams:        true,
		PermissionOrgManageOrganizationAccess: true,
		PermissionAnsiblePlaybookRead:         true,
		PermissionAnsiblePlaybookWrite:        true,
		PermissionAnsibleInventoryRead:        true,
		PermissionAnsibleInventoryWrite:       true,
		PermissionAnsibleCredentialRead:       true,
		PermissionAnsibleCredentialWrite:      true,
		PermissionAnsibleJobTemplateRead:      true,
		PermissionAnsibleJobTemplateWrite:     true,
		PermissionAnsibleJobRead:              true,
		PermissionAnsibleJobExecute:           true,
		PermissionAnsibleAdHocExecute:         true,
		PermissionAnsibleScheduleRead:         true,
		PermissionAnsibleScheduleWrite:        true,
	}
}

// OrgPermissionsForOrganizations returns the caller's effective org-level permissions for each of
// the given organizations, resolved in one query rather than one per organization.
//
// The per-organization Check* helpers below each cost a membership lookup plus a team fetch, so a
// caller asking about N organizations and M permissions pays N*M*2 queries. The cross-organization
// dashboard is exactly that caller. An organization the user has no team in simply gets an empty
// permission set, which is the same answer the membership check would have produced.
func (s *Service) OrgPermissionsForOrganizations(
	ctx context.Context,
	userID uuid.UUID,
	orgIDs []uuid.UUID,
) (map[uuid.UUID]map[Permission]bool, error) {
	byOrg := make(map[uuid.UUID]map[Permission]bool, len(orgIDs))
	for _, orgID := range orgIDs {
		byOrg[orgID] = map[Permission]bool{}
	}
	if len(orgIDs) == 0 {
		return byOrg, nil
	}
	if s.teamRepo == nil {
		return nil, fmt.Errorf("team repository not available")
	}

	var teams []models.Team
	var err error
	if subj, ok := subjectFrom(ctx); ok {
		// A scoped token belongs to one organization, as its team or not at all.
		if subj.kind == subjectTeam {
			if _, asked := byOrg[subj.organizationID]; asked {
				teams, err = s.teamsOf(ctx, userID, subj.organizationID)
			}
		}
	} else {
		teams, err = s.teamRepo.WithContext(ctx).GetTeamsByUserIDForOrganizations(userID, orgIDs)
	}
	if err != nil {
		return nil, err
	}

	owners := make(map[uuid.UUID]bool, len(orgIDs))
	for _, team := range teams {
		perms, ok := byOrg[team.OrganizationID]
		if !ok {
			continue
		}
		// The owners team carries everything, exactly as checkOrgPermission short-circuits on it.
		if team.Name == "owners" {
			owners[team.OrganizationID] = true
			continue
		}
		if team.OrganizationAccess == nil {
			continue
		}
		for perm := range s.getPermissionsFromOrganizationAccess(team.OrganizationAccess) {
			perms[perm] = true
		}
	}
	for orgID := range owners {
		byOrg[orgID] = ownerPermissions()
	}
	return byOrg, nil
}

// CheckOrgManageProjects checks if user can manage projects (create/update/delete projects)
// Team-based: Check if user has manage-projects permission from any team
func (s *Service) CheckOrgManageProjects(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageProjects)
}

// CheckOrgManageWorkspaces checks if user can manage workspaces (create/update/delete workspaces)
// Team-based: Check if user has manage-workspaces permission from any team
func (s *Service) CheckOrgManageWorkspaces(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageWorkspaces)
}

// CheckOrgManageRunTasks checks if the user can manage the org's run tasks (tfe_organization_run_task
// CRUD). Granted by the ManageRunTasks org-access bit; the owners-team bypass is honored by
// checkOrgPermission.
func (s *Service) CheckOrgManageRunTasks(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageRunTasks)
}

// CheckOrgManageVCSSettings checks if user can manage VCS settings
func (s *Service) CheckOrgManageVCSSettings(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	may, err := s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageVCSSettings)
	return heldToKeyLevel(ctx, "CheckOrgManageVCSSettings", may), err
}

// CheckOrgManageWorkloadIdentity checks if user can manage the organization's OIDC configurations.
// Only the owners team holds it: no organization access setting grants it.
func (s *Service) CheckOrgManageWorkloadIdentity(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	may, err := s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageWorkloadIdentity)
	return heldToKeyLevel(ctx, "CheckOrgManageWorkloadIdentity", may), err
}

// CheckOrgReadProjects checks if user can read projects
func (s *Service) CheckOrgReadProjects(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgReadProjects)
}

// CheckOrgReadWorkspaces checks if user can read workspaces
func (s *Service) CheckOrgReadWorkspaces(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgReadWorkspaces)
}

// CheckOrgManageAgentPools checks if user can manage agent pools (create/update/delete)
func (s *Service) CheckOrgManageAgentPools(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	may, err := s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageAgentPools)
	return heldToKeyLevel(ctx, "CheckOrgManageAgentPools", may), err
}

// CheckOrgManageModules checks if user can manage registry modules (publish/delete)
func (s *Service) CheckOrgManageModules(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageModules)
}

// CheckOrgManageProviders checks if user can manage the registry provider trust
// plane - provider shells, published binaries, and the org's GPG trust anchors.
func (s *Service) CheckOrgManageProviders(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageProviders)
}

// CheckOrgManageAnsible checks if user can manage all Ansible resources (create/update/delete)
func (s *Service) CheckOrgManageAnsible(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgManageAnsible)
}

// CheckOrgReadAnsible checks if user can read Ansible resources
func (s *Service) CheckOrgReadAnsible(ctx context.Context, userID, organizationID uuid.UUID) (bool, error) {
	return s.checkOrgPermission(ctx, userID, organizationID, PermissionOrgReadAnsible)
}

// checkOrgPermission is a helper to check organization-level permissions from team memberships
// GetEffectivePermissions returns all effective permissions for a user in an organization.
// This is the union of all permissions from all teams the user is a member of.
// Used by the /effective-permissions endpoint for frontend permission enforcement.
// For an organization or team-scoped key it leaves out what needs a higher level than the key has.
func (s *Service) GetEffectivePermissions(ctx context.Context, userID, organizationID uuid.UUID) (map[Permission]bool, error) {
	// A project-scoped key holds no organization-level permission.
	if isProjectSubject(ctx) {
		return map[Permission]bool{}, nil
	}
	inOrg, err := s.inOrg(ctx, userID, organizationID)
	if err != nil {
		return nil, err
	}
	if !inOrg {
		return nil, fmt.Errorf("user not in organization")
	}

	if s.teamRepo == nil {
		return nil, fmt.Errorf("team repository not available")
	}

	teams, err := s.teamsOf(ctx, userID, organizationID)
	if err != nil {
		return nil, err
	}

	// Owners get all permissions
	for _, team := range teams {
		if team.Name == "owners" {
			return withinKeyLevel(ctx, ownerPermissions()), nil
		}
	}

	// Stated even when it is not held, so a client can tell a caller without it from an API that does
	// not know the permission.
	allPermissions := map[Permission]bool{PermissionOrgManageWorkloadIdentity: false}
	for _, team := range teams {
		var orgAccess *models.TeamOrganizationAccess
		if team.OrganizationAccess != nil {
			orgAccess = team.OrganizationAccess
		} else {
			orgAccess, err = s.organizationAccess(ctx, team.ID)
			if err != nil {
				return nil, err
			}
			if orgAccess == nil {
				continue
			}
		}
		if orgAccess != nil {
			teamPerms := s.getPermissionsFromOrganizationAccess(orgAccess)
			for perm := range teamPerms {
				allPermissions[perm] = true
			}
		}
	}

	return withinKeyLevel(ctx, allPermissions), nil
}

// memberOfOwnersTeam reports whether one of the user's teams in an organization is its owners
// team, which holds every permission in that organization whatever access rows it has. The
// organization-level check (checkOrgPermission) and the resource-level check
// (CheckResourcePermission) both judge it here, so they cannot disagree about an owner.
func memberOfOwnersTeam(teams []models.Team) bool {
	for i := range teams {
		if teams[i].Name == "owners" {
			return true
		}
	}
	return false
}

func (s *Service) checkOrgPermission(ctx context.Context, userID, organizationID uuid.UUID, permission Permission) (bool, error) {
	// A project-scoped key holds no organization-level permission.
	if isProjectSubject(ctx) {
		return false, nil
	}
	// Tenant isolation: user must have at least one team in the org (team-based access)
	inOrg, err := s.inOrg(ctx, userID, organizationID)
	if err != nil || !inOrg {
		return false, err
	}

	if s.teamRepo == nil {
		return false, fmt.Errorf("team repository not available")
	}

	// Get all teams user is member of
	teams, err := s.teamsOf(ctx, userID, organizationID)
	if err != nil {
		return false, err
	}

	// The owners team holds every permission (memberOfOwnersTeam, shared with CheckResourcePermission).
	if memberOfOwnersTeam(teams) {
		return true, nil
	}

	// Collect all permissions from all teams
	// GetTeamsByUserID already preloads OrganizationAccess, so use it directly
	allPermissions := make(map[Permission]bool)
	for _, team := range teams {
		// Use preloaded OrganizationAccess if available, otherwise fetch it
		var orgAccess *models.TeamOrganizationAccess
		if team.OrganizationAccess != nil {
			orgAccess = team.OrganizationAccess
		} else {
			// Fallback: fetch if not preloaded (shouldn't happen, but be defensive)
			var err error
			orgAccess, err = s.organizationAccess(ctx, team.ID)
			if err != nil {
				return false, err
			}
			if orgAccess == nil {
				continue
			}
		}

		if orgAccess != nil {
			teamPerms := s.getPermissionsFromOrganizationAccess(orgAccess)
			for perm := range teamPerms {
				allPermissions[perm] = true
			}
		}
	}

	return allPermissions[permission], nil
}
