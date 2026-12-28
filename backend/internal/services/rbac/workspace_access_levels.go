// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

type WorkspaceTeamLevels struct {
	TeamID   uuid.UUID
	TeamName string
	Levels   map[string]string
}

// WorkspaceAccessLevels summarizes each team's effective grants on a workspace placed in projectID.
func (s *Service) WorkspaceAccessLevels(ctx context.Context, orgID, projectID uuid.UUID, workspaceID string) ([]WorkspaceTeamLevels, error) {
	teams, err := s.teamRepo.WithContext(ctx).ListWithAnyAccess(orgID, projectID, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing teams with workspace access: %w", err)
	}
	out := make([]WorkspaceTeamLevels, 0, len(teams))
	for i := range teams {
		team := &teams[i]
		var perms map[Permission]bool
		owner := team.Name == models.TeamNameOwners
		admin := owner
		if owner {
			perms = ownerPermissions()
		} else {
			grants, err := s.grantsFor(ctx, teams[i:i+1], projectID, ResourceTypeTerraformWorkspace, workspaceID)
			if err != nil {
				return nil, err
			}
			perms = s.resourcePermissions(grants, ResourceTypeTerraformWorkspace, workspaceID, projectID)
			pa := grants.project[team.ID][projectID]
			wa := grants.workspace[team.ID][workspaceID]
			admin = perms[PermissionOrgManageWorkspaces] ||
				pa != nil && pa.Access != nil && (*pa.Access == "admin" || *pa.Access == "maintain") ||
				wa != nil && wa.Access != nil && *wa.Access == "admin"
		}
		write := perms[PermissionWorkspaceWrite]
		levels := map[string]string{}
		switch {
		case admin:
			levels["workspace"] = "admin"
		case write:
			levels["workspace"] = "write"
		case perms[PermissionWorkspaceRead]:
			levels["workspace"] = "read"
		}
		switch {
		case perms[PermissionRuns] && write:
			levels["runs"] = "apply"
		case perms[PermissionRuns]:
			levels["runs"] = "plan"
		case perms[PermissionRunRead]:
			levels["runs"] = "read"
		}
		switch {
		case perms[PermissionFullStateWrite]:
			levels["state"] = "write"
		case perms[PermissionFullStateRead]:
			levels["state"] = "read"
		case perms[PermissionStateVersions]:
			levels["state"] = "read-outputs"
		}
		if perms[PermissionVariables] {
			levels["variables"] = "read"
			if write {
				levels["variables"] = "write"
			}
		}
		for perm, name := range map[Permission]string{
			PermissionWorkspaceLocking: "locking", PermissionRunTasks: "run-tasks", PermissionSentinelMocks: "sentinel-mocks",
		} {
			if perms[perm] {
				levels[name] = "allowed"
			}
		}
		if len(levels) != 0 {
			out = append(out, WorkspaceTeamLevels{team.ID, team.Name, levels})
		}
	}
	return out, nil
}
