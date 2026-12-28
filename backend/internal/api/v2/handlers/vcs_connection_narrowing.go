// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type vcsScopeUser struct {
	Kind     string     `json:"kind"`
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Project  *uuid.UUID `json:"project,omitempty" gorm:"column:project_id"`
	Provider string     `json:"provider,omitempty"`
}

// VCSConnectionScopeConflict lists counts and readable references that block a scope edit.
type VCSConnectionScopeConflict struct {
	Counts         map[string]int `json:"counts"`
	RetainedCounts map[string]int `json:"retained-counts,omitempty"`
	Users          []vcsScopeUser `json:"users"`
}

func (*VCSConnectionScopeConflict) Error() string {
	return "This scope would make the VCS connection unavailable to resources that use it."
}

// checkVCSConnectionUsers runs with the connection locked for update. A writer that
// adds a reference takes a shared lock on that same row before validating and saving it.
func (h *VCSConnectionHandlerV2) checkVCSConnectionUsers(c *gin.Context, tx *gorm.DB, conn *models.VCSConnection) error {
	ctx := c.Request.Context()
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		return fmt.Errorf("getting the caller of the scope edit: %w", err)
	}

	allowed := make([]uuid.UUID, 0, len(conn.AllowedProjects))
	for _, p := range conn.AllowedProjects {
		allowed = append(allowed, p.ID)
	}
	outside := func(column string) (string, []any) {
		if len(allowed) == 0 {
			return "TRUE", nil
		}
		return "(" + column + " IS NULL OR " + column + " NOT IN ?)", []any{allowed}
	}

	projectOutside, projectArgs := outside("project_id")
	grantOutside, grantArgs := outside("grant_project.project_id")
	workspaceOutside, workspaceArgs := outside("grant_workspace.project_id")
	deletedProject := func(column string) string {
		return "EXISTS (SELECT 1 FROM projects p WHERE p.id = " + column + " AND p.deleted_at IS NOT NULL)"
	}
	projectGrants := `SELECT FROM git_credential_projects grant_project JOIN projects p ON p.id = grant_project.project_id
		WHERE grant_project.git_credential_id = git_credentials.id AND ` + grantOutside
	workspaceGrants := `SELECT FROM git_credential_workspaces grant_ws JOIN workspaces grant_workspace ON grant_workspace.id = grant_ws.workspace_id
		WHERE grant_ws.git_credential_id = git_credentials.id AND ` + workspaceOutside
	grantScopeArgs := slices.Concat(grantArgs, workspaceArgs)
	credentials := tx.Model(&models.GitCredential{}).Where("kind = ?", models.GitCredentialKindGitHubApp).
		Where("global OR EXISTS ("+projectGrants+") OR EXISTS ("+workspaceGrants+")", grantScopeArgs...)
	retainedGrants := "NOT global AND (EXISTS (" + projectGrants + " AND p.deleted_at IS NOT NULL" +
		") OR EXISTS (" + workspaceGrants + " AND (grant_workspace.deleted_at IS NOT NULL OR " +
		deletedProject("grant_workspace.project_id") + ")))"

	conflict := &VCSConnectionScopeConflict{
		Counts: map[string]int{}, RetainedCounts: map[string]int{}, Users: make([]vcsScopeUser, 0, 20),
	}
	for _, source := range []struct {
		kind         string
		query        *gorm.DB
		project      bool
		retained     string
		retainedArgs []any
	}{
		{
			"workspaces", tx.Unscoped().Model(&models.Workspace{}).Where(projectOutside, projectArgs...), true,
			"workspaces.deleted_at IS NOT NULL OR " + deletedProject("workspaces.project_id"), nil,
		},
		{
			"ansible-playbooks", tx.Model(&models.AnsiblePlaybook{}).Where(projectOutside, projectArgs...), true,
			deletedProject("ansible_playbooks.project_id"), nil,
		},
		{
			"ansible-inventories", tx.Model(&models.AnsibleInventory{}).Where(projectOutside, projectArgs...), true,
			deletedProject("ansible_inventories.project_id"), nil,
		},
		{"modules", tx.Model(&models.Module{}), false, "FALSE", nil},
		{"git-credentials", credentials, false, retainedGrants, grantScopeArgs},
	} {
		query := source.query.Where("vcs_connection_id = ?", conn.ID).Session(&gorm.Session{})
		var counts struct {
			Total    int
			Retained int
		}
		if err := query.Select("COUNT(*) AS total, COUNT(*) FILTER (WHERE "+source.retained+") AS retained",
			source.retainedArgs...).Scan(&counts).Error; err != nil {
			return fmt.Errorf("counting %s that use the VCS connection: %w", source.kind, err)
		}
		if counts.Total == 0 {
			continue
		}
		conflict.Counts[source.kind] = counts.Total
		if counts.Retained > 0 {
			conflict.RetainedCounts[source.kind] = counts.Retained
		}
		remaining := cap(conflict.Users) - len(conflict.Users)
		if remaining == 0 {
			continue
		}
		columns := "id, name"
		if source.project {
			columns += ", project_id"
		}
		switch source.kind {
		case "workspaces":
			scope, err := h.rbacService.WorkspaceReadScope(ctx, user.ID, conn.OrganizationID, rbac.PermissionWorkspaceRead)
			if err != nil {
				continue
			}
			query = scope.FilterWorkspaces(query).Where("workspaces.deleted_at IS NULL AND EXISTS (SELECT 1 FROM projects p WHERE p.id = workspaces.project_id AND p.deleted_at IS NULL)")
		case "ansible-playbooks":
			scope, err := h.rbacService.PlaybookReadScope(ctx, user.ID, conn.OrganizationID)
			if err != nil {
				continue
			}
			query = scope.FilterProjects(query)
		case "ansible-inventories":
			scope, orgInventories, err := h.rbacService.InventoryReadScope(ctx, user.ID, conn.OrganizationID)
			if err != nil {
				continue
			}
			query = repository.FilterReadableInventories(query, conn.OrganizationID, scope, orgInventories)
		case "modules":
			columns += ", provider"
		}
		var users []vcsScopeUser
		if err := query.Select(columns).Order("id").Limit(remaining).Find(&users).Error; err != nil {
			return fmt.Errorf("finding readable %s that use the VCS connection: %w", source.kind, err)
		}
		for _, resource := range users {
			resource.Kind = source.kind
			conflict.Users = append(conflict.Users, resource)
		}
	}
	if len(conflict.Counts) != 0 {
		return conflict
	}
	return nil
}
