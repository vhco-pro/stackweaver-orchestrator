// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// GitCredentialAccess is what a caller may do with an organization's Git credentials and TFE SSH
// keys. Member false means the caller is outside the organization and is answered as not found.
type GitCredentialAccess struct {
	Member bool
	Read   bool
	Write  bool
}

// GitCredentialAccess follows TFE's SSH key rules: managing needs manage VCS settings (owners hold
// it), reading needs that or admin on at least one of the organization's workspaces, which
// workspaces lists; write access to a workspace is not enough. A project-scoped key is a member but
// holds neither. A change with an organization's or a team's key needs that key at admin, as every
// change CheckOrgManageVCSSettings allows does.
func (s *Service) GitCredentialAccess(ctx context.Context, userID, orgID uuid.UUID, workspaces []models.Workspace) (GitCredentialAccess, error) {
	member, err := s.inOrg(ctx, userID, orgID)
	if err != nil || !member {
		return GitCredentialAccess{}, err
	}
	access := GitCredentialAccess{Member: true}
	if isProjectSubject(ctx) {
		return access, nil
	}
	if access.Write, err = s.CheckOrgManageVCSSettings(ctx, userID, orgID); err != nil {
		return GitCredentialAccess{}, err
	}
	if access.Write {
		access.Read = true
		return access, nil
	}
	grants, err := s.LoadWorkspaceGrants(ctx, userID, orgID)
	if err != nil {
		return GitCredentialAccess{}, err
	}
	for i := range workspaces {
		if grants.IsWorkspaceAdmin(workspaces[i].ProjectID, workspaces[i].ID) {
			access.Read = true
			break
		}
	}
	return access, nil
}
