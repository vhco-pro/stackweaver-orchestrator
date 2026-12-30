// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type ProjectMoveBlocker struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// ProjectMoveBlockers checks the proposed workspace with its destination project and organization
// loaded. When db is a transaction, the execution pool's policy stays locked until commit.
func ProjectMoveBlockers(db *gorm.DB, proposed *models.Workspace, allowedRegistries []string) ([]ProjectMoveBlocker, error) {
	return projectMoveBlockers(db, proposed, allowedRegistries, false)
}

// LockedProjectMoveBlockers checks the destination while retaining the VCS reference locks.
func LockedProjectMoveBlockers(db *gorm.DB, proposed *models.Workspace, allowedRegistries []string) ([]ProjectMoveBlocker, error) {
	return projectMoveBlockers(db, proposed, allowedRegistries, true)
}

func projectMoveBlockers(db *gorm.DB, proposed *models.Workspace, allowedRegistries []string, lock bool) ([]ProjectMoveBlocker, error) {
	out := []ProjectMoveBlocker{}
	orgID := proposed.Project.OrganizationID
	vcsBlockers, err := projectMoveVCSBlockers(db, proposed, lock)
	if err != nil {
		return nil, err
	}
	out = append(out, vcsBlockers...)
	target := settings.EffectiveExecution(proposed).Value
	poolID := target.PoolID
	switch target.Mode {
	case settings.ExecutionModeAgent:
		detail := "Select an agent pool that serves this workspace in the destination project."
		if poolID == nil {
			out = append(out, ProjectMoveBlocker{"execution-target", detail})
			break
		}
		pool, err := repository.NewAgentPoolRepository(db).PolicyFor(orgID, *poolID, true)
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			out = append(out, ProjectMoveBlocker{"execution-target", detail})
		case err != nil:
			return nil, fmt.Errorf("reading the destination agent pool policy: %w", err)
		default:
			if allowed, _ := pool.AllowsWorkspace(proposed.ID, &proposed.ProjectID); !allowed {
				out = append(out, ProjectMoveBlocker{"execution-target", detail})
			}
		}
	case settings.ExecutionModeRemote, settings.ExecutionModeLocal:
		poolID = nil
	default:
		out = append(out, ProjectMoveBlocker{"execution-target", "Select an execution mode the workspace can use in the destination project."})
	}
	binding := settings.EffectiveWorkspaceIdentity(proposed).Value
	if _, err := repository.NewIdentityBindingRepository(db).Offered(orgID, binding, poolID); err != nil {
		if !errors.Is(err, repository.ErrBindingNotOffered) {
			return nil, fmt.Errorf("checking the destination identity binding: %w", err)
		}
		out = append(out, ProjectMoveBlocker{"identity-binding", "Select an identity binding the destination execution pool offers, or use the platform identity."})
	}
	if imageID := settings.EffectiveWorkspaceRunImage(proposed).Value; imageID != nil {
		var image models.RunImage
		err := db.Take(&image, "id = ? AND organization_id = ? AND kind = ?", *imageID, orgID, models.RunImageKindTofu).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			out = append(out, ProjectMoveBlocker{"run-image", "Select an OpenTofu run image available in this organization."})
		case err != nil:
			return nil, fmt.Errorf("reading the destination run image: %w", err)
		case !settings.RegistryAllowed(image.Image, allowedRegistries):
			out = append(out, ProjectMoveBlocker{"run-image", "Select a run image from a registry allowed by this installation."})
		}
	}
	if imageID := proposed.PreparationRunImageID; imageID != nil {
		var image models.RunImage
		err := db.Take(&image, "id = ? AND organization_id = ? AND kind = ?", *imageID, orgID, models.RunImageKindTofu).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			out = append(out, ProjectMoveBlocker{"preparation-image", "Select a preparation image available in this organization."})
		case err != nil:
			return nil, fmt.Errorf("reading the preparation image: %w", err)
		case !settings.RegistryAllowed(image.Image, allowedRegistries):
			out = append(out, ProjectMoveBlocker{"preparation-image", "Select a preparation image from a registry allowed by this installation."})
		}
	}
	var run, snapshot, preparing, hold bool
	endedItems := []string{models.WorkItemStatusCompleted, models.WorkItemStatusFailed, models.WorkItemStatusCanceled}
	err = db.Raw(`SELECT
		EXISTS (SELECT 1 FROM runs WHERE workspace_id = ? AND status NOT IN ?),
		EXISTS (SELECT 1 FROM work_items JOIN runs ON runs.id = work_items.run_id
			WHERE runs.workspace_id = ? AND work_items.kind = ? AND work_items.status NOT IN ?
			AND `+repository.LiveScopeSQL("work_items", "work_items")+`),
		EXISTS (SELECT 1 FROM work_items JOIN runs ON runs.id = work_items.run_id
			WHERE runs.workspace_id = ? AND work_items.kind = ? AND work_items.status NOT IN ?
			AND `+repository.LiveScopeSQL("work_items", "work_items")+`),
		EXISTS (SELECT 1 FROM runner_mutation_attempts WHERE workspace_id = ? AND settled_at IS NULL)`,
		proposed.ID, models.FinalRunStatuses(),
		proposed.ID, models.WorkItemConfigurationSnapshot, endedItems,
		proposed.ID, models.WorkItemConfigurationPrepare, endedItems,
		proposed.ID).Row().Scan(&run, &snapshot, &preparing, &hold)
	if err != nil {
		return nil, fmt.Errorf("checking unfinished workspace work: %w", err)
	}
	if run {
		out = append(out, ProjectMoveBlocker{"unfinished-run", "Finish or discard the workspace's unfinished runs before moving it."})
	} else if err := repository.RefuseRunHoldingState(db, proposed.ID); errors.Is(err, repository.ErrWorkspaceLockedByRun) {
		// A run that was canceled or timed out has finished by its status, but its interrupted apply still saves its state.
		out = append(out, ProjectMoveBlocker{"unfinished-run", "Wait until the workspace's canceled or timed-out apply has stopped, or force-cancel its run, before moving the workspace."})
	} else if err != nil {
		return nil, fmt.Errorf("checking for an apply that is stopping: %w", err)
	}
	if snapshot {
		out = append(out, ProjectMoveBlocker{"unfinished-snapshot", "Wait for the configuration snapshot to finish before moving the workspace."})
	}
	if preparing {
		out = append(out, ProjectMoveBlocker{"unfinished-preparation", "Wait for the preparation to finish before moving the workspace."})
	}
	if hold {
		out = append(out, ProjectMoveBlocker{"state-write-hold", "Settle the workspace's state-writing hold before moving it."})
	}
	return out, nil
}

// projectMoveVCSBlockers checks the final repository link and the Git grants of the destination.
func projectMoveVCSBlockers(db *gorm.DB, proposed *models.Workspace, lock bool) ([]ProjectMoveBlocker, error) {
	out := []ProjectMoveBlocker{}
	scope := repository.NewOrganizationScope(db)
	check := func(connectionID uuid.UUID, allowMissing bool) (bool, error) {
		if lock {
			err := repository.LockVCSConnectionForReference(db, connectionID)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return allowMissing, nil
			}
			if err != nil {
				return false, err
			}
		}
		_, err := scope.VCSConnectionForProject(connectionID, proposed.ProjectID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			// A preview has no row lock to distinguish a removed App from an existing,
			// out-of-scope connection. Only credential grants can survive an uninstall.
			if allowMissing && !lock {
				var missing bool
				err := db.Raw("SELECT NOT EXISTS (SELECT 1 FROM vcs_connections WHERE id = ?)", connectionID).Row().Scan(&missing)
				return missing, err
			}
			return false, nil
		}
		return err == nil, err
	}
	if lock {
		// Workspace grants follow the workspace. Hold their credential rows before
		// reading the resulting routes so a concurrent repoint cannot evade the check.
		workspaceGrants := db.Model(&models.GitCredentialWorkspace{}).Select("git_credential_id").Where("workspace_id = ?", proposed.ID)
		var locked []string
		if err := db.Model(&models.GitCredential{}).
			Where("organization_id = ? AND kind = ? AND id IN (?)", proposed.Project.OrganizationID, models.GitCredentialKindGitHubApp, workspaceGrants).
			Clauses(clause.Locking{Strength: "SHARE"}).Order("id").Pluck("id", &locked).Error; err != nil {
			return nil, fmt.Errorf("locking Git credentials granted to the moving workspace: %w", err)
		}
	}
	if proposed.VCSConnectionID != nil {
		ok, err := check(*proposed.VCSConnectionID, false)
		if err != nil {
			return nil, fmt.Errorf("checking the destination repository connection: %w", err)
		}
		if !ok {
			out = append(out, ProjectMoveBlocker{"vcs-connection", "Disconnect the repository or select a VCS connection available to the destination project."})
		}
	}
	credentials := repository.NewGitCredentialRepository(db)
	grants, err := credentials.GrantedForWorkspaceProject(db.Statement.Context, proposed.Project.OrganizationID, proposed.ProjectID, proposed.ID, proposed.SSHKeyID)
	if err != nil {
		return nil, err
	}
	for _, grant := range grants {
		credential := grant.Credential
		if credential.Kind != models.GitCredentialKindGitHubApp || (credential.VCSConnectionID == nil && credential.VCSDetachedProvider != nil) {
			continue
		}
		var ok bool
		if credential.VCSConnectionID != nil {
			ok, err = check(*credential.VCSConnectionID, true)
			if err != nil {
				return nil, fmt.Errorf("checking the destination Git credential connection: %w", err)
			}
		}
		if !ok {
			out = append(out, ProjectMoveBlocker{"git-credential-connection", fmt.Sprintf("Git credential %q uses a VCS connection unavailable to the destination project.", credential.Name)})
		}
	}
	return out, nil
}
