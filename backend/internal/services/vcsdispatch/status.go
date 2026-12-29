// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	tfservice "github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// The organization policies consulted here (speculative_plan_management_enabled,
// aggregated_commit_status_enabled, send_passing_statuses_for_untriggered_speculative_plans) are
// specced in docs/internal/tfe-compatibility/resources/organizations/tfe_organization.md.

// organization resolves the organization of a workspace. The workspace queries of a change preload
// it, so the common path reads no row; a workspace without it is read through workspaces. found is
// false for a workspace or organization that does not exist.
func organization(ws *models.Workspace, workspaces *repository.WorkspaceRepository) (org models.Organization, found bool, err error) {
	if ws.Project.Organization.ID != uuid.Nil {
		return ws.Project.Organization, true, nil
	}
	fetched, err := workspaces.GetByID(ws.ID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return models.Organization{}, false, nil
	}
	if err != nil {
		return models.Organization{}, false, fmt.Errorf("reading the organization of workspace %s: %w", ws.ID, err)
	}
	return fetched.Project.Organization, fetched.Project.Organization.ID != uuid.Nil, nil
}

// supersedeSpeculative is the capture callback of a pull request: under the
// speculative_plan_management_enabled policy (default on), a newer commit to the branch and pull
// request cancels the still-pending speculative plans. It runs in the capture's transaction, after
// the workspace lock, and reads the policy through that transaction, so it asks the pool for no
// second connection (#1212); a read that fails has aborted the transaction and fails the capture.
func supersedeSpeculative(ws *models.Workspace, branch string, pr int) Supersede {
	return func(tx *gorm.DB, runs *repository.RunRepository, versions *repository.ConfigurationVersionRepository) {
		org, found, err := organization(ws, repository.NewWorkspaceRepository(tx))
		if err != nil {
			_ = tx.AddError(err)
			return
		}
		if !found || org.SpeculativePlanManagement() {
			tfservice.AutoCancelSupersededSpeculativeRuns(runs, versions, ws.ID, branch, pr)
		}
	}
}

// statusContext names a workspace's plan check.
func statusContext(ws *models.Workspace) string { return "terraform-plan/" + ws.Name }

// StatusAppURL returns the configured browser address for pull request status links.
func StatusAppURL() string {
	return cmp.Or(
		strings.TrimRight(strings.TrimSpace(os.Getenv("STACKWEAVER_APP_URL")), "/"),
		strings.TrimRight(strings.TrimSpace(os.Getenv("STACKWEAVER_BASE_URL")), "/"),
	)
}

// postPendingStatus posts the pending check of the run a pull request queued.
func (d *Dispatcher) postPendingStatus(ctx context.Context, ws models.Workspace, runID string, c *PullRequestChange) {
	defer func() {
		if r := recover(); r != nil {
			logger.Errorf("PANIC posting the status check for workspace %s: %v", ws.ID, r)
		}
	}()
	name := statusContext(&ws)
	if org, found, err := organization(&ws, d.Workspaces); err == nil && found && org.AggregatedCommitStatusEnabled {
		// One rolled-up check per commit instead of one per workspace.
		name = "terraform-plan"
	}
	link := ""
	if d.TargetURL != nil {
		linked := &ws
		if full, err := d.Workspaces.GetByID(ws.ID); err == nil {
			linked = full
		}
		link = d.TargetURL(linked, runID)
	}
	if err := d.postStatus(ctx, &ws, c, name, vcs.StatusStatePending, "Terraform plan is queued", link); err != nil {
		logger.Errorf("Creating the status check of run %s: %v", runID, err)
	}
}

// postUntriggeredStatuses posts a passing check for the workspaces the path rules skipped, when
// their organization opted in with send_passing_statuses_for_untriggered_speculative_plans, so
// required checks do not block a pull request that never touches a workspace's paths.
func (d *Dispatcher) postUntriggeredStatuses(ctx context.Context, skipped []models.Workspace, c *PullRequestChange) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.Join(err, fmt.Errorf("posting the passing statuses of pull request #%d panicked: %v", c.Number, r))
		}
	}()
	workspaces := d.Workspaces.WithContext(ctx)
	for i := range skipped {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		ws := &skipped[i]
		org, found, readErr := organization(ws, workspaces)
		if readErr != nil {
			err = errors.Join(err, readErr)
			continue
		}
		if !found || !org.SendPassingStatusesForUntriggeredSpeculativePlans {
			continue
		}
		if postErr := d.postStatus(ctx, ws, c, statusContext(ws), vcs.StatusStateSuccess, "Plan not required - no matching changes", ""); postErr != nil {
			err = errors.Join(err, fmt.Errorf("posting the passing status of untriggered workspace %s: %w", ws.ID, postErr))
		}
	}
	return err
}

// postStatus posts a check with the workspace's own connection: on the head commit at GitHub and on
// the pull request at Azure DevOps. It posts nothing when the provider's statuses are not configured.
func (d *Dispatcher) postStatus(ctx context.Context, ws *models.Workspace, c *PullRequestChange, name string, state vcs.StatusState, description, link string) error {
	switch c.Provider { //nolint:exhaustive // the other providers have no statuses
	case models.VCSProviderGitHub:
		if d.GitHubStatus == nil {
			return nil
		}
	case models.VCSProviderAzureDevOps:
		if d.AzureDevOpsStatus == nil || c.Number <= 0 {
			return nil
		}
	default:
		return nil
	}
	conn, err := d.boundConnection(ctx, ws)
	if err != nil {
		return err
	}
	repo, err := d.checkedWorkspacePath(ctx, conn, ws, c.Repository)
	if err != nil {
		return fmt.Errorf("checking the repository for a workspace status: %w", err)
	}
	owner, repoName, ok := vcs.RepositoryParts(conn.Provider, repo)
	if !ok {
		return fmt.Errorf("repository %q is not of the form owner/name", repo)
	}
	if c.Provider == models.VCSProviderGitHub {
		if conn.InstallationID == "" {
			return errors.New("the VCS connection has no installation")
		}
		return d.GitHubStatus.CreateStatusCheck(ctx, conn.InstallationID, owner, repoName, c.HeadCommit, name, state, description, link)
	}
	token := conn.AccessToken
	if d.Providers != nil {
		if provider, err := d.Providers.GetProvider(conn); err == nil {
			if token, err = provider.GetFreshToken(ctx, conn); err != nil {
				return fmt.Errorf("refreshing the token: %w", err)
			}
		}
	}
	return d.AzureDevOpsStatus.ForConnection(conn).CreateOrUpdatePRStatus(ctx, token, conn.AccountName, owner, repoName, c.Number, state, name, description, link)
}
