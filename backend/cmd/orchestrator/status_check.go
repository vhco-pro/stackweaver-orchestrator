// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// updatePRStatusCheck updates the VCS status check for PR-triggered runs.
// Dispatches to GitHub or Azure DevOps based on the VCS connection provider.
func updatePRStatusCheck(
	ctx context.Context,
	statusRun *repository.PRStatusRun,
	runRepo *repository.RunRepository,
	workspaceRepo *repository.WorkspaceRepository,
	configVersionRepo *repository.ConfigurationVersionRepository,
	vcsConnectionRepo *repository.VCSConnectionRepository,
	statusService *vcs.GitHubStatusService,
	adoStatusService *vcs.AzureDevOpsStatusService,
	vcsRegistry *vcs.ProviderRegistry,
) error {
	// The orchestrator is the sole writer for queued runs. A poll candidate may have
	// changed since it was listed, so read the current state before posting.
	current, err := runRepo.GetPRStatusRun(ctx, statusRun.ID)
	if err != nil || current == nil {
		return err
	}
	run := &current.Run
	// Determine the target status check state first, and skip entirely if it has not changed
	// since we last posted it (AUD-111). Without this the orchestrator re-POSTed the same commit
	// status every 10s forever - GitHub creates a new status object per POST and hard-caps 1000
	// per SHA. Doing the check up front also stops the per-run log spam and DB lookups for the
	// (overwhelmingly common) unchanged case (part of AUD-132).
	state, description, ok := prStatusCheckState(current)
	if !ok {
		return nil
	}
	dedupState := string(state)
	if obsoletePullRequestPlan(run) {
		dedupState = "plan-not-required"
	}
	if current.PlanUnavailable {
		dedupState = "plan-unavailable"
	}
	if dedupState == run.LastCommitStatusState {
		return nil
	}

	logger.Infof("[STATUS_CHECK] updatePRStatusCheck called for run %s, status=%s", run.ID, run.Status)

	// Only update status checks for speculative (PR) runs with commit hash
	if run.ConfigurationVersionID == nil {
		logger.Infof("[STATUS_CHECK] Run %s has no configuration version ID, skipping", run.ID)
		return nil
	}

	// Loaded within the run's workspace: the commit a status is posted on must be one this
	// workspace's own configuration version was cloned from.
	configVersion, err := configVersionRepo.GetByIDForWorkspace(*run.ConfigurationVersionID, run.WorkspaceID)
	if err != nil || configVersion == nil {
		logger.Infof("[STATUS_CHECK] Failed to get config version for run %s: %v", run.ID, err)
		return nil
	}

	// Only update status checks for speculative plans with commit hash (PR runs)
	if !configVersion.Speculative {
		logger.Infof("[STATUS_CHECK] Run %s config version is not speculative, skipping (speculative=%v)", run.ID, configVersion.Speculative)
		return nil
	}
	if configVersion.CommitHash == "" || configVersion.VCSRepository == "" || configVersion.VCSConnectionID == nil {
		logger.Infof("[STATUS_CHECK] Run %s config version has no recorded commit or repository connection, skipping", run.ID)
		return nil
	}

	logger.Infof("[STATUS_CHECK] Run %s is a PR run (speculative=true, commit=%s), proceeding with status check update", run.ID, configVersion.CommitHash)

	// Get workspace to find VCS connection (preload Project and Organization for URL generation)
	workspace, err := workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		logger.Warnf("[STATUS_CHECK] Failed to get workspace %s for run %s: %v", run.WorkspaceID, run.ID, err)
		return nil
	}
	// Get the VCS connection, within the workspace's organization: the status is posted with the
	// connection's installation or token, and the orchestrator has no caller to authorize. A
	// workspace row that names another organization's connection finds none.
	vcsConn, err := vcsConnectionRepo.OrganizationScope().WithContext(ctx).VCSConnectionForProject(*configVersion.VCSConnectionID, workspace.ProjectID)
	if err != nil || vcsConn == nil {
		logger.Infof("[STATUS_CHECK] Reading recorded VCS connection %s for workspace %s: %v", *configVersion.VCSConnectionID, workspace.ID, err)
		return nil
	}

	if vcsConn.Provider == models.VCSProviderGit {
		return nil
	}
	name := configVersion.VCSRepository
	if workspace.VCSRepositoryID != nil && *workspace.VCSRepositoryID != "" {
		if workspace.VCSConnectionID == nil || *workspace.VCSConnectionID != *configVersion.VCSConnectionID ||
			workspace.VCSRepository != name || configVersion.VCSLinkGeneration == nil || *configVersion.VCSLinkGeneration != workspace.VCSLinkGeneration {
			return nil
		}
		name, err = vcsRegistry.CheckRepositoryIdentity(ctx, workspaceRepo.DB(), vcsConn, &models.Workspace{}, workspace.ID, vcs.RepositoryBinding{
			ID: workspace.VCSRepositoryID, ConfiguredName: workspace.VCSRepository, CurrentName: workspace.VCSRepositoryCurrent,
		})
		if err != nil {
			return fmt.Errorf("checking the repository for run %s status: %w", run.ID, err)
		}
	}
	owner, repo, ok := vcs.RepositoryParts(vcsConn.Provider, name)
	if !ok {
		logger.Warnf("[STATUS_CHECK] Invalid VCS repository format '%s' for workspace %s, skipping", configVersion.VCSRepository, workspace.ID)
		return nil
	}

	// Generate target URL
	targetURL := buildTargetURL(workspace, run.ID)

	// Status check context: terraform-plan/<workspace-name>
	statusContext := fmt.Sprintf("terraform-plan/%s", workspace.Name)

	// tfe_organization aggregated_commit_status_enabled: post ONE rolled-up context per commit for
	// the org instead of one per workspace. The per-run dedup gate above still decides WHEN a post
	// happens (this run's own state changed - and LastCommitStatusState keeps recording the run's
	// own state, not the aggregate, so the gate stays stable); the posted payload is recomputed
	// across the speculative runs for the commit in this repository.
	postState, postDescription := state, description
	if workspace.Project.Organization.AggregatedCommitStatusEnabled {
		statusContext = "terraform-plan"
		aggState, aggDescription, ok, err := aggregateCommitStatus(ctx, runRepo, configVersion, vcsConn, workspace.Project.OrganizationID, workspace.VCSRepositoryID)
		if err != nil {
			return err
		}
		if ok {
			postState, postDescription = aggState, aggDescription
		}
	} else if obsoletePullRequestPlan(run) {
		replacement, err := runRepo.FindReplacementPRStatusRun(ctx, configVersion, vcsConn.Provider)
		if err != nil {
			return fmt.Errorf("checking for a replacement plan for run %s: %w", run.ID, err)
		}
		if replacement != nil {
			replacementState, replacementDescription, ok := prStatusCheckState(replacement)
			if vcsConn.Provider != models.VCSProviderGitHub || !ok {
				return runRepo.SetLastCommitStatusState(run.ID, dedupState)
			}
			// The obsolete plan's queued status may have overwritten the shared check.
			postState, postDescription = replacementState, replacementDescription
			targetURL = buildTargetURL(workspace, replacement.ID)
		}
	}

	// Dispatch to the correct provider. posted is true only when the provider actually accepted
	// the status; we persist the new state only then so a failed POST is retried next tick.
	posted := false
	switch vcsConn.Provider {
	case models.VCSProviderGitHub:
		posted = updateGitHubStatusCheck(ctx, run, vcsConn, owner, repo, configVersion.CommitHash, statusContext, postState, postDescription, targetURL, statusService)
	case models.VCSProviderAzureDevOps:
		posted = updateADOStatusCheck(ctx, run, vcsConn, configVersion, owner, repo, statusContext, postState, postDescription, targetURL, adoStatusService, vcsRegistry)
	case models.VCSProviderGitLab, models.VCSProviderBitbucket, models.VCSProviderGit:
		logger.Infof("[STATUS_CHECK] Provider %s does not support PR status checks yet, skipping for run %s", vcsConn.Provider, run.ID)
	default:
		logger.Infof("[STATUS_CHECK] Provider %s does not support PR status checks, skipping for run %s", vcsConn.Provider, run.ID)
	}

	// Record the posted state so we don't re-POST it next tick (AUD-111).
	if posted {
		if err := runRepo.SetLastCommitStatusState(run.ID, dedupState); err != nil {
			logger.Warnf("[STATUS_CHECK] Failed to persist last status state for run %s: %v", run.ID, err)
		}
	}
	return nil
}

// aggregateCommitStatus folds every speculative run for one commit in the org into a single
// status (tfe_organization aggregated_commit_status_enabled): worst state wins, with a
// passed/total description. Returns ok=false when nothing aggregatable was found (the caller then
// falls back to the per-run state).
func aggregateCommitStatus(ctx context.Context, runRepo *repository.RunRepository, version *models.ConfigurationVersion, connection *models.VCSConnection, orgID uuid.UUID, repositoryID *string) (vcs.StatusState, string, bool, error) {
	runs, err := runRepo.ListPRStatusRunsByRepositoryCommit(ctx, version, connection, orgID, repositoryID)
	if err != nil {
		return "", "", false, fmt.Errorf("listing runs for aggregate commit status: %w", err)
	}
	var pending, passed, failed, cancelled, unavailable int
	for i := range runs {
		if obsoletePullRequestPlan(&runs[i].Run) {
			progress.Report(ctx)
			continue
		}
		if runs[i].PlanUnavailable {
			unavailable++
			progress.Report(ctx)
			continue
		}
		st, _, ok := mapRunStatusToCheckState(&runs[i].Run)
		if !ok {
			progress.Report(ctx)
			continue
		}
		switch st {
		case vcs.StatusStatePending:
			pending++
		case vcs.StatusStateSuccess:
			passed++
		case vcs.StatusStateFailure:
			failed++
		case vcs.StatusStateError:
			cancelled++
		}
		progress.Report(ctx)
	}
	total := pending + passed + failed + cancelled + unavailable
	if total == 0 {
		return "", "", false, nil
	}
	switch {
	case failed > 0 && unavailable > 0:
		return vcs.StatusStateFailure, fmt.Sprintf("%d of %d workspace plans failed, %d unavailable", failed, total, unavailable), true, nil
	case failed > 0:
		return vcs.StatusStateFailure, fmt.Sprintf("%d of %d workspace plans failed", failed, total), true, nil
	case unavailable > 0:
		return vcs.StatusStateError, fmt.Sprintf("Unable to check %d of %d workspace plans", unavailable, total), true, nil
	case cancelled > 0:
		return vcs.StatusStateError, fmt.Sprintf("%d of %d workspace plans were cancelled", cancelled, total), true, nil
	case pending > 0:
		return vcs.StatusStatePending, fmt.Sprintf("%d of %d workspace plans completed", passed, total), true, nil
	default:
		return vcs.StatusStateSuccess, fmt.Sprintf("All %d workspace plans passed", total), true, nil
	}
}

// updateGitHubStatusCheck posts a commit status via the GitHub Status API.
// updateGitHubStatusCheck posts a commit status via the GitHub Status API and returns true only
// if the status was successfully posted (so the caller can record it and stop re-posting).
func updateGitHubStatusCheck(
	ctx context.Context,
	run *models.Run,
	vcsConn *models.VCSConnection,
	owner, repo, commitHash, statusContext string,
	state vcs.StatusState,
	description, targetURL string,
	statusService *vcs.GitHubStatusService,
) bool {
	if statusService == nil {
		logger.Infof("[STATUS_CHECK] GitHub status service is nil, skipping for run %s", run.ID)
		return false
	}
	if vcsConn.InstallationID == "" {
		logger.Infof("[STATUS_CHECK] VCS connection %s has no installation ID, skipping GitHub status check", vcsConn.ID)
		return false
	}

	logger.Infof("[STATUS_CHECK] Updating GitHub status check for run %s: state=%s, context=%s, sha=%s, repo=%s/%s", run.ID, state, statusContext, commitHash, owner, repo)
	err := statusService.UpdateStatusCheck(ctx, vcsConn.InstallationID, owner, repo, commitHash, statusContext, state, description, targetURL)
	if err != nil {
		logger.Warnf("[STATUS_CHECK] ERROR - Failed to update GitHub status check for run %s: %v", run.ID, err)
		return false
	}
	logger.Infof("[STATUS_CHECK] SUCCESS - Updated GitHub status check for run %s: state=%s, description=%s", run.ID, state, description)
	return true
}

// updateADOStatusCheck posts a PR status via the Azure DevOps Pull Request Status API and returns
// true only if the status was successfully posted.
func updateADOStatusCheck(
	ctx context.Context,
	run *models.Run,
	vcsConn *models.VCSConnection,
	configVersion *models.ConfigurationVersion,
	project, repo, statusContext string,
	state vcs.StatusState,
	description, targetURL string,
	adoStatusService *vcs.AzureDevOpsStatusService,
	vcsRegistry *vcs.ProviderRegistry,
) bool {
	if adoStatusService == nil {
		logger.Infof("[STATUS_CHECK] Azure DevOps status service is nil, skipping for run %s", run.ID)
		return false
	}

	// Get PR number from the dedicated field
	prNumber := configVersion.PRNumber
	if prNumber == 0 {
		// Fallback: try to extract from committer field for backward compatibility (format: "PR #N")
		prNumber = extractPRNumber(configVersion.Committer)
	}
	if prNumber == 0 {
		logger.Infof("[STATUS_CHECK] No PR number found for run %s (committer=%q, pr_number=%d), skipping ADO status", run.ID, configVersion.Committer, configVersion.PRNumber)
		return false
	}

	// Get a fresh token for the ADO API call
	var token string
	if vcsRegistry != nil {
		if provider, pErr := vcsRegistry.GetProvider(vcsConn); pErr == nil {
			freshToken, tErr := provider.GetFreshToken(ctx, vcsConn)
			if tErr == nil {
				token = freshToken
			} else {
				logger.Warnf("[STATUS_CHECK] Failed to get fresh token for ADO connection %s: %v", vcsConn.ID, tErr)
			}
		}
	}
	if token == "" {
		token = vcsConn.AccessToken
	}

	logger.Infof("[STATUS_CHECK] Updating ADO PR status for run %s: state=%s, context=%s, PR=#%d, repo=%s/%s/%s",
		run.ID, state, statusContext, prNumber, vcsConn.AccountName, project, repo)

	err := adoStatusService.ForConnection(vcsConn).CreateOrUpdatePRStatus(ctx, token, vcsConn.AccountName, project, repo, prNumber, state, statusContext, description, targetURL)
	if err != nil {
		logger.Warnf("[STATUS_CHECK] ERROR - Failed to update ADO PR status for run %s: %v", run.ID, err)
		return false
	}
	logger.Infof("[STATUS_CHECK] SUCCESS - Updated ADO PR status for run %s: state=%s, description=%s", run.ID, state, description)
	return true
}

// extractPRNumber parses a PR number from the committer field (format: "PR #N").
func extractPRNumber(committer string) int {
	if !strings.HasPrefix(committer, "PR #") {
		return 0
	}
	numStr := strings.TrimPrefix(committer, "PR #")
	n, err := strconv.Atoi(numStr)
	if err != nil {
		return 0
	}
	return n
}

func obsoletePullRequestPlan(run *models.Run) bool {
	return run.Status == models.RunStatusCancelled && run.ErrorMessage == models.PullRequestPlanObsolete
}

func prStatusCheckState(statusRun *repository.PRStatusRun) (vcs.StatusState, string, bool) {
	if statusRun.PlanUnavailable {
		return vcs.StatusStateError, "Unable to check Terraform plan", true
	}
	return mapRunStatusToCheckState(&statusRun.Run)
}

// mapRunStatusToCheckState maps a run status to a VCS status check state and description.
// Returns false if the status should not trigger a status check update.
func mapRunStatusToCheckState(run *models.Run) (vcs.StatusState, string, bool) {
	if obsoletePullRequestPlan(run) {
		return vcs.StatusStateSuccess, "Plan not required", true
	}
	//nolint:exhaustive // Only plan-only run statuses are valid for PR status checks (speculative runs)
	switch run.Status {
	case models.RunStatusPending:
		return vcs.StatusStatePending, "Terraform plan is queued", true
	case models.RunStatusPlanning:
		return vcs.StatusStatePending, "Terraform plan is running", true
	// Run-task stage statuses: PR checks stay pending while tasks execute; a speculative run's
	// post-plan stage passing rests at post_plan_completed, which reports like planned.
	case models.RunStatusPrePlanRunning, models.RunStatusPrePlanCompleted, models.RunStatusPostPlanRunning:
		return vcs.StatusStatePending, "Terraform run tasks are running", true
	case models.RunStatusPlanned, models.RunStatusPostPlanCompleted, models.RunStatusPlannedAndFinished:
		return vcs.StatusStateSuccess, buildPlannedDescription(run), true
	case models.RunStatusErrored:
		desc := "Terraform plan failed"
		if run.ErrorMessage != "" {
			desc = fmt.Sprintf("Terraform plan failed: %s", run.ErrorMessage)
			if len(desc) > 140 {
				desc = desc[:137] + "..."
			}
		}
		return vcs.StatusStateFailure, desc, true
	case models.RunStatusCancelled, models.RunStatusForceCanceled:
		return vcs.StatusStateError, "Terraform plan was cancelled", true
	case models.RunStatusDiscarded:
		return vcs.StatusStateError, "Terraform plan was discarded", true
	default:
		return "", "", false
	}
}

// buildPlannedDescription formats plan impact counts into a description string.
func buildPlannedDescription(run *models.Run) string {
	addCount := 0
	changeCount := 0
	destroyCount := 0
	if run.PlanOutput != nil {
		if add, ok := run.PlanOutput["AddCount"].(float64); ok {
			addCount = int(add)
		}
		if change, ok := run.PlanOutput["ChangeCount"].(float64); ok {
			changeCount = int(change)
		}
		if destroy, ok := run.PlanOutput["DestroyCount"].(float64); ok {
			destroyCount = int(destroy)
		}
	}
	parts := make([]string, 0)
	if addCount > 0 {
		parts = append(parts, fmt.Sprintf("+%d", addCount))
	}
	if changeCount > 0 {
		parts = append(parts, fmt.Sprintf("~%d", changeCount))
	}
	if destroyCount > 0 {
		parts = append(parts, fmt.Sprintf("-%d", destroyCount))
	}
	if len(parts) > 0 {
		return "planned: " + strings.Join(parts, ", ")
	}
	return "planned: no changes"
}

// buildTargetURL generates the run detail URL for status check links.
func buildTargetURL(workspace *models.Workspace, runID string) string {
	baseURL := strings.TrimRight(cmp.Or(os.Getenv("STACKWEAVER_BASE_URL"), os.Getenv("STACKWEAVER_APP_URL"), "http://localhost:5173"), "/")
	if workspace.Project.ID != (uuid.UUID{}) && workspace.Project.Organization.ID != (uuid.UUID{}) && workspace.Project.Organization.Name != "" {
		return fmt.Sprintf("%s/app/%s/workspaces/%s/runs/%s", baseURL, workspace.Project.Organization.Name, workspace.Name, runID)
	}
	logger.Warnf("[STATUS_CHECK] Workspace %s missing org/project info, using fallback URL with workspace ID", workspace.ID)
	return fmt.Sprintf("%s/workspaces/%s/runs/%s", baseURL, workspace.ID, runID)
}
