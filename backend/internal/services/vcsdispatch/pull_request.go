// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// PullRequestChange describes a pull request delivery or a change seen by the poller.
type PullRequestChange struct {
	Targets      []Target
	Provider     models.VCSProvider
	Repository   string // owner/name, or project/name on Azure DevOps
	RepositoryID string
	BaseBranch   string
	// DefaultBranch is the repository's default branch, empty when the source of the change did not name it.
	DefaultBranch        string
	HeadBranch           string
	HeadCommit           string
	Number               int
	CancelPreviousBase   bool
	CloseAlreadyRecorded bool
	// FetchRef is the ref the head commit is fetched by, which need not be on the workspace's branch.
	FetchRef string
	Author   string
	// Files lists what the pull request changes. It is asked only when a workspace matched, because
	// it can cost a provider call.
	Files   func(context.Context) Files
	Source  string // models.VCSChangeSourceWebhook or models.VCSChangeSourcePoll
	Payload string // the delivery's body, empty for a poll
}

// CancelPullRequestPlans stops a closed PR's pending runs through the delivery's own connections.
func (d *Dispatcher) CancelPullRequestPlans(ctx context.Context, c PullRequestChange) error {
	if len(c.Targets) == 0 || c.Repository == "" || c.Number <= 0 {
		return nil
	}
	byOrg := newByOrganization(c.Targets)
	canceled, err := d.cancelPullRequestPlans(ctx, c, "", byOrg)
	if c.CloseAlreadyRecorded && !canceled && err == nil {
		return nil
	}
	d.recordWithContext(ctx, byOrg, Event{
		Type: "pull_request", Provider: c.Provider, Repository: c.Repository, Branch: c.BaseBranch, Commit: c.HeadCommit,
		Source: c.Source, Payload: c.Payload,
	}, func(r *Reached) (string, string) {
		if !r.matchedCancellation {
			return r.withFailures("ignored", "No workspace tracks this repository on the delivery's connections")
		}
		return r.withFailures("success", fmt.Sprintf("PR #%d closed", c.Number))
	})
	return err
}

func (d *Dispatcher) cancelPullRequestPlans(ctx context.Context, c PullRequestChange, keepBranch string, byOrg *byOrganization) (bool, error) {
	if len(c.Targets) == 0 || c.Repository == "" || c.Number <= 0 {
		return false, nil
	}
	conns := connections(c.Targets, current)
	workspaces, err := d.Workspaces.ListByRepositoryDelivery(ctx, c.Provider, c.Repository, c.RepositoryID, slices.Collect(maps.Keys(conns)))
	if err != nil {
		for _, org := range byOrg.orgs {
			r := byOrg.reach[org]
			r.failedCancellations = append(r.failedCancellations, "Error canceling plans while listing workspaces")
		}
		return false, fmt.Errorf("listing workspaces of %s: %w", c.Repository, err)
	}
	canceled := false
	var errs []error
	for _, ws := range d.KeepWorkspacesWithContext(ctx, workspaces, conns) {
		r := byOrg.of(*ws.VCSConnectionID)
		captureCtx, cancel := d.captureTime(ctx)
		changed, matched, err := d.cancelWorkspacePullRequestPlans(captureCtx, &ws, c, keepBranch)
		cancel()
		r.matchedCancellation = r.matchedCancellation || matched
		canceled = canceled || changed
		if err != nil {
			r.failedCancellations = append(r.failedCancellations, fmt.Sprintf("Error canceling plans for workspace %s", ws.Name))
			errs = append(errs, err)
		}
	}
	return canceled, errors.Join(errs...)
}

func (d *Dispatcher) cancelWorkspacePullRequestPlans(ctx context.Context, ws *models.Workspace, c PullRequestChange, keepBranch string) (changed, matched bool, err error) {
	for attempt := range 2 {
		if keepBranch != "" && (followsBranch(ws, keepBranch, c.DefaultBranch) || !ws.Project.Organization.SpeculativePlanManagement()) {
			return false, false, nil
		}
		changed, err = d.Runs.CancelPendingPullRequestRunsForLink(ctx, ws, c.Number)
		if errors.Is(err, repository.ErrCaptureLinkChanged) {
			return false, false, nil
		}
		if !errors.Is(err, repository.ErrWorkspaceProjectChanged) || attempt == 1 {
			return changed, true, err
		}
		current, err := d.Workspaces.WithContext(ctx).GetByID(ws.ID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, false, nil
		}
		if err != nil {
			return false, true, err
		}
		if current.VCSLinkGeneration != ws.VCSLinkGeneration || current.VCSConnectionID == nil {
			return false, false, nil
		}
		ws = current
	}
	return false, false, nil
}

// PullRequest queues a speculative plan at the pull request's head for each workspace on its base
// branch that plans pull requests and whose paths it changes, posts the pending status checks, and
// records one event per organization. ignored says why when it reached no workspace. The error joins
// the failures that a repeat of the same change may get past.
func (d *Dispatcher) PullRequest(ctx context.Context, c PullRequestChange) (reached Reached, ignored string, err error) {
	var errs []error
	byOrg := newByOrganization(c.Targets)
	if c.CancelPreviousBase && c.BaseBranch != "" {
		_, err := d.cancelPullRequestPlans(ctx, c, c.BaseBranch, byOrg)
		errs = append(errs, err)
	}
	event := Event{
		Type: "pull_request", Provider: c.Provider, Repository: c.Repository, Branch: c.BaseBranch, Commit: c.HeadCommit,
		DefaultBranch: c.DefaultBranch, Source: c.Source, Payload: c.Payload,
	}
	workspaces, skipped, ignored, err := d.pullRequestWorkspaces(ctx, &c)
	if len(skipped) > 0 {
		// Queue the runs first. Polls must finish these checks before saving the revision.
		defer func() {
			if c.Source == models.VCSChangeSourcePoll {
				err = errors.Join(err, d.postUntriggeredStatuses(ctx, skipped, &c))
				return
			}
			go func() {
				if err := d.postUntriggeredStatuses(context.WithoutCancel(ctx), skipped, &c); err != nil {
					logger.Warnf("Posting the passing statuses of pull request #%d: %v", c.Number, err)
				}
			}()
		}()
	}
	if ignored != "" {
		d.recordWithContext(ctx, byOrg, event, func(r *Reached) (string, string) { return r.withFailures("ignored", ignored) })
		return byOrg.total(), ignored, errors.Join(append(errs, err)...)
	}

	for _, ws := range workspaces {
		r := byOrg.of(*ws.VCSConnectionID)
		run, created, err := d.QueueRun(ctx, &ws, Capture{
			Commit: c.HeadCommit, FetchRef: c.FetchRef, Committer: c.Author,
			Branch: c.BaseBranch, IsDefaultBranch: c.BaseBranch == c.DefaultBranch,
			RepositoryID: c.RepositoryID,
			SourceBranch: c.HeadBranch, PRNumber: c.Number, Speculative: true,
		}, supersedeSpeculative(&ws, c.HeadBranch, c.Number))
		if errors.Is(err, repository.ErrCaptureLinkChanged) {
			continue // the workspace has another repository or branch by now, so the change is not for it
		}
		if err != nil {
			logger.Errorf("Pull request #%d of %s (%s): %v", c.Number, c.Repository, c.Source, err)
			r.Failed = append(r.Failed, ws)
			errs = append(errs, repeatable(err))
			continue
		}
		r.Workspaces = append(r.Workspaces, ws)
		if !created {
			logger.Infof("Pull request #%d of %s (%s): workspace %s already has a run at %s", c.Number, c.Repository, c.Source, ws.ID, c.HeadCommit)
			continue
		}
		logger.Infof("Pull request #%d of %s (%s): created speculative run %s for workspace %s at %s", c.Number, c.Repository, c.Source, run.ID, ws.ID, c.HeadCommit)
		// A run that was refused when it was created has failed, and its check reports that instead.
		if run.Status == models.RunStatusPending {
			// In the background, so a delivery is answered at once.
			go d.postPendingStatus(context.WithoutCancel(ctx), ws, run.ID, &c)
		}
	}
	if c.Provider == models.VCSProviderGitHub {
		event.Branch = c.HeadBranch
	}
	d.recordWithContext(ctx, byOrg, event, func(r *Reached) (string, string) {
		if len(r.Workspaces) == 0 {
			return r.withFailures("ignored", fmt.Sprintf("PR #%d: no workspace triggered", c.Number))
		}
		return r.withFailures("success", fmt.Sprintf("PR #%d: %d workspace(s) triggered: %s", c.Number, len(r.Workspaces), names(r.Workspaces)))
	})
	return byOrg.total(), "", errors.Join(errs...)
}

// pullRequestWorkspaces are the workspaces a pull request plans in, or why there are none. skipped are
// those that only the path rules left out, whose organization may ask for a passing status.
func (d *Dispatcher) pullRequestWorkspaces(ctx context.Context, c *PullRequestChange) (workspaces, skipped []models.Workspace, ignored string, err error) {
	conns := connections(c.Targets, current)
	found, err := d.Workspaces.MatchRepositoryDelivery(ctx, c.Provider, c.Repository, c.RepositoryID, c.BaseBranch, slices.Collect(maps.Keys(conns)), c.BaseBranch == c.DefaultBranch, true)
	if err != nil {
		logger.Errorf("Finding the workspaces of %s@%s: %v", c.Repository, c.BaseBranch, err)
		return nil, nil, "The workspaces of this repository and branch could not be read", repeatable(err)
	}
	if d.WorkspacesLoaded != nil {
		d.WorkspacesLoaded(found)
	}
	found = d.KeepWorkspacesWithContext(ctx, found, conns)
	if len(found) == 0 {
		return nil, nil, "No workspaces with speculative plans enabled", nil
	}
	files := c.Files(ctx)
	for i := range found {
		if WorkspaceAffected(&found[i], files) {
			workspaces = append(workspaces, found[i])
		} else {
			skipped = append(skipped, found[i])
		}
	}
	if len(workspaces) == 0 {
		// A count would cover every organization the change reached, and each reads this message.
		return nil, skipped, "No workspace with speculative plans enabled matches the changed files", nil
	}
	return workspaces, skipped, "", nil
}

// followsBranch reports whether the workspace tracks branch, itself or as the repository's default
// branch. Without a known default branch a workspace that follows it is taken to track it, so that its
// plans are not canceled by mistake.
func followsBranch(ws *models.Workspace, branch, defaultBranch string) bool {
	if ws.VCSBranch != "" {
		return ws.VCSBranch == branch
	}
	return defaultBranch == "" || branch == defaultBranch
}
