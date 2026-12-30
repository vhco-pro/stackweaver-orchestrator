// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"gorm.io/gorm"
)

// Capture is the commit a change asks one workspace to run, and where to fetch it.
type Capture struct {
	Commit   string
	FetchRef string // the ref the commit is fetched by, such as refs/pull/7/head
	// Branch is the branch that was pushed, or the one a pull request asks to change, by which the workspace
	// was matched. IsDefaultBranch is whether a workspace that follows the default branch matches it too.
	Branch          string
	IsDefaultBranch bool
	RepositoryID    string
	Committer       string
	SourceBranch    string
	PRNumber        int
	Speculative     bool
	// AtHead is whether the provider has just named Commit as the head of the branch. CheckHead is whether
	// a push must be at the head to run although the workspace never captured its commit: it reached the
	// workspace without a list of the files it changed.
	AtHead, CheckHead bool
}

// errStalePush is QueueRun's error for a push whose branch has moved on since.
var errStalePush = errors.New("the branch is not at the pushed commit")

// errHeadUnknown is QueueRun's error for a push that may be an old one, when the provider does not say
// where the branch is. A repeat may get an answer.
var errHeadUnknown = errors.New("reading the head of the branch")

// MaxPushAttempts bounds how often one push is decided again because another was captured meanwhile.
const MaxPushAttempts = 5

// Supersede runs in a capture's transaction, only when the capture creates a run.
type Supersede func(*gorm.DB, *repository.RunRepository, *repository.ConfigurationVersionRepository)

// defaultCaptureTimeout is the CaptureTimeout of a Dispatcher that sets none.
const defaultCaptureTimeout = 15 * time.Second

func (d *Dispatcher) captureTime(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, cmp.Or(d.CaptureTimeout, defaultCaptureTimeout))
}

// QueueRun creates ws's run for a change together with a configuration version in status fetching,
// pinned to the change's commit (#938). The transaction queues a configuration_snapshot work item.
// An executor fetches the commit with the workspace's own
// connection. created is false when the commit already has a run. The error is errStalePush for a push the
// branch has left behind, and repository.ErrCaptureLinkChanged for a workspace the change is not for any more.
//
// The captures of one workspace wait for each other in Captures, so the caller holds no database connection.
func (d *Dispatcher) QueueRun(ctx context.Context, ws *models.Workspace, c Capture, supersede Supersede) (run *models.Run, created bool, err error) {
	ctx, cancel := d.captureTime(ctx)
	defer cancel()
	run, created, err = d.queueRun(ctx, ws, c, supersede)
	if !errors.Is(err, repository.ErrWorkspaceProjectChanged) {
		return run, created, err
	}
	current, err := d.Workspaces.WithContext(ctx).GetByID(ws.ID)
	if err != nil {
		return nil, false, fmt.Errorf("reloading the delivered run's workspace: %w", err)
	}
	// A move can also edit the settings used to match the delivery. Keep its decision only
	// when the repository, branch and path rules still match the workspace that was read.
	if !sameMatchSettings(ws, current) {
		return nil, false, repository.ErrCaptureLinkChanged
	}
	// Admission rechecks the connection in the current project under the capture lock.
	return d.queueRun(ctx, current, c, supersede)
}

// sameMatchSettings reports whether what matched a delivery to the workspace that was read still holds for
// the workspace as it is now.
func sameMatchSettings(read, current *models.Workspace) bool {
	return repository.SameWorkspaceCaptureLink(read, current) && current.VCSBranch == read.VCSBranch &&
		current.AutoQueueRuns == read.AutoQueueRuns && current.SpeculativeEnabled == read.SpeculativeEnabled &&
		current.FileTriggersEnabled == read.FileTriggersEnabled && current.WorkingDirectory == read.WorkingDirectory &&
		current.TriggerPatterns == read.TriggerPatterns && current.TriggerPrefixes == read.TriggerPrefixes &&
		current.QueueAllRuns == read.QueueAllRuns &&
		current.PreparationTool == read.PreparationTool && current.PreparationCommand == read.PreparationCommand &&
		current.PreparationDirectory == read.PreparationDirectory &&
		samePointee(read.PreparationRunImageID, current.PreparationRunImageID)
}

func samePointee[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (d *Dispatcher) queueRun(ctx context.Context, ws *models.Workspace, c Capture, supersede Supersede) (run *models.Run, created bool, err error) {
	if gitargs.CommitSHARe.FindString(c.Commit) == "" {
		return nil, false, fmt.Errorf("delivered commit %q is not a commit id", c.Commit)
	}
	if c.FetchRef != "" && gitargs.RefNameRe.FindString(c.FetchRef) == "" {
		return nil, false, fmt.Errorf("delivered ref %q is not a ref name", c.FetchRef)
	}
	cv := &models.ConfigurationVersion{
		WorkspaceID:   ws.ID,
		Status:        models.ConfigurationVersionStatusFetching,
		Source:        "tfe-vcs",
		AutoQueueRuns: true,
		Speculative:   c.Speculative,
		CommitHash:    c.Commit,
		FetchRef:      c.FetchRef,
		Committer:     c.Committer,
		PRNumber:      c.PRNumber,
		SourceBranch:  c.SourceBranch,
	}
	// TFE-compatible: a push runs plan and apply, applying when the workspace auto-applies; a pull
	// request runs a speculative plan only. The run stores the workspace's auto-apply as its own, as
	// a run created through the API does, because the plan's completion reads only the run's.
	run = &models.Run{
		WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply, AutoApplyAfterPlan: true,
		AutoApply: ws.AutoApply,
		Source:    models.RunSourceConfigurationVersion, // a VCS provider's change started it
	}
	if c.Speculative {
		run.Operation, run.AutoApplyAfterPlan, run.AutoApply = models.RunOperationPlanOnly, false, false
	} else {
		supersede = withCurrentAutoApply(run, supersede)
	}
	match := repository.CaptureMatch{Workspace: ws, Branch: &c.Branch, IsDefaultBranch: c.IsDefaultBranch, RepositoryID: c.RepositoryID}
	if c.Speculative {
		err = d.captureInTurn(ctx, ws.ID, func() (err error) {
			created, err = d.Runs.CreateMatchedCapture(ctx, cv, run, match, nil, supersede)
			return err
		})
	} else {
		created, err = d.createPushedRun(ctx, ws, c, match, cv, run, supersede)
	}
	if err != nil {
		return nil, false, fmt.Errorf("queueing the run of workspace %s at %s: %w", ws.ID, c.Commit, err)
	}
	return run, created, nil
}

// createPushedRun creates the run of a push, unless its commit already has one. A commit that a later push
// has passed, or a push that asks for the check, runs only when the branch is at the commit: otherwise it is
// an old delivery, and the workspace would end on an older commit than its branch.
//
// The head is read while the push holds neither the workspace's lock nor its turn in Captures, so nothing
// waits for the provider. A push captured in between can have moved the branch again; the decision is then
// made anew, on a head read anew. Without a question to the provider the decision and the creation take one
// turn, so a push that waited decides on what the pushes before it left.
func (d *Dispatcher) createPushedRun(ctx context.Context, ws *models.Workspace, c Capture, match repository.CaptureMatch, cv *models.ConfigurationVersion, run *models.Run, supersede Supersede) (bool, error) {
	atHead := c.AtHead
	for range MaxPushAttempts {
		var (
			state             repository.PushState
			created, askFirst bool
		)
		create := func() (err error) {
			if d.PushDecided != nil {
				d.PushDecided()
			}
			created, err = d.Runs.CreateMatchedCapture(ctx, cv, run, match, &state, supersede)
			return err
		}
		err := d.captureInTurn(ctx, ws.ID, func() (err error) {
			if state, err = d.Runs.CapturePushState(ctx, ws.ID, c.Commit, ws.VCSLinkGeneration); err != nil {
				return err
			}
			if askFirst = (state.Past || c.CheckHead) && !atHead; askFirst {
				return nil
			}
			return create()
		})
		if err == nil && askFirst {
			pushed := *ws
			pushed.VCSBranch = c.Branch // a workspace that follows the default branch names none
			head, headErr := d.workspaceHead(ctx, &pushed)
			if headErr != nil {
				return false, fmt.Errorf("%w %s: %w", errHeadUnknown, c.Branch, headErr)
			}
			if head != c.Commit {
				return false, errStalePush
			}
			err = d.captureInTurn(ctx, ws.ID, create)
		}
		if !errors.Is(err, repository.ErrPushOvertaken) {
			return created, err
		}
		atHead = false
	}
	return false, repository.ErrPushOvertaken
}

// captureInTurn runs work, which takes the workspace's capture lock, once the workspace's other captures
// are done, so that they hold one pooled connection between them.
func (d *Dispatcher) captureInTurn(ctx context.Context, workspaceID string, work func() error) error {
	var workErr error
	if err := d.Captures.Do(ctx, workspaceID, func() { workErr = work() }); err != nil {
		return fmt.Errorf("waiting for the workspace's other captures: %w", err)
	}
	return workErr
}

// withCurrentAutoApply returns supersede followed by a read of the workspace's auto-apply, which may have
// changed while the change waited: a run never applies by itself once that is turned off.
func withCurrentAutoApply(run *models.Run, supersede Supersede) Supersede {
	return func(tx *gorm.DB, runs *repository.RunRepository, versions *repository.ConfigurationVersionRepository) {
		if supersede != nil {
			supersede(tx, runs, versions)
		}
		if tx.Error != nil {
			return
		}
		var now models.Workspace
		// Without a lock: a change of the repository settings locks the workspace before the captures.
		if err := tx.Session(&gorm.Session{}).Select("auto_apply").Take(&now, "id = ?", run.WorkspaceID).Error; err != nil {
			_ = tx.AddError(fmt.Errorf("reading the workspace: %w", err))
			return
		}
		run.AutoApply = now.AutoApply
	}
}
