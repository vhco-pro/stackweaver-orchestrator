// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// AutoCancelConflictingRuns cancels previous runs that conflict with a new run being created
// This is a centralized function that can be used by both UI-triggered and VCS-triggered run creation
// TFE-compatible: Auto-cancel previous pending/running/planned runs based on operation type
// Cancellation behavior:
//   - Plan-only runs: Cancel other plan-only runs (pending/running/planned) for better UX - users don't want to wait for old plan-only runs
//     Plan-only runs CANNOT alter state, so they can run completely independently from plan-and-apply runs
//     Multiple plan-only runs can run in parallel, but cancelling old ones when starting new ones improves UX
//   - Plan-and-apply runs: Cancel other plan-and-apply runs (pending/running/planned) to prevent state corruption
//     Plan-and-apply runs WILL alter state, so only one should run at a time
//     Plan-and-apply runs do NOT cancel plan-only runs (they're separate operations)
//   - Destroy runs: Cancel ALL other runs (plan-only, plan-and-apply, and other destroy runs) to prevent state conflicts
//     Destroy runs will remove infrastructure, so any other run that reads or modifies state should be cancelled
//     This prevents confusion and ensures destroy operations have exclusive access to the workspace state
//
// This ensures state integrity while allowing plan-only runs to run independently from plan-and-apply runs
func AutoCancelConflictingRuns(runRepo *repository.RunRepository, workspaceID string, operation models.RunOperation) {
	existingRuns, _, err := runRepo.ListByWorkspace(workspaceID, 100, 0)
	if err != nil {
		logger.Warnf("Failed to list existing runs for auto-cancel: %v", err)
		return
	}

	for _, existingRun := range existingRuns {
		// Skip if run is not in a cancellable state
		if existingRun.Status != models.RunStatusPending &&
			existingRun.Status != models.RunStatusPlanned {
			continue
		}

		// Determine if this existing run should be cancelled based on the new run's operation
		shouldCancel := false
		switch operation {
		case models.RunOperationPlanOnly:
			// Plan-only runs: Only cancel other plan-only runs (for UX - don't wait for old plan-only runs)
			// Do NOT cancel plan-and-apply runs - they're completely separate operations
			if existingRun.Operation == models.RunOperationPlanOnly {
				shouldCancel = true
				logger.Infof("Auto-cancelling previous plan-only run %s for workspace %s (new plan-only run being created)", existingRun.ID, workspaceID)
			}
		case models.RunOperationPlanAndApply:
			// Plan-and-apply runs: Only cancel other plan-and-apply runs (to prevent state corruption)
			// Do NOT cancel plan-only runs - they're separate operations that cannot alter state
			if existingRun.Operation == models.RunOperationPlanAndApply {
				shouldCancel = true
				logger.Infof("Auto-cancelling previous plan-and-apply run %s for workspace %s (new plan-and-apply run being created)", existingRun.ID, workspaceID)
			}
		case models.RunOperationDestroy:
			// Destroy runs: Cancel ALL other runs (plan-only, plan-and-apply, and other destroy runs)
			// Destroy operations will remove infrastructure, so any other run that reads or modifies state should be cancelled
			// This prevents state conflicts and ensures destroy operations have exclusive access to the workspace
			shouldCancel = true
			logger.Infof("Auto-cancelling run %s (operation: %s) for workspace %s (new destroy run being created)", existingRun.ID, existingRun.Operation, workspaceID)
		}

		if shouldCancel {
			// AUD-140: guarded transition rather than a whole-record Save on the
			// list snapshot - a run that the runner completes (to applied/planned,
			// writing state/plan output) between the SELECT and this write must not
			// be clobbered back to cancelled. The conditional UPDATE no-ops on any
			// run that already advanced out of the cancellable set.
			now := time.Now()
			if _, err := runRepo.TransitionStatus(
				existingRun.ID,
				[]models.RunStatus{models.RunStatusPending, models.RunStatusPlanned},
				models.RunStatusCancelled,
				map[string]any{"completed_at": now},
			); err != nil {
				logger.Warnf("Failed to cancel previous plan run %s: %v", existingRun.ID, err)
			}
		}
	}
}

// AutoCancelSupersededSpeculativeRuns cancels pending speculative (PR) runs on the workspace that
// a newer commit to the SAME branch/PR has superseded (tfe_organization
// speculative_plan_management_enabled - the org-level default is on).
//
// This is deliberately narrower than AutoCancelConflictingRuns' plan-only arm: that cancels EVERY
// plan-only run on the workspace, which would kill another open PR's still-relevant plan. Here a
// run is superseded only when its configuration version is speculative AND belongs to the same
// pull request number as the incoming commit, or to the same source branch when the delivery
// carries no number (see RunRepository.ListSupersedable). The version
// repository is unused: the match is one query, so callers inside a capture transaction pass
// their transaction-bound repositories unchanged.
func AutoCancelSupersededSpeculativeRuns(
	runRepo *repository.RunRepository,
	_ *repository.ConfigurationVersionRepository,
	workspaceID, sourceBranch string,
	prNumber int,
) {
	if sourceBranch == "" && prNumber == 0 {
		return // nothing to match on - never fall back to cancelling all speculative runs
	}
	// Every matching run, not a page of the history: a pending run behind many newer runs is
	// still superseded.
	existingRuns, err := runRepo.ListSupersedable(workspaceID, sourceBranch, prNumber)
	if err != nil {
		logger.Warnf("Failed to list existing runs for speculative auto-cancel: %v", err)
		return
	}
	for _, existingRun := range existingRuns {
		// AUD-140: guarded transition - a run that completes between the SELECT and this write
		// must not be clobbered back to cancelled.
		now := time.Now()
		if _, err := runRepo.TransitionStatus(
			existingRun.ID,
			[]models.RunStatus{models.RunStatusPending, models.RunStatusPlanned},
			models.RunStatusCancelled,
			map[string]any{"completed_at": now},
		); err != nil {
			logger.Warnf("Failed to cancel superseded speculative run %s: %v", existingRun.ID, err)
		} else {
			logger.Infof("Auto-cancelled superseded speculative run %s for workspace %s (newer commit on branch %q / PR #%d)",
				existingRun.ID, workspaceID, sourceBranch, prNumber)
		}
	}
}
