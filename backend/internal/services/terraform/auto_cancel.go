// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// AutoCancelSupersededSpeculativeRuns cancels pending speculative (PR) runs on the workspace that
// a newer commit to the SAME branch/PR has superseded (tfe_organization
// speculative_plan_management_enabled - the org-level default is on).
//
// A run is superseded only when its configuration version is speculative and belongs to the same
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
