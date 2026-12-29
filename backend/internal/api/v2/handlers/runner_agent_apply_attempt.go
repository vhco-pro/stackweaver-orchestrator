// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// applyAttemptFor returns the record of the apply attempt a state request belongs to, and writes the
// refusal when there is none. Only the claim of an apply creates a record, so a job token issued for a
// plan has none and stores no state.
//
// An apply that was already running when the API was upgraded has no record yet. Its first state
// request creates one, but only from a claim the run records: an active apply claim with this
// attempt and this launcher. The status applying alone proves nothing, because a run is applying from
// its confirmation, before any launcher claims the apply.
func (h *RunnerAgentHandler) applyAttemptFor(c *gin.Context, run *models.Run, attempt int, late bool) (*models.ApplyAttempt, bool) {
	ctx := c.Request.Context()
	attempts := repository.NewApplyAttemptRepository(h.db)
	row, err := attempts.Get(ctx, run.ID, attempt)
	if err == nil {
		return row, true
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	runner, ok := callingRunner(c)
	// A late request proves no claim that is still active, so it never creates a record.
	ok = ok && !late
	claimed := ok && run.ClaimedPhase == "apply" && run.DispatchedAt != nil && max(run.Attempt, 1) == attempt &&
		run.RunnerID != nil && *run.RunnerID == runner.ID &&
		(run.Status == models.RunStatusApplying || run.Status == models.RunStatusCancelled)
	if !claimed {
		// A token of an attempt that never claimed an apply, while a later attempt holds the run, is
		// told that it was superseded, with the code its executor stops on.
		if max(run.Attempt, 1) != attempt {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked, "Forbidden", "a later attempt of this job exists")
			return nil, false
		}
		// A token of a run that has ended is told so, with the code its executor stops on.
		if runFinished(run) && run.Status != models.RunStatusCancelled {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the job has finished and has no apply attempt that stores a state")
			return nil, false
		}
		writeRunnerForbidden(c, "only the apply this token was issued for stores a state")
		return nil, false
	}
	// The record needs the run's attempt number as the claim counts it.
	current := *run
	current.Attempt = attempt
	err = h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return openApplyAttempt(ctx, tx, &current, runner.ID)
	})
	if err == nil {
		row, err = attempts.Get(ctx, run.ID, attempt)
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	return row, true
}

// authorizeStateDelivery holds a state request to the apply attempt its job token names: the token's
// launcher and organization are the attempt's, and the attempt belongs to this run and its workspace.
// Whether the attempt is still open is decided under the workspace's state write, where an exact
// repeat of an accepted upload is still answered.
func authorizeStateDelivery(c *gin.Context, attempt *models.ApplyAttempt, run *models.Run) bool {
	runner, isRunner := callingRunner(c)
	principal, isJob := callingJob(c)
	raw, _ := c.Get("api_key")
	key, _ := raw.(*models.APIKey)
	if !isRunner || !isJob || key == nil || key.OrganizationID == nil ||
		principal.Kind != models.JobTypeTofuRun || principal.JobID == "" || principal.Attempt < 1 ||
		principal.JobID != run.ID || principal.Attempt != attempt.Attempt || principal.RunnerID != runner.ID ||
		attempt.RunID != run.ID || attempt.WorkspaceID != run.WorkspaceID ||
		attempt.LauncherID != runner.ID || attempt.OrganizationID != *key.OrganizationID {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked, "Forbidden", "this job token does not belong to an apply attempt of this run")
		return false
	}
	return true
}

// sentByLauncher reports whether the request proves that the launcher holding the claim sent it: it
// is authenticated with the launcher's own key, or it carries that key beside the job token. The
// job's executor holds the job token only, so it cannot pass for its launcher.
func (h *RunnerAgentHandler) sentByLauncher(c *gin.Context, launcher *uuid.UUID) bool {
	if launcher == nil {
		return false
	}
	if _, isJob := callingJob(c); !isJob {
		runner, ok := callingRunner(c)
		return ok && runner.ID == *launcher
	}
	presented := c.GetHeader(runnercontract.LauncherKeyHeader)
	if presented == "" || h.apiKeyService == nil {
		return false
	}
	key, err := h.apiKeyService.VerifyAPIKey(presented)
	if err != nil || key == nil || h.runnerRepo == nil {
		return false
	}
	runner, err := h.runnerRepo.GetByID(*launcher)
	if err != nil || runner == nil {
		return false
	}
	// The same checks a request authenticated with the launcher's key passes.
	return middleware.LauncherKeyOf(key, runner)
}

// liveApplyClaim reports whether run is still the claim the request's job token was issued for: the
// same attempt, held by the calling launcher, and not ended. A canceled run counts as live while it
// keeps its claim, because its interrupted apply still reports.
func liveApplyClaim(c *gin.Context, run *models.Run, attempt int) bool {
	runner, ok := callingRunner(c)
	return ok && max(run.Attempt, 1) == attempt && run.RunnerID != nil && *run.RunnerID == runner.ID &&
		(!runFinished(run) || run.Status == models.RunStatusCancelled)
}
