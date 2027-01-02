// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// refuseEndedJob answers a request whose job token expired because its job is over, with the code that makes
// an executor stop, and reports whether it did. An apply that lost its launcher keeps its workspace until
// its executor has stopped, so an end that the request reports is recorded first.
func (h *RunnerAgentHandler) refuseEndedJob(c *gin.Context, principal apikey.JobPrincipal, report *JobCompleteRequest) bool {
	if !c.GetBool(middleware.ExpiredJobTokenKey) {
		return false
	}
	h.answerEndedJob(c, principal, report)
	return true
}

// answerEndedJob is refuseEndedJob for a request that is known to come after the end of its job.
func (h *RunnerAgentHandler) answerEndedJob(c *gin.Context, principal apikey.JobPrincipal, report *JobCompleteRequest) {
	if ctx := c.Request.Context(); principal.Kind == models.JobTypeTofuRun && principal.JobID == c.Param("id") {
		runs := repository.NewRunRepository(h.db)
		if report != nil && reportsApplyEnd(principal, *report) {
			if err := runs.EndLostApply(ctx, principal.JobID, principal.Attempt, report.StateLost); err != nil {
				logger.Errorf("Recording the end of the lost apply of %s: %v", principal.JobID, err)
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error") // sent again
				return
			}
			h.freeDeliveredWorkspace(ctx, principal.JobID)
		}
	}
	jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked, "Forbidden", "this job token was revoked: the job ended or another attempt holds it")
}

// reportsApplyEnd reports whether an executor's completion is about the apply of its own attempt. The attempt's
// record exists only for an apply, so a plan's report finds none to end.
func reportsApplyEnd(principal apikey.JobPrincipal, report JobCompleteRequest) bool {
	return !report.ReportedByLauncher && (report.Attempt == 0 || report.Attempt == principal.Attempt) &&
		(report.Phase == "" || report.Phase == "apply")
}

// recordStopping stores what a status request says of its executor: that it is stopping the run it was told to
// stop. The answer that told it so counts for nothing, because it can be lost. It reports whether the request
// can go on; when the write failed it has answered so that the executor says it again.
func (h *RunnerAgentHandler) recordStopping(c *gin.Context, principal apikey.JobPrincipal) bool {
	if c.GetHeader(runnercontract.StoppingHeader) != "true" || principal.Kind != models.JobTypeTofuRun || principal.JobID != c.Param("id") {
		return true
	}
	if err := repository.NewRunRepository(h.db).ExecutorIsStopping(c.Request.Context(), principal.JobID, principal.Attempt); err != nil {
		logger.Errorf("Job %s: %v", principal.JobID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	return true
}

// freeDeliveredWorkspace lets the next run of the workspace start once the lost apply of runID has delivered
// its state or reported its end. The runner monitor tries again what fails here.
func (h *RunnerAgentHandler) freeDeliveredWorkspace(ctx context.Context, runID string) {
	runs := repository.NewRunRepository(h.db.WithContext(ctx))
	freed, err := runs.ReleaseLostHold(runID)
	if err != nil {
		logger.Warnf("Releasing the workspace of lost run %s: %v", runID, err)
		return
	}
	runs.WakeWaitingRuns(freed...)
}
