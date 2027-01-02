// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/autoapply"
	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	errCompletionAnswered = errors.New("completion refusal already answered")
	errCompletionMissing  = errors.New("completion execution absent")
	errCompletionDeleted  = errors.New("completion job deleted")
	// errCompletionAfterEnd: the run ended after this request signed in and still holds its workspace, so the
	// report is handled like one with an expired job token (answerEndedJob).
	errCompletionAfterEnd = errors.New("completion of an apply whose run is over")
)

// completedClaim captures the phase whose SQL outcome won. External finalization
// uses this value after commit, even if another launcher has already claimed apply.
type completedClaim struct {
	kind           models.JobType
	id             string
	phase          string
	freedWorkspace string
	cancelMarker   bool
	organization   uuid.UUID
	pool           *uuid.UUID
	reporter       uuid.UUID
	template       *uuid.UUID           // the job template of a finished Ansible job
	deleted        bool                 // the job's row is gone
	outcome        metrics.ClaimOutcome // what the claim ended with, empty when the report ended none
	stopping       bool                 // the job is over and still runs: nothing was settled, and its token stays valid
}

// heldJobReleaser starts the next job a template holds once one of its jobs has finished.
type heldJobReleaser interface {
	ReleaseNextHeld(ctx context.Context, templateID uuid.UUID)
}

// SetHeldJobReleaser makes the completion of an Ansible job release its template's next held job.
// Without it held jobs wait for the scheduler tick.
func (h *RunnerAgentHandler) SetHeldJobReleaser(r heldJobReleaser) { h.heldJobs = r }

// releaseNextHeld starts the next job held for template, whose job has just ended; nil is a job without
// a template.
func (h *RunnerAgentHandler) releaseNextHeld(ctx context.Context, template *uuid.UUID) {
	if h.heldJobs != nil && template != nil {
		h.heldJobs.ReleaseNextHeld(ctx, *template)
	}
}

func refuseCompletedClaim(c *gin.Context) error {
	jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the original claim has finished")
	return errCompletionAnswered
}

// completeReportedClaim serializes outcome, credential cleanup and release with
// start and token issuance on the authoritative parent row.
func (h *RunnerAgentHandler) completeReportedClaim(c *gin.Context, id string, req JobCompleteRequest, principal apikey.JobPrincipal) (completedClaim, error) {
	effect := completedClaim{kind: models.JobTypeAnsibleJob, id: id}
	switch {
	case isWorkItem(id):
		effect.kind = models.JobTypeWorkItem
	case strings.HasPrefix(id, "run-"):
		effect.kind = models.JobTypeTofuRun
	default:
		if _, err := uuid.Parse(id); err != nil {
			return effect, errInvalidRunnerJobID
		}
	}
	if principal.Kind != effect.kind || principal.JobID != id {
		writeRunnerForbidden(c, "this job token is for a different job")
		return effect, errCompletionAnswered
	}
	if req.Attempt != 0 && req.Attempt != principal.Attempt {
		return effect, repository.ErrInvalidClaim
	}
	if effect.kind != models.JobTypeTofuRun && req.Phase != "" {
		return effect, repository.ErrInvalidClaim
	}
	if h.db == nil {
		return effect, errors.New("completion storage unavailable")
	}
	if effect.kind == models.JobTypeWorkItem && h.beforeWorkItemFinish != nil {
		item, loaded := h.loadWorkItem(c, id)
		if !loaded || !h.authorizeRunnerForWorkItem(c, item, true) {
			return effect, errCompletionAnswered
		}
		h.beforeWorkItemFinish(id)
	}
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		scoped := *h
		scoped.db = tx
		scoped.jobExecRepo = repository.NewRunnerJobExecutionRepository(tx)
		scoped.ansibleJobRepo = repository.NewAnsibleJobRepository(tx)
		var err error
		var usageKinds []string
		switch effect.kind {
		case models.JobTypeAnsibleJob:
			usageKinds = []string{models.UsageKindAnsibleJob}
			err = scoped.completeAnsibleClaim(c, principal, req, &effect)
		case models.JobTypeTofuRun:
			usageKinds = []string{models.UsageKindPlan, models.UsageKindApply}
			err = scoped.completeRunClaim(c, principal, req, &effect)
		case models.JobTypeWorkItem:
			// FinishAttempt closes work item usage with the terminal write.
			err = scoped.completeWorkItemClaim(c, principal, req, &effect)
		default:
			return repository.ErrInvalidClaim
		}
		if err != nil || effect.stopping {
			return err
		}
		if req.Status == "completed" && req.CacheManifest != nil && !effect.cancelMarker && !effect.deleted && effect.kind != models.JobTypeWorkItem {
			if err := scoped.recordCachePromotions(c, effect.kind, id, effect.organization, effect.pool, req.CacheManifest); err != nil {
				return err
			}
		}
		if len(usageKinds) != 0 {
			if err := repository.CloseUsageExecution(tx, usageKinds, id, principal.Attempt); err != nil {
				return err
			}
		}
		keys := repository.NewAPIKeyRepository(tx)
		if err := keys.RevokeJobTokensExceptReporter(effect.kind, id, time.Now().UTC(), effect.reporter); err != nil {
			return err
		}
		err = updateRunnerAfterClaim(tx, principal.RunnerID)
		if effect.deleted && errors.Is(err, gorm.ErrRecordNotFound) {
			return nil // the organization's launcher went with the job
		}
		return err
	})
	return effect, err
}

// validTimeoutReport reports whether a completion's timeout members agree with each other: a phase is
// one of the two and comes with the flag, and the flag with a failure (#1618, D2).
func validTimeoutReport(req JobCompleteRequest) bool {
	if !req.TimedOut {
		return req.TimeoutPhase == ""
	}
	return req.Status == "failed" &&
		slices.Contains([]string{"", runnercontract.TimeoutPhaseJob, runnercontract.TimeoutPhasePlay}, req.TimeoutPhase)
}

// precedesStop reports whether a completion is the launcher's report of the job's time limit, which it
// sends before it stops the job. The executor reports its own timer once the play has stopped.
func precedesStop(req JobCompleteRequest) bool {
	return req.TimedOut && timeoutPhase(req) == models.JobTimeoutPhaseJob
}

// timeoutPhase is the phase a timeout report names. A launcher of an earlier release names none.
func timeoutPhase(req JobCompleteRequest) models.JobTimeoutPhase {
	if req.TimeoutPhase == runnercontract.TimeoutPhasePlay {
		return models.JobTimeoutPhasePlay
	}
	return models.JobTimeoutPhaseJob
}

// timeoutMessage is what a job stopped by its time limit says. It does not name the level that set
// the limit, which not every reader of the job may see (#1618, D3).
func timeoutMessage(job *models.AnsibleJob) string {
	limit := settings.FormatTimeLimit(job.TimeoutSeconds)
	if job.TimeoutPhase == models.JobTimeoutPhasePlay {
		return "The play ran for the job's whole time limit of " + limit + " and was stopped."
	}
	return "The job reached its time limit of " + limit + " and was stopped."
}

// executionStatus is the status an execution ends with for a reported completion.
func executionStatus(reported string, canceled bool) models.JobExecutionStatus {
	switch {
	case canceled || reported == "canceled":
		return models.JobExecutionStatusCanceled
	case reported == "failed":
		return models.JobExecutionStatusFailed
	}
	return models.JobExecutionStatusCompleted
}

// executionOutcome is the outcome of a claim whose execution ended with status.
func executionOutcome(status models.JobExecutionStatus) metrics.ClaimOutcome {
	if status == models.JobExecutionStatusCanceled {
		return metrics.ClaimCanceled
	}
	if status == models.JobExecutionStatusFailed {
		return metrics.ClaimFailed
	}
	return metrics.ClaimCompleted
}

// workItemOutcome is the outcome of a claim whose work item was stored with status, or empty when the
// report ended none (ansible.WorkItemRuntime.FinishedStatus).
func workItemOutcome(status string) metrics.ClaimOutcome {
	switch status {
	case "":
		return ""
	case models.WorkItemStatusCompleted:
		return metrics.ClaimCompleted
	case models.WorkItemStatusCanceled:
		return metrics.ClaimCanceled
	}
	return metrics.ClaimFailed
}

// completeDeletedAnsibleClaim settles the execution of a job that was deleted while it ran. The
// execution outlives the job's row, and a workflow run waits for its end (StillStopping).
func (h *RunnerAgentHandler) completeDeletedAnsibleClaim(c *gin.Context, principal apikey.JobPrincipal, req JobCompleteRequest, effect *completedClaim) error {
	execution, err := lockedExecution(h.db, uuid.MustParse(effect.id))
	if err != nil || execution == nil {
		return err
	}
	if execution.RunnerID != principal.RunnerID {
		writeRunnerForbidden(c, "the execution belongs to a different launcher")
		return errCompletionAnswered
	}
	if !runsAttempt(execution, principal.Attempt) {
		return errCompletionDeleted
	}
	if execution.FinishedAt != nil || execution.IsComplete() {
		return nil
	}
	if precedesStop(req) {
		effect.stopping = true
		return nil
	}
	status := executionStatus(req.Status, false)
	effect.outcome = executionOutcome(status)
	return h.jobExecRepo.UpdateStatus(execution.ID, status, req.ErrorMessage)
}

// runsAttempt requires a known attempt before a report can settle the execution.
func runsAttempt(execution *models.RunnerJobExecution, attempt int) bool {
	return execution.Attempt > 0 && execution.Attempt == attempt
}

// lockedExecution reads and locks the execution of a job, or returns nil when it has none.
func lockedExecution(tx *gorm.DB, jobID uuid.UUID) (*models.RunnerJobExecution, error) {
	var execution models.RunnerJobExecution
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&execution, "job_id = ?", jobID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil //nolint:nilnil // a job without an execution has nothing to settle
	}
	if err != nil {
		return nil, fmt.Errorf("reading the execution of the job: %w", err)
	}
	return &execution, nil
}

// settleStoppedExecution settles the runner's execution of the reported attempt of an Ansible job that was
// deleted or canceled, when the launcher reports with its own key that nothing of the job runs: it
// stopped the placement after a restart, when it has no job token, or never placed it. The job itself is
// over already, and the report is then answered as one for such a job is. The outcome is empty when
// there was nothing to settle.
func settleStoppedExecution(tx *gorm.DB, jobID, runnerID uuid.UUID, req JobCompleteRequest) (metrics.ClaimOutcome, *uuid.UUID, error) {
	var job models.AnsibleJob
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "status", "attempt", "runner_id", "template_id").First(&job, "id = ?", jobID).Error
	deleted := errors.Is(err, gorm.ErrRecordNotFound)
	if err != nil && !deleted {
		return "", nil, fmt.Errorf("reading the stopped job: %w", err)
	}
	if !deleted && (job.Status != models.AnsibleJobStatusCanceled || job.Attempt != req.Attempt || job.RunnerID == nil || *job.RunnerID != runnerID) {
		return "", nil, nil
	}
	execution, err := lockedExecution(tx, jobID)
	if err != nil || execution == nil || execution.RunnerID != runnerID || execution.FinishedAt != nil || execution.IsComplete() || !runsAttempt(execution, req.Attempt) {
		return "", nil, err
	}
	status := executionStatus(req.Status, !deleted)
	return executionOutcome(status), job.TemplateID, repository.NewRunnerJobExecutionRepository(tx).UpdateStatus(execution.ID, status, req.ErrorMessage)
}

// settleStoppedRun settles the reported phase of a run that is over when the launcher reports with its own
// key that nothing of it runs any more: a canceled run's phase, as after a restart, is no longer dispatched,
// and the lock of the run on its workspace is released, which an apply that ran out of time still holds.
// The apply attempt stays open, because the stopped executor may have sent a state that has not arrived
// yet, unless the launcher says that the apply never started. A run whose apply has an unsettled mutation is left to that mutation's own recovery.
//
// It returns the workspace it freed, or an empty one when there was nothing to settle, and the outcome of
// the claim it ended. The report of a timeout has ended its claim already.
func settleStoppedRun(tx *gorm.DB, runID string, runnerID uuid.UUID, req JobCompleteRequest) (freed string, outcome metrics.ClaimOutcome, err error) {
	if err := repository.LockRunnerMutationWorkspace(tx, runID); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", nil
		}
		return "", "", fmt.Errorf("locking the stopped run's workspace: %w", err)
	}
	var run models.Run
	err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "workspace_id", "status", "attempt", "runner_id", "claimed_phase", "dispatched_at", "holds_state").
		Take(&run, "id = ?", runID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("reading the stopped run: %w", err)
	}
	canceled := run.Status == models.RunStatusCancelled && run.DispatchedAt != nil
	timedOut := run.Status == models.RunStatusErrored && run.HoldsState && req.Stopped
	if !canceled && !timedOut || run.Attempt != req.Attempt ||
		run.ClaimedPhase != req.Phase || run.RunnerID == nil || *run.RunnerID != runnerID {
		return "", "", nil
	}
	var unsettled int64
	if err := tx.Model(&models.RunnerMutationAttempt{}).Where("workspace_id = ? AND run_id = ? AND settled_at IS NULL", run.WorkspaceID, run.ID).Count(&unsettled).Error; err != nil {
		return "", "", fmt.Errorf("looking for an unsettled mutation of the stopped run: %w", err)
	}
	if unsettled > 0 {
		return "", "", nil
	}
	if err := tx.Model(&models.Run{}).Where("id = ?", run.ID).Update("dispatched_at", nil).Error; err != nil {
		return "", "", fmt.Errorf("settling the stopped run: %w", err)
	}
	if req.Phase == "apply" {
		if err := settleLauncherReport(tx, &run, req); err != nil {
			return "", "", err
		}
	}
	if err := repository.NewRunRepository(tx).ReleaseStateLock(run.WorkspaceID, run.ID); err != nil {
		return "", "", fmt.Errorf("releasing the stopped run's lock: %w", err)
	}
	if canceled {
		outcome = metrics.ClaimCanceled
	}
	return run.WorkspaceID, outcome, nil
}

// settleLauncherReport records on the attempt of run's apply what its launcher knows of the end, in a report
// that is proven to be the launcher's: nothing of the apply ever ran, or nothing of it runs any more.
func settleLauncherReport(tx *gorm.DB, run *models.Run, req JobCompleteRequest) error {
	ctx, attempt, now := tx.Statement.Context, max(run.Attempt, 1), time.Now()
	switch {
	case req.NeverStarted:
		return repository.NewRunRepository(tx).EndNeverStartedApply(ctx, run.ID, attempt, now)
	case req.Stopped:
		return repository.NewApplyAttemptRepository(tx).ConfirmStop(ctx, run.ID, attempt, now)
	}
	return nil
}

func (h *RunnerAgentHandler) completeAnsibleClaim(c *gin.Context, principal apikey.JobPrincipal, req JobCompleteRequest, effect *completedClaim) error {
	if err := h.lockJobOrganization(effect.id); err != nil {
		return err
	}
	var job models.AnsibleJob
	if err := h.db.Clauses(clause.Locking{Strength: "UPDATE"}).First(&job, "id = ?", effect.id).Error; err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		effect.deleted = true
		return h.completeDeletedAnsibleClaim(c, principal, req, effect)
	}
	if !authorizeJobPrincipal(c, principal, effect.kind, effect.id, job.RunnerID, job.Attempt, false) || !h.authorizeRunnerForAnsibleJobReport(c, &job) {
		return errCompletionAnswered
	}
	if job.Status != models.AnsibleJobStatusRunning && job.Status != models.AnsibleJobStatusCanceled {
		return refuseCompletedClaim(c)
	}
	execution, err := h.jobExecRepo.GetByJobID(job.ID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errCompletionMissing
	}
	if err != nil {
		return err
	}
	if execution.RunnerID != principal.RunnerID {
		writeRunnerForbidden(c, "the execution belongs to a different launcher")
		return errCompletionAnswered
	}
	if execution.FinishedAt != nil || execution.Status == models.JobExecutionStatusCompleted || execution.Status == models.JobExecutionStatusFailed || execution.Status == models.JobExecutionStatusCanceled {
		return refuseCompletedClaim(c)
	}
	if execution.Status != models.JobExecutionStatusRunning {
		return errors.New("active execution state unavailable")
	}
	if job.Status == models.AnsibleJobStatusCanceled && precedesStop(req) {
		effect.stopping = true
		return nil
	}
	events, _, err := h.ansibleJobRepo.ListEventsByJob(job.ID, 10000, 0)
	if err != nil {
		return err
	}
	effect.organization, effect.pool, err = h.ansibleJobOrgAndPool(&job)
	if err != nil {
		return err
	}
	effect.cancelMarker = job.Status == models.AnsibleJobStatusCanceled
	status := executionStatus(req.Status, effect.cancelMarker)
	effect.outcome = executionOutcome(status)
	if err := h.jobExecRepo.UpdateStatus(execution.ID, status, req.ErrorMessage); err != nil {
		return err
	}
	now := time.Now()
	effect.template = job.TemplateID
	columns := []string{"finished_at", "status", "error_message", "timeout_seconds", "timeout_level", "timed_out", "timeout_phase", "has_warnings", "warnings_count"}
	if effect.cancelMarker {
		if err := h.ansibleJobRepo.CreateEventNextCounter(&models.AnsibleJobEvent{JobID: job.ID, Event: "runner_output", EventData: map[string]any{"msg": jobCancelMarker}, Stdout: jobCancelMarker}); err != nil {
			return err
		}
		if job.FinishedAt == nil {
			job.FinishedAt = &now
		}
	} else {
		job.FinishedAt = &now
		recap, err := h.keepRecap(&job, req.Recap)
		if err != nil {
			return err
		}
		if recap {
			columns = append(columns, recapColumns...)
		}
		switch req.Status {
		case "completed":
			job.Status = models.AnsibleJobStatusSuccessful
		case "failed":
			if req.TimedOut {
				// Read while the job still counts as running, and kept: a job an earlier release claimed
				// may have stored no limit.
				limit := settings.JobTimeLimit(&job, settings.RunTimeoutLimits(os.Getenv))
				job.TimeoutSeconds, job.TimeoutLevel = limit.Value, string(limit.Level)
				job.TimedOut, job.TimeoutPhase = true, timeoutPhase(req)
				req.ErrorMessage = timeoutMessage(&job)
			}
			job.Status = models.AnsibleJobStatusFailed
			if req.ErrorMessage != "" {
				job.ErrorMessage = req.ErrorMessage
			}
		case "canceled":
			job.Status = models.AnsibleJobStatusCanceled
		}
		warnings := 0
		for _, event := range events {
			warnings += strings.Count(event.Stderr, "[WARNING]:") + strings.Count(event.Stderr, "[DEPRECATION WARNING]:")
		}
		if warnings > 0 {
			job.HasWarnings, job.WarningsCount = true, warnings
		}
		// A play that was stopped has published nothing.
		if job.Status != models.AnsibleJobStatusCanceled && !job.TimedOut {
			if err := h.keepArtifacts(&job, req); err != nil {
				return err
			}
			columns = append(columns, "artifacts", "secret_artifacts", "artifacts_dropped")
		}
	}
	if err := h.ansibleJobRepo.UpdateColumns(&job, columns...); err != nil {
		return err
	}
	return h.recordCompletedImagePull(&job, job.Placement, req.ImagePull)
}

// keepRecap puts the totals of the recap a completion carries into the job, and stores its event when the
// line of output it also came as was refused. It reports whether there was a recap.
func (h *RunnerAgentHandler) keepRecap(job *models.AnsibleJob, line string) (bool, error) {
	if line == "" {
		return false, nil
	}
	eventData, err := ansible.DecodeEventLine(line)
	if err != nil {
		return false, nil //nolint:nilerr // a line that is no event is no recap
	}
	event, stats, ok := ansible.ParseJSONLEvent(job.ID, eventData, line, time.Now())
	if !ok || stats == nil {
		return false, nil
	}
	setRecapTotals(job, stats)
	_, stored, err := h.ansibleJobRepo.ListEventsByJobAndType(job.ID, event.Event, 1, 0)
	if err != nil {
		return false, fmt.Errorf("reading the recap of the job: %w", err)
	}
	// As output, a line of this size would have been refused for good.
	if stored > 0 || int64(len(line)) > cmp.Or(max(h.outputBodyCap, 0), DefaultOutputBodyCap) {
		return true, nil
	}
	if err := h.ansibleJobRepo.CreateEventNextCounter(event); err != nil {
		return false, fmt.Errorf("storing the recap of the job: %w", err)
	}
	return true, nil
}

// keepArtifacts puts what the job's play published into the job, or says in its output that it was not
// kept.
func (h *RunnerAgentHandler) keepArtifacts(job *models.AnsibleJob, req JobCompleteRequest) error {
	encrypt := func(value string) (string, error) {
		if h.cryptoService == nil {
			return "", errors.New("no encryption key")
		}
		return h.cryptoService.Encrypt(value)
	}
	notice, err := ansible.SetJobArtifacts(job, req.Artifacts, req.ArtifactsDropped, encrypt)
	if err != nil || notice == "" {
		return err
	}
	return h.ansibleJobRepo.CreateEventNextCounter(&models.AnsibleJobEvent{JobID: job.ID, Event: "runner_output", EventData: map[string]any{"msg": notice}, Stdout: notice + "\n"})
}

// failRunningAnsibleJob finishes a running job that its artifacts request found unable to run, with
// its execution, so that neither counts as active. tx holds the claim's final authorization. The job
// token stays: the executor still reports, and a finished job refuses it with the code that ends it,
// which an unknown token does not get.
func failRunningAnsibleJob(tx *gorm.DB, id uuid.UUID, reason string) error {
	var job models.AnsibleJob
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&job, "id = ?", id).Error; err != nil {
		return err
	}
	if job.Status != models.AnsibleJobStatusRunning {
		return nil
	}
	now := time.Now()
	job.Status, job.ErrorMessage, job.FinishedAt = models.AnsibleJobStatusFailed, reason, &now
	if err := repository.NewAnsibleJobRepository(tx).UpdateColumns(&job, "status", "error_message", "finished_at"); err != nil {
		return err
	}
	if err := repository.CloseUsageExecution(tx, []string{models.UsageKindAnsibleJob}, id.String(), job.Attempt); err != nil {
		return err
	}
	executions := repository.NewRunnerJobExecutionRepository(tx)
	execution, err := executions.GetByJobID(id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := executions.UpdateStatus(execution.ID, models.JobExecutionStatusFailed, reason); err != nil {
		return err
	}
	return updateRunnerAfterClaim(tx, execution.RunnerID)
}

func (h *RunnerAgentHandler) completeRunClaim(c *gin.Context, principal apikey.JobPrincipal, req JobCompleteRequest, effect *completedClaim) error {
	orgID, err := h.jobOrganizationID(effect.id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errCompletionDeleted
	}
	if err != nil {
		return err
	}
	if !lockLiveOrganization(c, h.db, orgID) {
		return errCompletionAnswered
	}
	if err := repository.LockRunnerMutationWorkspace(h.db, effect.id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return errCompletionDeleted
		}
		return err
	}
	// A failure report without plan data can close the claim even if the existing plan is unreadable.
	keepPlan := req.Status == "failed" && req.PlanJSON == "" && !req.HasChanges
	query := h.db.Clauses(clause.Locking{Strength: "UPDATE"})
	if keepPlan {
		query = query.Omit("PlanOutput")
	}
	var run models.Run
	if err := query.First(&run, "id = ?", effect.id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return errCompletionDeleted
		}
		return err
	}
	ended := run.Status == models.RunStatusErrored || run.Status == models.RunStatusCancelled && run.DispatchedAt == nil
	if ended && run.HoldsState && run.ClaimedPhase == "apply" && max(run.Attempt, 1) == principal.Attempt && reportsApplyEnd(principal, req) {
		return errCompletionAfterEnd
	}
	if !authorizeJobPrincipal(c, principal, effect.kind, effect.id, run.RunnerID, run.Attempt, false) || !h.authorizeRunnerForRunReport(c, &run) {
		return errCompletionAnswered
	}
	phase := run.ClaimedPhase
	if phase != "plan" && phase != "apply" {
		return errors.New("original completion phase unavailable")
	}
	if req.Phase != "" && req.Phase != phase {
		return repository.ErrInvalidClaim
	}
	canceled := run.Status == models.RunStatusCancelled
	active := (phase == "plan" && run.Status == models.RunStatusPlanning) || (phase == "apply" && run.Status == models.RunStatusApplying)
	if run.DispatchedAt == nil || (!active && !canceled) {
		return refuseCompletedClaim(c)
	}
	byLauncher := phase == "apply" && req.ReportedByLauncher && h.sentByLauncher(c, run.RunnerID)
	// The launcher reports the time limit of an apply before it stops OpenTofu, which can still change
	// infrastructure, and reports the stop as well (settleStoppedRun). The workspace stays held until then.
	stopping := byLauncher && precedesStop(req)
	if stopping && canceled {
		effect.stopping = true
		return nil
	}
	effect.phase, effect.cancelMarker = phase, canceled
	effect.organization, effect.pool, err = h.runOrgAndPool(&run)
	if err != nil {
		return err
	}
	if phase == "apply" {
		if err := h.checkMutationCompletion(c, principal, &run, req.Status, effect); err != nil {
			return err
		}
		// The executor's own report ends what its attempt may still deliver. A launcher's report in
		// its place does not: the stopped executor may still hold the state the apply left. It says
		// whether it knows that nothing of the apply runs any more, or that nothing ever ran; a
		// timeout's comes before the stop.
		if byLauncher {
			err = settleLauncherReport(h.db.WithContext(c.Request.Context()), &run, req)
		} else {
			err = repository.NewApplyAttemptRepository(h.db).CloseOnCompletion(c.Request.Context(), run.ID, max(run.Attempt, 1), req.StateLost, time.Now())
		}
		if err != nil {
			return err
		}
	}
	if err := h.recordProviderLock(c, &run, &req); err != nil {
		return err
	}
	// The stored plan output's own names are the store's: a reported plan that uses one is refused
	// before anything of it is kept.
	if reservedPlanKey(req.PlanJSON) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the plan JSON uses a name reserved for the stored plan output")
		return errCompletionAnswered
	}
	if phase == "plan" && req.Status == "completed" && !canceled {
		if req.GeneratedTFCEnvironment != nil && !runnercontract.ValidGeneratedTFCEnvironment(*req.GeneratedTFCEnvironment) {
			jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid generated TFC environment")
			return errCompletionAnswered
		}
		if err := h.capturePrivatePlan(c.Request.Context(), &run, req.PlanJSON); err != nil {
			return err
		}
	}
	if req.PlanJSON != "" || req.HasChanges {
		if run.PlanOutput == nil {
			run.PlanOutput = make(models.PlanOutput)
		}
		run.PlanOutput["AddCount"] = float64(req.ResourceAdditions)
		run.PlanOutput["ChangeCount"] = float64(req.ResourceChanges)
		run.PlanOutput["DestroyCount"] = float64(req.ResourceDestructions)
		run.PlanOutput["OutputChangeCount"] = float64(req.OutputChanges)
		if req.PlanJSON != "" {
			var plan map[string]any
			if json.Unmarshal([]byte(req.PlanJSON), &plan) == nil {
				for name, value := range plan {
					run.PlanOutput[name] = value
				}
			}
		}
	}
	if phase == "plan" && req.Status == "completed" && !canceled {
		delete(run.PlanOutput, models.PlanOutputGeneratedTFCEnvironmentKey)
		if req.GeneratedTFCEnvironment != nil {
			if run.PlanOutput == nil {
				run.PlanOutput = make(models.PlanOutput)
			}
			run.PlanOutput[models.PlanOutputGeneratedTFCEnvironmentKey] = *req.GeneratedTFCEnvironment
		}
	}
	if phase == "plan" && run.RefreshOnly && run.PlanOutput != nil {
		run.PlanOutput[models.PlanOutputRefreshOnlyKey] = true
	}
	now := time.Now()
	if !canceled {
		switch req.Status {
		case "completed":
			if err := h.completeRunPhase(c.Request.Context(), &run, phase, now); err != nil {
				return err
			}
		case "failed":
			run.Status, run.CompletedAt = models.RunStatusErrored, &now
			run.ErrorMessage = req.ErrorMessage
			if run.ErrorMessage == "" {
				run.ErrorMessage = req.Output
			}
		case "canceled":
			run.Status = models.RunStatusCancelled
			if run.CompletedAt == nil {
				run.CompletedAt = &now
			}
		}
	}
	effect.outcome = metrics.ClaimCompleted // the run went on or ended well
	if run.Status == models.RunStatusCancelled {
		effect.outcome = metrics.ClaimCanceled
	}
	if run.Status == models.RunStatusErrored {
		effect.outcome = metrics.ClaimFailed
	}
	// Consume this phase, including a canceled final report. The original identity
	// remains available to classify a request authenticated before token expiry.
	run.DispatchedAt = nil
	if phase == "plan" && (run.Status == models.RunStatusApplying || run.Status == models.RunStatusPreApplyRunning) {
		run.RunnerID, run.QueuedAt = nil, &now
	}
	columns := []string{"status", "status_detail", "completed_at", "plan_completed_at", "plan_expires_at", "auto_apply_resolved", "plan_json_digest", "error_message", "dispatched_at", "runner_id", "queued_at"}
	if run.Status == models.RunStatusPlannedAndSaved {
		run.PlannedAndSavedAt = &now
		columns = append(columns, "planned_and_saved_at")
	}
	if !keepPlan {
		columns = append(columns, "plan_output")
	}
	if err := h.db.Model(&run).Omit(clause.Associations).Select(columns).Updates(&run).Error; err != nil {
		return err
	}
	if run.SavePlan && run.Status == models.RunStatusApplied {
		if err := repository.NewConfigurationVersionRepository(h.db).PromoteAppliedSavedPlan(run.ID); err != nil {
			return err
		}
	}
	if err := h.recordCompletedImagePull(&run, run.Placement, req.ImagePull); err != nil {
		return err
	}
	if run.Status.IsFinal() {
		if err := repository.NewTaskStageRepository(h.db).CancelPendingForRun(run.ID); err != nil {
			return fmt.Errorf("canceling unreached task stages of run %s: %w", run.ID, err)
		}
	}
	if stopping {
		return nil
	}
	if err := repository.NewRunRepository(h.db).ReleaseStateLock(run.WorkspaceID, run.ID); err != nil {
		return err
	}
	if run.Status.IsFinal() {
		effect.freedWorkspace = run.WorkspaceID
	}
	return nil
}

func (h *RunnerAgentHandler) recordProviderLock(c *gin.Context, run *models.Run, req *JobCompleteRequest) error {
	ctx := c.Request.Context()
	repo := repository.NewRunRepository(h.db)
	input, ok, err := repo.RunnerPlanInput(ctx, run.ID, run.Attempt)
	if run.ClaimedPhase == "apply" {
		artifact, found, loadErr := repo.RunnerPlanArtifact(ctx, run.ID, run.Attempt)
		input, ok, err = artifact.Input, found, loadErr
	}
	if err != nil {
		return fmt.Errorf("reading the assigned provider lock: %w", err)
	}
	if !ok || input.ProviderLockMode == "" {
		return nil
	}
	obs := req.ProviderLock
	if obs != nil {
		if err := repo.RecordProviderLock(ctx, run.ID, run.ClaimedPhase, run.Attempt, *obs); err != nil {
			return err
		}
	}
	if input.ProviderLockMode == settings.ProviderLockReadonly && req.Status == "completed" {
		digest := describeProviderLock(&input).LockFileSHA256
		if obs == nil || obs.BeforeSHA256 != digest || obs.AfterSHA256 != digest {
			name := run.RunnerID.String()
			if runner, err := h.runnerRepo.GetByID(*run.RunnerID); err == nil {
				name = runner.Name
			}
			req.Status = "failed"
			req.ErrorMessage = fmt.Sprintf("Launcher %s did not report the committed provider lock file before and after init.", name)
		}
	}
	return nil
}

// reservedPlanKey reports whether a reported plan JSON has a top-level key that is one of the stored
// plan output's own names (models.ReservedPlanOutputKey).
func reservedPlanKey(planJSON string) bool {
	if planJSON == "" {
		return false
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal([]byte(planJSON), &keys) != nil {
		return false
	}
	for name := range keys {
		if models.ReservedPlanOutputKey(name) {
			return true
		}
	}
	return false
}

func (h *RunnerAgentHandler) checkMutationCompletion(c *gin.Context, principal apikey.JobPrincipal, run *models.Run, status string, effect *completedClaim) error {
	ctx := c.Request.Context()
	repo := repository.NewRunRepository(h.db)
	hold, guarded, err := repo.RunnerMutationReportHold(ctx, run.WorkspaceID, run.ID, principal.Attempt)
	if err != nil {
		return err
	}
	if hold == nil {
		if status != "completed" || effect.cancelMarker {
			return nil
		}
		if guarded || h.mutationAuthority != nil {
			writePublicationConflict(c, "the original mutation has no confirmed state receipt")
			return errCompletionAnswered
		}
		// Every successful apply leaves a state, even an empty one, so an apply that stored none
		// lost it: the run must not read applied on the state from before it. Only a version this
		// attempt stored counts; one that merely names the run can come from a push. One that was
		// deleted since is no longer there to describe what the apply left.
		attempt, err := repository.NewApplyAttemptRepository(h.db).Get(ctx, run.ID, max(run.Attempt, 1))
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		stored := false
		if err == nil {
			if stored, err = repository.NewApplyAttemptRepository(h.db).HoldsUpload(ctx, attempt, attempt.LastDigest); err != nil {
				return err
			}
		}
		if !stored {
			writePublicationConflict(c, "the apply has stored no state")
			return errCompletionAnswered
		}
		return nil
	}
	rawKey, _ := c.Get("api_key")
	key, _ := rawKey.(*models.APIKey)
	if key == nil || key.ID != hold.ReportingCredentialID || !hold.ReportDeadline.After(time.Now()) {
		writeRunnerForbidden(c, "the original mutation reporter is required")
		return errCompletionAnswered
	}
	if !jobKeyStillAuthorizes(c, h.db, key, principal) {
		return errCompletionAnswered
	}
	if status == "completed" && !effect.cancelMarker {
		settled, err := repo.SettlePublishedRunnerMutation(ctx, hold.ID)
		if err != nil {
			return err
		}
		if !settled {
			writePublicationConflict(c, "the original mutation has no confirmed state receipt")
			return errCompletionAnswered
		}
	}
	effect.reporter = hold.ReportingCredentialID
	return nil
}

// unreadEmptyApplyPlanDetail is the error of an allow-empty-apply run whose plan the executor
// could not read back.
const unreadEmptyApplyPlanDetail = models.RunErrorUnreadEmptyApplyPlan

func (h *RunnerAgentHandler) completeRunPhase(ctx context.Context, run *models.Run, phase string, now time.Time) error {
	stages := repository.NewTaskStageRepository(h.db)
	if phase == "apply" {
		hasStage, err := stages.HasStage(run.ID, models.TaskStagePostApply)
		if err != nil {
			return err
		}
		run.Status, run.CompletedAt = models.RunStatusApplied, &now
		if hasStage {
			run.Status, run.CompletedAt = models.RunStatusPostApplyRunning, nil
		}
		return nil
	}
	// A run on a speculative configuration version finishes as the plan-only run it is, whatever
	// the run or the workspace says about auto-apply (RunRepository.LifecycleOperation).
	runs := repository.NewRunRepository(h.db)
	op, err := runs.LifecycleOperation(run)
	if err != nil {
		return err
	}
	autoApply := false
	if !run.SavePlan && (run.AutoApplyAfterPlan || run.AutoApply) && (op == models.RunOperationPlanAndApply || op == models.RunOperationDestroy) {
		// The run's own auto-apply decides: every way of creating a run stores it, the caller's
		// value or else the workspace's, so an explicit false holds on a VCS workspace that
		// auto-applies, as it does in TFE.
		autoApply = run.AutoApply
	}
	// A run with allow-empty-apply applies a plan the executor read back and found empty, and such
	// an empty apply always auto-applies, as TFE's do (#1076).
	hasChanges := run.PlanOutput.IndicatesChanges()
	emptyApply := !run.SavePlan && op != models.RunOperationPlanOnly && run.AppliesEmptyPlan()
	if !run.SavePlan && run.AllowEmptyApply && op != models.RunOperationPlanOnly && !hasChanges && !emptyApply {
		// The executor could not read the plan back, so it is not known to be empty and may hold
		// changes: the run neither applies nor ends as if the plan were empty, and says why.
		run.PlanCompletedAt, run.CompletedAt = &now, &now
		run.Status, run.ErrorMessage = models.RunStatusErrored, unreadEmptyApplyPlanDetail
		return nil
	}
	if emptyApply {
		autoApply = true
	}
	if autoApply {
		_, held, err := runs.RunnerMutationReportHold(ctx, run.WorkspaceID, run.ID, run.Attempt)
		if err != nil {
			return err
		}
		autoApply = !held
	}
	// The plan can miss what the apply before it did. A person decides then, and is told so.
	undelivered := false
	if op != models.RunOperationPlanOnly && (hasChanges || emptyApply) {
		if undelivered, err = runs.ApplyUndelivered(ctx, run.WorkspaceID, run.ID); err != nil {
			return err
		}
		autoApply = autoApply && !undelivered
	}
	var workspace models.Workspace
	if err := h.db.WithContext(ctx).Select("auto_apply_policy", "plan_expiry_hours").Take(&workspace, "id = ?", run.WorkspaceID).Error; err != nil {
		return fmt.Errorf("reading the workspace plan settings: %w", err)
	}
	run.StatusDetail = ""
	if undelivered {
		run.StatusDetail = repository.UndeliveredApplyDetail
	}
	if autoApply && hasChanges && !run.AutoApplyExplicit {
		if policy := workspace.AutoApplyPolicy; policy != autoapply.AllChanges {
			counts := autoapply.Classify(run.PlanOutput)
			if !counts.Allows(policy) {
				autoApply = false
				run.StatusDetail = counts.HoldDetail(policy)
			}
		}
	}
	hasStage, err := stages.HasStage(run.ID, models.TaskStagePostPlan)
	if err != nil {
		return err
	}
	run.PlanCompletedAt = &now
	run.Status = planFinishedStatus(op, hasChanges || emptyApply, hasStage, autoApply, run.SavePlan)
	run.PlanExpiresAt = nil
	if run.Status == models.RunStatusPlannedAndSaved {
		// The saved plan's claim holds no state lock. Publication can move its input
		// after the artifact was finalized and before this completion report.
		artifact, found, err := runs.RunnerPlanArtifact(ctx, run.ID, run.Attempt)
		if err != nil {
			return fmt.Errorf("reading the saved plan artifact: %w", err)
		}
		if found {
			err := runs.VerifyRunnerPlanInput(ctx, &artifact.Input)
			if errors.Is(err, repository.ErrStateGenerationMoved) {
				run.Status, run.CompletedAt = models.RunStatusDiscarded, &now
				run.StatusDetail = repository.StalePlanDetail
				return nil
			}
			if err != nil {
				return fmt.Errorf("checking the saved plan input: %w", err)
			}
		}
	}
	waiting := run.Status == models.RunStatusPlanned || run.Status == models.RunStatusPlannedAndSaved || run.Status == models.RunStatusPostPlanRunning
	if hasChanges && op != models.RunOperationPlanOnly && workspace.PlanExpiryHours > 0 && waiting {
		expires := now.Add(time.Duration(workspace.PlanExpiryHours) * time.Hour)
		run.PlanExpiresAt = &expires
	}
	if run.Status == models.RunStatusPostPlanRunning {
		run.AutoApplyResolved = autoApply
	}
	if run.Status == models.RunStatusApplying {
		// An automatic apply waits for a pre_apply stage, as a confirmed one does (RunHandlerV2's
		// confirmation); the stage's continuation moves the run to applying once it passes.
		hasPreApply, err := stages.HasStage(run.ID, models.TaskStagePreApply)
		if err != nil {
			return err
		}
		if hasPreApply {
			run.Status = models.RunStatusPreApplyRunning
		}
	}
	if run.Status == models.RunStatusPlannedAndFinished {
		run.CompletedAt = &now
	}
	return nil
}

func (h *RunnerAgentHandler) completeWorkItemClaim(c *gin.Context, principal apikey.JobPrincipal, req JobCompleteRequest, effect *completedClaim) error {
	if err := h.lockJobOrganization(effect.id); err != nil {
		return err
	}
	// The inventory's sync lock comes before the work item (#1166, D1).
	if err := ansible.LockWorkItemInventory(h.db, effect.id); err != nil {
		return err
	}
	// Configuration uploads lock the workspace before the item. The run link is immutable.
	workspaceID, err := ansible.LockWorkItemWorkspace(h.db, effect.id)
	if err != nil {
		return err
	}
	var item models.WorkItem
	if err := h.db.Clauses(clause.Locking{Strength: "UPDATE"}).First(&item, "id = ?", effect.id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return errCompletionDeleted
		}
		return err
	}
	if !authorizeJobPrincipal(c, principal, effect.kind, effect.id, item.RunnerID, item.Attempt, false) || !h.authorizeRunnerForWorkItem(c, &item, true) {
		return errCompletionAnswered
	}
	if item.Status != models.WorkItemStatusRunning {
		return refuseCompletedClaim(c)
	}
	status := models.WorkItemStatusFailed
	switch req.Status {
	case "completed", "successful":
		status = models.WorkItemStatusCompleted
	case "canceled":
		status = models.WorkItemStatusCanceled
	}
	if err := h.recordCompletedImagePull(&item, item.Placement, req.ImagePull); err != nil {
		return err
	}
	if item.Kind == models.WorkItemRepositoryComparison {
		return h.completeComparison(c, &item, status, req)
	}
	// The configured runtime: applying the result of a file sync with a credential reads the credential.
	if h.workItems == nil {
		return errors.New("work items are not configured")
	}
	message := req.ErrorMessage
	if item.Kind == models.WorkItemConfigurationSnapshot && message == models.RunErrorCaptureLinkChanged {
		message = "the executor reported a capture failure"
	}
	stored, err := h.workItems.InTx(h.db).FinishedStatus(c.Request.Context(), &item, status, message, req.WorkResult)
	if err != nil {
		return err
	}
	if stored == "" {
		return refuseCompletedClaim(c)
	}
	effect.outcome = workItemOutcome(stored)
	if stored != models.WorkItemStatusCompleted {
		effect.freedWorkspace = workspaceID
	}
	return nil
}

// The orphan check and storage retries fit within the executor's 20-second
// completion deadline. The archive sweep can recover pending logs after that.
const (
	logOrphanTimeout         = 3 * time.Second
	storageFinalizeAttempts  = 3
	storageFinalizeRetryWait = 250 * time.Millisecond
)

func (h *RunnerAgentHandler) finalizeCompletedClaim(ctx context.Context, effect completedClaim) {
	if effect.kind != models.JobTypeTofuRun {
		return
	}
	// The completion has committed: a caller that stops waiting must not cost the run its log.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logarchive.SealTimeout)
	defer cancel()
	useStorage, err := h.finalizeStoredPhaseLog(ctx, effect)
	if err != nil {
		logger.Warnf("finalizing the completed claim's stored log for %s/%s: %v", effect.id, effect.phase, err)
	}
	if err == nil && !useStorage && h.logBuffer != nil {
		if effect.cancelMarker {
			line := "\n" + cancelMarker + "\n"
			if _, err := h.logBuffer.AppendCapped(ctx, effect.organization, effect.id, effect.phase, line, h.jobLogLimits()); err != nil {
				logger.Warnf("appending the completed claim's cancel marker for %s/%s: %v", effect.id, effect.phase, err)
			}
		}
		if err := h.logBuffer.Finalize(ctx, effect.id, effect.phase); err != nil {
			logger.Warnf("finalizing the completed claim's log for %s/%s: %v", effect.id, effect.phase, err)
		}
		if h.storageClient != nil {
			if err := h.logBuffer.CopyToStorage(ctx, effect.id, effect.phase, h.storageClient); err != nil {
				logger.Warnf("persisting the completed claim's log for %s/%s: %v", effect.id, effect.phase, err)
			}
		}
	}
	if h.storageClient != nil {
		// An upload that took all the time can still have landed.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logOrphanTimeout)
		defer cancel()
		if err := logarchive.RemoveOrphans(ctx, h.db, h.storageClient, effect.id, effect.phase); err != nil {
			logger.Warnf("checking the run of the stored log for %s/%s: %v", effect.id, effect.phase, err)
		}
	}
}

// finalizeStoredPhaseLog reports whether object storage owns the live phase log.
func (h *RunnerAgentHandler) finalizeStoredPhaseLog(ctx context.Context, effect completedClaim) (bool, error) {
	if h.storageClient == nil {
		return false, nil
	}
	useStorage := h.logBuffer == nil
	err := logarchive.WithPhaseLock(ctx, h.db, effect.id, effect.phase, func(_ *gorm.DB) error {
		if !useStorage {
			info, err := h.storageClient.Stat(ctx, models.RunLogKey(effect.id, effect.phase))
			switch {
			case err == nil:
				useStorage = info.Size > 0
			case !errors.Is(err, storage.ErrNotFound):
				return fmt.Errorf("checking the phase log backing store: %w", err)
			}
		}
		if !useStorage {
			return nil
		}
		// The claim is already committed. Retry the idempotent seal within the
		// completion budget before leaving the pending log for the sweep.
		err := logarchive.SealFallback(ctx, h.storageClient, effect.id, effect.phase, effect.cancelMarker)
		for attempt := 1; err != nil && attempt < storageFinalizeAttempts && ctx.Err() == nil; attempt++ {
			select {
			case <-ctx.Done():
			case <-time.After(storageFinalizeRetryWait << (attempt - 1)):
				err = logarchive.SealFallback(ctx, h.storageClient, effect.id, effect.phase, effect.cancelMarker)
			}
		}
		return err
	})
	return useStorage, err
}
