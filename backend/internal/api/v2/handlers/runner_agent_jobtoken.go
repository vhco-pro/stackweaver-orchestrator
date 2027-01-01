// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// JobToken mints the job token for a job the calling runner has claimed (#933, D1). The launcher
// calls it after JobStart and hands the token to the executor it places; the executor fetches the
// job's artifacts and reports the job with it, and the runner token is never in its environment.
//
// The token is valid for this job and the attempt the claim started, until the job's resolved
// timeout plus a grace, and is revoked when the job completes, turns terminal or is re-dispatched.
//
// POST /api/v2/runner/jobs/:id/token
func (h *RunnerAgentHandler) JobToken(c *gin.Context) {
	runner, ok := callingRunner(c)
	_, isJob := callingJob(c)
	if !ok || isJob {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	if h.apiKeyService == nil || h.db == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	var expected runnercontract.JobTokenRequest
	if c.Request.Body != nil {
		if err := c.ShouldBindJSON(&expected); err != nil && !errors.Is(err, io.EOF) {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "invalid expected claim identity")
			return
		}
	}
	if expected.Stopped && !expected.Placed {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "A stop report requires the original placement's claim")
		return
	}
	var (
		payload   *runnercontract.JobToken
		cacheHint func(*RunnerAgentHandler) *runnercontract.CacheDescriptor
		refusal   string
		completed completedClaim
		err       error
	)
	// The answer is held until the transaction's outcome is known and written once, after commit or
	// after the last attempt; a transaction PostgreSQL aborted as a deadlock victim or a
	// serialization failure runs again (#1276, D1).
	answer := c.Writer
	for try := 1; ; try++ {
		held := newHeldAnswer(answer)
		c.Writer = held
		watch := &txErrorWatch{Interface: h.db.Logger}
		payload, cacheHint, refusal, completed = nil, nil, "", completedClaim{}
		err = h.db.WithContext(c.Request.Context()).Session(&gorm.Session{Logger: watch}).Transaction(func(tx *gorm.DB) error {
			scoped := *h
			scoped.db = tx
			scoped.apiKeyService = apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil)
			var accepted bool
			payload, accepted = scoped.jobTokenForClaim(c, runner.ID, expected, &cacheHint, &refusal, &completed)
			if !accepted {
				return errors.New("job token request refused")
			}
			return nil
		})
		c.Writer = answer
		if err != nil && try < jobTokenAttempts && (retryableTx(err) || retryableTx(watch.seen)) {
			continue
		}
		if err != nil && held.Written() {
			held.flush()
			return
		}
		break
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if refusal != "" {
		// The refused attempt is settled and its launcher's load freed: wake its pool, then tell
		// the launcher the job is finished (#1276, D2).
		h.wakeCallersPool(c)
		h.wakeBehindClaim(c.Request.Context(), c.Param("id"))
		if completed.id != "" {
			h.metrics.CountClaim(completed.kind, completed.outcome)
			h.releaseNextHeld(c.Request.Context(), completed.template)
			h.finalizeCompletedClaim(c.Request.Context(), completed)
		}
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", refusal)
		return
	}
	// Cache hints are optional. Resolve them after the claim lock has been released.
	if cacheHint != nil {
		scoped := *h
		scoped.db = h.db.WithContext(c.Request.Context())
		payload.Cache = cacheHint(&scoped)
	}
	c.JSON(http.StatusOK, payload)
}

// jobTokenForClaim runs in the token request's transaction. It answers a refusal through c and
// returns false, which rolls the transaction back; it returns a token and true to commit; or it sets
// refusal and returns true, committing a terminal outcome before the refusal is sent.
func (h *RunnerAgentHandler) jobTokenForClaim(c *gin.Context, runnerID uuid.UUID, expected runnercontract.JobTokenRequest, cacheHint *func(*RunnerAgentHandler) *runnercontract.CacheDescriptor, refusal *string, completed *completedClaim) (*runnercontract.JobToken, bool) {
	jobID := c.Param("id")
	var (
		orgID             uuid.UUID
		kind              models.JobType
		attempt, timeout  int
		phase, runType    string
		mutationWorkspace string
		recovery, active  bool
		imageBound        bool // the job's launch kept its run image
		pool              *uuid.UUID
		target            any
		placement         models.JobPlacement
		assignee          *uuid.UUID
		what              string
		planRun           *models.Run
		prepare           *models.WorkItem // set for a prepare item
	)
	metadata := map[string]any{}
	limits := settings.RunTimeoutLimits(os.Getenv)
	// The organization row comes first: organization deletion locks it FOR UPDATE before expiring the
	// organization's job tokens, so the token is either refused here or issued before that expiry
	// (#1262, D1 and D2). A hosted launcher serves several organizations, so the job names it.
	jobOrg, err := h.jobOrganizationID(jobID)
	if err != nil {
		writeRunnerJobReadError(c, err)
		return nil, false
	}
	if !lockLiveOrganization(c, h.db, jobOrg) {
		return nil, false
	}
	locked := h.db.Clauses(clause.Locking{Strength: "UPDATE"})
	switch {
	case isWorkItem(jobID):
		if h.workItems == nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Work item not found")
			return nil, false
		}
		// A refusal ends a sync through its terminal path, so the inventory's sync lock comes before
		// the claim's lock, as for a failed start (#1276, D1; #1166, D1).
		if err := ansible.LockWorkItemInventory(h.db, jobID); err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return nil, false
		}
		if _, err := ansible.LockWorkItemWorkspace(h.db, jobID); err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return nil, false
		}
		item, err := repository.NewWorkItemRepository(locked).GetByID(jobID)
		if err != nil {
			writeRunnerJobReadError(c, err)
			return nil, false
		}
		orgID, kind, attempt, timeout, pool = item.OrganizationID, models.JobTypeWorkItem, item.Attempt, settings.SyncTimeoutLimits(os.Getenv).Stored(item.TimeoutSeconds), item.AgentPoolID
		recovery, active = item.ClaimRecovery, item.Status == models.WorkItemStatusRunning
		target, placement = &models.WorkItem{ID: item.ID}, item.Placement
		assignee, what = item.RunnerID, "work item"
		if item.Kind == models.WorkItemConfigurationPrepare {
			prepare = item
		}
	case strings.HasPrefix(jobID, "run-"):
		if err := repository.LockRunnerMutationWorkspace(h.db, jobID); err != nil {
			writeRunnerJobReadError(c, err)
			return nil, false
		}
		var run models.Run
		if err := locked.Preload("Workspace.Project.Organization").First(&run, "id = ?", jobID).Error; err != nil {
			writeRunnerJobReadError(c, err)
			return nil, false
		}
		orgID, kind, attempt, pool = run.Workspace.Project.OrganizationID, models.JobTypeTofuRun, run.Attempt, run.AgentPoolID
		if run.ClaimedPhase == "apply" {
			mutationWorkspace = run.WorkspaceID
		}
		if pool == nil {
			pool = run.Workspace.AgentPoolID
		}
		timeout = settings.EffectiveWorkspaceRunTimeout(&run.Workspace, limits).Value
		phase, runType, recovery = run.ClaimedPhase, run.ClaimedRunType, run.ClaimRecovery
		active = run.Status == models.RunStatusPlanning || run.Status == models.RunStatusApplying
		if phase != "" {
			active = (phase == "plan" && run.Status == models.RunStatusPlanning) || (phase == "apply" && run.Status == models.RunStatusApplying)
			resolvedType := runnercontract.ExecutableRunType(run.Operation, phase)
			if resolvedType == "" || (runType != "" && runType != resolvedType) {
				active = false
			} else if runType == "" {
				runType = resolvedType
				metadata["claimed_run_type"] = runType
			}
		}
		if recovery && (run.DispatchedAt == nil || phase == "") {
			active = false
		}
		if run.Status == models.RunStatusApplying && run.DispatchedAt == nil {
			active = false
		}
		if run.Attempt == 0 && run.PhaseAttempt == 0 && phase != "" && active {
			metadata["phase_attempt"] = 1
		}
		target, placement = &models.Run{ID: run.ID}, run.Placement
		assignee, what = run.RunnerID, "run"
		if run.Status == models.RunStatusPlanning {
			planRun = &run
		}
		*cacheHint = func(committed *RunnerAgentHandler) *runnercontract.CacheDescriptor {
			return committed.runCacheDescriptorFor(c.Request.Context(), &run)
		}
	default:
		id, err := uuid.Parse(jobID)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid job ID")
			return nil, false
		}
		if h.ansibleJobRepo == nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return nil, false
		}
		job, err := repository.NewAnsibleJobRepository(locked).GetByID(id)
		if err != nil {
			writeRunnerJobReadError(c, err)
			return nil, false
		}
		orgID, kind, attempt, timeout, pool = job.Project.OrganizationID, models.JobTypeAnsibleJob, job.Attempt, limits.Applied(job.TimeoutSeconds, settings.Level(job.TimeoutLevel)).Value, job.AgentPoolID
		recovery, active = job.ClaimRecovery, job.Status == models.AnsibleJobStatusRunning
		target, placement = &models.AnsibleJob{ID: job.ID}, job.Placement
		// No token outlives the maximum of now. The launcher starts its timer with this token, so a job
		// that ran while the maximum was lowered runs under the lower one from here on, and says so.
		if limit := limits.Applied(job.TimeoutSeconds, settings.Level(job.TimeoutLevel)); limit.Value != job.TimeoutSeconds {
			metadata["timeout_seconds"], metadata["timeout_level"] = limit.Value, string(limit.Level)
		}
		imageBound = job.RunImageBound
		assignee, what = job.RunnerID, "job"
		*cacheHint = func(committed *RunnerAgentHandler) *runnercontract.CacheDescriptor {
			// Token issuance can normalize a legacy attempt from zero to one.
			claim := *job
			claim.Attempt = attempt
			// The first token recorded the attempt's decision after the job was read.
			if err := committed.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).
				Select("placement_identity_attempt", "placement_identity").Take(&claim).Error; err != nil {
				return nil
			}
			return committed.ansibleCacheDescriptor(c.Request.Context(), &claim)
		}
	}
	if orgID != jobOrg {
		writeRunnerClaimError(c, repository.ErrClaimConflict)
		return nil, false
	}
	var runner models.Runner
	if err := h.db.First(&runner, "id = ?", runnerID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeRunnerForbidden(c, "launcher identity is unavailable")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return nil, false
	}
	c.Set(middleware.CallingRunnerKey, &runner)
	if !h.authorizePoolScope(c, &runner, orgID, pool, what) {
		return nil, false
	}
	if assignee == nil || *assignee != runner.ID {
		detail := what + " is not assigned to this launcher"
		if expected.Placed {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobClaimStale, "Forbidden", detail)
		} else {
			writeRunnerForbidden(c, detail)
		}
		return nil, false
	}
	if !active {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the job has no active claim")
		return nil, false
	}
	if prepare != nil && !expected.Placed {
		switch err := stillAwaited(c.Request.Context(), h.db, prepare); {
		case errors.Is(err, repository.ErrPreparationNotAwaited):
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", err.Error())
			return nil, false
		case err != nil:
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return nil, false
		}
	}
	if attempt < 0 || (recovery && attempt == 0) {
		writeRunnerClaimError(c, repository.ErrClaimConflict)
		return nil, false
	}
	if attempt == 0 {
		attempt = 1
		metadata["attempt"] = attempt
	}
	actual := runnercontract.JobStartResponse{Attempt: attempt, Phase: phase, RunType: runType}
	if err := validateJobTokenClaim(expected, actual, kind, recovery); err != nil {
		if expected.Placed && errors.Is(err, repository.ErrClaimConflict) {
			jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeJobClaimStale, "Conflict", "the expected claim has changed")
		} else {
			writeRunnerClaimError(c, err)
		}
		return nil, false
	}
	if mutationWorkspace != "" {
		_, guarded, err := repository.NewRunRepository(h.db).RunnerMutationReportHold(c.Request.Context(), mutationWorkspace, jobID, attempt)
		if err != nil {
			writeRunnerJobReadError(c, err)
			return nil, false
		}
		if guarded {
			writePublicationConflict(c, "the admitted mutation already has its original reporter")
			return nil, false
		}
	}
	if phase == "apply" && !expected.Stopped {
		// The launcher counts this timeout from now or, after a restart, again. The sweep waits for the latest.
		metadata["apply_deadline"] = gorm.Expr("GREATEST(apply_deadline, ?)", time.Now().Add(time.Duration(timeout)*time.Second))
	}
	if len(metadata) > 0 {
		if err := h.db.Model(target).Updates(metadata).Error; err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return nil, false
		}
	}
	// Admission (#1276, D1): an attempt without its first token is checked against its customer
	// pool's policy, and a refused one is settled here; an admitted one replays without a check.
	admitted, err := h.attemptAdmitted(kind, jobID, attempt, placement)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	if !admitted {
		message, err := h.admissionRefusal(kind, jobID, orgID, pool)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return nil, false
		}
		if message != "" {
			if err := h.settleRefusal(jobID, runner.ID, attempt, message); err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return nil, false
			}
			*refusal = message
			return nil, true
		}
	}
	if planRun != nil {
		version, err := repository.NewRunRepository(h.db).DecideRunEngineVersion(c.Request.Context(), planRun)
		if err != nil {
			logger.Warnf("Deciding the OpenTofu version of run %s: %v", jobID, err)
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return nil, false
		}
		if version == "" {
			message := repository.RunErrorNoMatchingEngineVersion
			if err := h.settleRefusal(jobID, runner.ID, attempt, message); err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return nil, false
			}
			*refusal = message
			return nil, true
		}
		planRun.EngineVersion = version
	}
	// The run image is fixed at admission (#1276, D1): the first token resolves it and its decision
	// records it, and a later token of the attempt returns the recorded image.
	principal := apikey.JobPrincipal{Kind: kind, JobID: jobID, RunnerID: runner.ID, Attempt: attempt}
	var image, toolchain *runnercontract.JobImage
	switch {
	case prepare != nil:
		// A prepare item's images follow from what its version recorded (D3), so every token of an
		// attempt resolves them again.
		image, toolchain, err = h.preparationImages(c.Request.Context(), prepare, orgID, pool)
		// Before placement, no executor needs to be stopped before settling a missing image.
		if !expected.Placed && errors.Is(err, preparation.ErrNoDefaultImage) {
			message := "preparing the configuration failed: " + err.Error()
			if err := h.settleRefusal(jobID, runner.ID, attempt, message); err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return nil, false
			}
			*refusal = message
			return nil, true
		}
	case placement.IdentityAttempt == attempt && placement.Identity != nil:
		image, err = h.recordedJobImage(placement, pool, orgID, imageBound)
		if imageBound && (errors.Is(err, errImageNotAllowed) || errors.Is(err, errRunImageGone)) {
			if placement.PlacementID == "" && !expected.Placed {
				// The answer to the first token request was lost, and its image cannot be used any more. No
				// executor has reported in and the launcher names no placement, so the attempt ends here with the reason. A plain refusal would
				// leave it open: an admitted attempt can be reported failed only with a job token.
				message := err.Error()
				if err := h.settleRefusal(jobID, runner.ID, attempt, message); err != nil {
					jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
					return nil, false
				}
				*refusal = message
				return nil, true
			}
			err = nil // its placement exists already, so the launcher only attaches to it again
		}
	default:
		image, err = h.jobImage(kind, jobID, pool)
	}
	var identity *runnercontract.Identity
	if err == nil {
		identity, err = h.attemptIdentity(&runner, kind, jobID, pool, attempt, placement, target, image)
	}
	if err != nil {
		var detail string
		switch {
		case errors.Is(err, errImageNotAllowed), errors.Is(err, errRunImageGone), errors.Is(err, repository.ErrBindingNotOffered):
			detail = err.Error()
		case errors.Is(err, preparation.ErrNoDefaultImage), errors.Is(err, repository.ErrPreparationNotAwaited):
			detail = err.Error()
		case errors.Is(err, errIdentityNotApplicable):
			detail = strings.TrimPrefix(err.Error(), errIdentityNotApplicable.Error()+": ")
		default:
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return nil, false
		}
		if !expected.Placed {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
			return nil, false
		}
		if !expected.Stopped {
			jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeJobTokenRefused, "Conflict", detail)
			return nil, false
		}
		// The launcher has confirmed the stop. Complete only the claim and policy refusal
		// established by this transaction. A guarded apply cannot reach this path.
		effect, err := h.settleStoppedTokenRefusal(c, principal, phase, detail)
		if err != nil {
			if !errors.Is(err, errCompletionAnswered) {
				logger.Errorf("Settling the refused job %s: %v", jobID, err)
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			}
			return nil, false
		}
		*refusal, *completed = detail, effect
		return nil, true
	}
	placementSettings, err := h.poolSettings(pool)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	isolated, err := h.requiresIsolation(kind, jobID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	expiresAt := time.Now().Add(time.Duration(timeout)*time.Second + apikey.JobTokenGrace)
	raw, err := h.issueJobToken(c.Request.Context(), orgID, runner.AgentPoolID, principal, expiresAt, time.Duration(timeout)*time.Second)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	var pull *models.ImagePull
	if expected.Placed && placement.IdentityAttempt == attempt && placement.Identity != nil {
		if saved := placement.Identity.ImagePull; saved != nil && !saved.Retrying && !saved.Failed {
			pull = &saved.ImagePull
		}
	}
	return &runnercontract.JobToken{
		Token: raw, JobID: jobID, Attempt: attempt, Phase: phase, RunType: runType,
		ExpiresAt: expiresAt.UTC(), ContractVersion: runnercontract.Version,
		TimeoutSeconds: timeout, Pool: placementSettings, Identity: identity, Image: image, ImagePull: pull,
		Toolchain:         toolchain,
		RequiresIsolation: isolated, Preparation: prepare != nil,
	}, true
}

func (h *RunnerAgentHandler) settleStoppedTokenRefusal(c *gin.Context, principal apikey.JobPrincipal, phase, detail string) (completedClaim, error) {
	return h.completeReportedClaim(c, principal.JobID, JobCompleteRequest{
		Attempt: principal.Attempt, Phase: phase, Status: "failed", ExitCode: 1,
		ErrorMessage: detail, ReportedByLauncher: true, Stopped: true,
	}, principal)
}

func validateJobTokenClaim(expected runnercontract.JobTokenRequest, actual runnercontract.JobStartResponse, kind models.JobType, recovery bool) error {
	identity := expected.Attempt != 0 || expected.Phase != "" || expected.RunType != "" || expected.Placed
	if !identity {
		if recovery {
			return repository.ErrInvalidClaim
		}
		return nil
	}
	if expected.Attempt <= 0 {
		return repository.ErrInvalidClaim
	}
	if kind == models.JobTypeTofuRun {
		if (expected.Phase != "plan" && expected.Phase != "apply") || expected.RunType == "" {
			return repository.ErrInvalidClaim
		}
	} else if expected.Phase != "" || expected.RunType != "" {
		return repository.ErrInvalidClaim
	}
	if expected.Attempt != actual.Attempt || expected.Phase != actual.Phase || expected.RunType != actual.RunType {
		return repository.ErrClaimConflict
	}
	return nil
}

// poolSettings reads what a job's pool says about placing it, or nil when the job names no pool.
func (h *RunnerAgentHandler) poolSettings(poolID *uuid.UUID) (*runnercontract.PoolSettings, error) {
	if poolID == nil {
		return nil, nil //nolint:nilnil // a job without a pool has no placement settings
	}
	var pool models.AgentPool
	if err := h.db.Select("id", "keep_failed_jobs_for", "cpu_limit", "memory_limit", "limits_required", "local_readthrough_disabled").First(&pool, "id = ?", *poolID).Error; err != nil {
		return nil, err
	}
	return &runnercontract.PoolSettings{
		KeepFailedForSeconds: pool.KeepFailedJobsFor, CPULimit: pool.CPULimit, MemoryLimit: pool.MemoryLimit, LimitsRequired: pool.LimitsRequired,
		NoLocalReadthrough: pool.LocalReadthroughDisabled,
	}, nil
}

// jobOrganizationID reads, without a lock, the organization a job belongs to, so the caller can lock
// the organization row before the job row.
func (h *RunnerAgentHandler) jobOrganizationID(jobID string) (uuid.UUID, error) {
	var org struct{ ID uuid.UUID }
	var q *gorm.DB
	switch {
	case isWorkItem(jobID):
		q = h.db.Table("work_items").Scopes(repository.LiveScope("work_items")).Select("organization_id AS id").Where("id = ?", jobID)
	case strings.HasPrefix(jobID, "run-"):
		q = h.db.Table("runs").Select("projects.organization_id AS id").
			Joins("JOIN workspaces ON workspaces.id = runs.workspace_id AND workspaces.deleted_at IS NULL").
			Joins("JOIN projects ON projects.id = workspaces.project_id AND projects.deleted_at IS NULL").
			Where("runs.id = ?", jobID)
	default:
		id, err := uuid.Parse(jobID)
		if err != nil {
			return uuid.Nil, gorm.ErrRecordNotFound
		}
		q = h.db.Table("ansible_jobs").Select("projects.organization_id AS id").
			Joins("JOIN projects ON projects.id = ansible_jobs.project_id AND projects.deleted_at IS NULL").
			Where("ansible_jobs.id = ?", id)
	}
	if err := q.Take(&org).Error; err != nil {
		return uuid.Nil, err
	}
	return org.ID, nil
}

// lockJobOrganization locks the organization row of a job FOR SHARE until h's transaction ends, the first
// lock of a transaction that claims or ends the job: a deletion of the organization expires the job's token and
// then deletes the job, and a claim or a completion changes them in the other order. When the job or its
// organization is gone it locks nothing, and the caller finds the job missing.
func (h *RunnerAgentHandler) lockJobOrganization(jobID string) error {
	orgID, err := h.jobOrganizationID(jobID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the organization of job %s: %w", jobID, err)
	}
	var held []uuid.UUID
	if err := h.db.Model(&models.Organization{}).Clauses(clause.Locking{Strength: "SHARE"}).Where("id = ?", orgID).Pluck("id", &held).Error; err != nil {
		return fmt.Errorf("locking the organization of job %s: %w", jobID, err)
	}
	return nil
}

// lockLiveOrganization locks the organization row FOR SHARE in tx, the first lock of a credential
// handout (#1262, D1), and answers the coded job-deleted refusal when the organization is gone.
func lockLiveOrganization(c *gin.Context, tx *gorm.DB, orgID uuid.UUID) bool {
	var org models.Organization
	err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Select("id").First(&org, "id = ?", orgID).Error
	switch {
	case err == nil:
		return true
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteCodedError(c, http.StatusNotFound, runnercontract.ErrorCodeJobDeleted, "Job not found", "the job's organization was deleted")
	default:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
	}
	return false
}

// issueJobToken stores the job token and, for an apply, moves its attempt's state deadline to one
// hour past the timeout this token gives the launcher, in one transaction. A launcher that restarts
// counts the full timeout again from its new token, so the apply's state may arrive that much later.
func (h *RunnerAgentHandler) issueJobToken(ctx context.Context, orgID uuid.UUID, poolID *uuid.UUID, p apikey.JobPrincipal, expiresAt time.Time, timeout time.Duration) (string, error) {
	var raw string
	err := h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		if _, raw, err = apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil).CreateJobToken(orgID, poolID, p, expiresAt); err != nil {
			return err
		}
		if p.Kind != models.JobTypeTofuRun {
			return nil
		}
		_, err = repository.NewApplyAttemptRepository(tx).ExtendDeadline(ctx, p.JobID, p.Attempt, time.Now().Add(timeout+models.ApplyStateGrace))
		return err
	})
	return raw, err
}
