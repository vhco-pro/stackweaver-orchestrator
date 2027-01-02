// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	errInvalidRunnerJobID = errors.New("invalid runner job ID")
	// errRunWaitsForLock refuses a run whose workspace a person or another run holds. It is a claim
	// conflict to the launcher.
	errRunWaitsForLock        = fmt.Errorf("the run waits for a lock: %w", repository.ErrClaimConflict)
	errUpgradeAdmissionPaused = errors.New("launcher admission paused for upgrade")
	errClaimOrganizationBusy  = errors.New("job organization is busy")
)

func (h *RunnerAgentHandler) activeClaims(ctx context.Context, runnerID uuid.UUID) []runnercontract.ActiveClaim {
	claims, _ := h.claimInventory(ctx, runnerID)
	return claims
}

// claimInventory is activeClaims with the number of running jobs the launcher is refused.
func (h *RunnerAgentHandler) claimInventory(ctx context.Context, runnerID uuid.UUID) (claims []runnercontract.ActiveClaim, refusals int) {
	if h.db == nil {
		return nil, 0
	}
	claims, refused, err := repository.NewRunnerRepository(h.db).ActiveClaims(ctx, runnerID, settings.RunTimeoutLimits(os.Getenv), settings.SyncTimeoutLimits(os.Getenv))
	if err != nil {
		logger.Warnf("listing active claims for launcher %s failed (%v)", runnerID, err)
		return nil, 0
	}
	for _, claim := range refused {
		if refusedClaimLog.due(claim.JobID+" "+runnerID.String()+" "+claim.Err.Error(), time.Now()) {
			logger.Warnf("Job %s runs on launcher %s, which may no longer claim it (%v). The launcher keeps its other work and leaves the job alone. If nothing runs for the job any more it stays running until someone cancels it", claim.JobID, runnerID, claim.Err)
		}
	}
	return claims, len(refused)
}

// refusedClaimLog repeats the line about a refused job every hour while it lasts, not on every
// heartbeat, so that a job stuck in running stays visible in the log.
var refusedClaimLog = hourlyLog{last: map[string]time.Time{}}

type hourlyLog struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// due reports whether the line about id is to be written now. Entries past their hour are dropped.
func (l *hourlyLog) due(id string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	maps.DeleteFunc(l.last, func(_ string, at time.Time) bool { return now.Sub(at) >= time.Hour })
	if _, logged := l.last[id]; logged {
		return false
	}
	l.last[id] = now
	return true
}

type startedClaim struct {
	runnercontract.JobStartResponse
	kind                models.JobType
	queuedAt, claimedAt *time.Time
}

// startExpectedClaim stores the claim, its usage record and its SQL effects. The caller records queue
// time after its outermost transaction commits.
func (h *RunnerAgentHandler) startExpectedClaim(ctx context.Context, id string, runnerID uuid.UUID, req runnercontract.JobStartRequest) (startedClaim, error) {
	return h.claimExpected(ctx, id, runnerID, req, repository.OpenUsageExecution)
}

// claimForFailure is startExpectedClaim for a report that the start failed: an offer the launcher never
// started is claimed only to be ended, which is no execution and leaves no usage record.
func (h *RunnerAgentHandler) claimForFailure(ctx context.Context, id string, runnerID uuid.UUID, req runnercontract.JobStartRequest) (startedClaim, error) {
	return h.claimExpected(ctx, id, runnerID, req, func(*gorm.DB, string, string, int, uuid.UUID, uuid.UUID) error { return nil })
}

func (h *RunnerAgentHandler) claimExpected(ctx context.Context, id string, runnerID uuid.UUID, req runnercontract.JobStartRequest,
	openUsage func(tx *gorm.DB, kind, workID string, attempt int, organizationID, runnerID uuid.UUID) error,
) (startedClaim, error) {
	kind := models.JobTypeAnsibleJob
	var jobID uuid.UUID
	switch {
	case isWorkItem(id):
		kind = models.JobTypeWorkItem
	case strings.HasPrefix(id, "run-"):
		kind = models.JobTypeTofuRun
	default:
		var err error
		jobID, err = uuid.Parse(id)
		if err != nil {
			return startedClaim{}, errInvalidRunnerJobID
		}
	}
	if h.db == nil {
		return startedClaim{}, errors.New("runner claim storage unavailable")
	}
	if kind == models.JobTypeAnsibleJob && h.ansibleJobRepo == nil {
		return startedClaim{}, errors.New("ansible job service unavailable")
	}
	result := startedClaim{JobStartResponse: runnercontract.JobStartResponse{Status: "started"}, kind: kind}
	err := h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var target any
		var placement models.JobPlacement
		var usageKind string
		var organizationID uuid.UUID
		scoped := *h
		scoped.db = tx
		scoped.jobExecRepo = repository.NewRunnerJobExecutionRepository(tx)
		// Keep the organization first, but leave time for the launcher to retry if a delete holds it.
		lockCtx, cancel := context.WithTimeout(ctx, time.Second)
		guard := scoped
		guard.db = tx.WithContext(lockCtx)
		err := guard.lockJobOrganization(id)
		timedOut := errors.Is(lockCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		cancel()
		if err != nil {
			if timedOut {
				return errClaimOrganizationBusy
			}
			return err
		}
		switch kind {
		case models.JobTypeAnsibleJob:
			job, created, err := repository.NewAnsibleJobRepository(tx).ClaimAttempt(ctx, jobID, runnerID, settings.RunTimeoutLimits(os.Getenv), req, ansible.RenderClaimInventory)
			if err != nil {
				return err
			}
			result.Attempt = job.Attempt
			if !created {
				return nil
			}
			if h.pauseRegistration {
				return errUpgradeAdmissionPaused
			}
			if err := scoped.upsertJobExecution(job, runnerID); err != nil {
				return err
			}
			target, placement = job, job.Placement
			usageKind, organizationID = models.UsageKindAnsibleJob, job.Project.OrganizationID
			result.queuedAt, result.claimedAt = job.QueuedAt, job.StartedAt
		case models.JobTypeWorkItem:
			item, created, err := repository.NewWorkItemRepository(tx).ClaimAttempt(ctx, id, runnerID, req)
			if err != nil {
				return err
			}
			result.Attempt = item.Attempt
			if !created {
				return nil
			}
			if h.pauseRegistration {
				return errUpgradeAdmissionPaused
			}
			if err := ansible.NewWorkItemRuntime(tx, nil, nil).Started(item); err != nil {
				return err
			}
			target, placement = item, item.Placement
			usageKind, organizationID = models.UsageKindSync, item.OrganizationID
			result.queuedAt, result.claimedAt = item.QueuedAt, item.StartedAt
		case models.JobTypeTofuRun:
			run, created, err := repository.NewRunRepository(tx).ClaimAttempt(ctx, id, runnerID, req)
			if err != nil {
				return err
			}
			result.Attempt, result.Phase, result.RunType = run.Attempt, run.ClaimedPhase, run.ClaimedRunType
			if !created {
				return nil
			}
			if h.pauseRegistration {
				return errUpgradeAdmissionPaused
			}
			locked, err := scoped.lockWorkspaceForRun(run)
			if err != nil {
				return err
			}
			if !locked {
				return errRunWaitsForLock
			}
			if err := openApplyAttempt(ctx, tx, run, runnerID); err != nil {
				return err
			}
			target, placement = run, run.Placement
			usageKind, organizationID = run.ClaimedPhase, run.Workspace.Project.OrganizationID
			result.queuedAt, result.claimedAt = run.QueuedAt, run.DispatchedAt
			if result.queuedAt == nil {
				result.queuedAt = &run.CreatedAt
			}
		default:
			return repository.ErrInvalidClaim
		}
		if err := openUsage(tx, usageKind, id, result.Attempt, organizationID, runnerID); err != nil {
			return err
		}
		keys := apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil)
		if err := keys.RevokeJobTokens(kind, id); err != nil {
			return err
		}
		return persistClaimPlacement(tx, target, placement, req.Placement)
	})
	if err != nil {
		return startedClaim{}, err
	}
	return result, nil
}

func persistClaimPlacement(tx *gorm.DB, target any, current models.JobPlacement, report *runnercontract.Placement) error {
	if report == nil {
		return nil
	}
	return tx.Model(target).Omit(clause.Associations).Updates(placementColumns(current, report)).Error
}

func placementColumns(current models.JobPlacement, report *runnercontract.Placement) map[string]any {
	current.Merge(report.ToModel())
	return map[string]any{
		"placement_driver": current.Driver, "placement_placement_id": current.PlacementID,
		"placement_image": current.Image, "placement_image_digest": current.ImageDigest,
		"placement_image_level": current.ImageLevel, "placement_node": current.Node,
	}
}

func writeRunnerClaimError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, errClaimOrganizationBusy):
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "The job organization is busy. Retry the claim.")
	case errors.Is(err, errUpgradeAdmissionPaused):
		jsonapi.WriteCodedError(c, http.StatusServiceUnavailable, "runner-upgrade-admission-paused",
			"Service Unavailable", "New launcher work is paused during this upgrade. Retry after cutover.")
	case errors.Is(err, errInvalidRunnerJobID):
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid job ID")
	case errors.Is(err, repository.ErrInvalidClaim):
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "a complete valid expected claim identity is required")
	case errors.Is(err, repository.ErrClaimForbidden):
		writeRunnerForbidden(c, "this launcher cannot claim the selected job")
	case errors.Is(err, repository.ErrRunWaitsForQueue):
		jsonapi.WriteCodedError(c, http.StatusConflict, "workspace_queue", "Conflict", "The run is waiting for an earlier workspace run.")
	case errors.Is(err, repository.ErrClaimConflict):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "the expected claim is no longer eligible")
	default:
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			logger.Errorf("claiming or ending job %q: %v", c.Param("id"), err)
		}
		writeRunnerJobReadError(c, err)
	}
}

// openApplyAttempt records what the apply that run's new claim started may still write to its
// workspace's state: on the state its plan was made from, until one hour past the run timeout. A
// plan writes no state and has no such record. tx is the claim's transaction, so no claimed apply is
// without its record.
func openApplyAttempt(ctx context.Context, tx *gorm.DB, run *models.Run, launcherID uuid.UUID) error {
	if run.ClaimedPhase != "apply" {
		return nil
	}
	var workspace models.Workspace
	if err := tx.WithContext(ctx).Preload("Project.Organization").Take(&workspace, "id = ?", run.WorkspaceID).Error; err != nil {
		return fmt.Errorf("reading the workspace of the claimed apply: %w", err)
	}
	timeout := time.Duration(settings.EffectiveWorkspaceRunTimeout(&workspace, settings.RunTimeoutLimits(os.Getenv)).Value) * time.Second
	_, err := repository.NewApplyAttemptRepository(tx).Open(ctx, run, workspace.Project.OrganizationID, launcherID, timeout, time.Now())
	return err
}
