// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// failStartedClaim ends a claim that did not start, and returns the outcome it stored. It runs only
// after the same transaction acquired the parent start lock.
func failStartedClaim(tx *gorm.DB, id string, req JobCompleteRequest) (models.JobType, metrics.ClaimOutcome, error) {
	now := time.Now()
	switch {
	case isWorkItem(id):
		item, err := repository.NewWorkItemRepository(tx).GetByID(id)
		if err != nil {
			return models.JobTypeWorkItem, "", err
		}
		stored, err := ansible.NewWorkItemRuntime(tx, nil, nil).FinishedStatus(tx.Statement.Context, item, models.WorkItemStatusFailed, req.ErrorMessage, nil)
		return models.JobTypeWorkItem, workItemOutcome(stored), err
	case strings.HasPrefix(id, "run-"):
		var run models.Run
		if err := tx.First(&run, "id = ?", id).Error; err != nil {
			return models.JobTypeTofuRun, "", err
		}
		if err := tx.Model(&run).Omit(clause.Associations).Updates(map[string]any{
			"status": models.RunStatusErrored, "error_message": req.ErrorMessage, "completed_at": now,
		}).Error; err != nil {
			return models.JobTypeTofuRun, "", err
		}
		if err := repository.NewTaskStageRepository(tx).CancelPendingForRun(id); err != nil {
			return models.JobTypeTofuRun, "", fmt.Errorf("canceling unreached task stages of run %s: %w", id, err)
		}
		if err := repository.CloseUsageExecution(tx, []string{models.UsageKindPlan, models.UsageKindApply}, id, req.Attempt); err != nil {
			return models.JobTypeTofuRun, "", err
		}
		runs := repository.NewRunRepository(tx)
		if err := runs.EndUnstartedApply(tx.Statement.Context, run.ID); err != nil {
			return models.JobTypeTofuRun, "", err
		}
		return models.JobTypeTofuRun, metrics.ClaimFailed, runs.ReleaseStateLock(run.WorkspaceID, run.ID)
	default:
		jobID, err := uuid.Parse(id)
		if err != nil {
			return models.JobTypeAnsibleJob, "", errInvalidRunnerJobID
		}
		executions := repository.NewRunnerJobExecutionRepository(tx)
		exec, err := executions.GetByJobID(jobID)
		if err != nil {
			return models.JobTypeAnsibleJob, "", err
		}
		if err := executions.UpdateStatus(exec.ID, models.JobExecutionStatusFailed, req.ErrorMessage); err != nil {
			return models.JobTypeAnsibleJob, "", err
		}
		if err := tx.Model(&models.AnsibleJob{}).Where("id = ?", jobID).Updates(map[string]any{
			"status": models.AnsibleJobStatusFailed, "finished_at": now, "error_message": req.ErrorMessage,
		}).Error; err != nil {
			return models.JobTypeAnsibleJob, "", err
		}
		return models.JobTypeAnsibleJob, metrics.ClaimFailed, repository.CloseUsageExecution(tx, []string{models.UsageKindAnsibleJob}, id, req.Attempt)
	}
}

// maxUnplacedAttempts is how many attempts a job gets when launchers report that they cannot place
// it. A launcher doubles its pause after each, so a job outlasts some 25 minutes of a full or
// failing cluster on a pool's only launcher.
const maxUnplacedAttempts = 10

// requeueUnplacedClaim returns a job its launcher could not place to its pool, for another attempt,
// and reports whether it did: never an apply, not after the last attempt, and no Ansible job with
// events, which has run whatever its launcher says. The launcher's key
// carries the report, so an executor cannot give itself another attempt. Like failStartedClaim it
// runs under the parent start lock.
func requeueUnplacedClaim(tx *gorm.DB, id string, req JobCompleteRequest) (models.JobType, bool, error) {
	switch {
	case req.Attempt >= maxUnplacedAttempts || req.Phase == "apply":
		return "", false, nil
	case isWorkItem(id):
		items := repository.NewWorkItemRepository(tx)
		item, err := items.GetByID(id)
		if err != nil {
			return "", false, err
		}
		if err := tx.Model(item).UpdateColumn("placement_identity", requeuedImagePull(req.ImagePull)).Error; err != nil {
			return "", false, err
		}
		return models.JobTypeWorkItem, true, items.Requeue(item, req.ErrorMessage)
	case strings.HasPrefix(id, "run-"):
		var run models.Run
		if err := tx.First(&run, "id = ?", id).Error; err != nil {
			return "", false, err
		}
		if err := tx.Model(&models.Run{}).Where("id = ?", run.ID).
			Updates(map[string]any{"status": models.RunStatusPending, "runner_id": nil, "dispatched_at": nil, "started_at": nil, "queued_at": time.Now(), "placement_identity": requeuedImagePull(req.ImagePull)}).Error; err != nil {
			return "", false, err
		}
		if err := repository.CloseUsageExecution(tx, []string{models.UsageKindPlan, models.UsageKindApply}, id, req.Attempt); err != nil {
			return "", false, err
		}
		return models.JobTypeTofuRun, true, repository.NewRunRepository(tx).ReleaseStateLock(run.WorkspaceID, run.ID)
	default:
		jobID, err := uuid.Parse(id)
		if err != nil {
			return "", false, errInvalidRunnerJobID
		}
		var events int64
		if err := tx.Model(&models.AnsibleJobEvent{}).Where("job_id = ?", jobID).Count(&events).Error; err != nil {
			return "", false, err
		}
		if events > 0 {
			return "", false, nil
		}
		executions := repository.NewRunnerJobExecutionRepository(tx)
		execution, err := executions.GetByJobID(jobID)
		if err != nil {
			return "", false, err
		}
		if err := executions.UpdateStatus(execution.ID, models.JobExecutionStatusFailed, req.ErrorMessage); err != nil {
			return "", false, err
		}
		if err := tx.Model(&models.AnsibleJob{}).Where("id = ?", jobID).
			Updates(map[string]any{"status": models.AnsibleJobStatusPending, "runner_id": nil, "started_at": nil, "queued_at": time.Now(), "placement_identity": requeuedImagePull(req.ImagePull)}).Error; err != nil {
			return "", false, err
		}
		return models.JobTypeAnsibleJob, true, repository.CloseUsageExecution(tx, []string{models.UsageKindAnsibleJob}, id, req.Attempt)
	}
}

func requeuedImagePull(report *models.ImagePull) any {
	if report == nil {
		return repository.PlacementImagePullColumn(nil)
	}
	return repository.PlacementImagePullColumn(&models.PlacementImagePull{ImagePull: *report, Retrying: true})
}

// updateRunnerAfterClaim counts reservations as well as active work across all engines.
// The runner lock makes the subsequent count observe earlier committed outcomes. It is the one an update
// of the row takes, not a full one: each concurrent claim's new rows refer to the runner and hold its key.
// Its conditional update preserves an offline or errored launcher's state.
func updateRunnerAfterClaim(tx *gorm.DB, runnerID uuid.UUID) error {
	var runner models.Runner
	if err := tx.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).Select("id").First(&runner, "id = ?", runnerID).Error; err != nil {
		return err
	}
	var count int64
	if err := tx.Raw(`SELECT
		(SELECT count(*) FROM ansible_jobs WHERE runner_id = ? AND status IN (?, ?)) +
		(SELECT count(*) FROM runs WHERE runner_id = ? AND status IN (?, ?, ?, ?)) +
		(SELECT count(*) FROM work_items WHERE runner_id = ? AND status IN (?, ?))`,
		runnerID, models.AnsibleJobStatusPending, models.AnsibleJobStatusRunning,
		runnerID, models.RunStatusPending, models.RunStatusPrePlanCompleted, models.RunStatusPlanning, models.RunStatusApplying,
		runnerID, models.WorkItemStatusPending, models.WorkItemStatusRunning).Scan(&count).Error; err != nil {
		return err
	}
	status := models.RunnerStatusBusy
	if count == 0 {
		status = models.RunnerStatusOnline
	}
	return tx.Model(&models.Runner{}).Where("id = ? AND status IN ?", runnerID, []models.RunnerStatus{models.RunnerStatusBusy, models.RunnerStatusOnline}).
		Update("status", status).Error
}
