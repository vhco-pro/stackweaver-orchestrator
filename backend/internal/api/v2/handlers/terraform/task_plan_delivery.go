// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"context"
	"errors"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func (h *RunHandlerV2) SetTaskPlanAccessRepo(tasks *repository.RunTaskRepository) {
	h.taskPlanRepo = tasks
}

func (h *RunHandlerV2) checkScopedTaskPlan(ctx context.Context, token string, run *models.Run, result *models.TaskResult) (TaskPlanTokenClaims, error) {
	return checkScopedTaskPlan(ctx, h.taskPlanRepo, token, run, result)
}

func checkScopedTaskPlan(ctx context.Context, tasks *repository.RunTaskRepository, token string, run *models.Run, result *models.TaskResult) (TaskPlanTokenClaims, error) {
	claims, ok := scopedTaskClaims(token)
	if !ok || result.TaskStage == nil || result.TaskStage.Status != models.TaskStageStatusRunning || result.Terminal() ||
		claims.ResultID != result.ID || claims.StageID != result.TaskStageID || claims.RunID != run.ID ||
		result.TaskStage.RunID != run.ID || claims.WorkspaceID != run.WorkspaceID {
		return claims, repository.ErrPrivatePlanUnavailable
	}
	if result.TaskStage.Stage == models.TaskStagePrePlan {
		if claims.Purpose == "callback" {
			return claims, nil
		}
		return claims, repository.ErrPrivatePlanUnavailable
	}
	digest, err := runtask.PlanContentDigest(run)
	if err != nil || digest != claims.PlanSHA256 || claims.Purpose != runtask.EffectivePlanData(result.PlanData) {
		return claims, errors.Join(repository.ErrPrivatePlanUnavailable, err)
	}
	if claims.Purpose == models.TaskPlanStructure {
		return claims, nil
	}
	if tasks == nil {
		return claims, repository.ErrPrivatePlanUnavailable
	}
	grant, err := runtask.PrivatePlanGrant(ctx, tasks, run, result)
	if err != nil {
		return claims, err
	}
	if grant.Revision != claims.GrantRevision || grant.DestinationRevision != claims.DestinationRevision {
		return claims, repository.ErrPrivatePlanUnavailable
	}
	return claims, nil
}
