// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/placement"
	"github.com/michielvha/stackweaver/core/models"
)

// placementsType is the JSON:API type of a run's placement record.
const placementsType = "placements"

// formatRunPlacement renders a run's placement record. It is its own resource, beside the run,
// because the run resource is the TFE wire contract and does not change shape (#933, D13).
func formatRunPlacement(run *models.Run) jsonapi.Resource[placement.Attributes] {
	return jsonapi.Resource[placement.Attributes]{
		ID:   run.ID,
		Type: placementsType,
		Attributes: placement.WithImagePull(placement.FromModel(run.VisibleAttempt(), run.Placement), run.Placement,
			run.Status == models.RunStatusPending || run.Status == models.RunStatusPrePlanCompleted ||
				run.Status == models.RunStatusPlanning || run.Status == models.RunStatusApplying, run.Status == models.RunStatusErrored),
	}
}

// GetPlacement returns where a run's latest attempt ran: the driver, the container id or pod name,
// the image and digest and the level it came from, the identity binding and the node (#933, D4,
// AC77). Anyone who may read the run may read it.
//
// GET /api/v2/runs/:id/placement
func (h *RunHandlerV2) GetPlacement(c *gin.Context) {
	run, ok := h.authorizeRun(c, c.Param("id"), "read")
	if !ok {
		return
	}
	doc := formatRunPlacement(run)
	if doc.Attributes.ImagePull == "" && run.RunnerID == nil &&
		(run.Status == models.RunStatusPending || run.Status == models.RunStatusPrePlanCompleted) {
		item, err := h.runRepo.WithContext(c.Request.Context()).ActiveConfigurationCapture(run.ID)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Could not read the configuration capture")
			return
		}
		if item != nil {
			doc.Attributes.ImagePull = placement.WorkItemImagePull(item)
		}
	}
	waiting := run.RunnerID == nil && (run.Status == models.RunStatusPending || run.Status == models.RunStatusPrePlanCompleted || run.Status == models.RunStatusApplying)
	doc.Attributes = placement.WithQueue(h.runRepo.HostedQueueAt, doc.Attributes, run.AgentPoolID, run.CreatedAt, waiting)
	// The lock does not hold a saved plan that nobody has confirmed, and neither does an ended apply.
	unconfirmed := run.SavePlan && run.SavedPlanConfirmedAt == nil
	var writes bool
	if (waiting || run.Status == models.RunStatusPending) && !unconfirmed {
		op, err := h.runRepo.LifecycleOperation(run)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not read what the run does")
			return
		}
		writes = op.WritesState()
	}
	if writes && run.Workspace.Locked {
		doc.Attributes.QueueReason = placement.QueueReasonWorkspaceLocked
	}
	if run.Status == models.RunStatusPending && doc.Attributes.QueueReason != placement.QueueReasonWorkspaceLocked {
		positions, err := h.runRepo.WithContext(c.Request.Context()).QueuePositions([]string{run.ID})
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Could not read the workspace queue")
			return
		}
		if pos := positions[run.ID]; pos.Ahead > 0 {
			doc.Attributes.QueueReason = placement.QueueReasonWorkspaceQueue
			doc.Attributes.BlockedByRun = pos.Blocker
		}
	}
	next := writes && doc.Attributes.QueueReason != placement.QueueReasonWorkspaceLocked && doc.Attributes.BlockedByRun == ""
	if next || run.HoldsState && run.Status != models.RunStatusApplying {
		hold, err := h.runRepo.EndedApplyHold(c.Request.Context(), run.WorkspaceID)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Could not read what holds the workspace")
			return
		}
		doc.Attributes = placement.WithApplyHold(doc.Attributes, hold)
	}
	jsonapi.WriteDocument(c, http.StatusOK, doc)
}
