// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
)

// InventoryChangeLaunchError is why the last launch an inventory change started was refused.
type InventoryChangeLaunchError struct {
	Message string `json:"message"`
	At      string `json:"at"`
}

func formatInventoryChangeLaunchError(t *models.AnsibleJobTemplate) *InventoryChangeLaunchError {
	if t.InventoryTriggerError == "" || t.InventoryTriggerErrorAt == nil {
		return nil
	}
	return &InventoryChangeLaunchError{Message: t.InventoryTriggerError, At: jsonapi.FormatTime(*t.InventoryTriggerErrorAt)}
}

// inventoryTriggerBefore is the part of a job template, before an edit, that decides what an edit of
// launch-on-inventory-change needs. The zero value stands for a template that is being created.
type inventoryTriggerBefore struct {
	on          bool
	disabled    bool
	inventoryID uuid.UUID
}

func inventoryTriggerOf(t *models.AnsibleJobTemplate) inventoryTriggerBefore {
	return inventoryTriggerBefore{on: t.LaunchOnInventoryChange, disabled: t.Disabled, inventoryID: t.InventoryID}
}

// mayLaunchTemplates reports whether the user may launch the job templates of the project. The
// setting launches jobs as its template, so turning it on takes the permission a launch takes.
func (h *PlaybookHandler) mayLaunchTemplates(ctx context.Context, userID, projectID uuid.UUID) (bool, error) {
	return h.rbacService.CheckAnsibleResourcePermission(ctx, userID, rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobExecute, &projectID)
}

// applyInventoryTrigger holds a job template about to be saved to the rules of
// launch-on-inventory-change (#1398) and returns the columns to write with it. Turning the setting
// on, giving a template that has it another inventory, or re-enabling it needs execute permission
// and a VCS inventory. Each takes the inventory's current applied state as the baseline
// and clear the last refusal, so nothing launches for a state that already existed. It writes the
// response and returns false on a refusal.
func (h *PlaybookHandler) applyInventoryTrigger(c *gin.Context, t *models.AnsibleJobTemplate, before inventoryTriggerBefore, mayLaunch bool) (map[string]any, bool) {
	arranged := t.LaunchOnInventoryChange && (!before.on || t.InventoryID != before.inventoryID)
	enabled := t.LaunchOnInventoryChange && before.disabled && !t.Disabled
	if !arranged && !enabled {
		if before.on && (!t.LaunchOnInventoryChange || t.Disabled) {
			return map[string]any{"inventory_trigger_sync_id": nil}, true
		}
		return nil, true
	}
	if !mayLaunch {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Launch when the inventory changes needs permission to launch jobs from this template")
		return nil, false
	}
	inventory, err := h.templateRepo.TriggerInventory(t.InventoryID)
	if apierror.StateMutationConflict(c, err) {
		return nil, false
	}
	if err != nil {
		logger.Warnf("Job template %s: %v", t.ID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	if inventory.Type != models.InventoryTypeVCS {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Launch when the inventory changes needs a VCS inventory")
		return nil, false
	}
	t.InventoryTriggerCommit, t.InventoryTriggerDigest, t.InventoryTriggerSource = inventory.AppliedCommit, inventory.AppliedContentDigest, inventory.AppliedSource
	t.InventoryTriggerError, t.InventoryTriggerErrorAt = "", nil
	return map[string]any{
		"inventory_trigger_commit": t.InventoryTriggerCommit, "inventory_trigger_digest": t.InventoryTriggerDigest,
		"inventory_trigger_source": t.InventoryTriggerSource, "inventory_trigger_sync_id": nil, "inventory_trigger_error": "", "inventory_trigger_error_at": nil,
	}, true
}
