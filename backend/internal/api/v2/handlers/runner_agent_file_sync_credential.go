// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"fmt"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// fileSyncCredential is the cloud credential the inventory of a claimed file sync names, for the
// executor, nil when it names none (#1320, D3). It is refused with ansible.ErrInvalidInput for a claim
// on a customer pool or by a launcher with the in-process driver, whose placement and token rule out
// both, and for a credential the inventory may no longer use.
func (h *RunnerAgentHandler) fileSyncCredential(ctx context.Context, item *models.WorkItem, inventory *models.AnsibleInventory) (*runnercontract.InventoryCommand, error) {
	if inventory.CredentialID == nil {
		return nil, nil //nolint:nilnil // the inventory has no credential
	}
	if item.AgentPoolID == nil {
		return nil, fmt.Errorf("the file sync %s runs on no pool", item.ID)
	}
	var pool models.AgentPool
	if err := h.db.WithContext(ctx).Select("id", "kind").First(&pool, "id = ?", *item.AgentPoolID).Error; err != nil {
		return nil, fmt.Errorf("loading the pool of %s: %w", item.ID, err)
	}
	if !pool.IsHosted() {
		return nil, fmt.Errorf("a VCS inventory with a credential syncs on hosted capacity only; request a sync again: %w", ansible.ErrInvalidInput)
	}
	if item.Placement.Driver == runnercontract.DriverInProcess {
		return nil, fmt.Errorf("%s: %w", runnercontract.IsolationRefusal, ansible.ErrInvalidInput)
	}
	return h.workItems.WithContext(ctx).FileSyncCredential(inventory)
}

// requiresIsolation reports whether the job gets a stored cloud credential, which it may share with no
// other job of its launcher (#1320, D5).
func (h *RunnerAgentHandler) requiresIsolation(kind models.JobType, jobID string) (bool, error) {
	if kind != models.JobTypeWorkItem {
		return false, nil
	}
	var n int64
	err := h.db.Model(&models.WorkItem{}).
		Joins("JOIN ansible_inventories ON ansible_inventories.id = work_items.inventory_id AND "+repository.LiveScopeSQL("ansible_inventories", "ansible_inventories")).
		Where("work_items.id = ? AND work_items.kind = ? AND ansible_inventories.credential_id IS NOT NULL", jobID, models.WorkItemInventoryFileSync).
		Count(&n).Error
	if err != nil {
		return false, fmt.Errorf("reading the credential of the inventory of %s: %w", jobID, err)
	}
	return n > 0, nil
}
