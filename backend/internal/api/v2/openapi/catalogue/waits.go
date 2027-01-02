// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package catalogue

import "github.com/michielvha/stackweaver/core/models"

// Wait describes how a client waits for the work a write started (#951). It attaches to every
// write-effect POST that answers with Type, or, for SyncOnly, to the .../actions/sync operations
// only, because other writes that answer with those types start no sync and would end on a stale
// status. A status in neither set means the work is still running.
//
// The API publishes no set of terminal statuses, so this list is written by hand. Typed statuses
// and workflow run statuses use their Go constants. TestWaitStatusValuesAreDeclared
// checks the workflow statuses and the inventory and playbook last-sync-status values.
type Wait struct {
	// Type is the JSON:API resource type the write answers with.
	Type string
	// Read is the gin route of the read that is polled; Parameter is its path parameter.
	Read      string
	Parameter string
	// Attribute is the status attribute.
	Attribute string
	Success   []string
	Failure   []string
	// StopWhenConfirmable ends the wait with success when the run awaits confirmation.
	StopWhenConfirmable bool
	SyncOnly            bool
}

func statuses[S ~string](values ...S) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}
	return out
}

// Waits is the committed wait table.
var Waits = []Wait{
	{
		Type: "runs", Read: "/api/v2/runs/:id", Parameter: "id", Attribute: "status",
		Success:             statuses(models.RunStatusApplied, models.RunStatusPlannedAndFinished),
		Failure:             statuses(models.RunStatusErrored, models.RunStatusCancelled, models.RunStatusForceCanceled, models.RunStatusDiscarded),
		StopWhenConfirmable: true,
	},
	{
		Type: "ansible-jobs", Read: "/api/v2/ansible/jobs/:id", Parameter: "id", Attribute: "status",
		Success: statuses(models.AnsibleJobStatusSuccessful),
		Failure: statuses(models.AnsibleJobStatusFailed, models.AnsibleJobStatusError, models.AnsibleJobStatusCanceled),
	},
	{
		Type: "ansible-workflow-jobs", Read: "/api/v2/ansible/workflow-jobs/:id", Parameter: "id", Attribute: "status",
		Success: statuses(models.WorkflowRunSuccessful),
		Failure: statuses(models.WorkflowRunFailed, models.WorkflowRunCanceled),
	},
	{
		Type: "ansible-inventories", Read: "/api/v2/ansible/inventories/:id", Parameter: "id", Attribute: "last-sync-status",
		Success: []string{"successful"}, Failure: []string{"failed", "canceled"}, SyncOnly: true,
	},
	{
		Type: "inventory-sources", Read: "/api/v2/ansible/inventory-sources/:source_id", Parameter: "source_id", Attribute: "status",
		Success:  statuses(models.InventorySourceStatusSuccessful),
		Failure:  statuses(models.InventorySourceStatusFailed, models.InventorySourceStatusCanceled),
		SyncOnly: true,
	},
	{
		Type: "ansible-playbooks", Read: "/api/v2/ansible/playbooks/:id", Parameter: "id", Attribute: "last-sync-status",
		Success: []string{"successful"}, Failure: []string{"failed"}, SyncOnly: true,
	},
}
