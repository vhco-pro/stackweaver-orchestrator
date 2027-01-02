// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package catalogue

// Route names one operation by its method and gin path.
type Route struct {
	Method string
	Path   string
}

// Effects is the hand classification of writes (#951). Every DELETE is destructive without being
// listed. Every operation whose path has an /actions/ segment is in exactly one of the two lists,
// so a new action stops generation until someone decides what it does. Any other write may be
// listed as destructive; an unlisted one is a plain write.
type Effects struct {
	// Destructive operations delete, discard, stop or override work or access that the same
	// command cannot restore. A client sends them only with an explicit confirmation.
	Destructive []Route
	// Write lists the actions that change something without destroying it.
	Write []Route
	// Conditional lists writes that are destructive for a call whose body, or whose target,
	// holds a value at a JSON pointer.
	Conditional []Condition
}

// Condition makes one write destructive for the calls that match it.
type Condition struct {
	Method string
	Path   string
	// Pointer is a JSON pointer into the request body, or into the target's read when Target.
	Pointer string
	// Value is the JSON text of the value that makes the call destructive.
	Value string
	// Target reads the pointer from the resolved target instead of the body.
	Target bool
}

// Classified is the committed classification.
var Classified = Effects{
	Destructive: []Route{
		{"POST", "/api/v2/runs/:id/actions/discard"},
		{"POST", "/api/v2/runs/:id/actions/cancel"},
		{"POST", "/api/v2/runs/:id/actions/force-cancel"},
		{"POST", "/api/v2/runs/:id/actions/force-execute"},
		{"POST", "/api/v2/ansible/jobs/:id/actions/cancel"},
		{"POST", "/api/v2/ansible/workflow-jobs/:id/actions/cancel"},
		{"POST", "/api/v2/deleted-organizations/:id/actions/purge"},
		{"POST", "/api/v2/deleted-projects/:id/actions/purge"},
		{"POST", "/api/v2/deleted-workspaces/:id/actions/purge"},
		// Activating the staged key retires the current key.
		{"POST", "/api/v2/vcs-connections/:id/actions/activate-key"},
		{"POST", "/api/v2/workspaces/:id/actions/force-unlock"},
		{"POST", "/api/v2/workspaces/:id/actions/safe-delete"},
		{"POST", "/api/v2/organizations/:name/workspaces/:workspace_name/actions/safe-delete"},
		{"POST", "/api/v2/admin/users/:id/actions/revoke_admin"},
		// The old token stops working.
		{"POST", "/api/v2/authentication-tokens/:id/actions/rotate"},
		{"POST", "/api/v2/runners/:id/actions/drain"},
		{"POST", "/api/v2/task-stages/:id/actions/override"},
		{"POST", "/api/v2/ansible/schedules/:schedule_id/actions/disable"},
		// Minting a new organization or team token revokes the one before it.
		{"POST", "/api/v2/organizations/:name/authentication-token"},
		{"POST", "/api/v2/teams/:id/authentication-token"},
		// Runs an arbitrary module on every host of the inventory.
		{"POST", "/api/v2/ansible/inventories/:id/actions/run-command"},
		// Ends the workflow at its approval.
		{"POST", "/api/v2/ansible/workflow-node-jobs/:id/deny"},
		// Replaces the workspace's current state.
		{"POST", "/api/v2/workspaces/:id/state-versions"},
		// OpenTofu stops managing the removed resource.
		{"POST", "/api/v2/workspaces/:id/state-versions/remove-resource"},
	},
	Write: []Route{
		{"POST", "/api/v2/admin/audit-events/actions/verify"},
		{"POST", "/api/v2/admin/users/:id/actions/grant_admin"},
		{"POST", "/api/v2/ansible/inventories/:id/actions/sync"},
		{"POST", "/api/v2/ansible/inventory-sources/:source_id/actions/sync"},
		{"POST", "/api/v2/ansible/jobs/:id/actions/relaunch"},
		{"POST", "/api/v2/ansible/workflow-jobs/:id/actions/relaunch"},
		{"POST", "/api/v2/deleted-organizations/:id/actions/restore"},
		{"POST", "/api/v2/deleted-projects/:id/actions/restore"},
		{"POST", "/api/v2/deleted-workspaces/:id/actions/restore"},
		{"POST", "/api/v2/organizations/:name/vcs-connections/actions/scan-host-keys"},
		{"POST", "/api/v2/vcs-connections/:id/actions/test"},
		{"POST", "/api/v2/ansible/playbooks/:id/actions/sync"},
		{"POST", "/api/v2/ansible/schedules/:schedule_id/actions/enable"},
		{"POST", "/api/v2/ansible/schedules/:schedule_id/actions/run-now"},
		{"POST", "/api/v2/notification-configurations/:id/actions/verify"},
		{"POST", "/api/v2/organizations/:name/ansible/playbooks/actions/bulk-import"},
		{"POST", "/api/v2/organizations/:name/ansible/playbooks/actions/find-or-create"},
		// Counts what the organization stores now; it deletes nothing.
		{"POST", "/api/v2/organizations/:name/storage/actions/measure"},
		{"POST", "/api/v2/runs/:id/actions/apply"},
		{"POST", "/api/v2/workspaces/:id/actions/lock"},
		{"POST", "/api/v2/workspaces/:id/actions/unlock"},
	},
	Conditional: []Condition{
		// A destroy run removes every resource of its workspace: it asks when it is created and
		// when its plan is applied. Every other apply carries out a plan already reviewed.
		{Method: "POST", Path: "/api/v2/runs", Pointer: "/data/attributes/is-destroy", Value: "true"},
		{Method: "POST", Path: "/api/v2/runs/:id/actions/apply", Pointer: "/data/attributes/is-destroy", Value: "true", Target: true},
		// Relaunching an ad hoc job repeats the original module invocation.
		{Method: "POST", Path: "/api/v2/ansible/jobs/:id/actions/relaunch", Pointer: "/data/attributes/job-type", Value: `"adhoc"`, Target: true},
	},
}
