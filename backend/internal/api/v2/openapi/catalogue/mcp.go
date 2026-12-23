// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package catalogue

// Entry marks a catalogue operation an AI may call, through the MCP server or any other agent
// client. An operation without one is never offered to an AI.
type Entry struct {
	// Description tells an AI what the read returns and when to use it.
	Description string
	// Scope is "caller" for a read relative to the calling token; empty means "tenant".
	Scope string
	// Projection lists the members kept from each resource: id, type, attributes.<name> and
	// relationships.<name>.data. Everything else is dropped, meta.pagination aside. It is an
	// allow-list, so a new attribute stays out of AI answers until someone adds it here, and
	// openapi-gen refuses any member whose path names a variable, value, secret or credential.
	Projection []string
}

var workspaceFields = []string{
	"id", "type",
	"attributes.name", "attributes.description", "attributes.execution-mode", "attributes.locked",
	"attributes.terraform-version", "attributes.resource-count", "attributes.working-directory",
	"attributes.tag-names", "attributes.assessments-enabled", "attributes.source",
	"attributes.created-at", "attributes.updated-at", "attributes.latest-change-at",
	"relationships.project.data", "relationships.organization.data",
}

var runFields = []string{
	"id", "type",
	"attributes.status", "attributes.operation", "attributes.message", "attributes.source",
	"attributes.plan-only", "attributes.refresh-only", "attributes.is-destroy", "attributes.has-changes",
	"attributes.created-at", "attributes.status-timestamps",
	"relationships.workspace.data",
}

var jobFields = []string{
	"id", "type",
	"attributes.name", "attributes.job-type", "attributes.status", "attributes.playbook-name",
	"attributes.source-commit", "attributes.limit", "attributes.tags", "attributes.skip-tags",
	"attributes.diff-mode", "attributes.exit-code", "attributes.error-message",
	"attributes.created-at", "attributes.started-at", "attributes.finished-at",
	"attributes.hosts-total", "attributes.hosts-ok", "attributes.hosts-changed", "attributes.hosts-failed",
	"attributes.hosts-unreachable", "attributes.hosts-skipped", "attributes.hosts-rescued", "attributes.hosts-ignored",
	"relationships.inventory.data", "relationships.playbook.data", "relationships.template.data", "relationships.project.data",
}

// MCP holds the operations an AI may call, by catalogue key. Log text (run logs, job events) is
// not here: whether an AI may read it is the MCP server's decision (#1387).
var MCP = map[string]Entry{
	"get-api-v2-account-details": {
		Description: "The account the token belongs to: username and display name.",
		Scope:       "caller",
		Projection:  []string{"id", "type", "attributes.username", "attributes.name", "attributes.is-service-account"},
	},
	"get-api-v2-organizations": {
		Description: "The organizations this token can see. Use a name from here wherever an organization is asked for.",
		Scope:       "caller",
		Projection:  []string{"id", "type", "attributes.name", "attributes.default-execution-mode", "attributes.created-at"},
	},
	"get-api-v2-organizations-name-workspaces": {
		Description: "The OpenTofu workspaces of an organization, a page at a time, optionally filtered by tags.",
		Projection:  append(append([]string{}, workspaceFields...), "relationships.current-run.data"),
	},
	"get-api-v2-organizations-name-workspaces-workspace_name": {
		Description: "One workspace of an organization, by its name.",
		Projection:  workspaceFields,
	},
	"get-api-v2-workspaces-id": {
		Description: "One workspace, by its ID.",
		Projection:  workspaceFields,
	},
	"get-api-v2-workspaces-id-runs": {
		Description: "The runs of a workspace, newest first, a page at a time.",
		Projection:  runFields,
	},
	"get-api-v2-runs-id": {
		Description: "One run, by its ID: its status, operation and timestamps.",
		Projection:  runFields,
	},
	"get-api-v2-organizations-name-ansible-inventories": {
		Description: "The Ansible inventories of an organization, with their last sync status. Never their variables.",
		Projection: []string{
			"id", "type",
			"attributes.name", "attributes.description", "attributes.inventory-type", "attributes.source",
			"attributes.last-sync-status", "attributes.last-sync-at", "attributes.last-sync-error",
			"attributes.last-sync-hosts-discovered", "attributes.created-at",
			"relationships.project.data",
		},
	},
	"get-api-v2-ansible-inventories-id-hosts": {
		Description: "The hosts of an Ansible inventory, a page at a time. Never their variables.",
		Projection: []string{
			"id", "type",
			"attributes.name", "attributes.hostname", "attributes.port", "attributes.enabled", "attributes.description",
			"relationships.groups.data", "relationships.inventory.data",
		},
	},
	"get-api-v2-organizations-name-ansible-jobs": {
		Description: "The Ansible jobs of an organization, newest first, a page at a time. Never their extra variables.",
		Projection:  jobFields,
	},
	"get-api-v2-ansible-jobs-id": {
		Description: "One Ansible job, by its ID, with its host counts. Never its extra variables.",
		Projection:  jobFields,
	},
}
