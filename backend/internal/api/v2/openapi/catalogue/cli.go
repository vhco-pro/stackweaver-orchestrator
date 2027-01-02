// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package catalogue

// Rename settles a clash the command name derivation cannot (#951): it replaces an operation's
// command words, or the flag name of one of its inputs (by input name) or body fields (by JSON
// pointer). An empty input flag leaves it out of the CLI. Conventions: the ID-addressed form of a
// destructive pair keeps the verb with -by-id
// appended; the organization token commands are organization-token; the whole-registry delete is
// registry module delete-all; a body field named like a global flag gets a prefix naming its
// resource. A rename that matches nothing stops generation.
type Rename struct {
	Key     string
	Command []string
	Flags   map[string]string
}

// Renames is the committed rename list.
var Renames = []Rename{
	// The inventory sync action already uses the generated history command's prefix.
	{Key: "get-api-v2-ansible-inventories-id-syncs", Command: []string{"ansible", "inventory", "sync-history", "list"}},
	// The organization token commands.
	{Key: "post-api-v2-organizations-name-authentication-token", Command: []string{"organization-token", "create"}, Flags: map[string]string{"token": "token-kind"}},
	{Key: "delete-api-v2-organizations-name-authentication-token", Command: []string{"organization-token", "delete"}, Flags: map[string]string{"token": "token-kind"}},
	// Log requests use the same bearer authentication as the other CLI commands.
	{Key: "get-api-v2-runs-id-logs", Flags: map[string]string{"token": ""}},
	// The whole-registry delete.
	{Key: "delete-api-v2-organizations-name-registry-modules", Command: []string{"registry", "module", "delete-all"}},
	// The ID-addressed form of a destructive pair.
	{Key: "delete-api-v2-projects-id", Command: []string{"project", "delete-by-id"}},
	{Key: "delete-api-v2-registry-providers-id", Command: []string{"registry-provider", "delete-by-id"}},
	{Key: "delete-api-v2-teams-id", Command: []string{"team", "delete-by-id"}},
	{Key: "delete-api-v2-workspaces-id", Command: []string{"workspace", "delete-by-id"}},
	{Key: "post-api-v2-workspaces-id-actions-safe-delete", Command: []string{"workspace", "safe-delete-by-id"}},
	// Variable set routes also served under the organization take the same {id}: the forms cannot
	// be told apart, so the organization-scoped form appends -in-org.
	{Key: "get-api-v2-organizations-name-varsets-id", Command: []string{"varset", "show-in-org"}},
	{Key: "patch-api-v2-organizations-name-varsets-id", Command: []string{"varset", "update-in-org"}},
	{Key: "delete-api-v2-organizations-name-varsets-id", Command: []string{"varset", "delete-in-org"}},
	{Key: "get-api-v2-organizations-name-varsets-id-relationships-vars", Command: []string{"varset", "vars", "list-in-org"}},
	{Key: "get-api-v2-organizations-name-varsets-id-relationships-vars-variable_id", Command: []string{"varset", "vars", "show-in-org"}},
	{Key: "post-api-v2-organizations-name-varsets-id-relationships-vars", Command: []string{"varset", "vars", "create-in-org"}},
	{Key: "patch-api-v2-organizations-name-varsets-id-relationships-vars-variable_id", Command: []string{"varset", "vars", "update-in-org"}},
	{Key: "delete-api-v2-organizations-name-varsets-id-relationships-vars-variable_id", Command: []string{"varset", "vars", "delete-in-org"}},
	{Key: "post-api-v2-organizations-name-varsets-id-relationships-projects", Command: []string{"varset", "project", "create-in-org"}},
	{Key: "delete-api-v2-organizations-name-varsets-id-relationships-projects", Command: []string{"varset", "project", "delete-in-org"}},
	{Key: "post-api-v2-organizations-name-varsets-id-relationships-workspaces", Command: []string{"varset", "workspace", "create-in-org"}},
	{Key: "delete-api-v2-organizations-name-varsets-id-relationships-workspaces", Command: []string{"varset", "workspace", "delete-in-org"}},
	// The relationship form of a project's tag bindings answers as /projects/{id}/tag-bindings does on
	// GET, and its PATCH replaces the whole set where the other form's merges into it.
	{Key: "get-api-v2-projects-id-relationships-tag-bindings", Command: []string{"project", "tag-binding", "list-relationships"}},
	{Key: "patch-api-v2-projects-id-relationships-tag-bindings", Command: []string{"project", "tag-binding", "replace"}},
	// The organization's upcoming runs across schedules, beside one schedule's.
	{Key: "get-api-v2-organizations-name-ansible-schedules-upcoming-runs", Command: []string{"ansible", "schedule", "upcoming-run", "list-in-org"}},
	// A body field named like the global --address flag.
	{Key: "post-api-v2-workspaces-id-state-versions-remove-resource", Flags: map[string]string{"/data/attributes/address": "resource-address"}},
	// The workspace path ID and the SSH key in the body identify different resources.
	{Key: "patch-api-v2-workspaces-id-relationships-ssh-key", Flags: map[string]string{"/data/attributes/id": "ssh-key-id"}},
}
