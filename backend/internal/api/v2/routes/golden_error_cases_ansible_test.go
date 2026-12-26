// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The constructed-inventory 409 (#1171): a constructed inventory takes its hosts and groups
// from its build alone, so a hand-made host, group, membership, move or source is refused
// (checkHandMadeWrite in core/services/ansible/inventory.go).

const constructedInventorySummary = "The inventory is constructed: its hosts and groups come from its build."

// constructedInventory is a constructed inventory in the case's copy, shaped as a build leaves
// one (derivedOnlyInventory in the handler tests): host is a member of group, group hangs under
// parent, and loose has no parent and no members.
type constructedInventory struct {
	id, host, group, parent, loose string
}

func newConstructedInventory(t *testing.T, w *writeRun) constructedInventory {
	t.Helper()
	var seeded models.AnsibleInventory
	if err := w.db.First(&seeded, "id = ?", w.id("inventories")).Error; err != nil {
		t.Fatalf("read the seeded inventory: %v", err)
	}
	orgID := seeded.OrganizationID
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: orgID, Name: "golden-constructed", Type: models.InventoryTypeConstructed}
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: inv.ID, Name: "web1", Enabled: true}
	parent := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inv.ID, Name: "all_web"}
	group := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inv.ID, Name: "web", ParentID: &parent.ID}
	loose := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inv.ID, Name: "loose"}
	for _, row := range []any{inv, host, parent, group, loose} {
		if err := w.db.Create(row).Error; err != nil {
			t.Fatalf("create %T in the case's copy: %v", row, err)
		}
	}
	if err := w.db.Exec("INSERT INTO ansible_inventory_host_groups (ansible_inventory_host_id, ansible_inventory_group_id) VALUES (?, ?)", host.ID, group.ID).Error; err != nil {
		t.Fatalf("create the membership: %v", err)
	}
	return constructedInventory{id: inv.ID.String(), host: host.ID.String(), group: group.ID.String(), parent: parent.ID.String(), loose: loose.ID.String()}
}

func constructedCase(route string, request func(t *testing.T, w *writeRun, c constructedInventory) *http.Request) errorCase {
	return errorCase{
		route: route, name: "constructed-inventory", summary: constructedInventorySummary, status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return request(t, w, newConstructedInventory(t, w))
		},
	}
}

func init() {
	registerErrorCases(
		constructedCase("POST /api/v2/ansible/inventories/:id/hosts", func(t *testing.T, w *writeRun, c constructedInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+c.id+"/hosts",
				document("ansible-hosts", map[string]any{"name": "web2", "hostname": "10.0.1.13", "port": 22, "enabled": true}))
		}),
		constructedCase("POST /api/v2/ansible/inventories/:id/groups", func(t *testing.T, w *writeRun, c constructedInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+c.id+"/groups",
				document("ansible-groups", map[string]any{"name": "webservers-eu"}))
		}),
		constructedCase("PATCH /api/v2/ansible/groups/:id", func(t *testing.T, w *writeRun, c constructedInventory) *http.Request {
			// Moving the loose group under another group.
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/groups/"+c.loose,
				related(document("ansible-groups", map[string]any{}), "parent", "ansible-groups", c.parent))
		}),
		constructedCase("POST /api/v2/ansible/hosts/:id/groups/:group_id", func(t *testing.T, w *writeRun, c constructedInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/hosts/"+c.host+"/groups/"+c.loose, nil)
		}),
		constructedCase("POST /api/v2/ansible/inventories/:id/sources", func(t *testing.T, w *writeRun, c constructedInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+c.id+"/sources",
				document("inventory-sources", map[string]any{"name": "custom-source", "source-type": "custom"}))
		}),
	)
}

// The connection settings 422 (#1626): a machine credential refuses a become user, a method, a port, a
// key or a passphrase that no job could use, and names the attribute.
func init() {
	const name, summary = "invalid-connection-settings", "The credential's become user, become method, port, private key or passphrase is not usable; the source names the attribute."
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/credentials", name: name, summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/credentials"),
					document("ansible-credentials", map[string]any{"name": "golden-refused", "credential-type": "ssh", "ssh-become-user": "not an account"}))
			},
		},
		errorCase{
			route: "PATCH /api/v2/ansible/credentials/:id", name: name, summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/credentials/:id"),
					document("ansible-credentials", map[string]any{"ssh-port": 70000}))
			},
		},
	)
}

// The refusals of launch prompts (#1118): the seeded template and workflow prompt for nothing, so a
// value that changes one of theirs is refused where the request holds it.
func init() {
	const name = "value-not-prompted"
	const summary = "The job template does not prompt for a value the request changes; each error's source names the value."
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/ansible/job-templates/:id/launch", name: name, summary: summary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/job-templates/:id/launch"),
					document("ansible-jobs", map[string]any{"limit": "golden-refused", "extra-vars": map[string]any{"golden_refused": "1.4.2"}}))
			},
		},
		errorCase{
			route: "POST /api/v2/ansible/workflows/:id/launch", name: name,
			summary: "The workflow does not prompt for the variables the request changes; the source names the attribute.", status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/workflows/:id/launch"),
					document("ansible-workflow-jobs", map[string]any{"extra-vars": map[string]any{"golden_refused": "1.4.2"}}))
			},
		},
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/schedules", name: name, summary: summary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/schedules"),
					document("schedules", map[string]any{
						"name": "golden-refused", "schedule-type": "job_template", "job-template-id": w.id("job-templates"),
						"cron-expression": "30 3 * * 1-5", "timezone": "Europe/Brussels", "config": map[string]any{"limit": "golden-refused"},
					}))
			},
		},
		errorCase{
			route: "PATCH /api/v2/ansible/workflow-nodes/:id", name: name, summary: summary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+ansibleSeededNode(t, w),
					document("ansible-workflow-nodes", map[string]any{"limit": "golden-refused", "tags": "golden-refused"}))
			},
		},
	)
}

// The refusals of the two actions on a workflow run (#1602).
func init() {
	canceled := func(t *testing.T, w *writeRun, run string) {
		t.Helper()
		w.mustSend(t, w.jsonRequest(t, http.MethodPost, run+"/actions/cancel", nil))
	}
	// withoutTeams takes the caller, an owner until now, out of every team of the case's database copy.
	withoutTeams := func(t *testing.T, w *writeRun) {
		t.Helper()
		if err := w.db.Exec("DELETE FROM team_members").Error; err != nil {
			t.Fatalf("take the caller's teams: %v", err)
		}
	}
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/ansible/workflow-jobs/:id/actions/cancel", name: "run-ended",
			summary: "The run has already ended successful or failed.", status: http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				step := ansibleAwaitingApproval(t, w)
				var run string
				if err := w.db.Raw("SELECT workflow_job_id::text FROM ansible_workflow_node_jobs WHERE id = ?", step).Scan(&run).Error; err != nil {
					t.Fatalf("read the run of the step: %v", err)
				}
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/workflow-node-jobs/"+step+"/approve", nil))
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/workflow-jobs/"+run+"/actions/cancel", nil)
			},
		},
		errorCase{
			route: "POST /api/v2/ansible/workflow-jobs/:id/actions/relaunch", name: "run-not-ended",
			summary: "The run is still queued or running.", status: http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/workflow-jobs/"+ansibleGatedRun(t, w)+"/actions/relaunch", nil)
			},
		},
		errorCase{
			route: "POST /api/v2/ansible/workflow-jobs/:id/actions/relaunch", name: "value-not-prompted",
			summary: "The original launch sent variables that differ from the workflow's own, and the workflow no longer prompts for them.", status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				workflow := "/api/v2/ansible/workflows/" + ansibleGatedWorkflow(t, w)
				prompts := func(on bool) {
					w.mustSend(t, w.jsonRequest(t, http.MethodPatch, workflow, document("ansible-workflows", map[string]any{"ask-variables-on-launch": on})))
				}
				prompts(true)
				run := "/api/v2/ansible/workflow-jobs/" + ansibleCreated(t, w, workflow+"/launch",
					document("ansible-workflow-jobs", map[string]any{"extra-vars": map[string]any{"release": "1.4.2"}}))
				canceled(t, w, run)
				prompts(false)
				return w.jsonRequest(t, http.MethodPost, run+"/actions/relaunch", nil)
			},
		},
		errorCase{
			route: "POST /api/v2/ansible/workflow-jobs/:id/actions/cancel", name: "not-permitted",
			summary: "The caller may not run the workflow.", status: http.StatusForbidden,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				run := "/api/v2/ansible/workflow-jobs/" + ansibleGatedRun(t, w)
				withoutTeams(t, w)
				return w.jsonRequest(t, http.MethodPost, run+"/actions/cancel", nil)
			},
		},
		errorCase{
			route: "POST /api/v2/ansible/workflow-jobs/:id/actions/relaunch", name: "not-permitted",
			summary: "The caller may not run the workflow, or may not send a variable that the run uses.", status: http.StatusForbidden,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				run := "/api/v2/ansible/workflow-jobs/" + ansibleGatedRun(t, w)
				canceled(t, w, run)
				withoutTeams(t, w)
				return w.jsonRequest(t, http.MethodPost, run+"/actions/relaunch", nil)
			},
		},
	)
}
