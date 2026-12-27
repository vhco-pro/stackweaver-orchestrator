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

// The credential type 422 (#991): the documents are checked when they are saved, and the source names the
// member.
func init() {
	const name, summary = "invalid-credential-type", "The type's name, inputs or injectors are not valid; the source names the member."
	refused := map[string]any{"injectors": map[string]any{"env": map[string]any{"ANSIBLE_CONFIG": "{{ token }}"}}}
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/credential-types", name: name, summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/credential-types"),
					document("ansible-credential-types", map[string]any{"name": "golden-refused", "injectors": refused["injectors"]}))
			},
		},
		errorCase{
			route: "PATCH /api/v2/ansible/credential-types/:id", name: name, summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/credential-types/:id"), document("ansible-credential-types", refused))
			},
		},
		errorCase{
			route: "PATCH /api/v2/ansible/credential-types/:id", name: "credential-type-in-use", status: http.StatusConflict,
			summary: "Credentials use the type, so its inputs cannot change.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/credential-types/:id"),
					document("ansible-credential-types", map[string]any{"inputs": map[string]any{}}))
			},
		},
		errorCase{
			route: "DELETE /api/v2/ansible/credential-types/:id", name: "credential-type-in-use", status: http.StatusConflict,
			summary: "Credentials use the type, so it cannot be deleted.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/credential-types/:id"), nil)
			},
		},
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/credentials", name: "invalid-custom-inputs", status: http.StatusUnprocessableEntity,
			summary: "An input of a custom credential is unknown, missing or not valid for its field; the source names the field.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/credentials"),
					related(document("ansible-credentials", map[string]any{
						"name": "golden-refused", "credential-type": "custom", "inputs": map[string]any{"address": "https://monitoring.example.test"},
					}), "credential-type", "ansible-credential-types", w.id("credential-types")))
			},
		},
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/credentials", name: "credential-type-changed", status: http.StatusConflict,
			summary: "The inputs of the credential type changed after inputs-version was read, so the values may be meant for other fields. Nothing is stored.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/credentials"),
					related(document("ansible-credentials", map[string]any{
						"name": "golden-refused", "credential-type": "custom", "inputs-version": "0000000000000000",
						"inputs": map[string]any{"address": "https://monitoring.example.test"},
					}), "credential-type", "ansible-credential-types", w.id("credential-types")))
			},
		},
		errorCase{
			route: "PATCH /api/v2/ansible/credentials/:id", name: "credential-type-changed", status: http.StatusConflict,
			summary: "The inputs of the credential type changed after inputs-version was read, so the values may be meant for other fields. Nothing is stored.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				credential := dataID(t, w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/credentials"),
					related(document("ansible-credentials", map[string]any{
						"name": "golden-custom", "credential-type": "custom",
						"inputs": map[string]any{"address": "https://monitoring.example.test", "token": "golden-write-token"},
					}), "credential-type", "ansible-credential-types", w.id("credential-types")))))
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/credentials/"+credential,
					document("ansible-credentials", map[string]any{
						"inputs-version": "0000000000000000", "inputs": map[string]any{"address": "https://monitoring.example.org"},
					}))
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
	unsettledJob := func(t *testing.T, w *writeRun) string {
		t.Helper()
		job, run := ansibleLaunched(t, w), ansibleGatedRun(t, w)
		for _, change := range []string{
			"UPDATE ansible_workflow_jobs SET status = 'running' WHERE id = @run",
			"UPDATE ansible_workflow_node_jobs SET status = 'running', launched_job_ids = jsonb_build_array(CAST(@job AS text)) WHERE workflow_job_id = @run",
			"UPDATE ansible_jobs SET status = 'successful', workflow_job_id = @run WHERE id = @job",
		} {
			if err := w.db.Exec(change, map[string]any{"job": job, "run": run}).Error; err != nil {
				t.Fatalf("leaving the job's step unsettled: %v", err)
			}
		}
		return job
	}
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
			route: "DELETE /api/v2/ansible/jobs/:id", name: "job-unfinished",
			summary: "The job is pending, running or still stopping after cancellation.", status: http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/jobs/"+ansibleLaunched(t, w), nil)
			},
		},
		errorCase{
			route: "DELETE /api/v2/ansible/job-templates/:id", name: "jobs-unfinished",
			summary: "A job of the template is pending, running or still stopping after cancellation.", status: http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				ansibleLaunched(t, w)
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/job-templates/:id"), nil)
			},
		},
		errorCase{
			route: "DELETE /api/v2/ansible/jobs/:id", name: "step-not-settled",
			summary: "The job has ended, and the step of the workflow run that launched it has yet to take its result. Try again once the step has ended, usually after a few seconds.",
			status:  http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/jobs/"+unsettledJob(t, w), nil)
			},
		},
		errorCase{
			route: "DELETE /api/v2/ansible/job-templates/:id", name: "step-not-settled",
			summary: "A workflow step has yet to collect the result of a job of the template.",
			status:  http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				unsettledJob(t, w)
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/job-templates/:id"), nil)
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

// The refusals of a provisioning callback, and of a relaunch of the job one started (#1647).
func init() {
	const callback, relaunch = "POST /api/v2/ansible/job-templates/:id/callback", "POST /api/v2/ansible/jobs/:id/actions/relaunch"
	registerErrorCases(
		errorCase{
			route: callback, name: "no-single-host",
			summary: "The calling address is not the address of exactly one enabled host, and no refresh can add it.", status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				caller := ansibleCallback(t, w)
				// The seeded inventory can refresh, so an unknown host would wait. Two hosts at one address never match.
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/inventories/:id/hosts"),
					document("ansible-hosts", map[string]any{"name": "golden-same-address", "hostname": caller.address})))
				return caller.json(t)
			},
		},
		errorCase{
			route: callback, name: "key-refused",
			summary: "The key is wrong, or the template takes no provisioning callbacks.", status: http.StatusForbidden,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				caller := ansibleCallback(t, w)
				caller.key = "golden-refused"
				return caller.json(t)
			},
		},
		errorCase{
			route: callback, name: "template-not-found", summary: "The job template does not exist.", status: http.StatusNotFound,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				caller := ansibleCallback(t, w)
				req := caller.json(t)
				req.URL.Path = "/api/v2/ansible/job-templates/00000000-0000-4000-8000-000000000000/callback"
				return req
			},
		},
		errorCase{
			route: callback, name: "connection-variables",
			summary: "A variable of the template, or of a variable set it uses, sets how its jobs connect.", status: http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				caller := ansibleCallback(t, w)
				w.mustSend(t, w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/job-templates/:id"),
					document("ansible-job-templates", map[string]any{"extra-vars": map[string]any{"ansible_port": 2222}})))
				return caller.json(t)
			},
		},
		errorCase{
			route: callback, name: "template-disabled", summary: "The job template is disabled.", status: http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				caller := ansibleCallback(t, w)
				ansibleStored(t, w, "UPDATE ansible_job_templates SET disabled = true WHERE id = ?", w.id("job-templates"))
				return caller.json(t)
			},
		},
		errorCase{
			route: callback, name: "pool-not-usable",
			summary: "The agent pool of the job template, its project or its organization does not let the project use it.", status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				caller := ansibleCallback(t, w)
				// As after an edit of the pool: the template cannot be given a pool its project may not use.
				ansibleStored(t, w, "DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ?", w.id("agent-pools"))
				ansibleStored(t, w, "UPDATE agent_pools SET organization_scoped = false WHERE id = ?", w.id("agent-pools"))
				ansibleStored(t, w, "UPDATE ansible_job_templates SET agent_pool_id = ?, identity_binding_id = NULL WHERE id = ?", w.id("agent-pools"), w.id("job-templates"))
				return caller.json(t)
			},
		},
		errorCase{
			route: callback, name: "identity-not-offered",
			summary: "The agent pool does not offer the identity binding of the job.", status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				caller := ansibleCallback(t, w)
				// As after an edit of the project's pool: the template cannot be given a binding its pool does not offer.
				ansibleStored(t, w, "UPDATE ansible_job_templates SET agent_pool_id = (SELECT id FROM agent_pools WHERE kind = 'hosted' AND organization_id = (SELECT organization_id FROM agent_pools WHERE id = ?)), identity_binding_id = ? WHERE id = ?",
					w.id("agent-pools"), w.id("identity-bindings"), w.id("job-templates"))
				return caller.json(t)
			},
		},
		errorCase{
			route: relaunch, name: "callback-job",
			summary: "A provisioning callback started the job, so it belongs to the host that called.", status: http.StatusConflict,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				job := dataID(t, w.mustSend(t, ansibleCallback(t, w).json(t)))
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/jobs/"+job+"/actions/relaunch", nil)
			},
		},
	)
}

// ansibleStored puts a row in a state that a request reaches only through a later edit of something else.
func ansibleStored(t *testing.T, w *writeRun, statement string, values ...any) {
	t.Helper()
	if err := w.db.Exec(statement, values...).Error; err != nil {
		t.Fatalf("preparing the refusal: %v", err)
	}
}

// The negative forks refusals (#1607): job template writes answer 422 and direct launches and Run
// Command answer 400, each with a source.pointer to /data/attributes/forks.
func init() {
	const name = "negative-forks"
	const summary = "Forks must be 0 or greater; the source names the attribute."
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/job-templates", name: name, summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := document("ansible-job-templates", map[string]any{"name": "golden-refused", "forks": -1})
				related(doc, "playbook", "ansible-playbooks", w.id("playbooks"))
				related(doc, "inventory", "ansible-inventories", w.id("inventories"))
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/job-templates"), doc)
			},
		},
		errorCase{
			route: "PATCH /api/v2/ansible/job-templates/:id", name: name, summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/job-templates/:id"),
					document("ansible-job-templates", map[string]any{"forks": -1}))
			},
		},
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/jobs", name: name, summary: summary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := document("ansible-jobs", map[string]any{"name": "golden-refused", "forks": -1})
				related(doc, "playbook", "ansible-playbooks", w.id("playbooks"))
				related(doc, "inventory", "ansible-inventories", w.id("inventories"))
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/jobs"), doc)
			},
		},
		errorCase{
			route: "POST /api/v2/ansible/inventories/:id/actions/run-command", name: name, summary: summary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/inventories/:id/actions/run-command"),
					document("ansible-jobs", map[string]any{"module": "ping", "forks": -1}))
			},
		},
	)
}
