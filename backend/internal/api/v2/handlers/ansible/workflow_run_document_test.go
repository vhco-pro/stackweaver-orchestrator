// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/datatypes"
)

// wantMembers checks that r has each attribute with exactly the JSON value given, and that one given as
// "" is absent.
func wantMembers(t *testing.T, where string, r rawResource, want map[string]string) {
	t.Helper()
	for name, value := range want {
		got, ok := r.Attributes[name]
		switch {
		case value == "" && ok:
			t.Errorf("%s: %s is %s, want it absent", where, name, got)
		case value != "" && string(got) != value:
			t.Errorf("%s: %s is %q, want %s", where, name, got, value)
		}
	}
}

func permissions(cancel, relaunch, approve bool) string {
	return fmt.Sprintf(`{"can-cancel":%t,"can-relaunch":%t,"can-approve":%t}`, cancel, relaunch, approve)
}

// AC-13: a run says what it was launched with, by whom, whether a cancel was requested and what the
// caller may do to it, in each of its statuses.
func TestWorkflowRunDocument_Read(t *testing.T) {
	f := setupRunControl(t)
	workflow := f.newWorkflow(t)
	reader := f.newMember(t, nil, "read")
	executor := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, "")
	f.must(t, f.db.Model(&models.User{ID: f.admin}).Updates(map[string]any{"username": "launcher@example.test", "name": "The Launcher"}).Error)
	f.must(t, f.db.Model(&models.User{ID: f.member}).Update("username", "the-canceler").Error)
	inventory, origin, at := uuid.MustParse(f.inventory), uuid.New(), time.Now().Truncate(time.Second)

	for _, tc := range []struct {
		status           string
		canceled         bool // a cancel was requested
		cancel, relaunch bool // what one who may execute can do
	}{
		{models.WorkflowRunPending, false, true, false},
		{models.WorkflowRunRunning, false, true, false},
		{models.WorkflowRunRunning, true, false, false},
		{models.WorkflowRunSuccessful, false, false, true},
		{models.WorkflowRunFailed, false, false, true},
		{models.WorkflowRunCanceled, true, false, true},
	} {
		name := tc.status
		if tc.canceled {
			name += " with a cancel request"
		}
		t.Run(name, func(t *testing.T) {
			full := &models.AnsibleWorkflowJob{
				ID: uuid.New(), WorkflowID: uuid.MustParse(workflow), Name: "documented", Status: tc.status, Limit: "web", InventoryID: &inventory,
				ExtraVars: datatypes.JSON(`{"a": 1, "b": 2}`), LaunchExtraVars: datatypes.JSON(`{"b": 2}`), LaunchedBy: &f.admin, RelaunchedFromID: &origin,
			}
			bare := &models.AnsibleWorkflowJob{ID: uuid.New(), WorkflowID: full.WorkflowID, Name: "bare", Status: tc.status}
			canceledAt, canceledBy := "null", "null"
			if tc.canceled {
				full.CancelRequestedAt, full.CanceledBy = &at, &f.member
				canceledAt, canceledBy = `"`+jsonapi.FormatTime(at)+`"`, `"the-canceler"`
			}
			for _, run := range []*models.AnsibleWorkflowJob{full, bare} {
				f.must(t, f.db.Create(run).Error)
			}
			t.Cleanup(func() { f.db.Delete(&models.AnsibleWorkflowJob{}, "id IN ?", []uuid.UUID{full.ID, bare.ID}) })
			listed := func(user uuid.UUID, id uuid.UUID) rawResource {
				var doc struct {
					Data []rawResource `json:"data"`
				}
				f.must(t, json.Unmarshal(f.call(t, user, http.MethodGet, "/ansible/workflows/"+workflow+"/jobs", "", http.StatusOK), &doc))
				for _, r := range doc.Data {
					if r.ID == id.String() {
						return r
					}
				}
				t.Fatalf("the list has no run %s", id)
				return rawResource{}
			}
			read := func(user uuid.UUID, id uuid.UUID) rawResource {
				run, _ := f.readRun(t, user, id.String())
				return run
			}

			for where, get := range map[string]func(uuid.UUID, uuid.UUID) rawResource{"read": read, "list": listed} {
				run := get(f.admin, full.ID)
				wantMembers(t, where, run, map[string]string{
					"status": `"` + tc.status + `"`, "limit": `"web"`, "launched-by": `"The Launcher"`,
					"extra-vars": `{"a":1,"b":2}`, "launch-extra-vars": `{"b":2}`,
					"cancel-requested-at": canceledAt, "canceled-by": canceledBy, "permissions": permissions(tc.cancel, tc.relaunch, tc.cancel && tc.status == models.WorkflowRunRunning),
				})
				if got := related(t, run, "inventory"); got != f.inventory {
					t.Errorf("%s: the inventory is %q, want %s", where, got, f.inventory)
				}
				if got := related(t, run, "relaunched-from"); got != origin.String() {
					t.Errorf("%s: the origin is %q, want %s", where, got, origin)
				}
				wantMembers(t, where+" by a reader", get(reader, full.ID), map[string]string{
					"extra-vars": `{"a":1,"b":2}`, "launch-extra-vars": `{"b":2}`, "permissions": permissions(false, false, false),
				})
				run = get(f.admin, bare.ID)
				wantMembers(t, where+" of a run that has none of it", run, map[string]string{
					"limit": `""`, "launched-by": "null", "launch-extra-vars": "null", "cancel-requested-at": "null", "canceled-by": "null",
				})
				for _, name := range []string{"inventory", "relaunched-from"} {
					if got := string(run.Relationships[name]); got != `{"data":null}` {
						t.Errorf("%s: %s of a run without it is %q, want null data", where, name, got)
					}
				}
			}
			f.call(t, executor, http.MethodGet, "/ansible/workflow-jobs/"+full.ID.String(), "", http.StatusForbidden)
		})
	}
}

// AC-13: the answer to an action carries the variables for a caller who may read the workflow, and
// leaves them out for one who may only execute it.
func TestWorkflowRunDocument_Actions(t *testing.T) {
	f := setupRunControl(t)
	workflow := f.newWorkflow(t)
	f.approvalNode(t, workflow, "gate")
	f.patchWorkflow(t, workflow, map[string]any{"ask-variables-on-launch": true, "extra-vars": `{"a":1}`})
	launch := workflowDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": map[string]any{"b": 2}}, nil)
	for what, tc := range map[string]struct {
		user             uuid.UUID
		vars, launchVars string
	}{
		"an owner":                   {f.admin, `{"a":1,"b":2}`, `{"b":2}`},
		"a caller who only executes": {f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, ""), "", ""},
	} {
		t.Run(what, func(t *testing.T) {
			act := func(path, body string, code int, want string) string {
				t.Helper()
				var doc runDocument
				f.must(t, json.Unmarshal(f.call(t, tc.user, http.MethodPost, path, body, code), &doc))
				wantMembers(t, path, doc.Data, map[string]string{"extra-vars": tc.vars, "launch-extra-vars": tc.launchVars, "permissions": want})
				return "/ansible/workflow-jobs/" + doc.Data.ID + "/actions/"
			}
			run := act("/ansible/workflows/"+workflow+"/launch", launch, http.StatusCreated, permissions(true, false, true))
			act(run+"cancel", "", http.StatusOK, permissions(false, true, false))
			again := act(run+"relaunch", "", http.StatusCreated, permissions(true, false, true))
			f.call(t, tc.user, http.MethodPost, again+"cancel", "", http.StatusOK)
		})
	}
}

// AC-12: a node cannot run a workflow, and a node keeps the type it was created with.
func TestWorkflowNode_NestedWorkflowsAreRefused(t *testing.T) {
	f := setupRunControl(t)
	workflow := f.newWorkflow(t)
	answer := f.call(t, f.admin, http.MethodPost, "/ansible/workflows/"+workflow+"/nodes",
		workflowDocument(t, "ansible-workflow-nodes", map[string]any{"node-type": "workflow", "identifier": "nested"}, nil), http.StatusUnprocessableEntity)
	if !strings.Contains(string(answer), "Running a workflow inside a workflow is not supported.") {
		t.Errorf("the refusal is %s", answer)
	}
	node := f.approvalNode(t, workflow, "gate")
	f.call(t, f.admin, http.MethodPatch, "/ansible/workflow-nodes/"+node,
		workflowDocument(t, "ansible-workflow-nodes", map[string]any{"node-type": "workflow", "limit": "web"}, nil), http.StatusOK)
	var nodes []models.AnsibleWorkflowNode
	f.must(t, f.db.Where("workflow_id = ?", workflow).Find(&nodes).Error)
	if len(nodes) != 1 || nodes[0].NodeType != models.WorkflowNodeTypeApproval || nodes[0].Limit != "web" {
		t.Errorf("the workflow's nodes are %+v, want the approval alone, with its new limit", nodes)
	}
}

// A step says what its approver should check, how far the sync it requested is and where its output is, and
// links a job that is left when its first was deleted.
func TestWorkflowRunDocument_Steps(t *testing.T) {
	f := setupRunControl(t)
	workflow := f.newWorkflow(t)
	f.create(t, "/ansible/workflows/"+workflow+"/nodes", "ansible-workflow-nodes",
		map[string]any{"node-type": "approval", "identifier": "gate", "approval-message": "Confirm the rollback is ready."}, nil)
	f.templateNode(t, workflow, "play", "")
	run := f.launch(t, workflow)
	left := f.jobsOf(t, run)[0].ID
	f.must(t, f.db.Model(&models.AnsibleWorkflowNodeJob{}).Where("workflow_job_id = ? AND identifier = ?", run, "play").
		Updates(map[string]any{"ansible_job_id": nil, "launched_job_ids": datatypes.NewJSONSlice([]uuid.UUID{uuid.New(), left})}).Error)

	inventory := uuid.MustParse(f.inventory)
	item := &models.WorkItem{Kind: models.WorkItemDynamicSourceSync, OrganizationID: f.orgID, InventoryID: &inventory, Status: models.WorkItemStatusPending}
	f.must(t, f.db.Create(item).Error)
	t.Cleanup(func() { f.db.Delete(&models.WorkItem{}, "id = ?", item.ID) })
	gone := "wi-" + uuid.NewString()
	for identifier, id := range map[string]*string{"sync": &item.ID, "forgotten": &gone} {
		f.must(t, f.db.Create(&models.AnsibleWorkflowNodeJob{
			ID: uuid.New(), WorkflowJobID: uuid.MustParse(run), NodeType: models.WorkflowNodeTypeInventorySync, Identifier: identifier,
			Status: models.WorkflowNodeJobRunning, WorkItemID: id,
		}).Error)
	}

	_, steps := f.readRun(t, f.admin, run)
	wantMembers(t, "the approval", steps["gate"], map[string]string{"approval-message": `"Confirm the rollback is ready."`, "sync-status": "null"})
	wantMembers(t, "the sync", steps["sync"], map[string]string{"approval-message": `""`, "sync-status": `"pending"`})
	wantMembers(t, "the sync whose work item is gone", steps["forgotten"], map[string]string{"sync-status": "null"})
	if got := related(t, steps["sync"], "inventory"); got != f.inventory {
		t.Errorf("the sync names the inventory %q, want %s", got, f.inventory)
	}
	if got := related(t, steps["play"], "job"); got != left.String() {
		t.Errorf("the step links the job %q, want %s, which is left", got, left)
	}

	// One who reads the workflow's project alone may not open the sync history, so the step names no inventory.
	_, steps = f.readRun(t, f.newMember(t, nil, "read"), run)
	wantMembers(t, "the sync for a project reader", steps["sync"], map[string]string{"sync-status": `"pending"`})
	if got, ok := steps["sync"].Relationships["inventory"]; ok {
		t.Errorf("the sync names the inventory %s to a project reader, want none", got)
	}
}
