// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

const relaunchPath = "/actions/relaunch"

func (f *runControlFixture) patchWorkflow(t *testing.T, workflowID string, attrs map[string]any) {
	t.Helper()
	f.call(t, f.admin, http.MethodPatch, "/ansible/workflows/"+workflowID, workflowDocument(t, "ansible-workflows", attrs, nil), http.StatusOK)
}

// launchWith launches the workflow as user with variables, and returns the run.
func (f *runControlFixture) launchWith(t *testing.T, user uuid.UUID, workflowID string, vars map[string]any) string {
	t.Helper()
	body := workflowDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": vars}, nil)
	return createdResource(t, http.StatusCreated, f.call(t, user, http.MethodPost, "/ansible/workflows/"+workflowID+"/launch", body, http.StatusCreated)).ID
}

// relaunch relaunches a run as user, which must answer want, and returns the answer.
func (f *runControlFixture) relaunch(t *testing.T, user uuid.UUID, runID string, want int) []byte {
	t.Helper()
	return f.call(t, user, http.MethodPost, "/ansible/workflow-jobs/"+runID+relaunchPath, "", want)
}

// refusedRelaunch relaunches a run as user and wants the whole answer to be one error, without a pointer
// or a name of a variable.
func (f *runControlFixture) refusedRelaunch(t *testing.T, user uuid.UUID, runID string, status int, title, detail string) {
	t.Helper()
	f.wantRefusal(t, f.relaunch(t, user, runID, status), status, title, detail)
}

// wantRefusal wants the whole answer to be one error with this detail and no pointer.
func (f *runControlFixture) wantRefusal(t *testing.T, answer []byte, status int, title, detail string) {
	t.Helper()
	want := fmt.Sprintf(`{"errors":[{"detail":%q,"status":"%d","title":%q}]}`, detail, status, title)
	var got any
	f.must(t, json.Unmarshal(answer, &got))
	if document, err := json.Marshal(got); err != nil || string(document) != want {
		t.Errorf("the refusal is %s (%v), want %s", document, err, want)
	}
}

func variables(t *testing.T, column []byte) map[string]any {
	t.Helper()
	var vars map[string]any
	if err := json.Unmarshal(column, &vars); err != nil {
		t.Fatalf("decoding the variables %q: %v", column, err)
	}
	return vars
}

// AC-05: a relaunch runs the workflow as it is now with what the original launch submitted.
func TestWorkflowRelaunch_RunsTheCurrentWorkflowWithTheSubmittedVariables(t *testing.T) {
	f := setupRunControl(t)
	workflow := f.newWorkflow(t)
	f.approvalNode(t, workflow, "gate")
	f.patchWorkflow(t, workflow, map[string]any{"ask-variables-on-launch": true, "extra-vars": `{"region":"default","size":"default"}`})
	submitted := map[string]any{"region": "submitted"}
	original := f.launchWith(t, f.admin, workflow, submitted)
	f.approve(t, original, "gate")

	f.patchWorkflow(t, workflow, map[string]any{"extra-vars": `{"region":"changed","size":"changed"}`, "limit": "web"})
	f.must(t, f.db.Model(&models.AnsibleWorkflow{}).Where("id = ?", workflow).Update("inventory_id", f.inventory).Error)
	f.approvalNode(t, workflow, "added")

	id := createdResource(t, http.StatusCreated, f.relaunch(t, f.member, original, http.StatusCreated)).ID
	if id == original {
		t.Fatal("the relaunch answered the original run")
	}
	run := f.storedRun(t, id)
	if got, want := variables(t, run.ExtraVars), (map[string]any{"region": "submitted", "size": "changed"}); !reflect.DeepEqual(got, want) {
		t.Errorf("the relaunched run holds the variables %v, want %v", got, want)
	}
	if got := variables(t, run.LaunchExtraVars); !reflect.DeepEqual(got, submitted) {
		t.Errorf("the relaunched run stores %v as submitted, want %v", got, submitted)
	}
	if run.InventoryID == nil || run.InventoryID.String() != f.inventory || run.Limit != "web" {
		t.Errorf("the relaunched run has the inventory %v and the limit %q, want the workflow's current %s and web", run.InventoryID, run.Limit, f.inventory)
	}
	if run.RelaunchedFromID == nil || run.RelaunchedFromID.String() != original || run.LaunchedBy == nil || *run.LaunchedBy != f.member {
		t.Errorf("the relaunched run names the origin %v and the launcher %v, want %s and %s", run.RelaunchedFromID, run.LaunchedBy, original, f.member)
	}
	_, steps := f.readRun(t, f.admin, id)
	if got, want := slices.Sorted(maps.Keys(steps)), []string{"added", "gate"}; !slices.Equal(got, want) {
		t.Errorf("the relaunched run has the steps %v, want %v", got, want)
	}
}

// AC-05: a run from before the submitted variables were stored relaunches with none, and a relaunch
// queues behind another run.
func TestWorkflowRelaunch_OfAnOldRunQueues(t *testing.T) {
	f := setupRunControl(t)
	workflow, original := f.heldWorkflow(t)
	f.approve(t, original, "gate")
	f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("id = ?", original).Update("launch_extra_vars", nil).Error)
	f.launch(t, workflow)
	run := f.storedRun(t, createdResource(t, http.StatusCreated, f.relaunch(t, f.admin, original, http.StatusCreated)).ID)
	if run.Status != models.WorkflowRunPending || len(variables(t, run.LaunchExtraVars)) != 0 {
		t.Errorf("the relaunched run is %q with %s submitted, want pending with nothing", run.Status, run.LaunchExtraVars)
	}
}

// replayedVariable is how a relaunch refers to a variable the caller may not send.
const replayedVariable = "the run uses an extra variable that Ansible reads itself or that holds a template expression, which is not accepted"

// workflowWithForeignTemplate is a workflow whose one node runs a template of another project of the
// organization, and that project.
func (f *runControlFixture) workflowWithForeignTemplate(t *testing.T) (string, uuid.UUID) {
	t.Helper()
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "relaunch-" + uuid.NewString()[:8]}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project.ID, Name: project.Name, PlaybookPath: "site.yml", SourceMode: "cached"}
	template := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: project.ID, PlaybookID: playbook.ID, InventoryID: uuid.MustParse(f.inventory), Name: project.Name}
	for _, row := range []any{project, playbook, template} {
		f.must(t, f.db.Create(row).Error)
	}
	workflow := f.newWorkflow(t)
	t.Cleanup(func() { // the runs hold jobs of the project
		f.db.Where("workflow_id = ?", workflow).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("workflow_id = ?", workflow).Delete(&models.AnsibleWorkflowNode{})
		f.db.Where("project_id = ?", project.ID).Delete(&models.AnsibleJob{})
		f.db.Where("id = ?", template.ID).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
		f.db.Where("id = ?", project.ID).Delete(&models.Project{})
	})
	f.create(t, "/ansible/workflows/"+workflow+"/nodes", "ansible-workflow-nodes",
		map[string]any{"node-type": "job_template", "identifier": "play"}, map[string]string{"job-template": template.ID.String()})
	return workflow, project.ID
}

// AC-05: a relaunch is refused for a run that has not ended, and wherever a launch would be.
func TestWorkflowRelaunch_Refusals(t *testing.T) {
	f := setupRunControl(t)
	wantRuns := func(t *testing.T, workflow string, want int64) {
		t.Helper()
		var got int64
		f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("workflow_id = ?", workflow).Count(&got).Error)
		if got != want {
			t.Errorf("the workflow has %d runs, want %d", got, want)
		}
	}

	t.Run("a run that has not ended", func(t *testing.T) {
		workflow, running := f.heldWorkflow(t)
		queued := f.launch(t, workflow)
		for _, run := range []string{running, queued} {
			if answer := string(f.relaunch(t, f.admin, run, http.StatusConflict)); !strings.Contains(answer, "has not ended") {
				t.Errorf("the refusal is %s, want it to say that the run has not ended", answer)
			}
		}
		wantRuns(t, workflow, 2)
	})
	t.Run("a variable the workflow no longer asks for", func(t *testing.T) {
		workflow := f.newWorkflow(t)
		f.approvalNode(t, workflow, "gate")
		f.patchWorkflow(t, workflow, map[string]any{"ask-variables-on-launch": true})
		vars := map[string]any{"region": "submitted"}
		run := f.launchWith(t, f.admin, workflow, vars)
		f.approve(t, run, "gate")
		f.patchWorkflow(t, workflow, map[string]any{"ask-variables-on-launch": false})
		f.refusedRelaunch(t, f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, ""), run, http.StatusBadRequest, "Bad Request",
			"the variables of the original launch need ask-variables-on-launch on the workflow")
		wantRuns(t, workflow, 1)
	})
	t.Run("a variable only an editor may send", func(t *testing.T) {
		workflow := f.newWorkflow(t)
		f.approvalNode(t, workflow, "gate")
		f.patchWorkflow(t, workflow, map[string]any{"ask-variables-on-launch": true})
		executor := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, "")
		plain := f.launchWith(t, f.admin, workflow, map[string]any{"region": "submitted"})
		f.approve(t, plain, "gate")
		again := createdResource(t, http.StatusCreated, f.relaunch(t, executor, plain, http.StatusCreated)).ID
		f.approve(t, again, "gate")
		run := f.launchWith(t, f.admin, workflow, map[string]any{"ansible_connection": "local"})
		f.approve(t, run, "gate")
		f.refusedRelaunch(t, executor, run, http.StatusForbidden, "Forbidden", replayedVariable+" without permission to edit what you launch")
		wantRuns(t, workflow, 3)

		// A run that is still active is refused for that, whatever its launch sent.
		active := f.launchWith(t, f.admin, workflow, map[string]any{"ansible_connection": "local"})
		for _, status := range []string{models.WorkflowRunRunning, models.WorkflowRunPending} {
			f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("id = ?", active).Update("status", status).Error)
			f.refusedRelaunch(t, executor, active, http.StatusConflict, "Conflict", "the workflow run has not ended; cancel it or wait for it to end")
		}
		wantRuns(t, workflow, 4)
	})
	t.Run("a stored variable only an editor of the template may send", func(t *testing.T) {
		workflow, _ := f.workflowWithForeignTemplate(t)
		executor := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, "")
		run := f.launchWith(t, executor, workflow, nil)
		f.succeed(t, f.jobsOf(t, run)[0].ID)
		for _, row := range []struct {
			model any
			where string
		}{{&models.AnsibleWorkflowNode{}, "workflow_id = ?"}, {&models.AnsibleWorkflow{}, "id = ?"}} {
			f.must(t, f.db.Model(row.model).Where(row.where, workflow).Update("extra_vars", `{"ansible_connection":"local"}`).Error)
			f.refusedRelaunch(t, executor, run, http.StatusForbidden, "Forbidden", replayedVariable+" without permission to edit what you launch")
			f.must(t, f.db.Model(row.model).Where(row.where, workflow).Update("extra_vars", nil).Error)
		}
		wantRuns(t, workflow, 1)
	})
	t.Run("a caller who may only read", func(t *testing.T) {
		workflow, run := f.heldWorkflow(t)
		f.approve(t, run, "gate")
		f.relaunch(t, f.newMember(t, nil, "read"), run, http.StatusForbidden)
		wantRuns(t, workflow, 1)
	})
	t.Run("a caller who lost a template", func(t *testing.T) {
		workflow, project := f.workflowWithForeignTemplate(t)
		user, level := f.newMember(t, nil, "write"), "write"
		var team models.TeamMember
		f.must(t, f.db.First(&team, "user_id = ?", user).Error)
		access := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.TeamID, ProjectID: project, Access: &level}
		f.must(t, f.db.Create(access).Error)

		run := f.launchWith(t, user, workflow, nil)
		f.succeed(t, f.jobsOf(t, run)[0].ID)
		f.must(t, f.db.Delete(access).Error)
		f.relaunch(t, user, run, http.StatusForbidden)
		wantRuns(t, workflow, 1)
	})
	t.Run("a run that is not there", func(t *testing.T) {
		f.relaunch(t, f.admin, uuid.NewString(), http.StatusNotFound)
		f.relaunch(t, f.admin, "nonsense", http.StatusBadRequest)
	})
}

// A launch or relaunch by a caller who may not read the workflow is refused without the names of its
// variables and nodes. One who may read it is told them.
func TestWorkflowLaunch_RefusalForACallerWhoMayNotRead(t *testing.T) {
	f := setupRunControl(t)
	executor := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, "")
	reader := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true, ReadAnsibleJobTemplates: true}, "")
	workflow, _ := f.workflowWithForeignTemplate(t)
	ended := f.launchWith(t, executor, workflow, nil)
	f.succeed(t, f.jobsOf(t, ended)[0].ID)
	launch := func(t *testing.T, user uuid.UUID, status int) []byte {
		t.Helper()
		return f.call(t, user, http.MethodPost, "/ansible/workflows/"+workflow+"/launch", "", status)
	}

	for name, row := range map[string]struct {
		model any
		where string
	}{
		"a variable the node stores":     {&models.AnsibleWorkflowNode{}, "workflow_id = ?"},
		"a variable the workflow stores": {&models.AnsibleWorkflow{}, "id = ?"},
	} {
		t.Run(name, func(t *testing.T) {
			f.must(t, f.db.Model(row.model).Where(row.where, workflow).Update("extra_vars", `{"ansible_connection":"local"}`).Error)
			defer func() { f.must(t, f.db.Model(row.model).Where(row.where, workflow).Update("extra_vars", nil).Error) }()
			f.wantRefusal(t, launch(t, executor, http.StatusForbidden), http.StatusForbidden, "Forbidden", replayedVariable+" without permission to edit what you launch")
			if answer := string(launch(t, reader, http.StatusForbidden)); !strings.Contains(answer, "ansible_connection") {
				t.Errorf("the refusal for a reader is %s, want it to name the variable", answer)
			}
		})
	}
	t.Run("a node that cannot be launched", func(t *testing.T) {
		other := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgID, Name: "refusal-" + uuid.NewString()[:8]}
		f.must(t, f.db.Create(other).Error)
		t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.AnsibleInventory{}) })
		nodes := f.db.Model(&models.AnsibleWorkflowNode{}).Where("workflow_id = ?", workflow)
		f.must(t, nodes.Update("inventory_id", other.ID).Error)
		const nameless = "the workflow cannot be launched as it is now; a member who may read it is told why"
		f.wantRefusal(t, launch(t, executor, http.StatusConflict), http.StatusConflict, "Conflict", nameless)
		f.refusedRelaunch(t, executor, ended, http.StatusConflict, "Conflict", nameless)
		if answer := string(launch(t, reader, http.StatusConflict)); !strings.Contains(answer, `node \"play\"`) {
			t.Errorf("the refusal for a reader is %s, want it to name the node", answer)
		}
	})
	t.Run("a stored variable, whatever the caller sends", func(t *testing.T) {
		f.must(t, f.db.Model(&models.AnsibleWorkflowNode{}).Where("workflow_id = ?", workflow).Update("inventory_id", nil).Error)
		f.patchWorkflow(t, workflow, map[string]any{"ask-variables-on-launch": true})
		stored := f.db.Model(&models.AnsibleWorkflow{}).Where("id = ?", workflow)
		f.must(t, stored.Update("extra_vars", `{"region":"{{ lookup('env', 'HOME') }}"}`).Error)
		defer func() {
			f.must(t, f.db.Model(&models.AnsibleWorkflow{}).Where("id = ?", workflow).Updates(map[string]any{"extra_vars": nil, "ask_variables_on_launch": false}).Error)
		}()
		for _, sent := range []map[string]any{{}, {"other": "west"}, {"region": "west"}} {
			body := workflowDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": sent}, nil)
			answer := f.call(t, executor, http.MethodPost, "/ansible/workflows/"+workflow+"/launch", body, http.StatusForbidden)
			f.wantRefusal(t, answer, http.StatusForbidden, "Forbidden", replayedVariable+" without permission to edit what you launch")
		}
		body := workflowDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": map[string]any{"region": "west"}}, nil)
		f.call(t, reader, http.MethodPost, "/ansible/workflows/"+workflow+"/launch", body, http.StatusCreated)
	})
	t.Run("a variable the caller sends", func(t *testing.T) {
		body := workflowDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": map[string]any{"ansible_connection": "local"}}, nil)
		answer := string(f.call(t, executor, http.MethodPost, "/ansible/workflows/"+workflow+"/launch", body, http.StatusForbidden))
		if !strings.Contains(answer, "ansible_connection") || !strings.Contains(answer, "/data/attributes/extra-vars") {
			t.Errorf("the refusal is %s, want it to name and point at what the caller sent", answer)
		}
	})
}

// Without the workflow's prompt flag, a launch by a caller who may not read the workflow takes no
// variable: the answer is the same for one the workflow stores with that value, with another or not at
// all. One who may read it can send the workflow's own values.
func TestWorkflowLaunch_WithoutThePromptForACallerWhoMayNotRead(t *testing.T) {
	f := setupRunControl(t)
	executor := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, "")
	reader := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true, ReadAnsibleJobTemplates: true}, "")
	workflow, _ := f.workflowWithForeignTemplate(t)
	launch := func(t *testing.T, user uuid.UUID, vars map[string]any, want int) string {
		t.Helper()
		body := workflowDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": vars}, nil)
		return string(f.call(t, user, http.MethodPost, "/ansible/workflows/"+workflow+"/launch", body, want))
	}
	store := func(t *testing.T, vars string) {
		t.Helper()
		f.must(t, f.db.Model(&models.AnsibleWorkflow{}).Where("id = ?", workflow).Update("extra_vars", vars).Error)
	}
	var want string
	for name, stored := range map[string]string{
		"the same value": `{"region":"west"}`, "another value": `{"region":"east"}`, "no such variable": `{}`,
		"a variable only an editor may send": `{"region":"{{ lookup('env', 'HOME') }}"}`,
	} {
		t.Run(name, func(t *testing.T) {
			store(t, stored)
			got := launch(t, executor, map[string]any{"region": "west"}, http.StatusBadRequest)
			if want == "" {
				want = got
			}
			if got != want || !strings.Contains(got, "ask-variables-on-launch") {
				t.Errorf("the answer is %s, want the one every stored value gets: %s", got, want)
			}
		})
	}
	store(t, `{"region":"west"}`)
	t.Run("a relaunch", func(t *testing.T) {
		run := createdResource(t, http.StatusCreated, []byte(launch(t, reader, map[string]any{"region": "west"}, http.StatusCreated))).ID
		f.succeed(t, f.jobsOf(t, run)[0].ID)
		f.refusedRelaunch(t, executor, run, http.StatusBadRequest, "Bad Request", "the variables of the original launch need ask-variables-on-launch on the workflow")
		f.relaunch(t, reader, run, http.StatusCreated)
	})
	t.Run("no variables", func(t *testing.T) {
		launch(t, executor, map[string]any{}, http.StatusCreated)
	})
}
