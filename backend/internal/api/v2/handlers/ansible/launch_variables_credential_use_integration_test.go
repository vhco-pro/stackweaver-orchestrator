// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Variables Ansible reads itself, and template expressions, decide how a job connects and runs, so
// sending them to a job template that holds credentials takes credential read beside permission to
// edit. Plain variables stay open to everyone who may launch, and what a workflow already stores
// keeps running.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestLaunchVariables

//go:build integration

package ansible

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/datatypes"
)

// assertVariablesRefused requires the refusal of variables sent to a template that holds credentials,
// not any other 403.
func assertVariablesRefused(t *testing.T, what string, code int, body []byte) {
	t.Helper()
	if code != http.StatusForbidden || !bytes.Contains(body, []byte("for a job template that holds credentials without permission to use credentials in its project")) {
		t.Errorf("%s = %d, want the refusal for a template that holds credentials (%s)", what, code, body)
	}
}

func TestLaunchVariables_ForATemplateThatHoldsCredentials(t *testing.T) {
	f := setupCredentialUse(t)
	f.promptForEverything(t)
	workflow := &models.AnsibleWorkflow{
		ID: uuid.New(), OrganizationID: f.org, ProjectID: f.projectID, Name: "credvars-" + uuid.NewString()[:8], AllowSimultaneous: true, AskVariablesOnLaunch: true,
	}
	template := f.template
	node := &models.AnsibleWorkflowNode{
		ID: uuid.New(), WorkflowID: workflow.ID, NodeType: models.WorkflowNodeTypeJobTemplate, Identifier: "play", JobTemplateID: &template,
	}
	// Registered before the rows exist, so a seed that fails half way leaves nothing behind.
	t.Cleanup(func() {
		nodes := f.db.Model(&models.AnsibleWorkflowNode{}).Select("id").Where("workflow_id = ?", workflow.ID)
		f.db.Where("node_id IN (?)", nodes).Delete(&models.AnsibleWorkflowNodeJob{})
		f.db.Where("workflow_id = ?", workflow.ID).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("workflow_id = ?", workflow.ID).Delete(&models.AnsibleWorkflowNode{})
		f.db.Where("id = ?", workflow.ID).Delete(&models.AnsibleWorkflow{})
	})
	for _, row := range []any{workflow, node} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}

	const engine, plain = `{"ansible_user":"deploy"}`, `{"release":"1.2"}`
	workflowPath := "/api/v2/ansible/workflows/" + workflow.ID.String()
	launchDocument := func(resource, vars string) string {
		return `{"data":{"type":"` + resource + `","attributes":{"extra-vars":` + vars + `}}}`
	}
	// Each sends the variables to the template by another route.
	sends := []struct {
		name   string
		send   func(vars string) (int, []byte)
		status int
	}{
		{"a template launch", func(vars string) (int, []byte) {
			return f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", launchDocument("ansible-jobs", vars))
		}, http.StatusCreated},
		{"a workflow launch", func(vars string) (int, []byte) {
			return f.call(t, http.MethodPost, workflowPath+"/launch", launchDocument("ansible-workflow-jobs", vars))
		}, http.StatusCreated},
		{"a new node", func(vars string) (int, []byte) {
			return f.call(t, http.MethodPost, workflowPath+"/nodes", neighbourDocument(t, "ansible-workflow-nodes",
				map[string]any{"node-type": "job_template", "identifier": "n-" + uuid.NewString()[:8], "extra-vars": vars},
				map[string]string{"job-template": f.template.String()}, nil))
		}, http.StatusCreated},
		{"a node edit", func(vars string) (int, []byte) {
			return f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node.ID.String(),
				neighbourDocument(t, "ansible-workflow-nodes", map[string]any{"extra-vars": vars}, nil, nil))
		}, http.StatusOK},
		{"a workflow edit", func(vars string) (int, []byte) {
			return f.call(t, http.MethodPatch, workflowPath, neighbourDocument(t, "ansible-workflows", map[string]any{"extra-vars": vars}, nil, nil))
		}, http.StatusOK},
	}
	// May edit and launch the template and the workflow, without and with credential read.
	editor := func() *models.TeamOrganizationAccess {
		return &models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true, ManageAnsibleJobs: true}
	}
	withCredentials := func() *models.TeamOrganizationAccess {
		access := editor()
		access.ReadAnsibleCredentials = true
		return access
	}
	stored := func(t *testing.T) {
		t.Helper()
		f.exec(t, "UPDATE ansible_workflows SET extra_vars = '{}' WHERE id = ?", workflow.ID)
		f.exec(t, "UPDATE ansible_workflow_nodes SET extra_vars = '{}' WHERE workflow_id = ?", workflow.ID)
	}
	hold := func(t *testing.T, holds bool) {
		t.Helper()
		f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
		if holds {
			f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
		}
	}

	for _, s := range sends {
		t.Run(s.name, func(t *testing.T) {
			stored(t)
			hold(t, true)
			f.grant(t, editor(), nil)
			jobs := f.rows(t, "SELECT count(*) FROM ansible_jobs WHERE template_id = ?", f.template)
			code, body := s.send(engine)
			assertVariablesRefused(t, "a connection variable without credential read", code, body)
			assertPointers(t, "a connection variable without credential read", body, "/data/attributes/extra-vars")
			code, body = s.send(`{"release":"{{ inventory_hostname }}"}`)
			assertVariablesRefused(t, "a template expression without credential read", code, body)
			if now := f.rows(t, "SELECT count(*) FROM ansible_jobs WHERE template_id = ?", f.template); now != jobs {
				t.Errorf("the refused requests stored %d jobs", now-jobs)
			}
			code, body = s.send(plain)
			assertStatus(t, "an ordinary variable without credential read", code, body, s.status)

			stored(t)
			f.grant(t, withCredentials(), nil)
			code, body = s.send(engine)
			assertStatus(t, "a connection variable with credential read", code, body, s.status)

			stored(t)
			hold(t, false)
			f.grant(t, editor(), nil)
			code, body = s.send(engine)
			assertStatus(t, "a connection variable for a template that holds no credential", code, body, s.status)
		})
	}

	// What a workflow already stores keeps running: only what the launcher sends is held to the rule.
	t.Run("stored variables still run", func(t *testing.T) {
		hold(t, true)
		if err := f.db.Model(&models.AnsibleWorkflow{}).Where("id = ?", workflow.ID).Update("extra_vars", datatypes.JSON(engine)).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.AnsibleWorkflowNode{}).Where("id = ?", node.ID).Update("extra_vars", datatypes.JSON(`{"ansible_port":2222}`)).Error; err != nil {
			t.Fatal(err)
		}
		f.grant(t, editor(), nil)
		code, body := f.call(t, http.MethodPost, workflowPath+"/launch", "")
		assertStatus(t, "a launch of a workflow that stores such variables", code, body, http.StatusCreated)
		code, body = f.call(t, http.MethodPost, workflowPath+"/launch", launchDocument("ansible-workflow-jobs", plain))
		assertStatus(t, "the same launch with an ordinary variable", code, body, http.StatusCreated)
		code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node.ID.String(),
			neighbourDocument(t, "ansible-workflow-nodes", map[string]any{"limit": "web"}, nil, nil))
		assertStatus(t, "a node edit that sends no variables", code, body, http.StatusOK)
		code, body = f.call(t, http.MethodPost, workflowPath+"/nodes", neighbourDocument(t, "ansible-workflow-nodes",
			map[string]any{"node-type": "job_template", "identifier": "n-" + uuid.NewString()[:8]}, map[string]string{"job-template": f.template.String()}, nil))
		assertVariablesRefused(t, "a new node that the workflow's stored variables reach", code, body)
		assertPointers(t, "a new node that the workflow's stored variables reach", body, "") // it sent none
		// Sending the stored variables again is sending them.
		code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node.ID.String(),
			neighbourDocument(t, "ansible-workflow-nodes", map[string]any{"extra-vars": `{"ansible_port":2222}`}, nil, nil))
		assertVariablesRefused(t, "a node edit that sends the stored variables again", code, body)
	})
}

// TestLaunchVariables_DecidedOnTheCredentialsTheJobStores: a launch whose variables may not be used
// with credentials is refused by the credential set the job would store, the one read for the job,
// so a credential attached while the request runs is either refused with it or not on the job.
func TestLaunchVariables_DecidedOnTheCredentialsTheJobStores(t *testing.T) {
	f := setupCredentialUse(t)
	f.promptForEverything(t)
	jobRepo := repository.NewAnsibleJobRepository(f.db)
	jobs := ansiblesvc.NewJobService(jobRepo, repository.NewAnsiblePlaybookRepository(f.db), repository.NewAnsibleInventoryRepository(f.db),
		repository.NewAnsibleJobTemplateRepository(f.db), repository.NewProjectRepository(f.db), nil)
	jobs.SetOrganizationRepo(repository.NewOrganizationRepository(f.db))
	launch := func() (*models.AnsibleJob, error) {
		return jobs.LaunchFromTemplateWithOverrides(context.Background(), f.template,
			ansiblesvc.TemplateLaunchOverrides{ExtraVars: models.JobExtraVars{"ansible_user": "deploy"}, WithoutCredentials: true}, nil)
	}
	stored := func(t *testing.T) int64 {
		t.Helper()
		return f.rows(t, "SELECT count(*) FROM ansible_jobs WHERE template_id = ?", f.template)
	}

	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	before := stored(t)
	if _, err := launch(); !errors.Is(err, ansiblesvc.ErrLaunchCredentialUse) {
		t.Errorf("a launch of a template that holds a credential = %v, want ErrLaunchCredentialUse", err)
	}
	if now := stored(t); now != before {
		t.Errorf("the refused launch stored %d jobs", now-before)
	}

	f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
	job, err := launch()
	if err != nil {
		t.Fatalf("a launch of a template that holds no credential: %v", err)
	}
	// Attached after the launch read the set: not on the job.
	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	if n := f.rows(t, "SELECT count(*) FROM ansible_job_credentials WHERE ansible_job_id = ?", job.ID); n != 0 {
		t.Errorf("the job stores %d credentials, want none", n)
	}
}
