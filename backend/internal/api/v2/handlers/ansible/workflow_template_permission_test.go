// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A workflow runs a job template for a caller who may launch that template, in the template's own project.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestWorkflowTemplatePermission

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// workflowTemplateFixture is a workflow of the caller's project that waits at an approval gate, so a
// run dispatches nothing, and a job template of the sibling project.
type workflowTemplateFixture struct {
	*credentialUseFixture
	workflow, template uuid.UUID
}

func setupWorkflowTemplate(t *testing.T) *workflowTemplateFixture {
	t.Helper()
	f := &workflowTemplateFixture{credentialUseFixture: setupCredentialUse(t), workflow: uuid.New(), template: uuid.New()}
	// Both templates prompt for variables, so a refused one is refused for its permission.
	f.promptForEverything(t)
	sfx := uuid.NewString()[:8]
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.sibling, Name: "wftmpl-" + sfx, PlaybookPath: "site.yml", SourceMode: "cached"}
	t.Cleanup(func() {
		nodes := f.db.Model(&models.AnsibleWorkflowNode{}).Select("id").Where("workflow_id = ?", f.workflow)
		f.db.Where("node_id IN (?)", nodes).Delete(&models.AnsibleWorkflowNodeJob{})
		f.db.Where("workflow_id = ?", f.workflow).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("workflow_id = ?", f.workflow).Delete(&models.AnsibleWorkflowEdge{})
		f.db.Where("workflow_id = ?", f.workflow).Delete(&models.AnsibleWorkflowNode{})
		f.db.Where("id = ?", f.workflow).Delete(&models.AnsibleWorkflow{})
		f.db.Where("id = ?", f.template).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
	})
	for _, row := range []any{
		playbook,
		&models.AnsibleJobTemplate{ID: f.template, ProjectID: f.sibling, PlaybookID: playbook.ID, InventoryID: f.sibInventory, Name: "wftmpl-" + sfx, AskVariablesOnLaunch: true},
		&models.AnsibleWorkflow{ID: f.workflow, OrganizationID: f.org, ProjectID: f.projectID, Name: "wftmpl-" + sfx, AllowSimultaneous: true, AskVariablesOnLaunch: true},
		&models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: f.workflow, NodeType: models.WorkflowNodeTypeApproval, Identifier: "gate"},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	return f
}

// node stores a node that runs the sibling's template after the gate, as an earlier release could have.
func (f *workflowTemplateFixture) node(t *testing.T, vars string) uuid.UUID {
	t.Helper()
	var gate models.AnsibleWorkflowNode
	if err := f.db.First(&gate, "workflow_id = ? AND node_type = ?", f.workflow, models.WorkflowNodeTypeApproval).Error; err != nil {
		t.Fatal(err)
	}
	node := &models.AnsibleWorkflowNode{
		ID: uuid.New(), WorkflowID: f.workflow, NodeType: models.WorkflowNodeTypeJobTemplate, Identifier: "run",
		JobTemplateID: &f.template, ExtraVars: []byte(vars),
	}
	edge := &models.AnsibleWorkflowEdge{ID: uuid.New(), WorkflowID: f.workflow, SourceNodeID: gate.ID, TargetNodeID: node.ID, Condition: models.WorkflowEdgeOnSuccess}
	for _, row := range []any{node, edge} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	return node.ID
}

func (f *workflowTemplateFixture) create(t *testing.T, template uuid.UUID, vars string) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+f.workflow.String()+"/nodes", neighbourDocument(t, "ansible-workflow-nodes",
		map[string]any{"node-type": "job_template", "identifier": "n-" + uuid.NewString()[:8], "extra-vars": vars}, map[string]string{"job-template": template.String()}, nil))
}

func (f *workflowTemplateFixture) edit(t *testing.T, node uuid.UUID, attrs map[string]any) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node.String(), neighbourDocument(t, "ansible-workflow-nodes", attrs, nil, nil))
}

func (f *workflowTemplateFixture) launch(t *testing.T, vars map[string]any) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+f.workflow.String()+"/launch",
		neighbourDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": vars}, nil, nil))
}

const (
	plainVars      = `{"release":"1.2"}`
	connectionVars = `{"ansible_user":"deploy"}`
)

func varsOf(t *testing.T, document string) map[string]any {
	t.Helper()
	var vars map[string]any
	if err := json.Unmarshal([]byte(document), &vars); err != nil {
		t.Fatal(err)
	}
	return vars
}

func TestWorkflowTemplatePermission_WithoutExecuteInTheTemplatesProject(t *testing.T) {
	for _, sibling := range []string{"", "read"} {
		t.Run("sibling access "+sibling, func(t *testing.T) {
			f := setupWorkflowTemplate(t)
			node := f.node(t, `{}`)
			access := map[uuid.UUID]string{f.projectID: "admin"}
			if sibling != "" {
				access[f.sibling] = sibling
			}
			f.grant(t, nil, access)

			code, body := f.create(t, f.template, `{}`)
			assertStatus(t, "a node for the template", code, body, http.StatusForbidden)
			if n := f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE workflow_id = ?", f.workflow); n != 2 {
				t.Errorf("the refused node was stored: %d nodes, want the 2 seeded ones", n)
			}
			for name, attrs := range map[string]map[string]any{
				"variables": {"extra-vars": plainVars}, "a limit": {"limit": "web"}, "tags": {"tags": "deploy"},
			} {
				code, body = f.edit(t, node, attrs)
				assertStatus(t, "setting "+name+" on the node", code, body, http.StatusForbidden)
			}
			workflow := "/api/v2/ansible/workflows/" + f.workflow.String()
			code, body = f.call(t, http.MethodPatch, workflow, neighbourDocument(t, "ansible-workflows", map[string]any{"extra-vars": plainVars}, nil, nil))
			assertStatus(t, "setting the workflow's variables", code, body, http.StatusForbidden)
			code, body = f.call(t, http.MethodPatch, workflow, neighbourDocument(t, "ansible-workflows", map[string]any{"limit": "web"}, nil, nil))
			assertStatus(t, "setting the workflow's limit", code, body, http.StatusForbidden)
			code, body = f.call(t, http.MethodPatch, workflow, neighbourDocument(t, "ansible-workflows", map[string]any{"description": "nightly"}, nil, nil))
			assertStatus(t, "setting the workflow's description", code, body, http.StatusOK)
			code, body = f.launch(t, nil)
			assertStatus(t, "launching the workflow", code, body, http.StatusForbidden)
			if n := f.rows(t, "SELECT count(*) FROM ansible_workflow_jobs WHERE workflow_id = ?", f.workflow); n != 0 {
				t.Errorf("the refused launch stored %d runs", n)
			}

			// What runs nothing differently, and a template of the caller's own project, need no more.
			code, body = f.edit(t, node, map[string]any{"position-x": 40})
			assertStatus(t, "moving the node on the canvas", code, body, http.StatusOK)
			code, body = f.create(t, f.credentialUseFixture.template, connectionVars)
			assertStatus(t, "a node for the own project's template", code, body, http.StatusCreated)
		})
	}
}

func TestWorkflowTemplatePermission_VariablesForAnotherProjectsTemplate(t *testing.T) {
	f := setupWorkflowTemplate(t)
	node := f.node(t, `{}`)
	workflow := "/api/v2/ansible/workflows/" + f.workflow.String()
	setWorkflow := func(vars string) (int, []byte) {
		return f.call(t, http.MethodPatch, workflow, neighbourDocument(t, "ansible-workflows", map[string]any{"extra-vars": vars}, nil, nil))
	}
	writes := map[string]func(vars string) (int, []byte){
		"a node with":                func(vars string) (int, []byte) { return f.create(t, f.template, vars) },
		"a node changed to":          func(vars string) (int, []byte) { return f.edit(t, node, map[string]any{"extra-vars": vars}) },
		"the workflow set to":        setWorkflow,
		"the workflow launched with": func(vars string) (int, []byte) { return f.launch(t, varsOf(t, vars)) },
	}
	accepted := map[string]int{"a node with": http.StatusCreated, "the workflow launched with": http.StatusCreated}
	want := func(name string) int {
		if code, ok := accepted[name]; ok {
			return code
		}
		return http.StatusOK
	}

	// In the sibling project the caller may launch the template, but not edit it.
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, map[uuid.UUID]string{f.projectID: "admin"})
	for name, write := range writes {
		code, body := write(connectionVars)
		assertStatus(t, name+" a connection variable", code, body, http.StatusForbidden)
		code, body = write(plainVars)
		assertStatus(t, name+" an ordinary variable", code, body, want(name))
	}
	// Variables stored earlier are held to the same rule when the workflow is launched.
	for _, table := range []string{"ansible_workflow_nodes", "ansible_workflows"} {
		key := map[string]uuid.UUID{"ansible_workflow_nodes": node, "ansible_workflows": f.workflow}[table]
		f.exec(t, "UPDATE "+table+" SET extra_vars = ?::jsonb WHERE id = ?", connectionVars, key)
		code, body := f.launch(t, nil)
		assertStatus(t, "a launch with a stored connection variable in "+table, code, body, http.StatusForbidden)
		f.exec(t, "UPDATE "+table+" SET extra_vars = '{}' WHERE id = ?", key)
	}

	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin", f.sibling: "admin"})
	for name, write := range writes {
		code, body := write(connectionVars)
		assertStatus(t, name+" a connection variable from a caller who may edit the template", code, body, want(name))
	}
}

// A run holds the nodes its launcher was checked for, whenever a concurrent edit adds one.
func TestWorkflowTemplatePermission_LaunchRunsWhatWasChecked(t *testing.T) {
	for after := 1; after <= 4; after++ {
		f := setupWorkflowTemplate(t)
		f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})
		reads, adding := 0, false
		const hook = "test:add_node_after_read"
		if err := f.db.Callback().Query().After("gorm:query").Register(hook, func(tx *gorm.DB) {
			if tx.Statement.Table != "ansible_workflow_nodes" || adding {
				return
			}
			if reads++; reads == after {
				adding = true
				f.node(t, `{}`)
				adding = false
			}
		}); err != nil {
			t.Fatal(err)
		}
		code, body := f.launch(t, nil)
		if err := f.db.Callback().Query().Remove(hook); err != nil {
			t.Fatal(err)
		}
		if n := f.rows(t, `SELECT count(*) FROM ansible_workflow_node_jobs nj JOIN ansible_workflow_nodes n ON n.id = nj.node_id
			WHERE n.workflow_id = ? AND n.job_template_id IS NOT NULL`, f.workflow); n != 0 {
			t.Errorf("a node added after read %d is in a run its launcher was not checked for (%d: %s)", after, code, body)
		}
	}
}

// A node and the workflow's variables are accepted against each other, whichever is stored first.
func TestWorkflowTemplatePermission_ConcurrentWrites(t *testing.T) {
	f := setupWorkflowTemplate(t)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, map[uuid.UUID]string{f.projectID: "admin"})
	var code int
	var body []byte

	holder := holdRow(t, f.db, "ansible_workflows", f.workflow, `extra_vars = '`+connectionVars+`'`)
	done := inBackground(func() { code, body = f.create(t, f.template, `{}`) })
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "a node behind a change of the workflow's variables", code, body, http.StatusConflict)
	if n := f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE workflow_id = ?", f.workflow); n != 1 {
		t.Errorf("the refused node was stored: %d nodes, want the gate alone", n)
	}

	f.exec(t, "UPDATE ansible_workflows SET extra_vars = '{}' WHERE id = ?", f.workflow)
	holder = holdRow(t, f.db, "ansible_workflows", f.workflow, "")
	if err := holder.tx.Create(&models.AnsibleWorkflowNode{
		ID: uuid.New(), WorkflowID: f.workflow, NodeType: models.WorkflowNodeTypeJobTemplate, Identifier: "late", JobTemplateID: &f.template,
	}).Error; err != nil {
		t.Fatal(err)
	}
	done = inBackground(func() {
		code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/workflows/"+f.workflow.String(),
			neighbourDocument(t, "ansible-workflows", map[string]any{"extra-vars": connectionVars}, nil, nil))
	})
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "variables behind a new node", code, body, http.StatusConflict)
}

// A JSONB value that is not a variables object is refused on write and at launch.
func TestWorkflowTemplatePermission_VariablesThatCannotBeRead(t *testing.T) {
	f := setupWorkflowTemplate(t)
	node := f.node(t, `{}`)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, map[uuid.UUID]string{f.projectID: "admin"})
	const nonObject = `[{"ansible_user":"deploy","size":1e999}]`

	code, body := f.create(t, f.template, nonObject)
	assertStatus(t, "a node", code, body, http.StatusBadRequest)
	code, body = f.edit(t, node, map[string]any{"extra-vars": nonObject})
	assertStatus(t, "a node edit", code, body, http.StatusBadRequest)
	code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/workflows/"+f.workflow.String(),
		neighbourDocument(t, "ansible-workflows", map[string]any{"extra-vars": nonObject}, nil, nil))
	assertStatus(t, "a workflow edit", code, body, http.StatusBadRequest)

	// Stored earlier, they stop the launch.
	for table, id := range map[string]uuid.UUID{"ansible_workflow_nodes": node, "ansible_workflows": f.workflow} {
		f.exec(t, "UPDATE "+table+" SET extra_vars = ?::jsonb WHERE id = ?", nonObject, id)
		code, body = f.launch(t, nil)
		assertStatus(t, "a launch with them stored in "+table, code, body, http.StatusConflict)
		f.exec(t, "UPDATE "+table+" SET extra_vars = '{}' WHERE id = ?", id)
	}
}

// Only a job_template node runs its template, so a template left on another node needs nothing.
func TestWorkflowTemplatePermission_ATemplateOnAnotherNodeType(t *testing.T) {
	f := setupWorkflowTemplate(t)
	f.exec(t, "UPDATE ansible_workflow_nodes SET job_template_id = ? WHERE workflow_id = ?", f.template, f.workflow)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})
	code, body := f.launch(t, nil)
	assertStatus(t, "a launch", code, body, http.StatusCreated)
}

// A node the engine would refuse today for another reference can be mended before it is dispatched, so
// its template is checked all the same.
func TestWorkflowTemplatePermission_ANodeWithABrokenReference(t *testing.T) {
	f := setupWorkflowTemplate(t)
	node := f.node(t, `{}`)
	f.exec(t, "UPDATE ansible_workflow_nodes SET credential_id = ? WHERE id = ?", f.otherCredentialIDs[0], node)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})
	code, body := f.launch(t, nil)
	assertStatus(t, "a launch", code, body, http.StatusForbidden)
}

// A workflow whose project was deleted takes the variables of a caller who may edit it through the
// organization, and holds others to plain values.
func TestWorkflowTemplatePermission_AWorkflowWithoutAProject(t *testing.T) {
	f := setupWorkflowTemplate(t)
	f.exec(t, "UPDATE ansible_workflows SET project_id = NULL WHERE id = ?", f.workflow)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, nil)
	code, body := f.launch(t, varsOf(t, connectionVars))
	assertStatus(t, "a connection variable from a caller who may only launch", code, body, http.StatusForbidden)
	code, body = f.launch(t, varsOf(t, plainVars))
	assertStatus(t, "an ordinary variable from the same caller", code, body, http.StatusCreated)

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
	code, body = f.launch(t, varsOf(t, connectionVars))
	assertStatus(t, "a connection variable from a caller who may edit it", code, body, http.StatusCreated)
}

// Variables nothing reads stop nothing.
func TestWorkflowTemplatePermission_UnreadVariables(t *testing.T) {
	f := setupWorkflowTemplate(t)
	f.exec(t, "UPDATE ansible_workflow_nodes SET extra_vars = '[1]' WHERE workflow_id = ?", f.workflow)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})
	code, body := f.launch(t, nil)
	assertStatus(t, "a launch with them on an approval node", code, body, http.StatusCreated)
	f.exec(t, "UPDATE ansible_workflows SET extra_vars = '[1]' WHERE id = ?", f.workflow)
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+f.workflow.String()+"/nodes", neighbourDocument(t, "ansible-workflow-nodes",
		map[string]any{"node-type": "approval", "identifier": "second"}, map[string]string{"job-template": f.credentialUseFixture.template.String()}, nil))
	assertStatus(t, "an approval node beside them", code, body, http.StatusCreated)
}
