// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Running or storing something with a credential needs credential read where the credential is, and
// an ad hoc command needs ad hoc execute and inventory read where the inventory is.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestAdHocPermission|TestAdHocInput|TestCredentialUse|TestLaunchLimit|TestLaunchVariables'

//go:build integration

package ansible

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// credentialUseFixture is neighbourScopeFixture with a second project in the first organization, an
// inventory and a credential in each project, and a caller who holds only what grant gives them.
type credentialUseFixture struct {
	*neighbourScopeFixture
	org, team, sibling         uuid.UUID
	ownInventory, sibInventory uuid.UUID
	ownCred, sibCred           uuid.UUID
}

func setupCredentialUse(t *testing.T) *credentialUseFixture {
	t.Helper()
	f := &credentialUseFixture{neighbourScopeFixture: setupNeighbourScope(t)}
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	var team models.Team
	if err := f.db.First(&team, "organization_id = ? AND name = ?", project.OrganizationID, "owners").Error; err != nil {
		t.Fatal(err)
	}
	f.org, f.team, f.sibling = project.OrganizationID, team.ID, uuid.New()
	sfx := uuid.NewString()[:8]
	inventory := func(project uuid.UUID, name string) *models.AnsibleInventory {
		return &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org, ProjectID: &project, Name: name + sfx, Type: models.InventoryTypeStatic}
	}
	credential := func(project uuid.UUID, name string) *models.AnsibleCredential {
		return &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.org, ProjectID: &project, Name: name + sfx, Type: models.CredentialTypeAWSAccessKey}
	}
	ownInv, sibInv := inventory(f.projectID, "creduse-own-"), inventory(f.sibling, "creduse-sib-")
	ownCred, sibCred := credential(f.projectID, "creduse-own-"), credential(f.sibling, "creduse-sib-")
	f.ownInventory, f.sibInventory, f.ownCred, f.sibCred = ownInv.ID, sibInv.ID, ownCred.ID, sibCred.ID
	for _, row := range []any{
		&models.Project{ID: f.sibling, OrganizationID: f.org, Name: "creduse-" + sfx},
		ownInv, sibInv, ownCred, sibCred,
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	// Under another name the team's member holds only what the team is granted.
	if err := f.db.Model(&team).Update("name", "operators-"+sfx).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		projects, inventories := []uuid.UUID{f.projectID, f.sibling}, []uuid.UUID{ownInv.ID, sibInv.ID}
		f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_job_id IN (SELECT id FROM ansible_jobs WHERE project_id IN ?)", projects)
		f.db.Where("project_id IN ?", projects).Delete(&models.AnsibleJob{})
		f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_credential_id IN ?", []uuid.UUID{ownCred.ID, sibCred.ID})
		f.db.Where("inventory_id IN ?", inventories).Delete(&models.AnsibleInventorySource{})
		f.db.Where("id IN ?", inventories).Delete(&models.AnsibleInventory{})
		f.db.Where("id IN ?", []uuid.UUID{ownCred.ID, sibCred.ID}).Delete(&models.AnsibleCredential{})
		f.db.Where("team_id = ?", f.team).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("team_id = ?", f.team).Delete(&models.TeamProjectAccess{})
		f.db.Where("id = ?", f.sibling).Delete(&models.Project{})
	})
	return f
}

// grant replaces everything the caller's team holds.
func (f *credentialUseFixture) grant(t *testing.T, org *models.TeamOrganizationAccess, projects map[uuid.UUID]string) {
	t.Helper()
	f.db.Where("team_id = ?", f.team).Delete(&models.TeamOrganizationAccess{})
	f.db.Where("team_id = ?", f.team).Delete(&models.TeamProjectAccess{})
	if org != nil {
		org.ID, org.TeamID = uuid.New(), f.team
		if err := f.db.Create(org).Error; err != nil {
			t.Fatal(err)
		}
	}
	for project, access := range projects {
		if err := f.db.Create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: f.team, ProjectID: project, Access: &access}).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func (f *credentialUseFixture) command(t *testing.T, inventory uuid.UUID, attrs map[string]any) (int, []byte) {
	t.Helper()
	if attrs["module"] == nil {
		attrs["module"] = "ping"
	}
	return f.call(t, http.MethodPost, "/api/v2/ansible/inventories/"+inventory.String()+"/actions/run-command",
		neighbourDocument(t, "ansible-jobs", attrs, nil, nil))
}

func assertStatus(t *testing.T, what string, code int, body []byte, want int) {
	t.Helper()
	if code != want {
		t.Errorf("%s = %d, want %d (%s)", what, code, want, body)
	}
}

func TestAdHocPermission(t *testing.T) {
	f := setupCredentialUse(t)
	ownProject := f.projectID.String()

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, nil)
	code, body := f.command(t, f.ownInventory, map[string]any{})
	assertStatus(t, "a command without inventory read", code, body, http.StatusForbidden)

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true, ReadAnsibleInventories: true}, nil)
	code, body = f.command(t, f.ownInventory, map[string]any{})
	assertStatus(t, "a command with ad hoc execute and inventory read", code, body, http.StatusCreated)
	for name, cred := range map[string]string{"project": f.ownCred.String(), "organization": f.sshCred} {
		code, body = f.command(t, f.ownInventory, map[string]any{"credential-id": cred})
		assertStatus(t, "a command naming the "+name+"'s credential without credential read", code, body, http.StatusForbidden)
	}

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true, ReadAnsibleInventories: true, ReadAnsibleCredentials: true}, nil)
	for name, cred := range map[string]string{"project": f.ownCred.String(), "organization": f.sshCred} {
		code, body = f.command(t, f.ownInventory, map[string]any{"credential-id": cred})
		assertStatus(t, "a command naming the "+name+"'s credential with credential read", code, body, http.StatusCreated)
	}

	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write"})
	code, body = f.command(t, f.ownInventory, map[string]any{"credential-id": f.ownCred.String()})
	assertStatus(t, "a command within the caller's project", code, body, http.StatusCreated)
	code, body = f.command(t, f.sibInventory, map[string]any{"project-id": ownProject})
	assertStatus(t, "a command on another project's inventory", code, body, http.StatusForbidden)
	code, body = f.command(t, f.ownInventory, map[string]any{"credential-id": f.sibCred.String()})
	assertStatus(t, "a command naming another project's credential", code, body, http.StatusBadRequest)

	// Read in the other project shows its inventory; running on it takes ad hoc execute there.
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write", f.sibling: "read"})
	code, body = f.command(t, f.sibInventory, map[string]any{"project-id": ownProject})
	assertStatus(t, "a command on an inventory the caller may only read", code, body, http.StatusForbidden)
}

// TestAdHocPermission_Relaunch holds a relaunch to what a new command needs.
func TestAdHocPermission_Relaunch(t *testing.T) {
	f := setupCredentialUse(t)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write"})
	code, body := f.command(t, f.ownInventory, map[string]any{"credential-id": f.ownCred.String()})
	job := createdResource(t, code, body)
	relaunch := "/api/v2/ansible/jobs/" + job.ID + "/actions/relaunch"

	code, body = f.call(t, http.MethodPost, relaunch, "")
	assertStatus(t, "a relaunch with every permission", code, body, http.StatusCreated)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true, ReadAnsibleInventories: true}, nil)
	code, body = f.call(t, http.MethodPost, relaunch, "")
	assertStatus(t, "a relaunch without credential read", code, body, http.StatusForbidden)
}

func TestAdHocInput(t *testing.T) {
	f := setupCredentialUse(t)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write"})
	for name, attrs := range map[string]map[string]any{
		"a connection variable":  {"extra-vars": map[string]any{"ansible_connection": "local"}},
		"a templated variable":   {"extra-vars": map[string]any{"release": "{{ inventory_hostname }}"}},
		"a templated argument":   {"module": "shell", "module-args": "echo {{ inventory_hostname }}"},
		"a statement argument":   {"module": "shell", "module-args": "echo {% if true %}x{% endif %}"},
		"an escaped expression":  {"module": "shell", "module-args": `echo x="\x7b\x7b inventory_hostname }}"`},
		"a limit read from file": {"limit": "web,@hosts.txt"},
	} {
		code, body := f.command(t, f.ownInventory, attrs)
		assertStatus(t, name, code, body, http.StatusBadRequest)
	}
	code, body := f.command(t, f.ownInventory, map[string]any{
		"module": "shell", "module-args": "awk '{ print $1 }' /etc/hosts", "limit": "web:!db", "extra-vars": map[string]any{"release": "1.2"},
	})
	assertStatus(t, "an ordinary command", code, body, http.StatusCreated)
}

// promptForEverything lets a launch override any value of the fixture's template.
func (f *credentialUseFixture) promptForEverything(t *testing.T) {
	t.Helper()
	f.exec(t, `UPDATE ansible_job_templates SET ask_variables_on_launch = true, ask_limit_on_launch = true,
		ask_tags_on_launch = true, ask_skip_tags_on_launch = true WHERE id = ?`, f.template)
}

func TestLaunchLimit(t *testing.T) {
	f := setupCredentialUse(t)
	f.promptForEverything(t)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write"})
	launch := "/api/v2/ansible/job-templates/" + f.template.String() + "/launch"
	code, body := f.call(t, http.MethodPost, launch, `{"data":{"type":"ansible-jobs","attributes":{"limit":"@hosts.txt"}}}`)
	assertStatus(t, "a launch with a limit read from a file", code, body, http.StatusBadRequest)
	code, body = f.call(t, http.MethodPost, launch, `{"data":{"type":"ansible-jobs","attributes":{"limit":"web"}}}`)
	assertStatus(t, "a launch with a host pattern", code, body, http.StatusCreated)
}

func TestLaunchVariables(t *testing.T) {
	f := setupCredentialUse(t)
	f.promptForEverything(t)
	workflow := &models.AnsibleWorkflow{
		ID: uuid.New(), OrganizationID: f.org, ProjectID: f.projectID, Name: "launchvars-" + uuid.NewString()[:8], AllowSimultaneous: true, AskVariablesOnLaunch: true,
	}
	// The one node is an approval gate, so a run waits there and dispatches no job.
	node := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflow.ID, NodeType: models.WorkflowNodeTypeApproval, Identifier: "gate"}
	for _, row := range []any{workflow, node} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("node_id = ?", node.ID).Delete(&models.AnsibleWorkflowNodeJob{})
		f.db.Where("workflow_id = ?", workflow.ID).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("id = ?", node.ID).Delete(&models.AnsibleWorkflowNode{})
		f.db.Where("id = ?", workflow.ID).Delete(&models.AnsibleWorkflow{})
	})

	launches := map[string]struct{ path, resource string }{
		"template": {"/api/v2/ansible/job-templates/" + f.template.String() + "/launch", "ansible-jobs"},
		"workflow": {"/api/v2/ansible/workflows/" + workflow.ID.String() + "/launch", "ansible-workflow-jobs"},
	}
	for kind, launch := range launches {
		t.Run(kind, func(t *testing.T) {
			send := func(vars map[string]any) (int, []byte) {
				return f.call(t, http.MethodPost, launch.path, neighbourDocument(t, launch.resource, map[string]any{"extra-vars": vars}, nil, nil))
			}
			restricted := map[string]map[string]any{
				"a connection variable": {"ansible_user": "deploy"},
				"a template expression": {"release": "{{ inventory_hostname }}"},
			}

			f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, nil)
			for name, vars := range restricted {
				code, body := send(vars)
				assertStatus(t, name+" from a caller who may only launch", code, body, http.StatusForbidden)
			}
			code, body := send(map[string]any{"release": "1.2"})
			assertStatus(t, "an ordinary variable from a caller who may only launch", code, body, http.StatusCreated)
			code, body = f.call(t, http.MethodPost, launch.path, "")
			assertStatus(t, "a launch without a body", code, body, http.StatusCreated)

			f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})
			for name, vars := range restricted {
				code, body := send(vars)
				assertStatus(t, name+" from a caller who may edit", code, body, http.StatusCreated)
			}
		})
	}
}

func TestCredentialUse_JobTemplate(t *testing.T) {
	f := setupCredentialUse(t)
	template := "/api/v2/ansible/job-templates/" + f.template.String()
	create := func(cred string) (int, []byte) {
		return f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/job-templates",
			neighbourDocument(t, "ansible-job-templates", neighbourName(), f.own("", ""), []string{cred}))
	}
	update := func(creds ...string) (int, []byte) {
		return f.call(t, http.MethodPatch, template, neighbourDocument(t, "ansible-job-templates", map[string]any{}, nil, creds))
	}
	attach := func(cred string) (int, []byte) {
		return f.call(t, http.MethodPost, template+"/credentials", `{"data":{"type":"ansible-credentials","id":"`+cred+`"}}`)
	}
	writes := map[string]func(string) (int, []byte){
		"attach": attach, "update": func(cred string) (int, []byte) { return update(cred) },
	}

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true}, nil)
	for name, write := range writes {
		code, body := write(f.sshCred)
		assertStatus(t, name+" without credential read", code, body, http.StatusForbidden)
	}
	// A set that keeps what the template already holds adds nothing the caller must be allowed to use.
	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	code, body := update(f.sshCred)
	assertStatus(t, "an update that keeps the template's credential", code, body, http.StatusOK)
	code, body = update(f.sshCred, f.vaultCred)
	assertStatus(t, "an update that adds a credential without credential read", code, body, http.StatusForbidden)
	f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)

	// Credential read in both projects does not make one project's credential the other's.
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
	writes["create"] = create
	for name, write := range writes {
		code, body := write(f.sibCred.String())
		assertBadRequest(t, code, body, "credential not found among the credentials of the organization or of the playbook's project")
		if n := f.rows(t, "SELECT count(*) FROM ansible_job_template_credentials WHERE ansible_credential_id = ?", f.sibCred); n != 0 {
			t.Errorf("%s stored another project's credential", name)
		}
	}
	code, body = update(f.ownCred.String(), f.sshCred)
	assertStatus(t, "an update naming the project's and the organization's credentials", code, body, http.StatusOK)

	// A set stored earlier is held to the same rule when it is launched.
	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sibCred)
	code, body = f.call(t, http.MethodPost, template+"/launch", "")
	assertBadRequest(t, code, body, "credential not found among the credentials of the organization or of the playbook's project")
}

func TestCredentialUse_InventorySource(t *testing.T) {
	f := setupCredentialUse(t)
	source := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: f.ownInventory, Name: "creduse-src", Type: models.InventorySourceTypeAWS}
	if err := f.db.Create(source).Error; err != nil {
		t.Fatal(err)
	}
	create := func(cred string) (int, []byte) {
		return f.call(t, http.MethodPost, "/api/v2/ansible/inventories/"+f.ownInventory.String()+"/sources",
			neighbourDocument(t, "ansible-inventory-sources", map[string]any{"name": "s-" + uuid.NewString()[:8], "source-type": "aws", "credential-id": cred}, nil, nil))
	}
	update := func(cred string) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/inventory-sources/"+source.ID.String(),
			neighbourDocument(t, "ansible-inventory-sources", map[string]any{"credential-id": cred}, nil, nil))
	}

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleInventories: true}, nil)
	code, body := create(f.ownCred.String())
	assertStatus(t, "create without credential read", code, body, http.StatusForbidden)
	code, body = update(f.ownCred.String())
	assertStatus(t, "update without credential read", code, body, http.StatusForbidden)

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
	code, body = create(f.sibCred.String())
	assertBadRequest(t, code, body, "credential not found")
	code, body = update(f.sibCred.String())
	assertBadRequest(t, code, body, "credential not found")
	code, body = create(f.ownCred.String())
	assertStatus(t, "create with the project's credential", code, body, http.StatusCreated)
	code, body = update(f.awsCred)
	assertStatus(t, "update with the organization's credential", code, body, http.StatusOK)

	// The credential the source already names stays usable to a caller who may not read it.
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleInventories: true}, nil)
	code, body = update(f.awsCred)
	assertStatus(t, "update that keeps the source's credential", code, body, http.StatusOK)
}

// TestCredentialUse_DecidedOnTheLockedRow holds an edit that keeps a credential to what the row holds
// when the edit gets its lock: one removed by a concurrent edit is an addition again.
func TestCredentialUse_DecidedOnTheLockedRow(t *testing.T) {
	f := setupCredentialUse(t)
	source := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: f.ownInventory, Name: "creduse-src", Type: models.InventorySourceTypeAWS}
	awsCred := uuid.MustParse(f.awsCred)
	source.CredentialID = &awsCred
	if err := f.db.Create(source).Error; err != nil {
		t.Fatal(err)
	}
	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true, ManageAnsibleInventories: true}, nil)

	var code int
	var body []byte
	holder := holdRow(t, f.db, "ansible_job_templates", f.template, "")
	if err := holder.tx.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template).Error; err != nil {
		t.Fatal(err)
	}
	done := inBackground(func() {
		code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/job-templates/"+f.template.String(),
			neighbourDocument(t, "ansible-job-templates", map[string]any{}, nil, []string{f.sshCred}))
	})
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "a template update naming a credential removed meanwhile", code, body, http.StatusForbidden)
	if n := f.rows(t, "SELECT count(*) FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template); n != 0 {
		t.Errorf("the template holds %d credentials, want none", n)
	}

	holder = holdRow(t, f.db, "ansible_inventory_sources", source.ID, "credential_id = NULL")
	done = inBackground(func() {
		code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/inventory-sources/"+source.ID.String(),
			neighbourDocument(t, "ansible-inventory-sources", map[string]any{"credential-id": f.awsCred}, nil, nil))
	})
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "a source update naming a credential removed meanwhile", code, body, http.StatusForbidden)
}

// TestAdHocPermission_RelaunchOfADisallowedModule: the organization's module list is the caller's
// answer, not a server error.
func TestAdHocPermission_RelaunchOfADisallowedModule(t *testing.T) {
	f := setupCredentialUse(t)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write"})
	code, body := f.command(t, f.ownInventory, map[string]any{})
	job := createdResource(t, code, body)
	f.exec(t, "UPDATE organizations SET ansible_ad_hoc_modules = 'setup' WHERE id = ?", f.org)
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/jobs/"+job.ID+"/actions/relaunch", "")
	assertStatus(t, "a relaunch of a module the organization no longer allows", code, body, http.StatusBadRequest)
}
