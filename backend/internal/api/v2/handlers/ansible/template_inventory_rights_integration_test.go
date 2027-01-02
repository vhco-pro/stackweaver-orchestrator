// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Naming an inventory needs the right to run jobs on it: in a job template, a workflow, a workflow
// node, a constructed inventory, a launch without a template and an ad hoc command, and for a change
// of what a job template on that inventory runs. What is stored keeps running and can be renamed.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestTemplateInventoryRights|TestPlaybookInventoryRights|TestRelaunchInventoryRights|TestWorkflowInventoryRights|TestConstructedInputRights'

//go:build integration

package ansible

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/variable"
)

const inventoryProjectRefusal = "You don't have permission to run jobs in the inventory's project"

// inventoryCaller is one caller who may write in P, where the templates are, and what they may do in
// Q, where the inventory is.
type inventoryCaller struct {
	name  string
	user  uuid.UUID // of a browser session, when there is no token
	token string
	reads bool // the inventory of Q
	runs  bool // jobs in Q
}

// answer is the status for the caller: allowed, missing for an inventory they may not read, 403 for
// one they may only read.
func (c inventoryCaller) answer(allowed, missing int) int {
	switch {
	case c.runs:
		return allowed
	case c.reads:
		return http.StatusForbidden
	default:
		return missing
	}
}

// inventoryRightsFixture is directLaunchFixture behind every route that names an inventory.
type inventoryRightsFixture struct {
	*directLaunchFixture
	engine    *gin.Engine
	callers   []inventoryCaller
	variables *variable.Service
	jobs      *ansiblesvc.JobService
	// playbookP2 and credentialP2 are P's. constructed is P's too and has Q's inventory as its input.
	playbookP2, credentialP2, constructed uuid.UUID
}

func setupInventoryRights(t *testing.T) *inventoryRightsFixture {
	t.Helper()
	f := &inventoryRightsFixture{directLaunchFixture: setupDirectLaunch(t), playbookP2: uuid.New(), credentialP2: uuid.New(), constructed: uuid.New()}
	db := f.db
	t.Cleanup(func() {
		remove := func(what, query string, args ...any) {
			if err := db.Exec(query, args...).Error; err != nil {
				t.Errorf("removing the %s: %v", what, err)
			}
		}
		const jobs, templates, workflows = "(SELECT id FROM ansible_jobs WHERE project_id IN ?)", "(SELECT id FROM ansible_job_templates WHERE project_id IN ?)", "(SELECT id FROM ansible_workflows WHERE organization_id = ?)"
		remove("node jobs", "DELETE FROM ansible_workflow_node_jobs WHERE node_id IN (SELECT id FROM ansible_workflow_nodes WHERE workflow_id IN "+workflows+")", f.org.ID)
		remove("workflow runs", "DELETE FROM ansible_workflow_jobs WHERE workflow_id IN "+workflows, f.org.ID)
		remove("edges", "DELETE FROM ansible_workflow_edges WHERE workflow_id IN "+workflows, f.org.ID)
		remove("nodes", "DELETE FROM ansible_workflow_nodes WHERE workflow_id IN "+workflows, f.org.ID)
		remove("workflows", "DELETE FROM ansible_workflows WHERE organization_id = ?", f.org.ID)
		remove("job credentials", "DELETE FROM ansible_job_credentials WHERE ansible_job_id IN "+jobs, f.projects)
		remove("work items", "DELETE FROM work_items WHERE organization_id = ?", f.org.ID)
		remove("jobs", "DELETE FROM ansible_jobs WHERE project_id IN ?", f.projects)
		remove("template variables", "DELETE FROM ansible_job_template_variables WHERE job_template_id IN "+templates, f.projects)
		remove("template credentials", "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id IN "+templates, f.projects)
		remove("templates", "DELETE FROM ansible_job_templates WHERE project_id IN ?", f.projects)
		remove("derived hosts", "DELETE FROM ansible_inventory_hosts WHERE inventory_id IN (SELECT id FROM ansible_inventories WHERE organization_id = ?)", f.org.ID)
		remove("derived groups", "DELETE FROM ansible_inventory_groups WHERE inventory_id IN (SELECT id FROM ansible_inventories WHERE organization_id = ?)", f.org.ID)
		remove("inputs", "DELETE FROM ansible_constructed_inputs WHERE constructed_id IN (SELECT id FROM ansible_inventories WHERE organization_id = ?)", f.org.ID)
	})
	f.seed(t, &models.AnsiblePlaybook{ID: f.playbookP2, ProjectID: f.p.ID, Name: "invright-" + f.sfx, PlaybookPath: "other.yml", SourceMode: "cached"},
		&models.AnsibleCredential{ID: f.credentialP2, OrganizationID: f.org.ID, ProjectID: &f.p.ID, Name: "invright-" + f.sfx, Type: models.CredentialTypeSSH},
		&models.AnsibleInventory{ID: f.constructed, OrganizationID: f.org.ID, ProjectID: &f.p.ID, Name: "invright-c-" + f.sfx, Type: models.InventoryTypeConstructed},
		&models.AnsibleConstructedInput{ConstructedID: f.constructed, InputID: uuid.MustParse(f.inventoryQ)})

	both := f.member(t, map[uuid.UUID]string{f.p.ID: "write", f.q.ID: "write"})
	reader := f.member(t, map[uuid.UUID]string{f.p.ID: "write", f.q.ID: "read"})
	alone := f.member(t, map[uuid.UUID]string{f.p.ID: "write"})
	_, orgToken, err := f.keys.CreateAPIKey(both, "invright-"+f.sfx, []string{"org:" + f.org.ID.String() + ":write"}, nil)
	if err != nil {
		t.Fatalf("minting an organization key: %v", err)
	}
	f.callers = []inventoryCaller{
		{name: "a member who may run jobs in both projects", user: both, reads: true, runs: true},
		{name: "a member who may only read the inventory's project", user: reader, reads: true},
		{name: "a member without the inventory's project", user: alone},
		{name: "an organization token of a member with both", token: orgToken, reads: true, runs: true},
		{name: "a team token that may only read the inventory's project", token: f.teamKey(t, nil, map[uuid.UUID]string{f.p.ID: "write", f.q.ID: "read"}), reads: true},
		{name: "a project token of an organization owner", token: f.projectKey(t, f.owner.ID, f.p, "write")},
	}

	orgRepo, projectRepo := repository.NewOrganizationRepository(db), repository.NewProjectRepository(db)
	playbookRepo, templateRepo := repository.NewAnsiblePlaybookRepository(db), repository.NewAnsibleJobTemplateRepository(db)
	inventoryRepo, jobRepo := repository.NewAnsibleInventoryRepository(db), repository.NewAnsibleJobRepository(db)
	connections, pools := repository.NewVCSConnectionRepository(db), repository.NewAgentPoolRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(f.keys)
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo)
	workItems := ansiblesvc.NewWorkItemService(db, nil)
	jobService := ansiblesvc.NewJobService(jobRepo, playbookRepo, inventoryRepo, templateRepo, projectRepo, nil)
	jobService.SetOrganizationRepo(orgRepo)
	f.jobs = jobService
	jobService.SetWorkItems(workItems)
	jobService.SetInventorySourceRepo(repository.NewAnsibleInventorySourceRepository(db))

	jobs := NewJobHandler(jobService, projectRepo, orgRepo, templateRepo, authService, rbacService)
	templates := NewPlaybookHandler(playbookRepo, templateRepo, jobRepo, repository.NewAnsibleScheduleRepository(db), projectRepo, orgRepo,
		authService, rbacService, nil, nil, connections, jobService)
	templates.SetCredentialRepo(repository.NewAnsibleCredentialRepository(db))
	templates.SetAgentPoolRepo(pools)
	templates.SetLevelRefs(levelrefs.New(db))
	inventories := NewInventoryHandler(ansiblesvc.NewInventoryService(inventoryRepo, orgRepo), inventoryRepo, orgRepo, projectRepo, authService, rbacService, workItems, nil, connections)
	adHoc := NewAdHocHandler(inventoryRepo, orgRepo, projectRepo, pools, jobService, authService, rbacService)
	workflowRepo := repository.NewAnsibleWorkflowRepository(db)
	workflows := NewWorkflowHandler(workflowRepo, orgRepo, projectRepo, authService, rbacService, ansiblesvc.NewWorkflowEngineService(workflowRepo, jobRepo, jobService, nil, nil))
	variableRepo := repository.NewAnsibleJobTemplateVariableRepository(db)
	f.variables = variable.NewServiceWithTemplateVariables(nil, nil, nil, variableRepo, bytes.Repeat([]byte{7}, 32))
	variables := NewJobTemplateVariableHandlerV2(variableRepo, templateRepo, authService, rbacService, f.variables)

	// As setupDirectLaunch, with a browser session beside the tokens.
	f.engine = gin.New()
	v2 := f.engine.Group("/api/v2")
	authenticate := middleware.AuthMiddleware(authService)
	v2.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
			return
		}
		authenticate(c)
	}, middleware.RBACLookupMemo(), middleware.OrgResolutionWall(middleware.NewDBOrgResolver(db)))
	v2.POST("/organizations/:name/ansible/jobs", jobs.LaunchByOrganization)
	v2.POST("/ansible/jobs/:id/actions/relaunch", jobs.Relaunch)
	v2.POST("/organizations/:name/ansible/job-templates", templates.CreateTemplateByOrganization)
	v2.PATCH("/ansible/job-templates/:id", templates.UpdateTemplate)
	v2.PATCH("/ansible/playbooks/:id", templates.UpdatePlaybook)
	v2.POST("/ansible/job-templates/:id/launch", jobs.LaunchFromTemplate)
	v2.POST("/ansible/job-templates/:id/credentials", templates.AttachTemplateCredential)
	v2.DELETE("/ansible/job-templates/:id/credentials/:credential_id", templates.DetachTemplateCredential)
	v2.POST("/ansible/job-templates/:id/vars", variables.Create)
	v2.PATCH("/ansible/job-templates/:id/vars/:variable_id", variables.Update)
	v2.DELETE("/ansible/job-templates/:id/vars/:variable_id", variables.Delete)
	v2.POST("/organizations/:name/ansible/inventories", inventories.Create)
	v2.PATCH("/ansible/inventories/:id", inventories.Update)
	v2.POST("/ansible/inventories/:id/actions/run-command", adHoc.RunCommand)
	v2.POST("/organizations/:name/ansible/workflows", workflows.Create)
	v2.GET("/ansible/workflows/:id", workflows.Get)
	v2.PATCH("/ansible/workflows/:id", workflows.Update)
	v2.PUT("/ansible/workflows/:id/graph", workflows.ReplaceGraph)
	v2.POST("/ansible/workflows/:id/nodes", workflows.CreateNode)
	v2.PATCH("/ansible/workflow-nodes/:id", workflows.UpdateNode)
	v2.POST("/ansible/workflows/:id/launch", workflows.LaunchWorkflow)
	return f
}

func (f *inventoryRightsFixture) seed(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
}

func (f *inventoryRightsFixture) as(t *testing.T, caller inventoryCaller, method, path, body string) (int, []byte) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, "/api/v2"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/vnd.api+json")
	if caller.token != "" {
		r.Header.Set("Authorization", "Bearer "+caller.token)
	} else {
		r.Header.Set("X-Test-User", caller.user.String())
	}
	rec := httptest.NewRecorder()
	f.engine.ServeHTTP(rec, r)
	return rec.Code, rec.Body.Bytes()
}

// template stores a template of P on the inventory, as somebody with the right left it.
func (f *inventoryRightsFixture) template(t *testing.T, inventory string) *models.AnsibleJobTemplate {
	t.Helper()
	template := &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.p.ID, PlaybookID: uuid.MustParse(f.playbookP), InventoryID: uuid.MustParse(inventory),
		Name: "invright-" + uuid.NewString()[:8], ExtraVars: models.ExtraVariables{"release": "1.2"}, Limit: "web", Tags: "deploy",
		JobType: "run", AllowSimultaneous: true,
	}
	f.seed(t, template)
	if err := f.db.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", template.ID, f.credentialP).Error; err != nil {
		t.Fatal(err)
	}
	return template
}

// state is a row of the table with everything stored beside it for a template.
func (f *inventoryRightsFixture) state(t *testing.T, table string, id uuid.UUID) string {
	t.Helper()
	var state string
	err := f.db.Raw(`SELECT concat((SELECT t::text FROM `+table+` t WHERE id = @id),
		(SELECT string_agg(c::text, ',' ORDER BY ansible_credential_id) FROM ansible_job_template_credentials c WHERE ansible_job_template_id = @id),
		(SELECT string_agg(v::text, ',' ORDER BY id) FROM ansible_job_template_variables v WHERE job_template_id = @id),
		(SELECT string_agg(i::text, ',' ORDER BY input_id) FROM ansible_constructed_inputs i WHERE constructed_id = @id),
		(SELECT string_agg(n::text, ',' ORDER BY id) FROM ansible_workflow_nodes n WHERE workflow_id = @id))`,
		map[string]any{"id": id}).Scan(&state).Error
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// assertAnswer requires the caller's answer, its sentence, and that a refusal stored nothing.
func (f *inventoryRightsFixture) assertAnswer(t *testing.T, caller inventoryCaller, code int, body []byte, allowed, missing int, missingDetail string, before, after string) {
	t.Helper()
	want := caller.answer(allowed, missing)
	if code != want {
		t.Errorf("status %d %s, want %d", code, body, want)
		return
	}
	if code == allowed {
		return
	}
	wantDetail := missingDetail
	if want == http.StatusForbidden {
		wantDetail = inventoryProjectRefusal
	}
	if got := detail(t, body); got != wantDetail {
		t.Errorf("detail %q, want %q", got, wantDetail)
	}
	if before != after {
		t.Errorf("the refused request changed what is stored:\n  before %s\n  after  %s", before, after)
	}
}

// inventories are the two ways into Q: its inventory, and one of P that is built from it.
func (f *inventoryRightsFixture) inventories() map[string]string {
	return map[string]string{"another project's inventory": f.inventoryQ, "a constructed inventory with such an input": f.constructed.String()}
}

func (f *inventoryRightsFixture) each(t *testing.T, test func(t *testing.T, caller inventoryCaller, inventory string)) {
	for kind, inventory := range f.inventories() {
		for _, caller := range f.callers {
			t.Run(kind+"/"+caller.name, func(t *testing.T) { test(t, caller, inventory) })
		}
	}
}

func templateDocument(t *testing.T, attrs map[string]any, toOne map[string]string, credentials []string) string {
	t.Helper()
	if attrs == nil {
		attrs = map[string]any{}
	}
	return neighbourDocument(t, "ansible-job-templates", attrs, toOne, credentials)
}

func TestTemplateInventoryRights_ChangeOfTheInventory(t *testing.T) {
	f := setupInventoryRights(t)
	f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
		template := f.template(t, f.inventoryP)
		path := "/ansible/job-templates/" + template.ID.String()
		before := f.state(t, "ansible_job_templates", template.ID)
		code, body := f.as(t, caller, http.MethodPatch, path, templateDocument(t, nil, map[string]string{"inventory": inventory}, nil))
		f.assertAnswer(t, caller, code, body, http.StatusOK, http.StatusBadRequest, "inventory not found", before, f.state(t, "ansible_job_templates", template.ID))
		if caller.reads {
			return
		}
		if _, missing := f.as(t, caller, http.MethodPatch, path, templateDocument(t, nil, map[string]string{"inventory": uuid.NewString()}, nil)); !bytes.Equal(body, missing) {
			t.Errorf("an unreadable inventory answers %s, a missing one %s; want the same bytes", body, missing)
		}
	})
}

// Every field of what a job template runs, and how.
func TestTemplateInventoryRights_ChangeOfWhatRuns(t *testing.T) {
	f := setupInventoryRights(t)
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "invright-pool-" + f.sfx, Kind: models.AgentPoolKindCustomer, OrganizationScoped: true}
	image := &models.RunImage{ID: uuid.New(), OrganizationID: f.org.ID, Name: "invright-" + f.sfx, Kind: "ansible", Image: "registry.example.com/jobs/ansible:1"}
	f.seed(t, pool, image)
	t.Cleanup(func() {
		f.db.Exec("UPDATE ansible_job_templates SET run_image_id = NULL, agent_pool_id = NULL WHERE project_id IN ?", f.projects)
		if err := f.db.Delete(image).Error; err != nil {
			t.Errorf("removing the run image: %v", err)
		}
	})

	patch := func(attrs map[string]any, toOne map[string]string, credentials []string) func(*testing.T, inventoryCaller, uuid.UUID) (int, []byte) {
		return func(t *testing.T, caller inventoryCaller, id uuid.UUID) (int, []byte) {
			return f.as(t, caller, http.MethodPatch, "/ansible/job-templates/"+id.String(), templateDocument(t, attrs, toOne, credentials))
		}
	}
	changes := map[string]func(*testing.T, inventoryCaller, uuid.UUID) (int, []byte){
		"playbook":             patch(nil, map[string]string{"playbook": f.playbookP2.String()}, nil),
		"variables":            patch(map[string]any{"extra-vars": map[string]any{"release": "1.3"}}, nil, nil),
		"limit":                patch(map[string]any{"limit": "db"}, nil, nil),
		"tags":                 patch(map[string]any{"tags": "other"}, nil, nil),
		"skip tags":            patch(map[string]any{"skip-tags": "other"}, nil, nil),
		"credentials":          patch(nil, nil, []string{f.credentialP2.String()}),
		"no credentials":       patch(nil, nil, []string{}),
		"job type":             patch(map[string]any{"job-type": "check"}, nil, nil),
		"privilege escalation": patch(map[string]any{"become-enabled": true}, nil, nil),
		"verbosity":            patch(map[string]any{"verbosity": 3}, nil, nil),
		"diff mode":            patch(map[string]any{"diff-mode": true}, nil, nil),
		"run image":            patch(map[string]any{"run-image-id": image.ID.String()}, nil, nil),
		"agent pool":           patch(nil, map[string]string{"agent-pool": pool.ID.String()}, nil),
	}
	for _, prompt := range []string{"job-type", "diff-mode", "variables", "limit", "tags", "skip-tags", "source-mode"} {
		changes["prompt for "+prompt] = patch(map[string]any{"ask-" + prompt + "-on-launch": true}, nil, nil)
	}
	changes["a rename beside a changed limit"] = func(t *testing.T, caller inventoryCaller, id uuid.UUID) (int, []byte) {
		return patch(map[string]any{"name": "invright-" + uuid.NewString()[:8], "limit": "db"}, nil, nil)(t, caller, id)
	}
	changes["detached credential"] = func(t *testing.T, caller inventoryCaller, id uuid.UUID) (int, []byte) {
		return f.as(t, caller, http.MethodDelete, "/ansible/job-templates/"+id.String()+"/credentials/"+f.credentialP, "")
	}
	changes["attached credential"] = func(t *testing.T, caller inventoryCaller, id uuid.UUID) (int, []byte) {
		if err := f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return f.as(t, caller, http.MethodPost, "/ansible/job-templates/"+id.String()+"/credentials", `{"data":{"type":"ansible-credentials","id":"`+f.credentialP2.String()+`"}}`)
	}
	created := map[string]int{"detached credential": http.StatusNoContent, "attached credential": http.StatusCreated}

	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			allowed := http.StatusOK
			if code, ok := created[name]; ok {
				allowed = code
			}
			f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
				template := f.template(t, inventory)
				before := f.state(t, "ansible_job_templates", template.ID)
				code, body := change(t, caller, template.ID)
				after := f.state(t, "ansible_job_templates", template.ID)
				if name == "attached credential" { // the change starts from a template without one
					before = after
					if n := f.attached(t, template.ID); (n == 1) != caller.runs {
						t.Errorf("the template holds %d credentials", n)
					}
				}
				f.assertAnswer(t, caller, code, body, allowed, http.StatusBadRequest, "inventory not found", before, after)
			})
		})
	}
}

func (f *inventoryRightsFixture) attached(t *testing.T, template uuid.UUID) int64 {
	t.Helper()
	var n int64
	if err := f.db.Raw("SELECT count(*) FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", template).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTemplateInventoryRights_TemplateVariables(t *testing.T) {
	f := setupInventoryRights(t)
	document := func(attrs map[string]any) string { return neighbourDocument(t, "vars", attrs, nil, nil) }
	for name, tc := range map[string]struct {
		method  string
		attrs   map[string]any
		allowed int
		// metadata is a change every caller may make.
		metadata bool
	}{
		"create":             {http.MethodPost, map[string]any{"key": "other", "value": "1"}, http.StatusCreated, false},
		"a new value":        {http.MethodPatch, map[string]any{"value": "two"}, http.StatusOK, false},
		"a new key":          {http.MethodPatch, map[string]any{"key": "renamed"}, http.StatusOK, false},
		"another category":   {http.MethodPatch, map[string]any{"category": "terraform"}, http.StatusOK, false},
		"delete":             {http.MethodDelete, nil, http.StatusNoContent, false},
		"a description":      {http.MethodPatch, map[string]any{"description": "what it is for"}, http.StatusOK, true},
		"everything as read": {http.MethodPatch, map[string]any{"key": "stage", "value": "one", "category": "env", "hcl": false, "description": "again"}, http.StatusOK, true},
	} {
		t.Run(name, func(t *testing.T) {
			f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
				template := f.template(t, inventory)
				stored := &models.AnsibleJobTemplateVariable{JobTemplateID: template.ID, Key: "stage", Value: "one", Category: "env"}
				f.seed(t, stored)
				path, body := "/ansible/job-templates/"+template.ID.String()+"/vars", ""
				if tc.method != http.MethodPost {
					path += "/" + stored.ID
				}
				if tc.attrs != nil {
					body = document(tc.attrs)
				}
				before := f.state(t, "ansible_job_templates", template.ID)
				code, answer := f.as(t, caller, tc.method, path, body)
				if tc.metadata {
					assertStatus(t, name, code, answer, tc.allowed)
					return
				}
				f.assertAnswer(t, caller, code, answer, tc.allowed, http.StatusBadRequest, "inventory not found", before, f.state(t, "ansible_job_templates", template.ID))
			})
		})
	}
}

// The answer to a value sent for a sensitive variable is the same whether or not it is the stored one.
func TestTemplateInventoryRights_ASensitiveValueIsNotCompared(t *testing.T) {
	f := setupInventoryRights(t)
	f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
		template := f.template(t, inventory)
		encrypted, err := f.variables.Encrypt("the stored value")
		if err != nil {
			t.Fatal(err)
		}
		stored := &models.AnsibleJobTemplateVariable{JobTemplateID: template.ID, Key: "secret", Value: encrypted, Category: "env", Sensitive: true, Encrypted: true}
		f.seed(t, stored)
		for what, value := range map[string]string{"the stored value": "the stored value", "another value": "a guess"} {
			code, body := f.as(t, caller, http.MethodPatch, "/ansible/job-templates/"+template.ID.String()+"/vars/"+stored.ID, neighbourDocument(t, "vars", map[string]any{"value": value}, nil, nil))
			assertStatus(t, what, code, body, caller.answer(http.StatusOK, http.StatusBadRequest))
		}
		code, body := f.as(t, caller, http.MethodPatch, "/ansible/job-templates/"+template.ID.String()+"/vars/"+stored.ID,
			neighbourDocument(t, "vars", map[string]any{"value": maskedVariableValue, "description": "kept"}, nil, nil))
		assertStatus(t, "the mask, which sets no value", code, body, http.StatusOK)
	})
}

// Ansible tells 1 from 1.0, so a change between them is a change of what runs.
func TestTemplateInventoryRights_TheKindOfANumber(t *testing.T) {
	f := setupInventoryRights(t)
	f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
		template := f.template(t, inventory)
		if err := f.db.Exec(`UPDATE ansible_job_templates SET extra_vars = '{"count": 1, "ratio": 1.50}' WHERE id = ?`, template.ID).Error; err != nil {
			t.Fatal(err)
		}
		send := func(vars string) (int, []byte) {
			return f.as(t, caller, http.MethodPatch, "/ansible/job-templates/"+template.ID.String(),
				`{"data":{"type":"ansible-job-templates","attributes":{"extra-vars":`+vars+`}}}`)
		}
		code, body := send(`{"ratio": 1.50, "count": 1}`)
		assertStatus(t, "the variables as stored", code, body, http.StatusOK)
		code, body = send(`{"count": 1.0, "ratio": 1.50}`)
		assertStatus(t, "a number of another kind", code, body, caller.answer(http.StatusOK, http.StatusBadRequest))
	})
}

// A link that is there already, or is not there to remove, changes nothing that runs.
func TestTemplateInventoryRights_ACredentialLinkThatChangesNothing(t *testing.T) {
	f := setupInventoryRights(t)
	f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
		template := f.template(t, inventory)
		path := "/ansible/job-templates/" + template.ID.String() + "/credentials"
		code, body := f.as(t, caller, http.MethodPost, path, `{"data":{"type":"ansible-credentials","id":"`+f.credentialP+`"}}`)
		assertStatus(t, "attaching the credential it holds", code, body, http.StatusCreated)
		code, body = f.as(t, caller, http.MethodDelete, path+"/"+f.credentialP2.String(), "")
		assertStatus(t, "detaching one it does not hold", code, body, http.StatusNoContent)
	})
}

// What changes nothing that runs asks nothing about the inventory, and neither does a launch of it.
func TestTemplateInventoryRights_MetadataAndLaunches(t *testing.T) {
	f := setupInventoryRights(t)
	f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
		template := f.template(t, inventory)
		path := "/ansible/job-templates/" + template.ID.String()
		for name, attrs := range map[string]map[string]any{
			"name":              {"name": "invright-" + uuid.NewString()[:8]},
			"description":       {"description": "nightly"},
			"timeout":           {"timeout-seconds": 600},
			"slices":            {"job-slice-count": 2},
			"forks":             {"forks": 5},
			"retention":         {"retention-days": 7},
			"callbacks":         {"allow-callbacks": true},
			"simultaneous runs": {"allow-simultaneous": true},
			"turned off and on": {"enabled": true},
		} {
			code, body := f.as(t, caller, http.MethodPatch, path, templateDocument(t, attrs, nil, nil))
			assertStatus(t, "a change of "+name, code, body, http.StatusOK)
		}
		// A client sends the whole template back with a new name.
		code, body := f.as(t, caller, http.MethodPatch, path, templateDocument(t, map[string]any{
			"name": "invright-" + uuid.NewString()[:8], "extra-vars": map[string]any{"release": "1.2"}, "limit": "web", "tags": "deploy", "skip-tags": "", "verbosity": 0,
			"become-enabled": false, "diff-mode": false, "job-type": "run", "ask-limit-on-launch": false,
		}, map[string]string{"playbook": f.playbookP, "inventory": inventory}, []string{f.credentialP}))
		assertStatus(t, "a rename that sends everything else as it is stored", code, body, http.StatusOK)

		code, body = f.as(t, caller, http.MethodPost, path+"/launch", "")
		assertStatus(t, "a launch of the template", code, body, http.StatusCreated)
		var doc struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		code, body = f.as(t, caller, http.MethodPost, "/ansible/jobs/"+doc.Data.ID+"/actions/relaunch", "")
		assertStatus(t, "a relaunch", code, body, http.StatusCreated)
	})
}

// The stored inventory is the one the row names once the edit has its lock.
func TestTemplateInventoryRights_DecidedOnTheLockedRow(t *testing.T) {
	f := setupInventoryRights(t)
	caller := f.callers[1]
	template := f.template(t, f.inventoryP)
	var code int
	var body []byte
	holder := holdRow(t, f.db, "ansible_job_templates", template.ID, "inventory_id = ?", f.inventoryQ)
	done := inBackground(func() {
		code, body = f.as(t, caller, http.MethodPatch, "/ansible/job-templates/"+template.ID.String(), templateDocument(t, map[string]any{"limit": "db"}, nil, nil))
	})
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "a change of what runs on an inventory named meanwhile", code, body, http.StatusForbidden)
}

func TestWorkflowInventoryRights(t *testing.T) {
	f := setupInventoryRights(t)
	workflow := func(t *testing.T, inventory string) (uuid.UUID, *models.AnsibleJobTemplate) {
		t.Helper()
		template := f.template(t, inventory)
		named := uuid.MustParse(inventory)
		w := &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: f.p.ID, Name: "invright-" + uuid.NewString()[:8], InventoryID: &named, AllowSimultaneous: true}
		f.seed(t, w, &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: w.ID, NodeType: models.WorkflowNodeTypeApproval, Identifier: "gate"})
		return w.ID, template
	}
	node := func(t *testing.T, w uuid.UUID, template *models.AnsibleJobTemplate) uuid.UUID {
		t.Helper()
		n := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: w, NodeType: models.WorkflowNodeTypeJobTemplate, Identifier: "run", JobTemplateID: &template.ID, InventoryID: &template.InventoryID}
		f.seed(t, n)
		return n.ID
	}
	// graph reads the workflow's graph and sends it back with the steps given.
	graph := func(t *testing.T, caller inventoryCaller, w uuid.UUID, steps ...map[string]any) (int, []byte) {
		t.Helper()
		code, body := f.as(t, caller, http.MethodGet, "/ansible/workflows/"+w.String(), "")
		assertStatus(t, "reading the workflow", code, body, http.StatusOK)
		var doc struct {
			Data struct {
				Attributes map[string]any `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]any{"data": map[string]any{
			"type": "ansible-workflows", "id": w, "attributes": map[string]any{"graph-revision": doc.Data.Attributes["graph-revision"]},
			"relationships": map[string]any{"nodes": map[string]any{"data": steps}, "edges": map[string]any{"data": []any{}}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return f.as(t, caller, http.MethodPut, "/ansible/workflows/"+w.String()+"/graph", string(raw))
	}
	step := func(template *models.AnsibleJobTemplate, inventory string, attrs map[string]any) map[string]any {
		attributes := map[string]any{"node-type": "job_template", "identifier": "run"}
		for k, v := range attrs {
			attributes[k] = v
		}
		return map[string]any{"type": "ansible-workflow-nodes", "attributes": attributes, "relationships": map[string]any{
			"job-template": map[string]any{"data": map[string]any{"id": template.ID}}, "inventory": map[string]any{"data": map[string]any{"id": inventory}},
		}}
	}

	t.Run("a node", func(t *testing.T) {
		f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
			w, template := workflow(t, inventory)
			before := f.state(t, "ansible_workflows", w)
			code, body := f.as(t, caller, http.MethodPost, "/ansible/workflows/"+w.String()+"/nodes", neighbourDocument(t, "ansible-workflow-nodes",
				map[string]any{"node-type": "job_template", "identifier": "run"}, map[string]string{"job-template": template.ID.String(), "inventory": inventory}, nil))
			f.assertAnswer(t, caller, code, body, http.StatusCreated, http.StatusBadRequest, "inventory not found", before, f.state(t, "ansible_workflows", w))
		})
	})
	t.Run("a step of the whole graph", func(t *testing.T) {
		f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
			w, template := workflow(t, inventory)
			before := f.state(t, "ansible_workflows", w)
			named := step(template, inventory, nil)
			named["lid"] = "new"
			code, body := graph(t, caller, w, named)
			f.assertAnswer(t, caller, code, body, http.StatusOK, http.StatusBadRequest, "inventory not found", before, f.state(t, "ansible_workflows", w))
			if code != http.StatusOK && !bytes.Contains(body, []byte("/data/relationships/nodes/data/0/relationships/inventory")) {
				t.Errorf("the refusal does not name the step's inventory: %s", body)
			}
		})
	})
	t.Run("an unreadable inventory answers as a missing one", func(t *testing.T) {
		for _, caller := range f.callers {
			if caller.reads {
				continue
			}
			t.Run(caller.name, func(t *testing.T) {
				w, template := workflow(t, f.inventoryP)
				for what, credential := range map[string]string{"": "", " beside a credential that does not exist": uuid.NewString()} {
					var nodes, graphs []string
					for _, inventory := range []string{f.inventoryQ, uuid.NewString()} {
						named := map[string]string{"job-template": template.ID.String(), "inventory": inventory}
						added := step(template, inventory, nil)
						added["lid"] = "new"
						if credential != "" {
							named["credential"] = credential
							added["relationships"].(map[string]any)["credential"] = map[string]any{"data": map[string]any{"id": credential}}
						}
						code, body := f.as(t, caller, http.MethodPost, "/ansible/workflows/"+w.String()+"/nodes",
							neighbourDocument(t, "ansible-workflow-nodes", map[string]any{"node-type": "job_template", "identifier": "run"}, named, nil))
						assertStatus(t, "a node"+what, code, body, http.StatusBadRequest)
						nodes = append(nodes, string(body))
						code, body = graph(t, caller, w, added)
						assertStatus(t, "a step of the whole graph"+what, code, body, http.StatusBadRequest)
						graphs = append(graphs, string(body))
					}
					if nodes[0] != nodes[1] {
						t.Errorf("a node%s: unreadable %s, missing %s", what, nodes[0], nodes[1])
					}
					if graphs[0] != graphs[1] {
						t.Errorf("a graph%s: unreadable %s, missing %s", what, graphs[0], graphs[1])
					}
				}
			})
		}
	})
	t.Run("what is stored is renamed, moved and launched", func(t *testing.T) {
		f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
			w, template := workflow(t, inventory)
			n := node(t, w, template)
			code, body := f.as(t, caller, http.MethodPatch, "/ansible/workflows/"+w.String(), neighbourDocument(t, "ansible-workflows", map[string]any{"name": "invright-" + uuid.NewString()[:8]}, nil, nil))
			assertStatus(t, "a rename of the workflow", code, body, http.StatusOK)
			code, body = f.as(t, caller, http.MethodPatch, "/ansible/workflow-nodes/"+n.String(), neighbourDocument(t, "ansible-workflow-nodes", map[string]any{"position-x": 12}, nil, nil))
			assertStatus(t, "a move of the node", code, body, http.StatusOK)
			code, body = f.as(t, caller, http.MethodPost, "/ansible/workflows/"+w.String()+"/launch", neighbourDocument(t, "ansible-workflow-jobs", map[string]any{}, nil, nil))
			assertStatus(t, "a launch of the workflow", code, body, http.StatusCreated)
			moved := step(template, inventory, map[string]any{"identifier": "renamed", "position-x": 40})
			moved["id"] = n
			code, body = graph(t, caller, w, moved)
			assertStatus(t, "a graph that renames the step", code, body, http.StatusOK)
		})
	})
}

// A create takes organization-wide management of Ansible, which holds both rights everywhere.
func TestTemplateInventoryRights_Create(t *testing.T) {
	f := setupInventoryRights(t)
	manager := inventoryCaller{token: f.teamKey(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)}
	for kind, inventory := range f.inventories() {
		for _, tc := range []struct{ route, resource string }{{"job-templates", "ansible-job-templates"}, {"workflows", "ansible-workflows"}} {
			send := func(id string) (int, []byte) {
				toOne := map[string]string{"project": f.p.ID.String(), "inventory": id}
				if tc.route == "job-templates" {
					toOne["playbook"] = f.playbookP
				}
				return f.as(t, manager, http.MethodPost, "/organizations/"+f.org.Name+"/ansible/"+tc.route,
					neighbourDocument(t, tc.resource, map[string]any{"name": "invright-" + uuid.NewString()[:8]}, toOne, nil))
			}
			code, body := send(inventory)
			assertStatus(t, tc.route+" on "+kind, code, body, http.StatusCreated)
			code, body = send(f.foreignInventory)
			assertBadRequest(t, code, body, "inventory not found")
		}
	}
}

func TestConstructedInputRights(t *testing.T) {
	f := setupInventoryRights(t)
	constructed := func(t *testing.T, inputs ...string) uuid.UUID {
		t.Helper()
		c := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.p.ID, Name: "invright-" + uuid.NewString()[:8], Type: models.InventoryTypeConstructed}
		f.seed(t, c)
		for i, input := range inputs {
			f.seed(t, &models.AnsibleConstructedInput{ConstructedID: c.ID, InputID: uuid.MustParse(input), Position: i})
		}
		return c.ID
	}
	edit := func(t *testing.T, caller inventoryCaller, id uuid.UUID, attrs map[string]any) (int, []byte) {
		t.Helper()
		return f.as(t, caller, http.MethodPatch, "/ansible/inventories/"+id.String(), neighbourDocument(t, "ansible-inventories", attrs, nil, nil))
	}
	for _, caller := range f.callers {
		t.Run(caller.name, func(t *testing.T) {
			t.Run("adding an input", func(t *testing.T) {
				id := constructed(t, f.inventoryP)
				before := f.state(t, "ansible_inventories", id)
				code, body := edit(t, caller, id, map[string]any{"input-inventory-ids": []string{f.inventoryP, f.inventoryQ}})
				want := caller.answer(http.StatusOK, http.StatusBadRequest)
				assertStatus(t, "adding an input", code, body, want)
				if want != http.StatusOK && f.state(t, "ansible_inventories", id) != before {
					t.Error("the refused input was stored")
				}
				if want == http.StatusForbidden && !bytes.Contains(body, []byte(f.inventoryQ)) {
					t.Errorf("the refusal does not name the input: %s", body)
				}
			})
			t.Run("keeping one", func(t *testing.T) {
				id := constructed(t, f.inventoryP, f.inventoryQ)
				code, body := edit(t, caller, id, map[string]any{"name": "invright-" + uuid.NewString()[:8], "input-inventory-ids": []string{f.inventoryQ, f.inventoryP}})
				assertStatus(t, "a rename that keeps the inputs", code, body, http.StatusOK)
			})
			t.Run("a launch without a template", func(t *testing.T) {
				code, body := f.as(t, caller, http.MethodPost, "/organizations/"+f.org.Name+"/ansible/jobs", neighbourDocument(t, "ansible-jobs",
					map[string]any{"name": "invright-" + uuid.NewString()[:8]}, map[string]string{"playbook": f.playbookP, "inventory": f.constructed.String()}, nil))
				f.assertAnswer(t, caller, code, body, http.StatusCreated, http.StatusNotFound, "Inventory not found", "", "")
			})
			t.Run("an ad hoc command", func(t *testing.T) {
				code, body := f.as(t, caller, http.MethodPost, "/ansible/inventories/"+f.constructed.String()+"/actions/run-command",
					neighbourDocument(t, "ansible-jobs", map[string]any{"module": "ping"}, nil, nil))
				assertStatus(t, "an ad hoc command", code, body, caller.answer(http.StatusCreated, http.StatusForbidden))
			})
		})
	}
	// Whoever may launch on the inputs that are left may not reach the hosts of the one that went, neither
	// from a cached build nor after a failed one.
	t.Run("removing an input", func(t *testing.T) {
		for _, caller := range f.callers {
			t.Run(caller.name, func(t *testing.T) {
				id := constructed(t, f.inventoryP, f.inventoryQ)
				group := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: id, Name: "derived"}
				f.seed(t, &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: id, Name: "from-q"}, group)
				if err := f.db.Exec("UPDATE ansible_inventories SET last_sync_status = 'successful', last_sync_at = now(), constructed_cache_timeout = 3600 WHERE id = ?", id).Error; err != nil {
					t.Fatal(err)
				}
				built := func() (hosts, groups int64, fresh bool) {
					t.Helper()
					var row struct {
						Hosts, Groups int64
						Fresh         bool
					}
					if err := f.db.Raw(`SELECT (SELECT count(*) FROM ansible_inventory_hosts WHERE inventory_id = i.id) AS hosts,
						(SELECT count(*) FROM ansible_inventory_groups WHERE inventory_id = i.id) AS groups,
						i.last_sync_at IS NOT NULL AS fresh FROM ansible_inventories i WHERE i.id = ?`, id).Scan(&row).Error; err != nil {
						t.Fatal(err)
					}
					return row.Hosts, row.Groups, row.Fresh
				}
				code, body := edit(t, caller, id, map[string]any{"description": "the same inputs", "input-inventory-ids": []string{f.inventoryP, f.inventoryQ}})
				assertStatus(t, "the inputs as stored", code, body, http.StatusOK)
				if hosts, groups, fresh := built(); hosts != 1 || groups != 1 || !fresh {
					t.Errorf("after the inputs as stored: %d hosts, %d groups, fresh %t; want the build kept", hosts, groups, fresh)
				}
				code, body = edit(t, caller, id, map[string]any{"input-inventory-ids": []string{f.inventoryQ, f.inventoryP}})
				assertStatus(t, "another order", code, body, http.StatusOK)
				if hosts, groups, fresh := built(); hosts != 1 || groups != 1 || fresh {
					t.Errorf("after another order: %d hosts, %d groups, fresh %t; want the hosts kept until the next build", hosts, groups, fresh)
				}
				code, body = edit(t, caller, id, map[string]any{"input-inventory-ids": []string{f.inventoryP}})
				assertStatus(t, "removing the input", code, body, http.StatusOK)
				if hosts, groups, fresh := built(); hosts != 0 || groups != 0 || fresh {
					t.Errorf("after the input went: %d hosts, %d groups, fresh %t; want none of its build", hosts, groups, fresh)
				}
			})
		}
	})
	t.Run("the inputs of one's own project", func(t *testing.T) {
		id := constructed(t, f.inventoryP)
		for _, caller := range f.callers {
			template := f.template(t, f.inventoryP)
			code, body := f.as(t, caller, http.MethodPatch, "/ansible/job-templates/"+template.ID.String(), templateDocument(t, nil, map[string]string{"inventory": id.String()}, nil))
			assertStatus(t, "naming it as "+caller.name, code, body, http.StatusOK)
		}
	})
}

// An edit of the playbook changes what every saved template of it runs, so it takes the right to run
// jobs in the project of each inventory those templates use, and in those of a constructed one's inputs.
func TestPlaybookInventoryRights(t *testing.T) {
	f := setupInventoryRights(t)
	source := func(playbook uuid.UUID) models.AnsiblePlaybook {
		var p models.AnsiblePlaybook
		if err := f.db.First(&p, "id = ?", playbook).Error; err != nil {
			t.Fatal(err)
		}
		return p
	}
	// playbook stores one of P with a template on each inventory.
	playbook := func(t *testing.T, inventories ...string) uuid.UUID {
		t.Helper()
		p := &models.AnsiblePlaybook{
			ID: uuid.New(), ProjectID: f.p.ID, Name: "invright-" + uuid.NewString()[:8], Description: "as made",
			VCSRepository: "example/site", VCSBranch: "main", PlaybookPath: "site.yml", SourceMode: "cached",
		}
		f.seed(t, p)
		for _, inventory := range inventories {
			template := f.template(t, inventory)
			if err := f.db.Model(template).UpdateColumn("playbook_id", p.ID).Error; err != nil {
				t.Fatal(err)
			}
		}
		return p.ID
	}
	edit := func(t *testing.T, caller inventoryCaller, id uuid.UUID, attrs map[string]any) (int, []byte) {
		t.Helper()
		return f.as(t, caller, http.MethodPatch, "/ansible/playbooks/"+id.String(), neighbourDocument(t, playbooksType, attrs, nil, nil))
	}
	changes := map[string]map[string]any{
		"path":                         {"playbook-path": "other.yml"},
		"branch":                       {"vcs-branch": "next"},
		"repository":                   {"vcs-repository": "example/other", "vcs-branch": "main"},
		"source mode":                  {"source-mode": "fresh"},
		"a rename beside another path": {"name": "", "playbook-path": "other.yml"},
	}
	for name, attrs := range changes {
		t.Run(name, func(t *testing.T) {
			f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
				id := playbook(t, f.inventoryP, inventory)
				if _, renames := attrs["name"]; renames {
					attrs["name"] = "invright-" + uuid.NewString()[:8]
				}
				before := f.state(t, "ansible_playbooks", id)
				code, body := edit(t, caller, id, attrs)
				if caller.runs {
					assertStatus(t, name, code, body, http.StatusOK)
					stored := source(id)
					for attribute, got := range map[string]string{
						"playbook-path": stored.PlaybookPath, "vcs-branch": stored.VCSBranch, "vcs-repository": stored.VCSRepository, "source-mode": stored.SourceMode,
					} {
						if want, sent := attrs[attribute]; sent && got != want {
							t.Errorf("%s is stored as %q, want %q", attribute, got, want)
						}
					}
					return
				}
				assertStatus(t, name, code, body, http.StatusForbidden)
				if got := detail(t, body); got != playbookInventoriesForbidden {
					t.Errorf("detail %q, want %q", got, playbookInventoriesForbidden)
				}
				if after := f.state(t, "ansible_playbooks", id); after != before {
					t.Errorf("the refused request changed what is stored:\n  before %s\n  after  %s", before, after)
				}
			})
		})
	}

	t.Run("connection", func(t *testing.T) {
		connection := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, InstallationID: uuid.NewString(), AccountName: "invright-" + f.sfx}
		f.seed(t, connection)
		t.Cleanup(func() {
			if err := f.db.Exec("UPDATE ansible_playbooks SET vcs_connection_id = NULL WHERE vcs_connection_id = ?", connection.ID).Error; err != nil {
				t.Errorf("detaching the connection: %v", err)
			}
			if err := f.db.Delete(connection).Error; err != nil {
				t.Errorf("removing the connection: %v", err)
			}
		})
		f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
			id := playbook(t, inventory)
			if err := f.db.Exec("UPDATE ansible_playbooks SET vcs_connection_id = ? WHERE id = ?", connection.ID, id).Error; err != nil {
				t.Fatal(err)
			}
			send := func(data string) (int, []byte) {
				return f.as(t, caller, http.MethodPatch, "/ansible/playbooks/"+id.String(),
					`{"data":{"type":"ansible-playbooks","attributes":{},"relationships":{"vcs-connection":{"data":`+data+`}}}}`)
			}
			code, body := send(`{"type":"vcs-connections","id":"` + connection.ID.String() + `"}`)
			assertStatus(t, "the connection it has", code, body, http.StatusOK)
			code, body = send("null")
			want := http.StatusForbidden
			if caller.runs {
				want = http.StatusOK
			}
			assertStatus(t, "no connection", code, body, want)
			if kept := source(id).VCSConnectionID != nil; kept == caller.runs {
				t.Errorf("the playbook keeps its connection: %t", kept)
			}
		})
	})

	t.Run("what runs nothing else", func(t *testing.T) {
		f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
			id := playbook(t, inventory)
			stored := source(id)
			for what, attrs := range map[string]map[string]any{
				"name":          {"name": "invright-" + uuid.NewString()[:8]},
				"description":   {"description": "nightly"},
				"cache timeout": {"update-cache-timeout": 60},
				"everything as read": {
					"description": "again", "vcs-repository": stored.VCSRepository, "vcs-branch": stored.VCSBranch,
					"playbook-path": stored.PlaybookPath, "source-mode": stored.SourceMode,
				},
			} {
				code, body := edit(t, caller, id, attrs)
				assertStatus(t, what, code, body, http.StatusOK)
			}
		})
	})

	t.Run("no template on another project's inventory", func(t *testing.T) {
		for _, caller := range f.callers {
			t.Run(caller.name, func(t *testing.T) {
				for what, id := range map[string]uuid.UUID{"without a template": playbook(t), "its own project's inventory": playbook(t, f.inventoryP)} {
					code, body := edit(t, caller, id, map[string]any{"playbook-path": "other.yml"})
					assertStatus(t, what, code, body, http.StatusOK)
				}
			})
		}
	})
}

// The inputs are read again under the lock an edit of them takes: one added after the rights were decided
// refuses the launch.
func TestConstructedInputRights_AnInputAddedWhileLaunching(t *testing.T) {
	f := setupInventoryRights(t)
	decided, err := ansiblesvc.InventoriesNamedOn(t.Context(), f.db, f.org.ID, f.constructed)
	if err != nil {
		t.Fatal(err)
	}
	launch := map[string]func() error{
		"a launch without a template": func() error {
			_, err := f.jobs.LaunchJob(t.Context(), ansiblesvc.LaunchJobInput{
				ProjectID: f.p.ID, PlaybookID: uuid.MustParse(f.playbookP), InventoryID: f.constructed,
				Name: "invright-" + uuid.NewString()[:8], JobType: models.AnsibleJobTypeRun, InventoriesChecked: decided,
			})
			return err
		},
		"an ad hoc command": func() error {
			_, err := f.jobs.LaunchAdHoc(t.Context(), ansiblesvc.LaunchAdHocInput{ProjectID: f.p.ID, InventoryID: f.constructed, Module: "ping", InventoriesChecked: decided})
			return err
		},
	}
	for what, run := range launch {
		if err := run(); err != nil {
			t.Errorf("%s on the inputs decided on: %v", what, err)
		}
	}
	f.seed(t, &models.AnsibleConstructedInput{ConstructedID: f.constructed, InputID: uuid.MustParse(f.inventoryP), Position: 1})
	for what, run := range launch {
		if err := run(); !errors.Is(err, ansiblesvc.ErrInventoryInputsChanged) {
			t.Errorf("%s with another input: %v, want ErrInventoryInputsChanged", what, err)
		}
	}
}

// A relaunch runs the playbook as it is now. While the job's template still runs that playbook on that
// inventory, whoever edits either holds the right to run jobs there. Otherwise the relaunch asks for it.
func TestRelaunchInventoryRights(t *testing.T) {
	f := setupInventoryRights(t)
	shared := uuid.New()
	f.seed(t, &models.AnsibleInventory{ID: shared, OrganizationID: f.org.ID, Name: "invright-o-" + f.sfx, Type: models.InventoryTypeStatic})
	job := func(t *testing.T, inventory string, template *models.AnsibleJobTemplate) uuid.UUID {
		t.Helper()
		playbook := uuid.MustParse(f.playbookP)
		j := &models.AnsibleJob{
			ID: uuid.New(), ProjectID: f.p.ID, PlaybookID: &playbook, InventoryID: uuid.MustParse(inventory),
			Name: "invright-" + uuid.NewString()[:8], JobType: models.AnsibleJobTypeRun, Status: models.AnsibleJobStatusSuccessful,
		}
		if template != nil {
			j.TemplateID = &template.ID
		}
		f.seed(t, j)
		return j.ID
	}
	relaunch := func(t *testing.T, caller inventoryCaller, id uuid.UUID) (code int, body []byte, launched int64) {
		t.Helper()
		count := func() (n int64) {
			if err := f.db.Model(&models.AnsibleJob{}).Where("project_id = ?", f.p.ID).Count(&n).Error; err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := count()
		code, body = f.as(t, caller, http.MethodPost, "/ansible/jobs/"+id.String()+"/actions/relaunch", "")
		return code, body, count() - before
	}

	disconnected := map[string]func(t *testing.T, inventory string) *models.AnsibleJobTemplate{
		"no template": func(*testing.T, string) *models.AnsibleJobTemplate { return nil },
		"a template that uses another inventory": func(t *testing.T, _ string) *models.AnsibleJobTemplate {
			t.Helper()
			return f.template(t, f.inventoryP)
		},
		"a template that runs another playbook": func(t *testing.T, inventory string) *models.AnsibleJobTemplate {
			t.Helper()
			template := f.template(t, inventory)
			if err := f.db.Model(template).UpdateColumn("playbook_id", f.playbookP2).Error; err != nil {
				t.Fatal(err)
			}
			return template
		},
	}
	for name, template := range disconnected {
		t.Run(name, func(t *testing.T) {
			f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
				code, body, launched := relaunch(t, caller, job(t, inventory, template(t, inventory)))
				f.assertAnswer(t, caller, code, body, http.StatusCreated, http.StatusNotFound, "Inventory not found", "", "")
				if want := code == http.StatusCreated; (launched == 1) != want {
					t.Errorf("status %d with %d new jobs", code, launched)
				}
			})
		})
	}

	t.Run("what needs job execute only", func(t *testing.T) {
		for _, caller := range f.callers {
			t.Run(caller.name, func(t *testing.T) {
				for what, id := range map[string]uuid.UUID{
					"the template still runs it there":       job(t, f.inventoryQ, f.template(t, f.inventoryQ)),
					"the same on a constructed inventory":    job(t, f.constructed.String(), f.template(t, f.constructed.String())),
					"its own project's inventory":            job(t, f.inventoryP, nil),
					"an inventory of the whole organization": job(t, shared.String(), nil),
				} {
					code, body, _ := relaunch(t, caller, id)
					assertStatus(t, what, code, body, http.StatusCreated)
				}
			})
		}
	})
}

// A forced deletion of a playbook locks its templates before their variables, the order an edit of a
// variable takes, so neither waits for a row the other holds.
func TestPlaybookInventoryRights_ForcedDeletionLocksTheTemplateFirst(t *testing.T) {
	f := setupInventoryRights(t)
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.p.ID, Name: "invright-" + uuid.NewString()[:8], PlaybookPath: "site.yml", SourceMode: "cached"}
	f.seed(t, playbook)
	template := f.template(t, f.inventoryP)
	if err := f.db.Model(template).UpdateColumn("playbook_id", playbook.ID).Error; err != nil {
		t.Fatal(err)
	}
	value := &models.AnsibleJobTemplateVariable{JobTemplateID: template.ID, Key: "release", Value: "1.2"}
	f.seed(t, value)

	holder := holdRow(t, f.db, "ansible_job_templates", template.ID, "")
	var deleted error
	done := inBackground(func() { deleted = repository.NewAnsiblePlaybookRepository(f.db).ForceDelete(playbook.ID) })
	dbtest.WaitUntilBlocked(t, f.db, holder.pid, done)
	if err := holder.tx.Exec("SELECT 1 FROM ansible_job_template_variables WHERE id = ? FOR UPDATE NOWAIT", value.ID).Error; err != nil {
		t.Fatalf("the deletion holds the variable while it waits for the template: %v", err)
	}
	holder.commitBehind(t, f.db, done)
	if deleted != nil {
		t.Errorf("deleting the playbook: %v", deleted)
	}
}

// A playbook whose connection was deleted keeps which repository it was of. Clearing the connection
// again drops that, which is a change of the source.
func TestPlaybookInventoryRights_ClearingADetachedRepository(t *testing.T) {
	f := setupInventoryRights(t)
	f.each(t, func(t *testing.T, caller inventoryCaller, inventory string) {
		repository := "4711"
		playbook := &models.AnsiblePlaybook{
			ID: uuid.New(), ProjectID: f.p.ID, Name: "invright-" + uuid.NewString()[:8],
			VCSRepository: "example/site", VCSBranch: "main", PlaybookPath: "site.yml", SourceMode: "cached", VCSRepositoryID: &repository,
		}
		f.seed(t, playbook)
		if err := f.db.Model(f.template(t, inventory)).UpdateColumn("playbook_id", playbook.ID).Error; err != nil {
			t.Fatal(err)
		}
		want := http.StatusForbidden
		if caller.runs {
			want = http.StatusOK
		}
		code, body := f.as(t, caller, http.MethodPatch, "/ansible/playbooks/"+playbook.ID.String(),
			`{"data":{"type":"ansible-playbooks","attributes":{},"relationships":{"vcs-connection":{"data":null}}}}`)
		assertStatus(t, "no connection", code, body, want)
		var stored models.AnsiblePlaybook
		if err := f.db.First(&stored, "id = ?", playbook.ID).Error; err != nil {
			t.Fatal(err)
		}
		if kept := stored.VCSRepositoryID != nil; kept == caller.runs {
			t.Errorf("the playbook keeps its repository: %t", kept)
		}
	})
}

func TestPlaybookRunsOtherwise_TheRepositoryID(t *testing.T) {
	one, same, other := "1", "1", "2"
	stored := &models.AnsiblePlaybook{VCSRepositoryID: &one}
	for what, c := range map[string]struct {
		playbook *models.AnsiblePlaybook
		sent     any
		want     bool
	}{
		"another":            {stored, &other, true},
		"the same":           {stored, &same, false},
		"none, as cleared":   {stored, nil, true},
		"none, as resolved":  {stored, (*string)(nil), true},
		"none where none is": {&models.AnsiblePlaybook{}, nil, false},
		"one where none is":  {&models.AnsiblePlaybook{}, &one, true},
	} {
		if got := playbookRunsOtherwise(c.playbook, map[string]any{"vcs_repository_id": c.sent}); got != c.want {
			t.Errorf("%s: %t, want %t", what, got, c.want)
		}
	}
}

// The inventories are the ones the templates have once the edit decides: a template given another
// inventory, or a constructed inventory another input, in a request that commits first counts.
func TestPlaybookInventoryRights_DecidedOnTheLockedRows(t *testing.T) {
	f := setupInventoryRights(t)
	caller := f.callers[1]
	// edited starts a change of the playbook while holder is open and returns its answer once it committed.
	edited := func(t *testing.T, playbook uuid.UUID, holder *rowHolder) {
		t.Helper()
		var code int
		var body []byte
		done := inBackground(func() {
			code, body = f.as(t, caller, http.MethodPatch, "/ansible/playbooks/"+playbook.String(),
				neighbourDocument(t, playbooksType, map[string]any{"playbook-path": "other.yml"}, nil, nil))
		})
		holder.commitBehind(t, f.db, done)
		assertStatus(t, "a change of what runs on an inventory named meanwhile", code, body, http.StatusForbidden)
	}
	playbook := func(t *testing.T, inventory uuid.UUID) (uuid.UUID, *models.AnsibleJobTemplate) {
		t.Helper()
		p := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.p.ID, Name: "invright-" + uuid.NewString()[:8], PlaybookPath: "site.yml", SourceMode: "cached"}
		f.seed(t, p)
		template := f.template(t, inventory.String())
		if err := f.db.Model(template).UpdateColumn("playbook_id", p.ID).Error; err != nil {
			t.Fatal(err)
		}
		return p.ID, template
	}
	t.Run("the inventory of a template", func(t *testing.T) {
		id, template := playbook(t, uuid.MustParse(f.inventoryP))
		edited(t, id, holdRow(t, f.db, "ansible_job_templates", template.ID, "inventory_id = ?", f.inventoryQ))
	})
	t.Run("the inputs of a constructed inventory", func(t *testing.T) {
		own := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.p.ID, Name: "invright-i-" + f.sfx, Type: models.InventoryTypeConstructed}
		f.seed(t, own, &models.AnsibleConstructedInput{ConstructedID: own.ID, InputID: uuid.MustParse(f.inventoryP)})
		id, _ := playbook(t, own.ID)
		holder := holdRow(t, f.db, "ansible_inventories", own.ID, "")
		if err := holder.tx.Create(&models.AnsibleConstructedInput{ConstructedID: own.ID, InputID: uuid.MustParse(f.inventoryQ), Position: 1}).Error; err != nil {
			t.Fatal(err)
		}
		edited(t, id, holder)
	})
}
