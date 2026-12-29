// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What describes a job reaches its play and nobody else (#1620, D2 and D4): its artifacts hold the
// variables stored when it was queued, nothing a source stored under a reserved name, and no other
// response holds them.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestAnsibleArtifacts_(Hold|Reserved)|TestJobVariables_'

//go:build integration

package handlers

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	ansiblehandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

const deployCommit = "0123abc0123abc0123abc0123abc0123abc01234"

// jobVariablesRun launches jobs of template deploy, on inventory web and a snapshot of branch release at
// deployCommit, as user ada, and hands them to the launchers of pool A.
type jobVariablesRun struct {
	*agentPrepFixture
	ada       uuid.UUID
	email     string
	playbook  *models.AnsiblePlaybook
	template  *models.AnsibleJobTemplate
	variables *variable.Service
	jobs      *ansible.JobService
	engine    *ansible.WorkflowEngineService
	scheduler *ansible.SchedulerService
	runner    *gin.Engine // the launcher's routes
	keyring   *apikey.Service
	api       *gin.Engine // the user's routes
}

func setupJobVariablesRun(t *testing.T) *jobVariablesRun {
	t.Helper()
	// Some of its tests run the workflow engine's pass, which advances every running workflow of its
	// database, so each gets a database of its own.
	af := audittest.New(t)
	db, err := af.Open(af.CloneTemplate(), audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	return setupJobVariablesRunWith(t, setupAgentPrepFixtureWith(t, db))
}

func setupJobVariablesRunWith(t *testing.T, base *agentPrepFixture) *jobVariablesRun {
	t.Helper()
	f := &jobVariablesRun{agentPrepFixture: base}
	f.ada = f.operatorOwner(t)
	f.email = "ada+" + uuid.NewString()[:8] + "@example.test"
	f.set(t, &models.User{}, f.ada, map[string]any{"username": "ada", "email": f.email})
	f.set(t, &models.AnsibleInventory{}, f.inventory, map[string]any{"name": "web"})

	organizationWidePool(t, f.db, f.poolA) // so the project may use it
	now := time.Now()
	f.playbook = f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached, cachedAt: &now, commit: deployCommit, size: 4})
	f.publishFixtureSnapshot(t, f.playbook, nil, []byte("site"))
	f.template = &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.projectA, Name: "deploy", PlaybookID: f.playbook.ID, InventoryID: f.inventory,
		AgentPoolID: &f.poolA, AllowSimultaneous: true, AskVariablesOnLaunch: true,
	}
	f.create(t, f.template, func() { f.db.Unscoped().Delete(&models.AnsibleJobTemplate{}, "id = ?", f.template.ID) })
	t.Cleanup(func() { f.db.Where("project_id = ?", f.projectA).Delete(&models.AnsibleJob{}) })

	jobRepo, templates := repository.NewAnsibleJobRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db)
	playbooks, projects := repository.NewAnsiblePlaybookRepository(f.db), repository.NewProjectRepository(f.db)
	orgs := repository.NewOrganizationRepository(f.db)
	f.variables = variable.NewServiceWithTemplateVariables(repository.NewVariableRepository(f.db), repository.NewVariableSetRepository(f.db), nil,
		repository.NewAnsibleJobTemplateVariableRepository(f.db), secretVarsTestKey)
	f.jobs = ansible.NewJobServiceWithVariables(jobRepo, playbooks, repository.NewAnsibleInventoryRepository(f.db), templates, projects, f.variables, nil)
	f.jobs.SetOrganizationRepo(orgs)
	f.engine = ansible.NewWorkflowEngineService(repository.NewAnsibleWorkflowRepository(f.db), jobRepo, f.jobs, nil, nil)
	f.scheduler = ansible.NewSchedulerService(repository.NewAnsibleScheduleRepository(f.db), jobRepo, templates, playbooks, nil, f.jobs)
	f.runner, f.keyring = f.jobTokenRouterWithCrypto(t)

	h := ansiblehandlers.NewJobHandler(f.jobs, projects, orgs, templates, auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects))
	f.api = gin.New()
	f.api.Use(testUserAuth())
	f.api.POST("/ansible/job-templates/:id/launch", h.LaunchFromTemplate)
	f.api.GET("/ansible/jobs/:id", h.Get)
	f.api.DELETE("/ansible/jobs/:id", h.Delete)
	f.api.GET("/ansible/jobs/:id/events", h.GetEvents)
	f.api.GET("/ansible/jobs/:id/output", h.GetOutput)
	f.api.GET("/organizations/:name/ansible/jobs", h.ListByOrganization)
	f.api.GET("/organizations/:name/ansible/jobs/queue", h.GetQueue)
	f.api.GET("/projects/:id/ansible/jobs", h.ListByProject)
	return f
}

// create stores row and removes it with remove when the test ends.
func (f *jobVariablesRun) create(t *testing.T, row any, remove func()) {
	t.Helper()
	if err := f.db.Create(row).Error; err != nil {
		t.Fatalf("seeding %T: %v", row, err)
	}
	t.Cleanup(remove)
}

func (f *jobVariablesRun) set(t *testing.T, model any, id uuid.UUID, columns map[string]any) {
	t.Helper()
	if err := f.db.Model(model).Where("id = ?", id).Updates(columns).Error; err != nil {
		t.Fatalf("updating %T: %v", model, err)
	}
}

// launch launches the template as ada through its route and returns the job's ID and the answer.
func (f *jobVariablesRun) launch(t *testing.T, extraVars map[string]any) (uuid.UUID, string) {
	t.Helper()
	body := map[string]any{"data": map[string]any{"type": "ansible-jobs", "attributes": map[string]any{"extra-vars": extraVars}}}
	if extraVars == nil {
		body = nil
	}
	rec := authzRequest(t, f.api, http.MethodPost, "/ansible/job-templates/"+f.template.ID.String()+"/launch", f.ada, body)
	var doc struct {
		Data struct {
			ID uuid.UUID `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); rec.Code != http.StatusCreated || err != nil {
		t.Fatalf("launching the template: %d, %v (%s)", rec.Code, err, rec.Body)
	}
	return doc.Data.ID, rec.Body.String()
}

// workflow stores a workflow of project A with one node that runs the template with nodeVars.
func (f *jobVariablesRun) workflow(t *testing.T, nodeVars string) uuid.UUID {
	t.Helper()
	wf := &models.AnsibleWorkflow{
		ID: uuid.New(), OrganizationID: f.orgA, ProjectID: f.projectA, Name: "release-train", AllowSimultaneous: true, AskVariablesOnLaunch: true,
	}
	f.create(t, wf, func() {
		runs := f.db.Model(&models.AnsibleWorkflowJob{}).Select("id").Where("workflow_id = ?", wf.ID)
		f.db.Where("workflow_job_id IN (?)", runs).Delete(&models.AnsibleWorkflowNodeJob{})
		f.db.Where("workflow_id = ?", wf.ID).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("id = ?", wf.ID).Delete(&models.AnsibleWorkflow{})
	})
	node := &models.AnsibleWorkflowNode{
		ID: uuid.New(), WorkflowID: wf.ID, NodeType: models.WorkflowNodeTypeJobTemplate, JobTemplateID: &f.template.ID, Identifier: "deploy", ExtraVars: datatypes.JSON(nodeVars),
	}
	f.create(t, node, func() { f.db.Where("workflow_id = ?", wf.ID).Delete(&models.AnsibleWorkflowNode{}) })
	return wf.ID
}

func (f *jobVariablesRun) job(t *testing.T, where string, args ...any) *models.AnsibleJob {
	t.Helper()
	var job models.AnsibleJob
	if err := f.db.Where(where, args...).Take(&job).Error; err != nil {
		t.Fatal(err)
	}
	return &job
}

// claim gives a queued job to a launcher of pool A, whose job token is then named key.
func (f *jobVariablesRun) claim(t *testing.T, id uuid.UUID, launcher, key string) {
	t.Helper()
	runner := map[string]*models.Runner{"a1": f.runnerA1, "a2": f.runnerA2}[launcher]
	claimed, err := repository.NewAnsibleJobRepository(f.db).ClaimForRunner(id, runner.ID, settings.TimeoutLimits{})
	if err != nil || !claimed {
		t.Fatalf("claiming the job as %s: %v, %v", launcher, claimed, err)
	}
	if code, _ := f.mintJobToken(t, f.runner, f.keyring, launcher, id.String(), key); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
}

// handout is the variables a job's artifacts hold: all of them, the platform's without their mark, and the
// names of the sensitive ones.
type handout struct {
	ExtraVars       map[string]any `json:"extra_vars"`
	SecretExtraVars []string       `json:"secret_extra_vars"`
}

func (f *jobVariablesRun) artifacts(t *testing.T, id uuid.UUID, key string) handout {
	t.Helper()
	rec := runnerDo(t, f.runner, key, http.MethodGet, "/api/v2/runner/jobs/"+id.String()+"/artifacts", nil)
	var got handout
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("artifacts: status %d, %v (%s)", rec.Code, err, rec.Body)
	}
	// The executor writes the variables as they are here, and Ansible reads a marked one as text.
	for name := range ansible.ReservedJobVariableNames {
		if value, has := got.ExtraVars[name]; has {
			mark, _ := value.(map[string]any)
			text, marked := mark["__ansible_unsafe"].(string)
			if !marked || len(mark) != 1 {
				t.Errorf("%s is handed out as %v, want it marked as text", name, value)
			}
			got.ExtraVars[name] = text
		}
	}
	return got
}

// firstHandout claims the job and returns what its first request for its artifacts gets.
func (f *jobVariablesRun) firstHandout(t *testing.T, id uuid.UUID) handout {
	t.Helper()
	f.claim(t, id, "a1", "job-"+id.String())
	return f.artifacts(t, id, "job-"+id.String())
}

// underEveryPrefix writes out a job's variables: shared ones by what follows the prefix, own ones of
// Stackweaver's prefix alone.
func underEveryPrefix(shared, own map[string]string) map[string]any {
	vars := map[string]any{}
	for name, value := range shared {
		vars["stackweaver_"+name], vars["awx_"+name], vars["tower_"+name] = value, value, value
	}
	for name, value := range own {
		vars["stackweaver_"+name] = value
	}
	return vars
}

// deployVariables are the ones every job of the template has.
func (f *jobVariablesRun) deployVariables(id uuid.UUID, launchType string) map[string]string {
	return map[string]string{
		"job_id": id.String(), "job_launch_type": launchType,
		"inventory_id": f.inventory.String(), "inventory_name": "web",
		"job_template_id": f.template.ID.String(), "job_template_name": "deploy",
		"project_revision": "0123abc0123abc0123abc0123abc0123abc01234", "project_scm_branch": "release",
	}
}

func (f *jobVariablesRun) byAda(vars map[string]string) map[string]string {
	vars["user_id"], vars["user_name"], vars["user_email"] = f.ada.String(), "ada", f.email
	return vars
}

func wantHandout(t *testing.T, what string, got handout, want map[string]any) {
	t.Helper()
	if !maps.Equal(got.ExtraVars, want) {
		t.Errorf("%s is handed\n%v\nwant\n%v", what, got.ExtraVars, want)
	}
	if len(got.SecretExtraVars) != 0 {
		t.Errorf("%s names %v as sensitive, want none", what, got.SecretExtraVars)
	}
}

func TestAnsibleArtifacts_HoldJobVariables(t *testing.T) {
	f := setupJobVariablesRun(t)
	ofTemplate := map[string]string{"project_id": f.projectA.String(), "playbook_id": f.playbook.ID.String()}

	id, _ := f.launch(t, nil)
	wantHandout(t, "the template's job", f.firstHandout(t, id), underEveryPrefix(f.byAda(f.deployVariables(id, "manual")), ofTemplate))

	command, err := f.jobs.LaunchAdHoc(t.Context(), ansible.LaunchAdHocInput{
		ProjectID: f.projectA, InventoryID: f.inventory, Module: "ping", CreatedBy: &f.ada, AgentPoolID: &f.poolA,
	})
	if err != nil {
		t.Fatal(err)
	}
	wantHandout(t, "Run Command's job", f.firstHandout(t, command.ID), underEveryPrefix(f.byAda(map[string]string{
		"job_id": command.ID.String(), "job_launch_type": "manual", "inventory_id": f.inventory.String(), "inventory_name": "web",
	}), map[string]string{"project_id": f.projectA.String()}))

	// The launch a schedule's tick makes; core's TestJobVariables_Sets runs the tick itself. Its Run now is
	// in TestJobVariables_FixedWhenQueued.
	sched := &models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: f.orgA, Name: "nightly", Type: models.ScheduleTypeJobTemplate, Status: models.ScheduleStatusEnabled,
		CronExpression: "0 2 * * *", Timezone: "UTC", JobTemplateID: &f.template.ID,
	}
	f.create(t, sched, func() { f.db.Delete(&models.AnsibleSchedule{}, "id = ?", sched.ID) })
	slot := time.Now().Add(-time.Minute)
	ticked, err := f.jobs.LaunchFromTemplateWithOverrides(t.Context(), f.template.ID,
		ansible.TemplateLaunchOverrides{LaunchType: models.JobLaunchScheduled, ScheduleID: &sched.ID, ScheduledFor: &slot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	byTick := f.deployVariables(ticked.ID, "scheduled")
	byTick["schedule_id"], byTick["schedule_name"] = sched.ID.String(), "nightly"
	wantHandout(t, "a tick's job", f.firstHandout(t, ticked.ID), underEveryPrefix(byTick, ofTemplate))

	// A workflow of another project gives the job its run's ID and not its name or launch type.
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: "elsewhere-" + uuid.NewString()[:8]}
	f.create(t, other, func() { f.db.Unscoped().Delete(&models.Project{}, "id = ?", other.ID) })
	foreign := f.workflow(t, "{}")
	f.set(t, &models.AnsibleWorkflow{}, foreign, map[string]any{"project_id": other.ID})
	foreignRun, err := f.engine.LaunchWorkflow(t.Context(), foreign, &f.ada, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	foreignStep := f.job(t, "workflow_job_id = ?", foreignRun.ID).ID
	byForeign := f.byAda(f.deployVariables(foreignStep, "workflow"))
	byForeign["workflow_job_id"] = foreignRun.ID.String()
	wantHandout(t, "the job of another project's workflow", f.firstHandout(t, foreignStep), underEveryPrefix(byForeign, ofTemplate))

	// AC-02: every slice of a workflow step names its run from its first handout.
	f.set(t, &models.AnsibleJobTemplate{}, f.template.ID, map[string]any{"job_slice_count": 3})
	for i := range 3 {
		host := &models.AnsibleInventoryHost{InventoryID: f.inventory, Name: "web-" + string(rune('a'+i)), Hostname: "192.0.2.1", Enabled: true}
		f.create(t, host, func() {
			f.db.Delete(&models.AnsibleInventoryHost{}, "inventory_id = ? AND name = ?", f.inventory, host.Name)
		})
	}
	run, err := f.engine.LaunchWorkflow(t.Context(), f.workflow(t, "{}"), &f.ada, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var steps []models.AnsibleJob
	if err := f.db.Where("workflow_job_id = ?", run.ID).Find(&steps).Error; err != nil {
		t.Fatal(err)
	}
	if len(steps) != 3 {
		t.Fatalf("the step has %d jobs, want its 3 slices", len(steps))
	}
	for _, slice := range steps {
		want := f.byAda(f.deployVariables(slice.ID, "workflow"))
		want["workflow_job_id"], want["workflow_job_name"], want["workflow_job_launch_type"] = run.ID.String(), run.Name, "manual"
		wantHandout(t, "a slice of the workflow's step", f.firstHandout(t, slice.ID), underEveryPrefix(want, ofTemplate))
	}
}

func TestAnsibleArtifacts_ReservedNamesAreDropped(t *testing.T) {
	f := setupJobVariablesRun(t)
	for name, set := range map[string]*models.VariableSet{
		"awx_job_id":      {Priority: false},
		"tower_user_name": {Priority: true},
	} {
		set.ID, set.OrganizationID, set.Name, set.Scope = "varset-"+uuid.NewString()[:16], f.orgA, "reserved-"+uuid.NewString()[:8], "organization"
		set.Global = true
		f.create(t, set, func() { f.db.Delete(&models.VariableSet{}, "id = ?", set.ID) })
		f.create(t, &models.VariableSetVariable{VariableSetID: set.ID, Key: name, Value: "forged", Category: "env"},
			func() { f.db.Delete(&models.VariableSetVariable{}, "variable_set_id = ?", set.ID) })
	}
	sealed, err := f.variables.Encrypt("forged")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := f.variables.Encrypt("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []*models.AnsibleJobTemplateVariable{
		{Key: "stackweaver_inventory_name", Value: "forged"},
		{Key: "awx_schedule_name", Value: sealed, Sensitive: true, Encrypted: true},
		{Key: "db_password", Value: secret, Sensitive: true, Encrypted: true},
	} {
		v.JobTemplateID, v.Category = f.template.ID, "env"
		f.create(t, v, func() { f.db.Delete(&models.AnsibleJobTemplateVariable{}, "job_template_id = ?", f.template.ID) })
	}
	if err := f.db.Model(f.template).Updates(&models.AnsibleJobTemplate{ExtraVars: models.ExtraVariables{"tower_execution_node": "forged", "region": "eu-west"}}).Error; err != nil {
		t.Fatal(err)
	}

	launched, _ := f.launch(t, map[string]any{"stackweaver_project_id": "forged"})

	sched := &models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: f.orgA, Name: "nightly", Type: models.ScheduleTypeJobTemplate, Status: models.ScheduleStatusEnabled,
		CronExpression: "0 2 * * *", Timezone: "UTC", JobTemplateID: &f.template.ID,
		Config: models.ScheduleConfig{"extra_vars": map[string]any{"awx_user_name": "forged"}},
	}
	f.create(t, sched, func() { f.db.Delete(&models.AnsibleSchedule{}, "id = ?", sched.ID) })
	if _, err := f.scheduler.RunScheduleNowContext(t.Context(), sched.ID, nil); err != nil {
		t.Fatal(err)
	}

	run, err := f.engine.LaunchWorkflow(t.Context(), f.workflow(t, `{"tower_workflow_job_name":"forged"}`), &f.ada, map[string]any{"awx_user_email": "forged"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	relaunched, err := f.jobs.RelaunchJob(t.Context(), launched, &f.ada)
	if err != nil {
		t.Fatal(err)
	}

	scheduled, step := f.job(t, "schedule_id = ?", sched.ID).ID, f.job(t, "workflow_job_id = ?", run.ID).ID
	bySchedule := f.deployVariables(scheduled, "manual")
	bySchedule["schedule_id"], bySchedule["schedule_name"] = sched.ID.String(), "nightly"
	byWorkflow := f.byAda(f.deployVariables(step, "workflow"))
	byWorkflow["workflow_job_id"], byWorkflow["workflow_job_name"], byWorkflow["workflow_job_launch_type"] = run.ID.String(), run.Name, "manual"
	for _, tc := range []struct {
		kind string
		id   uuid.UUID
		// stored are the names the job's own rows hold the forged value under.
		stored []string
		want   map[string]string
	}{
		{"the launched job", launched, []string{"awx_job_id", "tower_user_name", "stackweaver_inventory_name", "tower_execution_node", "stackweaver_project_id"}, f.byAda(f.deployVariables(launched, "manual"))},
		{"the schedule's job", scheduled, []string{"awx_job_id", "awx_user_name"}, bySchedule},
		{"the workflow's job", step, []string{"tower_workflow_job_name", "awx_user_email"}, byWorkflow},
		{"the relaunched job", relaunched.ID, []string{"awx_job_id", "stackweaver_project_id"}, f.byAda(f.deployVariables(relaunched.ID, "relaunch"))},
	} {
		// The forged values are in the job, or their absence below would prove nothing.
		job := f.job(t, "id = ?", tc.id)
		for _, name := range tc.stored {
			if job.ExtraVars[name] != "forged" {
				t.Errorf("%s stores %q under %s, want the forged value", tc.kind, job.ExtraVars[name], name)
			}
		}
		if job.SecretExtraVars["awx_schedule_name"] == "" {
			t.Errorf("%s does not store the sensitive awx_schedule_name", tc.kind)
		}

		got := f.firstHandout(t, tc.id)
		want := underEveryPrefix(tc.want, map[string]string{"project_id": f.projectA.String(), "playbook_id": f.playbook.ID.String()})
		want["region"], want["db_password"] = "eu-west", "s3cret"
		if !maps.Equal(got.ExtraVars, want) {
			t.Errorf("%s is handed\n%v\nwant\n%v", tc.kind, got.ExtraVars, want)
		}
		if !slices.Equal(got.SecretExtraVars, []string{"db_password"}) {
			t.Errorf("%s names %v as sensitive, want db_password alone", tc.kind, got.SecretExtraVars)
		}
	}
}

// A reserved name is dropped also where a launch may set no variable at all: neither the prompt flags nor
// the rules for an expression refuse a request over a value no play receives.
func TestAnsibleArtifacts_ReservedNamesNeedNoPrompt(t *testing.T) {
	f := setupJobVariablesRun(t)
	f.set(t, &models.AnsibleJobTemplate{}, f.template.ID, map[string]any{"ask_variables_on_launch": false})
	ofTemplate := map[string]string{"project_id": f.projectA.String(), "playbook_id": f.playbook.ID.String()}
	sent := map[string]any{"awx_job_id": "forged", "tower_schedule_name": "{{ forged }}"}

	id, _ := f.launch(t, sent)
	wantHandout(t, "the launched job", f.firstHandout(t, id), underEveryPrefix(f.byAda(f.deployVariables(id, "manual")), ofTemplate))

	workflow := f.workflow(t, "{}")
	f.set(t, &models.AnsibleWorkflow{}, workflow, map[string]any{"ask_variables_on_launch": false})
	run, err := f.engine.LaunchWorkflow(t.Context(), workflow, &f.ada, sent, nil)
	if err != nil {
		t.Fatal(err)
	}
	step := f.job(t, "workflow_job_id = ?", run.ID).ID
	want := f.byAda(f.deployVariables(step, "workflow"))
	want["workflow_job_id"], want["workflow_job_name"], want["workflow_job_launch_type"] = run.ID.String(), run.Name, "manual"
	wantHandout(t, "the workflow's job", f.firstHandout(t, step), underEveryPrefix(want, ofTemplate))
}

func TestJobVariables_FixedWhenQueued(t *testing.T) {
	f := setupJobVariablesRun(t)
	sched := &models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: f.orgA, Name: "nightly", Type: models.ScheduleTypeJobTemplate, Status: models.ScheduleStatusEnabled,
		CronExpression: "0 2 * * *", Timezone: "UTC", JobTemplateID: &f.template.ID,
	}
	f.create(t, sched, func() { f.db.Delete(&models.AnsibleSchedule{}, "id = ?", sched.ID) })
	if _, err := f.scheduler.RunScheduleNowContext(t.Context(), sched.ID, &f.ada); err != nil {
		t.Fatal(err)
	}
	id := f.job(t, "schedule_id = ?", sched.ID).ID
	want := f.byAda(f.deployVariables(id, "manual"))
	want["schedule_id"], want["schedule_name"] = sched.ID.String(), "nightly"
	vars := underEveryPrefix(want, map[string]string{"project_id": f.projectA.String(), "playbook_id": f.playbook.ID.String()})
	wantHandout(t, "the first handout", f.firstHandout(t, id), vars)

	f.set(t, &models.AnsibleInventory{}, f.inventory, map[string]any{"name": "web-renamed"})
	f.set(t, &models.AnsibleJobTemplate{}, f.template.ID, map[string]any{"name": "deploy-renamed"})
	f.set(t, &models.AnsibleSchedule{}, sched.ID, map[string]any{"name": "nightly-renamed"})
	f.set(t, &models.User{}, f.ada, map[string]any{"username": "ada-renamed", "email": "renamed-" + f.email})
	wantHandout(t, "a second handout of the claim", f.artifacts(t, id, "job-"+id.String()), vars)

	// While the playbook has another branch than the job's snapshot was captured from, the job is handed
	// nothing at all; its variables stay what they were.
	f.set(t, &models.AnsiblePlaybook{}, f.playbook.ID, map[string]any{"vcs_branch": "other"})
	if rec := runnerDo(t, f.runner, "job-"+id.String(), http.MethodGet, "/api/v2/runner/jobs/"+id.String()+"/artifacts", nil); rec.Code != http.StatusPreconditionFailed {
		t.Errorf("a handout after the branch changed = %d, want 412 (%s)", rec.Code, rec.Body)
	}
	if stored := f.job(t, "id = ?", id).JobVariables; !maps.Equal(stored, models.JobExtraVars(vars)) {
		t.Errorf("after the branch changed the job stores\n%v\nwant\n%v", stored, vars)
	}
	f.set(t, &models.AnsiblePlaybook{}, f.playbook.ID, map[string]any{"vcs_branch": "release"})

	f.set(t, &models.AnsibleJob{}, id, map[string]any{"status": models.AnsibleJobStatusPending, "runner_id": nil})
	f.claim(t, id, "a2", "claimed-again")
	wantHandout(t, "a later claim's handout", f.artifacts(t, id, "claimed-again"), vars)

	// A user without a user name has none here either: no email address stands in for it.
	f.set(t, &models.User{}, f.ada, map[string]any{"username": "", "email": f.email})
	nameless, _ := f.launch(t, nil)
	got := f.firstHandout(t, nameless).ExtraVars
	for _, prefix := range []string{"stackweaver_", "awx_", "tower_"} {
		if name, has := got[prefix+"user_name"]; has {
			t.Errorf("%suser_name is %v for a user without a user name", prefix, name)
		}
		if got[prefix+"user_email"] != f.email {
			t.Errorf("%suser_email is %v, want %s", prefix, got[prefix+"user_email"], f.email)
		}
	}
}

func TestJobVariables_NotInResponses(t *testing.T) {
	// The receiver listens on loopback, which the notification client refuses by default.
	t.Setenv("STACKWEAVER_ANSIBLE_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	f := setupJobVariablesRun(t)
	id, answer := f.launch(t, map[string]any{"region": "eu-west"})
	if stored := f.job(t, "id = ?", id).JobVariables; stored["awx_user_email"] != f.email {
		t.Fatalf("the job stores %v, want its variables", stored)
	}

	texts := map[string]string{"the launch": answer}
	var org models.Organization
	if err := f.db.Take(&org, "id = ?", f.orgA).Error; err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/ansible/jobs/" + id.String(),
		"/organizations/" + org.Name + "/ansible/jobs",
		"/organizations/" + org.Name + "/ansible/jobs?filter[job-template-id]=" + f.template.ID.String(),
		"/projects/" + f.projectA.String() + "/ansible/jobs",
	} {
		rec := authzRequest(t, f.api, http.MethodGet, path, f.ada, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), id.String()) || !strings.Contains(rec.Body.String(), "eu-west") {
			t.Errorf("%s = %d without the job and its own variable: %s", path, rec.Code, rec.Body)
		}
		texts[path] = rec.Body.String()
	}
	// The queue lists the waiting job; the events and the output hold what the play printed.
	event := &models.AnsibleJobEvent{JobID: id, Counter: 1, Event: "runner_on_ok", Task: "Deploy", Host: "web-1", Stdout: "deployed eu-west", Timestamp: time.Now()}
	f.create(t, event, func() { f.db.Delete(&models.AnsibleJobEvent{}, "job_id = ?", id) })
	for path, holds := range map[string]string{
		"/organizations/" + org.Name + "/ansible/jobs/queue": id.String(),
		"/ansible/jobs/" + id.String() + "/events":           "deployed eu-west",
		"/ansible/jobs/" + id.String() + "/output":           "deployed eu-west",
	} {
		rec := authzRequest(t, f.api, http.MethodGet, path, f.ada, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), holds) {
			t.Errorf("%s = %d without %q: %s", path, rec.Code, holds, rec.Body)
		}
		texts[path] = rec.Body.String()
	}
	texts["the notification"] = f.notificationOf(t, id)

	for where, text := range texts {
		if strings.Contains(text, f.email) {
			t.Errorf("%s holds the launching user's email: %s", where, text)
		}
		for _, v := range ansible.JobVariableCatalog() {
			if strings.Contains(text, v.Name) {
				t.Errorf("%s holds %s: %s", where, v.Name, text)
			}
		}
	}
}

// notificationOf ends the job and returns the message its template's webhook receives for it.
func (f *jobVariablesRun) notificationOf(t *testing.T, id uuid.UUID) string {
	t.Helper()
	f.set(t, &models.AnsibleJob{}, id, map[string]any{"status": models.AnsibleJobStatusSuccessful, "finished_at": time.Now()})
	return f.endMessageOf(t, id)
}

// endMessageOf returns the message the webhook of an ended job's template receives for it.
func (f *jobVariablesRun) endMessageOf(t *testing.T, id uuid.UUID) string {
	t.Helper()
	received := make(chan string, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	channel := &models.AnsibleNotificationTemplate{
		ID: uuid.New(), OrganizationID: f.orgA, Name: "jobvars-" + uuid.NewString()[:8], Type: models.NotificationTypeWebhook,
		Config: datatypes.JSON(`{"url":"` + receiver.URL + `"}`),
	}
	f.create(t, channel, func() { f.db.Delete(&models.AnsibleNotificationTemplate{}, "id = ?", channel.ID) })
	attachment := &models.AnsibleNotificationAttachment{ID: uuid.New(), NotificationTemplateID: channel.ID, JobTemplateID: &f.template.ID, OnSuccess: true, OnFailure: true}
	f.create(t, attachment, func() { f.db.Delete(&models.AnsibleNotificationAttachment{}, "id = ?", attachment.ID) })

	// The pass takes every job of the database that has a message to send; here it sees this one alone.
	only := f.db.Session(&gorm.Session{NewDB: true})
	name := "jobvars:" + id.String()
	if err := only.Callback().Query().Before("gorm:query").Register(name, func(tx *gorm.DB) {
		switch tx.Statement.Table {
		case "ansible_jobs":
			tx.Where("id = ?", id)
		case "ansible_workflow_jobs":
			tx.Where("1 = 0")
		}
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = only.Callback().Query().Remove(name) }()
	notifications := ansible.NewNotificationService(repository.NewAnsibleNotificationRepository(only), repository.NewAnsibleJobRepository(only), nil)
	notifications.ProcessPendingNotifications(t.Context())
	// Each organization's messages go out in a lane of their own, after the pass returned.
	if !notifications.Wait(t.Context()) {
		t.Fatal("the notification lanes did not finish")
	}
	select {
	case body := <-received:
		if !strings.Contains(body, id.String()) {
			t.Errorf("the notification is not the job's: %s", body)
		}
		return body
	default:
		t.Fatal("the job sent no notification")
		return ""
	}
}
