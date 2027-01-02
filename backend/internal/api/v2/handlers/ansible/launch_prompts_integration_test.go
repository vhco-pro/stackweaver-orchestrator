// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Prompt on launch through the API (#1118): the four flags of a job template, and what each request
// that sets a launch value answers when nothing prompts for it.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is scoped to the
// fixture's rows. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestPrompts_

//go:build integration

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// promptSentValue is a sent value no answer may repeat.
const promptSentValue = "zz-sent-value-zz"

// promptFlags are the flags of a job template as the API names them.
var promptFlags = []string{"ask-variables-on-launch", "ask-limit-on-launch", "ask-tags-on-launch", "ask-skip-tags-on-launch", "ask-source-mode-on-launch"}

// promptsFixture is credentialUseFixture with a template that has a value in every field and every
// flag off, jobs that read variable sets, and the schedule and workflow endpoints.
type promptsFixture struct {
	*credentialUseFixture
	variables *variable.Service
}

func setupPrompts(t *testing.T) *promptsFixture {
	t.Helper()
	return setupPromptsWithQueue(t, nil)
}

func setupPromptsWithQueue(t *testing.T, queue queue.Queue) *promptsFixture {
	t.Helper()
	f := &promptsFixture{credentialUseFixture: setupCredentialUse(t)}
	db := f.db
	orgRepo, projectRepo := repository.NewOrganizationRepository(db), repository.NewProjectRepository(db)
	jobRepo, playbookRepo := repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db)
	templateRepo, workflowRepo := repository.NewAnsibleJobTemplateRepository(db), repository.NewAnsibleWorkflowRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo)
	f.variables = variable.NewServiceWithTemplateVariables(repository.NewVariableRepository(db), repository.NewVariableSetRepository(db),
		repository.NewWorkspaceRepository(db), repository.NewAnsibleJobTemplateVariableRepository(db), bytes.Repeat([]byte{7}, 32))
	jobService := ansiblesvc.NewJobServiceWithVariables(jobRepo, playbookRepo, repository.NewAnsibleInventoryRepository(db),
		templateRepo, projectRepo, f.variables, queue)
	jobService.SetOrganizationRepo(orgRepo)
	engine := ansiblesvc.NewWorkflowEngineService(workflowRepo, jobRepo, jobService, nil, nil)
	scheduler := ansiblesvc.NewSchedulerService(repository.NewAnsibleScheduleRepository(db), jobRepo, templateRepo, playbookRepo, nil, jobService)
	scheduler.SetWorkflowEngine(engine)

	jobs := NewJobHandler(jobService, projectRepo, orgRepo, templateRepo, authService, rbacService)
	templates := NewPlaybookHandler(playbookRepo, templateRepo, jobRepo, repository.NewAnsibleScheduleRepository(db), projectRepo, orgRepo,
		authService, rbacService, nil, nil, repository.NewVCSConnectionRepository(db), jobService)
	workflows := NewWorkflowHandler(workflowRepo, orgRepo, projectRepo, authService, rbacService, engine)
	schedules := NewScheduleHandler(scheduler, orgRepo, authService, rbacService)
	adHoc := NewAdHocHandler(repository.NewAnsibleInventoryRepository(db), orgRepo, projectRepo, repository.NewAgentPoolRepository(db), jobService, authService, rbacService)
	router := storedAsSentRouter()
	router.POST("/api/v2/organizations/:name/ansible/jobs", jobs.LaunchByOrganization)
	router.GET("/api/v2/ansible/jobs/:id", jobs.Get)
	router.POST("/api/v2/ansible/inventories/:id/actions/run-command", adHoc.RunCommand)
	router.POST("/api/v2/organizations/:name/ansible/job-templates", templates.CreateTemplateByOrganization)
	router.GET("/api/v2/organizations/:name/ansible/job-templates", templates.ListTemplatesByOrganization)
	router.GET("/api/v2/projects/:id/ansible/job-templates", templates.ListTemplates)
	router.GET("/api/v2/ansible/job-templates/:id", templates.GetTemplate)
	router.PATCH("/api/v2/ansible/job-templates/:id", templates.UpdateTemplate)
	router.POST("/api/v2/ansible/job-templates/:id/launch", jobs.LaunchFromTemplate)
	router.POST("/api/v2/ansible/jobs/:id/actions/relaunch", jobs.Relaunch)
	router.POST("/api/v2/organizations/:name/ansible/workflows", workflows.Create)
	router.PATCH("/api/v2/ansible/workflows/:id", workflows.Update)
	router.POST("/api/v2/ansible/workflows/:id/launch", workflows.LaunchWorkflow)
	router.POST("/api/v2/ansible/workflow-jobs/:id/actions/relaunch", workflows.RelaunchWorkflowJob)
	router.POST("/api/v2/ansible/workflows/:id/nodes", workflows.CreateNode)
	router.PATCH("/api/v2/ansible/workflow-nodes/:id", workflows.UpdateNode)
	router.POST("/api/v2/organizations/:name/ansible/schedules", schedules.Create)
	router.PATCH("/api/v2/ansible/schedules/:schedule_id", schedules.Update)
	router.POST("/api/v2/ansible/schedules/:schedule_id/actions/disable", schedules.Disable)
	router.POST("/api/v2/ansible/schedules/:schedule_id/actions/run-now", schedules.RunNow)
	callback := NewProvisioningCallbackHandler(templateRepo, jobService)
	callback.names = newCallerNames(&stubResolver{})
	router.POST("/callback/:id", callback.Handle)
	f.router = router

	// Registered after the fixture's cleanups, so it runs before them.
	t.Cleanup(func() {
		workflowIDs := db.Model(&models.AnsibleWorkflow{}).Select("id").Where("organization_id = ?", f.org)
		db.Where("organization_id = ?", f.org).Delete(&models.AnsibleSchedule{})
		runs := db.Model(&models.AnsibleWorkflowJob{}).Select("id").Where("workflow_id IN (?)", workflowIDs)
		db.Where("workflow_job_id IN (?)", runs).Delete(&models.AnsibleWorkflowJobEdge{})
		db.Where("workflow_job_id IN (?)", runs).Delete(&models.AnsibleWorkflowNodeJob{})
		db.Where("workflow_id IN (?)", workflowIDs).Delete(&models.AnsibleWorkflowJob{})
		db.Where("workflow_id IN (?)", workflowIDs).Delete(&models.AnsibleWorkflowNode{})
		db.Where("organization_id = ?", f.org).Delete(&models.AnsibleWorkflow{})
	})
	if err := db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).
		Select("limit", "tags", "skip_tags", "extra_vars").Updates(&models.AnsibleJobTemplate{
		Limit: "web", Tags: "deploy", SkipTags: "slow", ExtraVars: models.ExtraVariables{"release": "1.0"},
	}).Error; err != nil {
		t.Fatalf("setting the template's values: %v", err)
	}
	f.editor(t)
	return f
}

// editor lets the caller edit and launch everything in the organization.
func (f *promptsFixture) editor(t *testing.T) {
	t.Helper()
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, map[uuid.UUID]string{f.projectID: "admin"})
}

// launcher lets the caller launch and nothing more.
func (f *promptsFixture) launcher(t *testing.T) {
	t.Helper()
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, nil)
}

// prompts turns exactly the named flags of the template on.
func (f *promptsFixture) prompts(t *testing.T, on ...string) {
	t.Helper()
	columns := map[string]any{}
	for _, flag := range promptFlags {
		columns[strings.ReplaceAll(flag, "-", "_")] = false
	}
	for _, flag := range on {
		columns[strings.ReplaceAll(flag, "-", "_")] = true
	}
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Updates(columns).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *promptsFixture) launch(t *testing.T, attrs map[string]any) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch",
		neighbourDocument(t, "ansible-jobs", attrs, nil, nil))
}

// job reads the job a launch answered with.
func (f *promptsFixture) job(t *testing.T, code int, body []byte) models.AnsibleJob {
	t.Helper()
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", createdResource(t, code, body).ID).Error; err != nil {
		t.Fatal(err)
	}
	return job
}

func (f *promptsFixture) templateJobs(t *testing.T) int64 {
	t.Helper()
	return f.rows(t, "SELECT count(*) FROM ansible_jobs WHERE template_id = ?", f.template)
}

// workflow stores a workflow with one variable and a node of the template.
func (f *promptsFixture) workflow(t *testing.T, prompt bool) *models.AnsibleWorkflow {
	t.Helper()
	workflow := &models.AnsibleWorkflow{
		ID: uuid.New(), OrganizationID: f.org, ProjectID: f.projectID, Name: "prompts-" + uuid.NewString()[:8],
		AllowSimultaneous: true, AskVariablesOnLaunch: prompt, ExtraVars: datatypes.JSON(`{"color":"blue"}`),
	}
	template := f.template
	node := &models.AnsibleWorkflowNode{
		ID: uuid.New(), WorkflowID: workflow.ID, NodeType: models.WorkflowNodeTypeJobTemplate, JobTemplateID: &template, Identifier: "deploy",
	}
	for _, row := range []any{workflow, node} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	return workflow
}

// answeredError is one error of an answer: its sentence, and the member of the request it points at.
type answeredError struct {
	Detail string `json:"detail"`
	Source struct {
		Pointer string `json:"pointer"`
	} `json:"source"`
}

func answeredErrors(t *testing.T, what string, body []byte) []answeredError {
	t.Helper()
	var doc struct {
		Errors []answeredError `json:"errors"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Errors) == 0 {
		t.Fatalf("%s answered %s, want errors", what, body)
	}
	return doc.Errors
}

// assertPointers requires one error for each member of the request, in that order.
func assertPointers(t *testing.T, what string, body []byte, want ...string) {
	t.Helper()
	var got []string
	for _, e := range answeredErrors(t, what, body) {
		got = append(got, e.Source.Pointer)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s points at %q, want %q: %s", what, got, want, body)
	}
}

// assertPromptRefused requires a refusal that names every fragment and repeats no sent value.
func assertPromptRefused(t *testing.T, what string, code int, body []byte, want int, fragments ...string) {
	t.Helper()
	assertStatus(t, what, code, body, want)
	var sentences []string
	for _, e := range answeredErrors(t, what, body) {
		sentences = append(sentences, e.Detail)
	}
	refusal := strings.Join(sentences, "; ")
	for _, fragment := range fragments {
		if !strings.Contains(refusal, fragment) {
			t.Errorf("%s: %q does not name %q", what, refusal, fragment)
		}
	}
	if bytes.Contains(body, []byte(promptSentValue)) {
		t.Errorf("%s repeats a sent value: %s", what, body)
	}
}

// promptAttr is one field of a launch: another value than the template's, the template's own, and
// the value the job then has.
type promptAttr struct {
	field, flag string
	sent, own   any
	got         func(models.AnsibleJob) string
}

func promptAttrs() []promptAttr {
	return []promptAttr{
		{
			"extra-vars", "ask-variables-on-launch",
			map[string]any{"release": promptSentValue},
			map[string]any{"release": "1.0"},
			func(j models.AnsibleJob) string { value, _ := j.ExtraVars["release"].(string); return value },
		},
		{"limit", "ask-limit-on-launch", promptSentValue, "web", func(j models.AnsibleJob) string { return j.Limit }},
		{"tags", "ask-tags-on-launch", promptSentValue, "deploy", func(j models.AnsibleJob) string { return j.Tags }},
		{"skip-tags", "ask-skip-tags-on-launch", promptSentValue, "slow", func(j models.AnsibleJob) string { return j.SkipTags }},
	}
}

// AC-13: create, read and PATCH carry each flag on its own, and one that is not sent is off.
func TestPrompts_TheTemplatesFlags(t *testing.T) {
	f := setupPrompts(t)
	path := "/api/v2/organizations/" + f.orgName + "/ansible/job-templates"
	create := func(attrs map[string]any) string {
		t.Helper()
		document := neighbourName()
		for name, value := range attrs {
			document[name] = value
		}
		code, body := f.call(t, http.MethodPost, path, neighbourDocument(t, "ansible-job-templates", document, f.own("", ""), nil))
		return createdResource(t, code, body).ID
	}
	want := func(what, id, on string) {
		t.Helper()
		code, body := f.call(t, http.MethodGet, "/api/v2/ansible/job-templates/"+id, "")
		assertStatus(t, what, code, body, http.StatusOK)
		var doc struct {
			Data storedAsSentResource `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		for _, flag := range promptFlags {
			assertStoredBool(t, what, doc.Data.Attributes, flag, flag == on)
		}
	}
	plain := create(nil)
	want("a template created without flags", plain, "")
	for _, flag := range promptFlags {
		want("a template created with "+flag, create(map[string]any{flag: true}), flag)
		for _, on := range []bool{true, false} {
			code, body := f.call(t, http.MethodPatch, "/api/v2/ansible/job-templates/"+plain,
				neighbourDocument(t, "ansible-job-templates", map[string]any{flag: on}, nil, nil))
			assertStatus(t, "a PATCH of "+flag, code, body, http.StatusOK)
			if on {
				want("after a PATCH of "+flag, plain, flag)
			}
		}
	}
	want("after every flag was turned off again", plain, "")

	code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/workflows",
		neighbourDocument(t, "ansible-workflows", neighbourName(), map[string]string{"project": f.project}, nil))
	assertStoredBool(t, "a workflow created without its flag", createdResource(t, code, body).Attributes, "ask-variables-on-launch", false)
}

// AC-14, AC-15: each field alone, with its flag off, with it on, and with the template's own value.
func TestPrompts_ATemplateLaunch(t *testing.T) {
	f := setupPrompts(t)
	for _, tc := range promptAttrs() {
		t.Run(tc.field, func(t *testing.T) {
			f.prompts(t)
			before := f.templateJobs(t)
			code, body := f.launch(t, map[string]any{tc.field: tc.sent})
			assertPromptRefused(t, "a launch with "+tc.field, code, body, http.StatusBadRequest, tc.field, tc.flag)
			assertPointers(t, "a launch with "+tc.field, body, "/data/attributes/"+tc.field)
			if now := f.templateJobs(t); now != before {
				t.Errorf("the refused launch stored %d job(s)", now-before)
			}

			code, body = f.launch(t, nil)
			plain := f.job(t, code, body)
			code, body = f.launch(t, map[string]any{tc.field: tc.own})
			same := f.job(t, code, body)
			if plain.Limit != same.Limit || plain.Tags != same.Tags || plain.SkipTags != same.SkipTags || !reflect.DeepEqual(plain.ExtraVars, same.ExtraVars) {
				t.Errorf("the template's own %s gave another job than a launch without it", tc.field)
			}

			f.prompts(t, tc.flag)
			code, body = f.launch(t, map[string]any{tc.field: tc.sent})
			if got := tc.got(f.job(t, code, body)); got != promptSentValue {
				t.Errorf("the job's %s is %q, want the sent value", tc.field, got)
			}
		})
	}
}

// Without a field's flag, a launch by a caller who may not read the template takes no value of it: the
// answer is the same for the template's own value and for another one.
func TestPrompts_ATemplateLaunchByACallerWhoMayNotRead(t *testing.T) {
	f := setupPrompts(t)
	f.launcher(t)
	fields := append(promptAttrs(),
		promptAttr{field: "job-type", flag: "ask-job-type-on-launch", sent: "check", own: "run"},
		promptAttr{field: "diff-mode", flag: "ask-diff-mode-on-launch", sent: true, own: false},
	)
	for _, tc := range fields {
		t.Run(tc.field, func(t *testing.T) {
			f.prompts(t)
			before := f.templateJobs(t)
			var answers []string
			for _, value := range []any{tc.sent, tc.own} {
				code, body := f.launch(t, map[string]any{tc.field: value})
				assertStatus(t, "a launch with "+tc.field, code, body, http.StatusBadRequest)
				assertPointers(t, "a launch with "+tc.field, body, "/data/attributes/"+tc.field)
				sent := fmt.Sprintf(tc.field+" %v ", value)
				if quoted, ok := value.(string); ok {
					sent = fmt.Sprintf(tc.field+" %q ", quoted)
				}
				answers = append(answers, strings.ReplaceAll(answeredErrors(t, tc.field, body)[0].Detail, sent, tc.field+" "))
			}
			if answers[0] != answers[1] || !strings.Contains(answers[0], tc.flag) {
				t.Errorf("another value answers %q and the template's own %q, want one answer that names %s", answers[0], answers[1], tc.flag)
			}
			if now := f.templateJobs(t); now != before {
				t.Errorf("the refused launches stored %d job(s)", now-before)
			}
		})
	}
	code, body := f.launch(t, nil)
	assertStatus(t, "a launch without values", code, body, http.StatusCreated)
}

// AC-14, AC-15: one answer names every refused field, an empty limit is an override, and an equal key
// does not carry a different one along.
func TestPrompts_ATemplateLaunchNamesEveryRefusedField(t *testing.T) {
	f := setupPrompts(t)
	code, body := f.launch(t, map[string]any{"limit": promptSentValue, "tags": promptSentValue})
	assertPromptRefused(t, "two fields", code, body, http.StatusBadRequest, "ask-limit-on-launch", "ask-tags-on-launch")
	assertPointers(t, "two fields", body, "/data/attributes/limit", "/data/attributes/tags")
	code, body = f.launch(t, map[string]any{"limit": ""})
	assertPromptRefused(t, "an empty limit", code, body, http.StatusBadRequest, "ask-limit-on-launch")
	code, body = f.launch(t, map[string]any{"extra-vars": map[string]any{"release": "1.0", "color": promptSentValue}})
	assertPromptRefused(t, "one equal key and one other", code, body, http.StatusBadRequest, "color", "ask-variables-on-launch")
	if bytes.Contains(body, []byte("release")) {
		t.Errorf("the answer names the key that equals the template's: %s", body)
	}
}

// AC-14, AC-15: every slice carries the sent values, a priority variable set still wins, and a
// sensitive template variable is refused in the same words whether or not the value matches.
func TestPrompts_VariableSourcesOfALaunch(t *testing.T) {
	f := setupPrompts(t)
	sealed, err := f.variables.Encrypt("hunter2")
	if err != nil {
		t.Fatal(err)
	}
	set := &models.VariableSet{OrganizationID: f.org, Name: "prompts-" + uuid.NewString()[:8], Scope: "project", ProjectID: &f.projectID, Priority: true}
	if err := f.db.Create(set).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("job_template_id = ?", f.template).Delete(&models.AnsibleJobTemplateVariable{})
		f.db.Where("variable_set_id = ?", set.ID).Delete(&models.VariableSetVariable{})
		f.db.Where("variable_set_id = ?", set.ID).Delete(&models.VariableSetProject{})
		f.db.Where("id = ?", set.ID).Delete(&models.VariableSet{})
	})
	for _, row := range []any{
		&models.AnsibleJobTemplateVariable{JobTemplateID: f.template, Key: "db_password", Value: sealed, Category: "env", Encrypted: true, Sensitive: true},
		&models.VariableSetProject{VariableSetID: set.ID, ProjectID: f.projectID},
		&models.VariableSetVariable{VariableSetID: set.ID, Key: "team", Value: "platform", Category: "env"},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}

	rightCode, right := f.launch(t, map[string]any{"extra-vars": map[string]any{"db_password": "hunter2"}})
	wrongCode, wrong := f.launch(t, map[string]any{"extra-vars": map[string]any{"db_password": promptSentValue}})
	assertPromptRefused(t, "a sensitive variable", wrongCode, wrong, http.StatusBadRequest, "db_password")
	if rightCode != wrongCode || !bytes.Equal(right, wrong) {
		t.Errorf("the right and the wrong value of a sensitive variable answer differently: %d %s, %d %s", rightCode, right, wrongCode, wrong)
	}

	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Update("job_slice_count", 2).Error; err != nil {
		t.Fatal(err)
	}
	dbtest.InventoryHosts(t, f.db, f.inventory, 2)
	f.prompts(t, promptFlags...)
	code, body := f.launch(t, map[string]any{
		"extra-vars": map[string]any{"color": "red", "team": "sent"}, "limit": "db", "tags": "migrate", "skip-tags": "backup",
	})
	first := f.job(t, code, body)
	if first.SliceGroupID == nil {
		t.Fatal("the launch was not sliced")
	}
	var slices []models.AnsibleJob
	if err := f.db.Where("slice_group_id = ?", *first.SliceGroupID).Find(&slices).Error; err != nil {
		t.Fatal(err)
	}
	if len(slices) != 2 {
		t.Fatalf("%d slices, want 2", len(slices))
	}
	for _, job := range slices {
		if job.Limit != "db" || job.Tags != "migrate" || job.SkipTags != "backup" || job.ExtraVars["color"] != "red" || job.ExtraVars["team"] != "platform" {
			t.Errorf("slice %d has limit %q, tags %q, skip tags %q and %v; want the sent values and the set's team",
				job.SliceNumber, job.Limit, job.Tags, job.SkipTags, job.ExtraVars)
		}
	}
}

// AC-16: the workflow's flag, and the 409 of every other refusal.
func TestPrompts_AWorkflowLaunch(t *testing.T) {
	f := setupPrompts(t)
	launch := func(workflow *models.AnsibleWorkflow, vars map[string]any) (int, []byte) {
		return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/launch",
			neighbourDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": vars}, nil, nil))
	}
	runs := func(workflow *models.AnsibleWorkflow) int64 {
		return f.rows(t, "SELECT count(*) FROM ansible_workflow_jobs WHERE workflow_id = ?", workflow.ID)
	}
	silent, prompting := f.workflow(t, false), f.workflow(t, true)
	code, body := launch(silent, map[string]any{"color": promptSentValue})
	assertPromptRefused(t, "a workflow launch", code, body, http.StatusBadRequest, "color", "ask-variables-on-launch", "workflow")
	assertPointers(t, "a workflow launch", body, "/data/attributes/extra-vars")
	if n := runs(silent); n != 0 {
		t.Errorf("the refused launch stored %d run(s)", n)
	}
	code, body = launch(silent, map[string]any{"color": "blue"})
	assertStatus(t, "a workflow launch with its own value", code, body, http.StatusCreated)

	before := f.templateJobs(t)
	code, body = launch(prompting, map[string]any{"color": "red"})
	assertStatus(t, "a launch of a workflow that prompts", code, body, http.StatusCreated)
	if n := f.templateJobs(t) - before; n != 1 {
		t.Errorf("the node of a template that does not prompt started %d jobs, want 1", n)
	}

	foreign := uuid.MustParse(f.otherInventory)
	if err := f.db.Model(prompting).Update("inventory_id", foreign).Error; err != nil {
		t.Fatal(err)
	}
	code, body = launch(prompting, nil)
	assertStatus(t, "a workflow whose inventory is outside the organization", code, body, http.StatusConflict)
	f.exec(t, "UPDATE ansible_workflows SET inventory_id = NULL WHERE id = ?", prompting.ID)
}

// AC-17: a schedule stores only what its template prompts for. One whose template stopped prompting
// answers Run now with 409 and the reason, and can still be renamed and disabled.
func TestPrompts_ASchedule(t *testing.T) {
	f := setupPrompts(t)
	path := "/api/v2/organizations/" + f.orgName + "/ansible/schedules"
	create := func(config map[string]any) (int, []byte) {
		return f.call(t, http.MethodPost, path, neighbourDocument(t, "schedules", map[string]any{
			"name": "prompts-" + uuid.NewString()[:8], "schedule-type": "job_template", "job-template-id": f.template.String(),
			"cron-expression": "0 3 * * *", "timezone": "UTC", "config": config,
		}, nil, nil))
	}
	stored := func() int64 {
		return f.rows(t, "SELECT count(*) FROM ansible_schedules WHERE organization_id = ?", f.org)
	}
	for _, tc := range promptAttrs() {
		t.Run(tc.field, func(t *testing.T) {
			sent := map[string]any{strings.ReplaceAll(tc.field, "-", "_"): tc.sent}
			f.prompts(t)
			before := stored()
			code, body := create(sent)
			assertPromptRefused(t, "a create", code, body, http.StatusBadRequest, tc.flag)
			assertPointers(t, "a create", body, "/data/attributes/config/"+strings.ReplaceAll(tc.field, "-", "_"))
			if now := stored(); now != before {
				t.Errorf("the refused create stored %d schedule(s)", now-before)
			}

			f.prompts(t, tc.flag)
			code, body = create(sent)
			schedule := "/api/v2/ansible/schedules/" + createdResource(t, code, body).ID
			f.prompts(t)
			patch := func(attrs map[string]any) (int, []byte) {
				return f.call(t, http.MethodPatch, schedule, neighbourDocument(t, "schedules", attrs, nil, nil))
			}
			code, body = patch(map[string]any{"config": sent})
			assertPromptRefused(t, "an update of the config", code, body, http.StatusBadRequest, tc.flag)
			assertPointers(t, "an update of the config", body, "/data/attributes/config/"+strings.ReplaceAll(tc.field, "-", "_"))
			code, body = patch(map[string]any{"name": "renamed-" + tc.field})
			assertStatus(t, "a rename", code, body, http.StatusOK)

			jobs := f.templateJobs(t)
			code, body = f.call(t, http.MethodPost, schedule+"/actions/run-now", "")
			assertPromptRefused(t, "Run now", code, body, http.StatusConflict, tc.flag)
			assertPointers(t, "Run now", body, "") // it sent nothing to point at
			if now := f.templateJobs(t); now != jobs {
				t.Errorf("the refused run started %d job(s)", now-jobs)
			}
			code, body = f.call(t, http.MethodPost, schedule+"/actions/disable", "")
			assertStatus(t, "disabling", code, body, http.StatusOK)
		})
	}
}

// AC-18: a node stores only variables its template prompts for.
func TestPrompts_AWorkflowNode(t *testing.T) {
	f := setupPrompts(t)
	workflow := f.workflow(t, false)
	create := func(vars string) (int, []byte) {
		return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/nodes",
			neighbourDocument(t, "ansible-workflow-nodes",
				map[string]any{"node-type": "job_template", "identifier": "n-" + uuid.NewString()[:8], "extra-vars": vars},
				map[string]string{"job-template": f.template.String()}, nil))
	}
	nodes := func() int64 {
		return f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE workflow_id = ?", workflow.ID)
	}
	sent := `{"color":"` + promptSentValue + `"}`

	before := nodes()
	code, body := create(sent)
	assertPromptRefused(t, "a new node", code, body, http.StatusBadRequest, "color", "ask-variables-on-launch")
	if now := nodes(); now != before {
		t.Errorf("the refused create stored %d node(s)", now-before)
	}
	code, body = create(`{"release":"1.0"}`)
	node := createdResource(t, code, body).ID
	patch := func(attrs map[string]any) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node, neighbourDocument(t, "ansible-workflow-nodes", attrs, nil, nil))
	}
	code, body = patch(map[string]any{"extra-vars": sent, "position-x": 42})
	assertPromptRefused(t, "a node edit", code, body, http.StatusBadRequest, "color", "ask-variables-on-launch")
	if n := f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE id = ? AND (extra_vars::text LIKE '%color%' OR position_x = 42)", node); n != 0 {
		t.Error("the refused edit was stored")
	}

	f.prompts(t, "ask-variables-on-launch")
	code, body = patch(map[string]any{"extra-vars": sent})
	assertStatus(t, "a node edit with the flag on", code, body, http.StatusOK)
	code, body = create(sent)
	assertStatus(t, "a new node with the flag on", code, body, http.StatusCreated)
	f.prompts(t)
	code, body = patch(map[string]any{"position-x": 7})
	assertStatus(t, "moving a node whose template stopped prompting", code, body, http.StatusOK)
}

// A node of a template the caller may launch and not read is held to the template's prompt flags alone:
// the answer is the same for the template's own value and for another, and so for its inventory and its
// credential.
func TestPrompts_AWorkflowNodeOfATemplateTheCallerMayNotRead(t *testing.T) {
	f := setupPrompts(t)
	workflow := f.workflow(t, false)
	if err := f.db.Model(workflow).Update("project_id", f.sibling).Error; err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE ansible_job_templates SET verbosity = 2 WHERE id = ?", f.template)
	var template models.AnsibleJobTemplate
	if err := f.db.First(&template, "id = ?", f.template).Error; err != nil {
		t.Fatal(err)
	}
	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.ownCred)
	create := func(attrs map[string]any, relationships map[string]string) (int, []byte) {
		document := map[string]any{"node-type": "job_template", "identifier": "same"}
		maps.Copy(document, attrs)
		named := map[string]string{"job-template": f.template.String()}
		maps.Copy(named, relationships)
		return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/nodes",
			neighbourDocument(t, "ansible-workflow-nodes", document, named, nil))
	}
	code, body := create(nil, nil)
	node := createdResource(t, code, body).ID
	patch := func(attrs map[string]any) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node, neighbourDocument(t, "ansible-workflow-nodes", attrs, nil, nil))
	}
	limit := func(value any) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/workflows/"+workflow.ID.String(),
			neighbourDocument(t, "ansible-workflows", map[string]any{"limit": value}, nil, nil))
	}
	same := func(what string, want int, own, other func() (int, []byte)) {
		t.Helper()
		code, ownBody := own()
		assertStatus(t, what+" of the template", code, ownBody, want)
		code, otherBody := other()
		assertStatus(t, "another "+what, code, otherBody, want)
		if !bytes.Equal(ownBody, otherBody) {
			t.Errorf("the template's own %s answers %s and another %s, want one answer", what, ownBody, otherBody)
		}
	}
	executor := &models.TeamOrganizationAccess{ManageAnsibleJobs: true}
	f.grant(t, executor, map[uuid.UUID]string{f.sibling: "admin"})

	for _, tc := range promptAttrs() {
		own, sent := tc.own, tc.sent
		if tc.field == "extra-vars" {
			own, sent = `{"release":"1.0"}`, `{"release":"`+promptSentValue+`"}`
		}
		f.prompts(t)
		for what, write := range map[string]func(map[string]any) (int, []byte){
			"new node's":  func(attrs map[string]any) (int, []byte) { return create(attrs, nil) },
			"node edit's": patch,
		} {
			same(what+" "+tc.field, http.StatusBadRequest,
				func() (int, []byte) { return write(map[string]any{tc.field: own}) },
				func() (int, []byte) { return write(map[string]any{tc.field: sent}) })
		}
		f.prompts(t, tc.flag)
		code, body = patch(map[string]any{tc.field: sent})
		assertStatus(t, "a "+tc.field+" the template prompts for", code, body, http.StatusOK)
		code, body = patch(map[string]any{tc.field: ""})
		assertStatus(t, "an empty "+tc.field, code, body, http.StatusOK)
	}
	f.prompts(t)
	same("workflow limit", http.StatusBadRequest,
		func() (int, []byte) { return limit("web") }, func() (int, []byte) { return limit(promptSentValue) })
	code, body = patch(map[string]any{"extra-vars": `{"stackweaver_job_id":"mine"}`})
	assertStatus(t, "a reserved name, which no play receives", code, body, http.StatusOK)

	// The node names nothing the caller may read: it may be named by its ID alone.
	naming := func(relationship string, id uuid.UUID) func() (int, []byte) {
		return func() (int, []byte) { return create(nil, map[string]string{relationship: id.String()}) }
	}
	same("inventory", http.StatusBadRequest, naming("inventory", template.InventoryID), naming("inventory", f.sibInventory))
	same("credential", http.StatusBadRequest, naming("credential", f.ownCred), naming("credential", uuid.MustParse(f.sshCred)))
	same("new node verbosity", http.StatusBadRequest,
		func() (int, []byte) { return create(map[string]any{"verbosity": 2}, nil) },
		func() (int, []byte) { return create(map[string]any{"verbosity": 3}, nil) })
	same("node edit verbosity", http.StatusBadRequest,
		func() (int, []byte) { return patch(map[string]any{"verbosity": 2}) },
		func() (int, []byte) { return patch(map[string]any{"verbosity": 3}) })

	// What the caller may not launch is refused for that, whatever the node names.
	f.grant(t, nil, map[uuid.UUID]string{f.sibling: "admin"})
	same("inventory", http.StatusForbidden, naming("inventory", template.InventoryID), naming("inventory", f.sibInventory))

	// One who may read the template is told whether the values are its own.
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true, ReadAnsibleJobTemplates: true}, map[uuid.UUID]string{f.sibling: "admin"})
	code, body = create(map[string]any{"limit": "web", "extra-vars": `{"release":"1.0"}`}, map[string]string{"inventory": template.InventoryID.String()})
	assertStatus(t, "the template's own values from a caller who may read it", code, body, http.StatusCreated)
}

// The job type and diff mode of a launch, and a limit Ansible would read from a file, are refused at
// their fields too.
func TestPrompts_OtherRefusedLaunchValuesPointAtTheirField(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t, promptFlags...)
	for field, value := range map[string]any{"job-type": "check", "diff-mode": true, "limit": "@/etc/hosts"} {
		code, body := f.launch(t, map[string]any{field: value})
		assertStatus(t, field, code, body, http.StatusBadRequest)
		assertPointers(t, field, body, "/data/attributes/"+field)
	}
}

// AC-18: a node's limit, tags and skip tags are held to its template's flags when it is saved, by the
// rule that would fail it when it starts: an empty one sets nothing, and the template's own passes.
func TestPrompts_AWorkflowNodesLimitAndTags(t *testing.T) {
	f := setupPrompts(t)
	workflow := f.workflow(t, false)
	create := func(attrs map[string]any) (int, []byte) {
		doc := map[string]any{"node-type": "job_template", "identifier": "n-" + uuid.NewString()[:8]}
		maps.Copy(doc, attrs)
		return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/nodes",
			neighbourDocument(t, "ansible-workflow-nodes", doc, map[string]string{"job-template": f.template.String()}, nil))
	}
	nodes := func() int64 {
		return f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE workflow_id = ?", workflow.ID)
	}
	for _, tc := range promptAttrs()[1:] {
		t.Run(tc.field, func(t *testing.T) {
			f.prompts(t)
			before := nodes()
			code, body := create(map[string]any{tc.field: tc.sent})
			assertPromptRefused(t, "a new node", code, body, http.StatusBadRequest, tc.field, tc.flag)
			assertPointers(t, "a new node", body, "/data/attributes/"+tc.field)
			if now := nodes(); now != before {
				t.Errorf("the refused create stored %d node(s)", now-before)
			}
			code, body = create(map[string]any{tc.field: tc.own})
			node := createdResource(t, code, body).ID
			patch := func(value any) (int, []byte) {
				return f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node,
					neighbourDocument(t, "ansible-workflow-nodes", map[string]any{tc.field: value}, nil, nil))
			}
			code, body = patch(tc.sent)
			assertPromptRefused(t, "a node edit", code, body, http.StatusBadRequest, tc.field, tc.flag)
			assertPointers(t, "a node edit", body, "/data/attributes/"+tc.field)

			f.prompts(t, tc.flag)
			code, body = patch(tc.sent)
			assertStatus(t, "a node edit with the flag on", code, body, http.StatusOK)
			f.prompts(t)
			code, body = patch("")
			assertStatus(t, "emptying the value of a node whose template stopped prompting", code, body, http.StatusOK)
		})
	}
}

// AC-18: a workflow's limit wins over its nodes', so it is held to the flag of every template the
// workflow runs, when the workflow is saved and when a node joins it.
func TestPrompts_AWorkflowsLimit(t *testing.T) {
	f := setupPrompts(t)
	workflow := f.workflow(t, false)
	patch := func(attrs map[string]any) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/workflows/"+workflow.ID.String(), neighbourDocument(t, "ansible-workflows", attrs, nil, nil))
	}
	addNode := func(attrs map[string]any) (int, []byte) {
		doc := map[string]any{"node-type": "job_template", "identifier": "n-" + uuid.NewString()[:8]}
		maps.Copy(doc, attrs)
		return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/nodes",
			neighbourDocument(t, "ansible-workflow-nodes", doc, map[string]string{"job-template": f.template.String()}, nil))
	}
	stored := func(limit string) bool {
		return f.rows(t, `SELECT count(*) FROM ansible_workflows WHERE id = ? AND "limit" = ?`, workflow.ID, limit) == 1
	}

	code, body := patch(map[string]any{"limit": promptSentValue})
	assertPromptRefused(t, "a workflow's limit", code, body, http.StatusBadRequest, "limit", "ask-limit-on-launch", `"deploy"`)
	assertPointers(t, "a workflow's limit", body, "/data/attributes/limit")
	if !stored("") {
		t.Error("the refused limit was stored")
	}
	code, body = patch(map[string]any{"limit": "web"})
	assertStatus(t, "the template's own limit", code, body, http.StatusOK)

	f.prompts(t, "ask-limit-on-launch")
	code, body = patch(map[string]any{"limit": promptSentValue})
	assertStatus(t, "a limit the template prompts for", code, body, http.StatusOK)
	f.prompts(t)
	code, body = addNode(nil)
	assertPromptRefused(t, "a node that joins a workflow with a limit", code, body, http.StatusBadRequest, "the workflow's limit", "ask-limit-on-launch")
	assertPointers(t, "a node that joins a workflow with a limit", body, "/data/relationships/job-template")
	code, body = patch(map[string]any{"name": "renamed-" + uuid.NewString()[:8]})
	assertStatus(t, "renaming a workflow whose template stopped prompting", code, body, http.StatusOK)
	code, body = patch(map[string]any{"name": "renamed-" + uuid.NewString()[:8], "limit": promptSentValue})
	assertStatus(t, "renaming it with the stored limit sent along", code, body, http.StatusOK)
	code, body = patch(map[string]any{"limit": "db"})
	assertPromptRefused(t, "another limit", code, body, http.StatusBadRequest, "limit", "ask-limit-on-launch")
	code, body = patch(map[string]any{"limit": ""})
	assertStatus(t, "removing the limit", code, body, http.StatusOK)
	code, body = addNode(nil)
	assertStatus(t, "a node that joins the workflow without a limit", code, body, http.StatusCreated)
}

// AC-18: an unchanged limit is not checked, so it is not stored either when another request changed the
// workflow's limit in the meantime.
func TestPrompts_AnUncheckedWorkflowLimitIsNotStoredOverAnother(t *testing.T) {
	f := setupPrompts(t)
	workflow := f.workflow(t, false)
	f.exec(t, `UPDATE ansible_workflows SET "limit" = 'db' WHERE id = ?`, workflow.ID)

	tx := f.db.Begin()
	defer tx.Rollback()
	if err := tx.Exec(`UPDATE ansible_workflows SET "limit" = '' WHERE id = ?`, workflow.ID).Error; err != nil {
		t.Fatal(err)
	}
	var holder int
	if err := tx.Raw("SELECT pg_backend_pid()").Scan(&holder).Error; err != nil {
		t.Fatal(err)
	}
	type answer struct {
		code int
		body []byte
	}
	answered := make(chan answer, 1)
	document := neighbourDocument(t, "ansible-workflows", map[string]any{"limit": "db"}, nil, nil)
	go func() {
		code, body := f.call(t, http.MethodPatch, "/api/v2/ansible/workflows/"+workflow.ID.String(), document)
		answered <- answer{code, body}
	}()
	// The request has read the old limit once it waits for the row.
	for deadline := time.Now().Add(20 * time.Second); f.rows(t, "SELECT count(*) FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))", holder) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the request never waited for the workflow's row")
		}
		select {
		case got := <-answered:
			t.Fatalf("the request answered %d before it took the workflow's row: %s", got.code, got.body)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := tx.Commit().Error; err != nil {
		t.Fatal(err)
	}
	got := <-answered
	assertStatus(t, "a stale limit", got.code, got.body, http.StatusConflict)
	if f.rows(t, `SELECT count(*) FROM ansible_workflows WHERE id = ? AND "limit" = ''`, workflow.ID) != 1 {
		t.Error("the stale limit was stored")
	}
}

// AC-18: a workflow's limit wins over a node's, so a node's own limit is not judged while the workflow
// has one. Its tags and variables still are.
func TestPrompts_ANodesLimitUnderAWorkflowsLimit(t *testing.T) {
	f := setupPrompts(t)
	workflow := f.workflow(t, false)
	f.exec(t, `UPDATE ansible_workflows SET "limit" = 'web' WHERE id = ?`, workflow.ID) // the template's own
	f.exec(t, "DELETE FROM ansible_workflow_nodes WHERE workflow_id = ?", workflow.ID)
	create := func(attrs map[string]any) (int, []byte) {
		doc := map[string]any{"node-type": "job_template", "identifier": "n-" + uuid.NewString()[:8]}
		maps.Copy(doc, attrs)
		return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/nodes",
			neighbourDocument(t, "ansible-workflow-nodes", doc, map[string]string{"job-template": f.template.String()}, nil))
	}

	code, body := create(map[string]any{"limit": "db"})
	node := createdResource(t, code, body).ID
	patch := func(attrs map[string]any) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node, neighbourDocument(t, "ansible-workflow-nodes", attrs, nil, nil))
	}
	code, body = patch(map[string]any{"limit": "cache"})
	assertStatus(t, "a node edit of the limit", code, body, http.StatusOK)
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/launch", "")
	assertStatus(t, "the workflow launch", code, body, http.StatusCreated)
	if job := f.latest(t); job.Limit != "web" {
		t.Errorf("the node's job has limit %q, want the workflow's", job.Limit)
	}

	for field, value := range map[string]any{"tags": promptSentValue, "skip-tags": promptSentValue, "extra-vars": `{"release":"` + promptSentValue + `"}`} {
		code, body = create(map[string]any{"limit": "db", field: value})
		assertPromptRefused(t, "a new node with "+field, code, body, http.StatusBadRequest, "ask-"+strings.Replace(field, "extra-vars", "variables", 1)+"-on-launch")
		assertPointers(t, "a new node with "+field, body, "/data/attributes/"+field)
		code, body = patch(map[string]any{"limit": "db", field: value})
		assertPointers(t, "a node edit with "+field, body, "/data/attributes/"+field)
	}
}

// AC-14: a refusal points at a value the request sent, and at nothing for one the template stores.
func TestPrompts_APointerIsForASentValueOnly(t *testing.T) {
	f := setupPrompts(t)
	workflow := f.workflow(t, false)
	const outOfRange = `{"count":1e131072}`
	for what, send := range map[string]func() (int, []byte){
		"a new workflow": func() (int, []byte) {
			attrs := neighbourName()
			attrs["extra-vars"] = outOfRange
			return f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/workflows",
				neighbourDocument(t, "ansible-workflows", attrs, map[string]string{"project": f.project}, nil))
		},
		"a workflow edit": func() (int, []byte) {
			return f.call(t, http.MethodPatch, "/api/v2/ansible/workflows/"+workflow.ID.String(),
				neighbourDocument(t, "ansible-workflows", map[string]any{"extra-vars": outOfRange}, nil, nil))
		},
		"a new node": func() (int, []byte) {
			return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/nodes",
				neighbourDocument(t, "ansible-workflow-nodes", map[string]any{"node-type": "job_template", "identifier": "n", "extra-vars": outOfRange},
					map[string]string{"job-template": f.template.String()}, nil))
		},
	} {
		code, body := send()
		assertStatus(t, what, code, body, http.StatusUnprocessableEntity)
		assertPointers(t, what, body, "/data/attributes/extra-vars")
	}

	f.exec(t, `UPDATE ansible_job_templates SET "limit" = '@/etc/hosts' WHERE id = ?`, f.template)
	for what, send := range map[string]func() (int, []byte){
		"a launch without a body": func() (int, []byte) {
			return f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", "")
		},
		"a launch with the template's own tags": func() (int, []byte) { return f.launch(t, map[string]any{"tags": "deploy"}) },
	} {
		code, body := send()
		assertStatus(t, what, code, body, http.StatusBadRequest)
		assertPointers(t, what, body, "")
	}
}

// AC-13: a list says that the API has the prompts, also when it holds no template yet.
func TestPrompts_AnEmptyTemplateListNamesTheSupport(t *testing.T) {
	f := setupPrompts(t)
	for _, path := range []string{
		"/api/v2/organizations/" + f.orgName + "/ansible/job-templates?filter[playbook-id]=" + uuid.NewString(),
		"/api/v2/projects/" + f.project + "/ansible/job-templates?page[number]=99",
	} {
		code, body := f.call(t, http.MethodGet, path, "")
		assertStatus(t, path, code, body, http.StatusOK)
		var doc struct {
			Data []json.RawMessage `json:"data"`
			Meta struct {
				Pagination map[string]any `json:"pagination"`
				Supports   []string       `json:"supports"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Data) != 0 || doc.Meta.Pagination == nil || !slices.Equal(doc.Meta.Supports, []string{"launch-prompts", "launch-source-mode"}) {
			t.Errorf("%s answered %s, want an empty page with its pagination and supports launch-prompts and launch-source-mode", path, body)
		}
	}
}

// AC-19: with every flag off a provisioning callback starts its job, with the calling host as limit.
func TestPrompts_AProvisioningCallbackIsNotRefused(t *testing.T) {
	f := setupPrompts(t)
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.inventory, Name: "10.0.0.7", Enabled: true}
	if err := f.db.Create(host).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleInventoryHost{}, "id = ?", host.ID) })
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).
		Updates(map[string]any{"allow_callbacks": true, "host_config_key": "callback-key"}).Error; err != nil {
		t.Fatal(err)
	}
	before := f.templateJobs(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/callback/"+f.template.String(), strings.NewReader(`{"host_config_key":"callback-key"}`))
	req.RemoteAddr = "10.0.0.7:4000"
	f.router.ServeHTTP(rec, req)
	if rec.Code >= http.StatusBadRequest {
		t.Fatalf("the callback answered %d: %s", rec.Code, rec.Body)
	}
	if n := f.templateJobs(t) - before; n != 1 {
		t.Fatalf("the callback started %d jobs, want 1", n)
	}
	var job models.AnsibleJob
	if err := f.db.Where("template_id = ?", f.template).Order("created_at DESC").First(&job).Error; err != nil {
		t.Fatal(err)
	}
	if job.Limit != "10.0.0.7" {
		t.Errorf("the job's limit is %q, want the calling host", job.Limit)
	}
}

// AC-20: what a variable may hold is checked whatever the flags say, and first.
func TestPrompts_TheContentCheckStays(t *testing.T) {
	f := setupPrompts(t)
	restricted := map[string]map[string]any{
		"a connection variable": {"ansible_connection": "local"},
		"a template expression": {"release": "{{ inventory_hostname }}"},
	}
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Select("extra_vars").Updates(&models.AnsibleJobTemplate{
		ExtraVars: models.ExtraVariables{"ansible_connection": "local", "release": "{{ inventory_hostname }}"},
	}).Error; err != nil {
		t.Fatal(err)
	}
	silent, prompting := f.workflow(t, false), f.workflow(t, true)
	workflowLaunch := func(workflow *models.AnsibleWorkflow) func(map[string]any) (int, []byte) {
		return func(vars map[string]any) (int, []byte) {
			return f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/launch",
				neighbourDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": vars}, nil, nil))
		}
	}
	templateLaunch := func(vars map[string]any) (int, []byte) { return f.launch(t, map[string]any{"extra-vars": vars}) }
	other := map[string]any{"ansible_connection": "ssh"}

	for name, vars := range restricted {
		f.launcher(t)
		f.prompts(t)
		code, body := templateLaunch(vars)
		assertStatus(t, name+" equal to the template's own, flag off", code, body, http.StatusForbidden)
		code, body = workflowLaunch(silent)(vars)
		assertStatus(t, name+" for a workflow, flag off", code, body, http.StatusForbidden)
		f.prompts(t, "ask-variables-on-launch")
		code, body = templateLaunch(vars)
		assertStatus(t, name+", flag on", code, body, http.StatusForbidden)
		code, body = workflowLaunch(prompting)(vars)
		assertStatus(t, name+" for a workflow, flag on", code, body, http.StatusForbidden)

		f.editor(t)
		code, body = templateLaunch(vars)
		assertStatus(t, name+" from an editor, flag on", code, body, http.StatusCreated)
		code, body = workflowLaunch(prompting)(vars)
		assertStatus(t, name+" for a workflow from an editor, flag on", code, body, http.StatusCreated)
	}
	f.launcher(t)
	f.prompts(t)
	code, body := templateLaunch(other)
	assertStatus(t, "another connection, flag off, from a launcher", code, body, http.StatusForbidden)
	assertPointers(t, "another connection from a launcher", body, "/data/attributes/extra-vars")
	code, body = workflowLaunch(prompting)(other)
	assertPointers(t, "another connection for a workflow from a launcher", body, "/data/attributes/extra-vars")
	f.editor(t)
	code, body = templateLaunch(other)
	assertPromptRefused(t, "another connection, flag off, from an editor", code, body, http.StatusBadRequest, "ask-variables-on-launch")
}

func TestAnsibleLaunchFieldLengths(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t, "ask-limit-on-launch", "ask-tags-on-launch", "ask-skip-tags-on-launch")
	orgPath := "/api/v2/organizations/" + f.orgName + "/ansible"
	templatePath := "/api/v2/ansible/job-templates/" + f.template.String()
	workflow := f.workflow(t, false)
	workflowPath := "/api/v2/ansible/workflows/" + workflow.ID.String()
	var node models.AnsibleWorkflowNode
	if err := f.db.First(&node, "workflow_id = ?", workflow.ID).Error; err != nil {
		t.Fatal(err)
	}
	scheduleCode, scheduleBody := f.call(t, http.MethodPost, orgPath+"/schedules", scheduleExactDocument(scheduleExactCreateAttrs(f.template, "")))
	schedulePath := "/api/v2/ansible/schedules/" + createdResource(t, scheduleCode, scheduleBody).ID

	refused := func(t *testing.T, what string, code int, body []byte, want int, field string) {
		t.Helper()
		assertStatus(t, what, code, body, want)
		assertPointers(t, what, body, "/data/attributes/"+field)
		if got := answeredErrors(t, what, body)[0].Detail; !strings.Contains(got, "must be at most") {
			t.Errorf("%s detail = %q, want the character maximum", what, got)
		}
	}
	call := func(t *testing.T, method, path, kind string, attrs map[string]any, refs map[string]string) (int, []byte) {
		t.Helper()
		return f.call(t, method, path, neighbourDocument(t, kind, attrs, refs, nil))
	}

	for _, field := range []string{"tags", "skip-tags"} {
		value := strings.Repeat("x", 501)
		attrs := map[string]any{field: value}
		t.Run("launch/"+field, func(t *testing.T) {
			code, body := f.launch(t, attrs)
			refused(t, "template launch", code, body, http.StatusBadRequest, field)
		})
		t.Run("template/create/"+field, func(t *testing.T) {
			create := neighbourName()
			maps.Copy(create, attrs)
			code, body := call(t, http.MethodPost, orgPath+"/job-templates", "ansible-job-templates", create, f.own("", ""))
			refused(t, "template create", code, body, http.StatusUnprocessableEntity, field)
		})
		t.Run("template/update/"+field, func(t *testing.T) {
			code, body := call(t, http.MethodPatch, templatePath, "ansible-job-templates", attrs, nil)
			refused(t, "template update", code, body, http.StatusUnprocessableEntity, field)
		})
		key := strings.ReplaceAll(field, "-", "_")
		config := fmt.Sprintf(`"config":{%q:%q}`, key, value)
		t.Run("schedule/create/"+field, func(t *testing.T) {
			code, body := f.call(t, http.MethodPost, orgPath+"/schedules", scheduleExactDocument(scheduleExactCreateAttrs(f.template, ","+config)))
			refused(t, "schedule create", code, body, http.StatusBadRequest, "config/"+key)
		})
		t.Run("schedule/update/"+field, func(t *testing.T) {
			code, body := f.call(t, http.MethodPatch, schedulePath, scheduleExactDocument("{"+config+"}"))
			refused(t, "schedule update", code, body, http.StatusBadRequest, "config/"+key)
		})
	}
	for _, field := range []string{"limit", "tags", "skip-tags"} {
		value := strings.Repeat("x", 501)
		t.Run("node/create/"+field, func(t *testing.T) {
			attrs := map[string]any{"node-type": "job_template", "identifier": "long-" + field, field: value}
			code, body := call(t, http.MethodPost, workflowPath+"/nodes", "ansible-workflow-nodes", attrs,
				map[string]string{"job-template": f.template.String()})
			refused(t, "workflow node create", code, body, http.StatusBadRequest, field)
		})
		t.Run("node/update/"+field, func(t *testing.T) {
			code, body := call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node.ID.String(),
				"ansible-workflow-nodes", map[string]any{field: value}, nil)
			refused(t, "workflow node update", code, body, http.StatusBadRequest, field)
		})
	}
	t.Run("workflow/create", func(t *testing.T) {
		attrs := map[string]any{"name": "long-limit-" + uuid.NewString()[:8], "limit": strings.Repeat("x", 501)}
		code, body := call(t, http.MethodPost, orgPath+"/workflows", "ansible-workflows", attrs,
			map[string]string{"project": f.projectID.String()})
		refused(t, "workflow create", code, body, http.StatusBadRequest, "limit")
	})
	t.Run("workflow/update", func(t *testing.T) {
		code, body := call(t, http.MethodPatch, workflowPath, "ansible-workflows", map[string]any{"limit": strings.Repeat("x", 501)}, nil)
		refused(t, "workflow update", code, body, http.StatusBadRequest, "limit")
	})
	t.Run("direct job name", func(t *testing.T) {
		code, body := call(t, http.MethodPost, orgPath+"/jobs", "ansible-jobs", map[string]any{"name": strings.Repeat("x", 256)}, f.own("", ""))
		refused(t, "direct launch", code, body, http.StatusBadRequest, "name")
	})
	t.Run("direct job Ansible version", func(t *testing.T) {
		code, body := call(t, http.MethodPost, orgPath+"/jobs", "ansible-jobs", map[string]any{"ansible-version": strings.Repeat("x", 51)}, f.own("", ""))
		refused(t, "direct launch", code, body, http.StatusBadRequest, "ansible-version")
	})
}

// A launch whose client leaves while its job is being made still makes the job the client asked for
// (#1286, AC-04).
func TestPrompts_ALaunchOutlivesItsClient(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t, "ask-limit-on-launch")
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	const observer = "test:client_leaves"
	if err := f.db.Callback().Create().Before("gorm:begin_transaction").Register(observer, func(tx *gorm.DB) {
		if tx.Statement.Table == "ansible_jobs" {
			leave()
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Callback().Create().Remove(observer); err != nil {
			t.Error(err)
		}
	})

	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch",
		strings.NewReader(neighbourDocument(t, "ansible-jobs", map[string]any{"limit": "web-1"}, nil, nil)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Test-User", f.member.String())
	answer := httptest.NewRecorder()
	f.router.ServeHTTP(answer, request)

	if ctx.Err() == nil {
		t.Fatal("the client never left while the launch made its job")
	}
	if job := f.job(t, answer.Code, answer.Body.Bytes()); job.Limit != "web-1" {
		t.Errorf("the job's limit is %q, want web-1", job.Limit)
	}
}
