// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Relaunch and prompt on launch (#1118): a job remembers by name what its launch changed. A relaunch
// repeats the values while the template prompts for them, and is refused once it does not, or when the
// caller could not have sent them.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is scoped to the
// fixture's rows. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestRelaunchPrompts_

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/datatypes"
)

func (f *promptsFixture) relaunch(t *testing.T, job models.AnsibleJob) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodPost, "/api/v2/ansible/jobs/"+job.ID.String()+"/actions/relaunch", "")
}

// relaunchRefused relaunches job, which must be refused with 409, tell the caller to launch the
// template instead and store no job.
func (f *promptsFixture) relaunchRefused(t *testing.T, what string, job models.AnsibleJob, fragments ...string) {
	t.Helper()
	before := f.templateJobs(t)
	code, body := f.relaunch(t, job)
	assertPromptRefused(t, what, code, body, http.StatusConflict, append(fragments, "launch the job template")...)
	if now := f.templateJobs(t); now != before {
		t.Errorf("%s stored %d job(s)", what, now-before)
	}
}

// latest is the template's job that was created last.
func (f *promptsFixture) latest(t *testing.T) models.AnsibleJob {
	t.Helper()
	var job models.AnsibleJob
	if err := f.db.Where("template_id = ?", f.template).Order("created_at DESC").First(&job).Error; err != nil {
		t.Fatal(err)
	}
	return job
}

// AC-24: each field with its flag still on and after it is turned off, from the job, from its
// relaunch and from the relaunch of that.
func TestRelaunchPrompts_EachFieldNeedsItsFlag(t *testing.T) {
	f := setupPrompts(t)
	for _, tc := range promptAttrs() {
		t.Run(tc.field, func(t *testing.T) {
			f.prompts(t, tc.flag)
			code, body := f.launch(t, map[string]any{tc.field: tc.sent})
			chain := []models.AnsibleJob{f.job(t, code, body)}
			for range 2 {
				code, body = f.relaunch(t, chain[len(chain)-1])
				again := f.job(t, code, body)
				if got := tc.got(again); got != promptSentValue {
					t.Errorf("the relaunch has %s %q, want the original's", tc.field, got)
				}
				chain = append(chain, again)
			}
			f.prompts(t)
			for _, job := range chain {
				f.relaunchRefused(t, "a relaunch of "+job.Name, job, tc.field, tc.flag)
			}
		})
	}
}

// AC-19, AC-24: a job whose launch changed nothing, and one from before the record, relaunch with
// every flag off.
func TestRelaunchPrompts_NothingChangedOrNothingRecorded(t *testing.T) {
	f := setupPrompts(t)
	code, body := f.launch(t, map[string]any{"limit": "web", "extra-vars": map[string]any{"release": "1.0"}})
	code, body = f.relaunch(t, f.job(t, code, body))
	assertStatus(t, "a relaunch of a job whose launch changed nothing", code, body, http.StatusCreated)

	f.prompts(t, promptFlags...)
	code, body = f.launch(t, map[string]any{"limit": "db", "extra-vars": map[string]any{"ansible_connection": "local"}})
	old := f.job(t, code, body)
	f.exec(t, "UPDATE ansible_jobs SET launch_overrides = NULL WHERE id = ?", old.ID)
	f.prompts(t)
	f.launcher(t)
	code, body = f.relaunch(t, old)
	if again := f.job(t, code, body); again.Limit != "db" || again.ExtraVars["ansible_connection"] != "local" {
		t.Errorf("the relaunch of a job without a record has limit %q and %v, want the original's", again.Limit, again.ExtraVars)
	}
}

func TestRelaunchPrompts_KeepsOriginalTemplateVariables(t *testing.T) {
	f := setupPrompts(t)
	code, body := f.launch(t, nil)
	original := f.job(t, code, body)
	f.exec(t, "UPDATE ansible_jobs SET status = ? WHERE id = ?", models.AnsibleJobStatusSuccessful, original.ID)

	code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/job-templates/"+f.template.String(),
		neighbourDocument(t, "ansible-job-templates", map[string]any{
			"extra-vars": map[string]any{"release": "2.0", "rollout_mode": "new"},
		}, nil, nil))
	assertStatus(t, "adding a template default", code, body, http.StatusOK)
	typed := models.AnsibleJobTemplateVariable{JobTemplateID: f.template, Key: "typed_default", Value: "new", Category: "env"}
	if err := f.db.Create(&typed).Error; err != nil {
		t.Fatalf("adding a template variable: %v", err)
	}
	t.Cleanup(func() { f.db.Delete(&typed) })
	f.prioritySet(t, "set_default", "new")

	code, body = f.relaunch(t, original)
	again := f.job(t, code, body)
	code, body = f.call(t, http.MethodGet, "/api/v2/ansible/jobs/"+again.ID.String(), "")
	assertStatus(t, "reading the relaunch", code, body, http.StatusOK)
	if again.ExtraVars["release"] != "1.0" || again.ExtraVars["set_default"] != "new" {
		t.Errorf("relaunch variables = %v, want the original release and the new variable set value", again.ExtraVars)
	}
	for _, name := range []string{"rollout_mode", "typed_default"} {
		if _, ok := again.ExtraVars[name]; ok || strings.Contains(string(body), `"`+name+`"`) {
			t.Errorf("relaunch contains the new template variable %q", name)
		}
	}
}

func TestRelaunchPrompts_LongJobName(t *testing.T) {
	f := setupPrompts(t)
	code, body := f.call(t, http.MethodPatch, "/api/v2/ansible/job-templates/"+f.template.String(),
		neighbourDocument(t, "ansible-job-templates", map[string]any{"name": strings.Repeat("x", 230)}, nil, nil))
	assertStatus(t, "renaming the template", code, body, http.StatusOK)
	code, body = f.launch(t, nil)
	original := f.job(t, code, body)
	if got := utf8.RuneCountInString(original.Name); got != 252 {
		t.Fatalf("original name has %d characters, want 252", got)
	}
	f.exec(t, "UPDATE ansible_jobs SET status = ? WHERE id = ?", models.AnsibleJobStatusSuccessful, original.ID)

	code, body = f.relaunch(t, original)
	again := f.job(t, code, body)
	if again.Name != original.Name {
		t.Errorf("relaunch name = %q, want the original name when there is no room for a prefix", again.Name)
	}
}

// AC-24: what only an editor could send, only an editor can repeat, also from a relaunch.
func TestRelaunchPrompts_TheContentCheckHoldsTheRecordedVariables(t *testing.T) {
	f := setupPrompts(t)
	for name, vars := range map[string]map[string]any{
		"a connection variable": {"ansible_connection": "local"},
		"a template expression": {"color": "{{ inventory_hostname }}"},
	} {
		f.editor(t)
		f.prompts(t, "ask-variables-on-launch")
		code, body := f.launch(t, map[string]any{"extra-vars": vars})
		job := f.job(t, code, body)
		code, body = f.relaunch(t, job)
		again := f.job(t, code, body)
		f.launcher(t)
		for what, j := range map[string]models.AnsibleJob{"the job": job, "its relaunch": again} {
			code, body = f.relaunch(t, j)
			assertStatus(t, name+": "+what+" relaunched by a launcher", code, body, http.StatusForbidden)
		}
		f.prompts(t)
		code, body = f.relaunch(t, job)
		assertStatus(t, name+": both refusals apply", code, body, http.StatusForbidden)
	}

	// The template's own connection variable is nothing the launch sent.
	f.editor(t)
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Select("extra_vars").
		Updates(&models.AnsibleJobTemplate{ExtraVars: models.ExtraVariables{"ansible_connection": "local"}}).Error; err != nil {
		t.Fatal(err)
	}
	code, body := f.launch(t, nil)
	job := f.job(t, code, body)
	f.launcher(t)
	code, body = f.relaunch(t, job)
	assertStatus(t, "a job with the template's own connection variable relaunched by a launcher", code, body, http.StatusCreated)
}

// prioritySet stores value under key in a priority variable set of the project, which wins over what a
// launch sends.
func (f *promptsFixture) prioritySet(t *testing.T, key, value string) {
	t.Helper()
	set := &models.VariableSet{OrganizationID: f.org, Name: "prompts-" + uuid.NewString()[:8], Scope: "project", ProjectID: &f.projectID, Priority: true}
	if err := f.db.Create(set).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("variable_set_id = ?", set.ID).Delete(&models.VariableSetVariable{})
		f.db.Where("variable_set_id = ?", set.ID).Delete(&models.VariableSetProject{})
		f.db.Where("id = ?", set.ID).Delete(&models.VariableSet{})
	})
	for _, row := range []any{
		&models.VariableSetProject{VariableSetID: set.ID, ProjectID: f.projectID},
		&models.VariableSetVariable{VariableSetID: set.ID, Key: key, Value: value, Category: "env"},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
}

// AC-24: a relaunch is judged by what the launch sent. A priority variable set that wins over it, and
// that the caller may not read, changes nothing about the answer, whatever the set holds.
func TestRelaunchPrompts_AVariableSetsValueIsNotTheCallers(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t, "ask-variables-on-launch")
	f.prioritySet(t, "color", "{{ lookup('env', 'HOME') }}")
	f.prioritySet(t, "shape", "round")

	f.launcher(t)
	for _, key := range []string{"color", "shape"} {
		code, body := f.launch(t, map[string]any{"extra-vars": map[string]any{key: "plain"}})
		job := f.job(t, code, body)
		if job.ExtraVars[key] == "plain" {
			t.Fatalf("the set did not win %s: %v", key, job.ExtraVars)
		}
		code, body = f.relaunch(t, job)
		assertStatus(t, "a relaunch of a plain "+key, code, body, http.StatusCreated)
	}

	f.editor(t)
	code, body := f.launch(t, map[string]any{"extra-vars": map[string]any{"shape": "{{ inventory_hostname }}"}})
	job := f.job(t, code, body)
	f.launcher(t)
	code, body = f.relaunch(t, job)
	assertStatus(t, "a relaunch of an expression a set hides", code, body, http.StatusForbidden)
	assertPointers(t, "a relaunch", body, "") // it sent nothing to point at
}

// AC-24: a variable sent with the template's own value was sent all the same.
func TestRelaunchPrompts_AValueEqualToTheTemplatesWasSent(t *testing.T) {
	f := setupPrompts(t)
	own := map[string]any{"ansible_connection": "local", "release": "{{ inventory_hostname }}"}
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Select("extra_vars").
		Updates(&models.AnsibleJobTemplate{ExtraVars: models.ExtraVariables(own)}).Error; err != nil {
		t.Fatal(err)
	}
	for name, value := range own {
		f.editor(t)
		code, body := f.launch(t, map[string]any{"extra-vars": map[string]any{name: value}})
		job := f.job(t, code, body)
		code, body = f.relaunch(t, job)
		again := f.job(t, code, body)
		f.launcher(t)
		for what, j := range map[string]models.AnsibleJob{"the job": job, "its relaunch": again} {
			code, body = f.relaunch(t, j)
			assertStatus(t, name+": "+what+" relaunched by a launcher", code, body, http.StatusForbidden)
			assertNotNamed(t, body, name)
		}
	}
}

// assertNotNamed requires a relaunch's refusal to leave out a variable's name.
func assertNotNamed(t *testing.T, body []byte, name string) {
	t.Helper()
	if strings.Contains(string(body), name) {
		t.Errorf("the refusal names %s: %s", name, body)
	}
}

// AC-24: the job API withholds the name of a variable that a set the caller may not read defines too,
// so no refusal of a relaunch names a variable, neither for its content nor for the template's flag.
func TestRelaunchPrompts_NoRefusalNamesAVariable(t *testing.T) {
	f := setupPrompts(t)
	const restricted, plain = "ansible_connection", "color"
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Select("extra_vars").
		Updates(&models.AnsibleJobTemplate{ExtraVars: models.ExtraVariables{restricted: "local"}}).Error; err != nil {
		t.Fatal(err)
	}
	f.prioritySet(t, restricted, "local")
	f.prioritySet(t, plain, "blue")
	f.prompts(t, "ask-variables-on-launch")

	code, body := f.launch(t, map[string]any{"extra-vars": map[string]any{restricted: "local"}})
	sentRestricted := f.job(t, code, body)
	code, body = f.launch(t, map[string]any{"extra-vars": map[string]any{plain: "red"}})
	sentPlain := f.job(t, code, body)
	f.launcher(t)
	for name, job := range map[string]models.AnsibleJob{restricted: sentRestricted, plain: sentPlain} {
		if shown, withheld := shownExtraVars(&job, variableSetReads{}); shown[name] != nil || !withheld {
			t.Fatalf("the job API shows %s, so the case proves nothing: %v", name, shown)
		}
	}

	code, body = f.relaunch(t, sentRestricted)
	assertStatus(t, "a relaunch of a restricted variable", code, body, http.StatusForbidden)
	assertNotNamed(t, body, restricted)
	f.prompts(t)
	f.relaunchRefused(t, "a relaunch of a variable no longer prompted for", sentPlain, "extra-vars", "ask-variables-on-launch")
	_, body = f.relaunch(t, sentPlain)
	assertNotNamed(t, body, plain)
}

// AC-24: every slice carries the record.
func TestRelaunchPrompts_ASlice(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t, "ask-tags-on-launch")
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Update("job_slice_count", 2).Error; err != nil {
		t.Fatal(err)
	}
	dbtest.InventoryHosts(t, f.db, f.inventory, 2)
	code, body := f.launch(t, map[string]any{"tags": "migrate"})
	first := f.job(t, code, body)
	var second models.AnsibleJob
	if err := f.db.First(&second, "slice_group_id = ? AND slice_number = 2", first.SliceGroupID).Error; err != nil {
		t.Fatal(err)
	}
	code, body = f.relaunch(t, second)
	if again := f.job(t, code, body); again.Tags != "migrate" || again.SliceNumber != 2 {
		t.Errorf("the relaunched slice is number %d with tags %q, want 2 with migrate", again.SliceNumber, again.Tags)
	}
	f.prompts(t)
	f.relaunchRefused(t, "a slice", second, "ask-tags-on-launch")
}

// AC-24: a job a schedule started.
func TestRelaunchPrompts_AScheduledJob(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t, "ask-limit-on-launch")
	code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/schedules", neighbourDocument(t, "schedules", map[string]any{
		"name": "prompts-" + uuid.NewString()[:8], "schedule-type": "job_template", "job-template-id": f.template.String(),
		"cron-expression": "0 3 * * *", "timezone": "UTC", "config": map[string]any{"limit": "db"},
	}, nil, nil))
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/schedules/"+createdResource(t, code, body).ID+"/actions/run-now", "")
	assertStatus(t, "Run now", code, body, http.StatusOK)
	job := f.latest(t)
	code, body = f.relaunch(t, job)
	if again := f.job(t, code, body); again.Limit != "db" {
		t.Errorf("the relaunch has limit %q, want the schedule's", again.Limit)
	}
	f.prompts(t)
	f.relaunchRefused(t, "a scheduled job", job, "ask-limit-on-launch")
}

// AC-24: a job of a workflow node. The node's own variables need the flag, the run's do not, and the
// content check holds both.
func TestRelaunchPrompts_AWorkflowJob(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t, "ask-variables-on-launch")
	run := func(workflowVars, nodeVars string) models.AnsibleJob {
		t.Helper()
		workflow := f.workflow(t, false)
		if err := f.db.Model(workflow).Update("extra_vars", datatypes.JSON(workflowVars)).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.AnsibleWorkflowNode{}).Where("workflow_id = ?", workflow.ID).Update("extra_vars", datatypes.JSON(nodeVars)).Error; err != nil {
			t.Fatal(err)
		}
		before := f.templateJobs(t)
		code, body := f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/launch", "")
		assertStatus(t, "the workflow launch", code, body, http.StatusCreated)
		if n := f.templateJobs(t) - before; n != 1 {
			t.Fatalf("the workflow started %d jobs, want 1", n)
		}
		return f.latest(t)
	}
	both := run(`{"region":"eu"}`, `{"color":"red"}`)
	workflowOnly := run(`{"region":"eu"}`, `{}`)
	connection := run(`{"ansible_connection":"local"}`, `{}`)
	// The run's plain value wins over the expression its node sent.
	overruled := run(`{"color":"blue"}`, `{"color":"{{ inventory_hostname }}"}`)
	if overruled.ExtraVars["color"] != "blue" {
		t.Fatalf("the job has %v, want the workflow's color", overruled.ExtraVars)
	}

	code, body := f.relaunch(t, both)
	if again := f.job(t, code, body); again.ExtraVars["region"] != "eu" || again.ExtraVars["color"] != "red" {
		t.Errorf("the relaunch has %v, want the workflow's and the node's variable", again.ExtraVars)
	}
	f.prompts(t)
	f.relaunchRefused(t, "a job with a node's variable", both, "extra-vars", "ask-variables-on-launch")
	_, body = f.relaunch(t, both)
	assertNotNamed(t, body, "region")
	code, body = f.relaunch(t, workflowOnly)
	assertStatus(t, "a job with the workflow's variable only", code, body, http.StatusCreated)
	f.launcher(t)
	code, body = f.relaunch(t, connection)
	assertStatus(t, "a workflow's connection variable relaunched by a launcher", code, body, http.StatusForbidden)
	f.prompts(t, "ask-variables-on-launch")
	code, body = f.relaunch(t, overruled)
	assertStatus(t, "a node's expression that the workflow overruled, relaunched by a launcher", code, body, http.StatusForbidden)
	f.editor(t)
	code, body = f.relaunch(t, connection)
	assertStatus(t, "a workflow's connection variable relaunched by an editor", code, body, http.StatusCreated)
}
