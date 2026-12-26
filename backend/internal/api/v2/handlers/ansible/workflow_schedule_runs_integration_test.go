// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// scheduleRunsFixture is a workflow with one approval node, a schedule that runs it, and callers
// beside the owner: one whose team reads inventories only, so may read schedules and no workflow
// run, and one whose team reads the workflow's project only, so may read its runs and no schedule.
type scheduleRunsFixture struct {
	*errorEnvelopeFixture
	workflow                       *models.AnsibleWorkflow
	schedule                       *models.AnsibleSchedule
	inventoryReader, projectReader uuid.UUID
	templateReader                 uuid.UUID
}

func setupScheduleRuns(t *testing.T) *scheduleRunsFixture {
	t.Helper()
	f := &scheduleRunsFixture{errorEnvelopeFixture: setupErrorEnvelope(t)}
	sfx := uuid.NewString()[:8]
	f.workflow = &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.orgID, ProjectID: f.projectID, Name: "schedruns-" + sfx, AllowSimultaneous: true}
	f.schedule = &models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: f.orgID, Name: "schedruns-" + sfx, Type: models.ScheduleTypeWorkflow,
		Status: models.ScheduleStatusEnabled, CronExpression: "0 2 * * *", Timezone: "UTC", WorkflowID: &f.workflow.ID,
	}
	f.seed(t, f.workflow,
		&models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: f.workflow.ID, NodeType: models.WorkflowNodeTypeApproval, Identifier: "gate"}, f.schedule)
	t.Cleanup(func() {
		runs := f.db.Model(&models.AnsibleWorkflowJob{}).Select("id").Where("workflow_id = ?", f.workflow.ID)
		f.db.Where("workflow_job_id IN (?)", runs).Delete(&models.AnsibleWorkflowNodeJob{})
		f.db.Where("workflow_id = ?", f.workflow.ID).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("id = ?", f.schedule.ID).Delete(&models.AnsibleSchedule{})
		f.db.Where("workflow_id = ?", f.workflow.ID).Delete(&models.AnsibleWorkflowNode{})
		f.db.Where("id = ?", f.workflow.ID).Delete(&models.AnsibleWorkflow{})
	})
	workflowRepo := repository.NewAnsibleWorkflowRepository(f.db)
	jobRepo, projectRepo, orgRepo := repository.NewAnsibleJobRepository(f.db), repository.NewProjectRepository(f.db), repository.NewOrganizationRepository(f.db)
	jobService := ansiblesvc.NewJobService(jobRepo, repository.NewAnsiblePlaybookRepository(f.db), repository.NewAnsibleInventoryRepository(f.db),
		repository.NewAnsibleJobTemplateRepository(f.db), projectRepo, nil)
	workflows := NewWorkflowHandler(workflowRepo, orgRepo, projectRepo, f.schedules.authService, f.schedules.rbacService,
		ansiblesvc.NewWorkflowEngineService(workflowRepo, jobRepo, jobService, nil, nil))
	f.router.POST("/ansible/workflows/:id/launch", workflows.LaunchWorkflow)
	f.router.GET("/ansible/workflows/:id/jobs", workflows.ListWorkflowJobs)
	f.router.GET("/ansible/workflow-jobs/:id", workflows.GetWorkflowJob)
	read := "read"
	f.inventoryReader = f.member(t, &models.TeamOrganizationAccess{ReadAnsibleInventories: true}, nil)
	f.templateReader = f.member(t, &models.TeamOrganizationAccess{ReadAnsibleJobTemplates: true}, nil)
	f.projectReader = f.member(t, nil, &read)
	return f
}

func (f *scheduleRunsFixture) seed(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
}

// member is a user whose only team holds access in the organization and, when set, project in the
// fixture's project.
func (f *scheduleRunsFixture) member(t *testing.T, access *models.TeamOrganizationAccess, project *string) uuid.UUID {
	t.Helper()
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "schedruns-" + sfx, Email: "schedruns-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgID, Name: "schedruns-" + sfx}
	f.seed(t, user, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID})
	if access != nil {
		access.ID, access.TeamID = uuid.New(), team.ID
		f.seed(t, access)
	}
	if project != nil {
		f.seed(t, &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectID, Access: project})
	}
	t.Cleanup(func() {
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
		f.db.Where("user_id = ?", user.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", user.ID).Delete(&models.User{})
	})
	return user.ID
}

// rawResource is a resource with its members as sent, so that absent and null differ.
type rawResource struct {
	ID            string                     `json:"id"`
	Attributes    map[string]json.RawMessage `json:"attributes"`
	Relationships map[string]json.RawMessage `json:"relationships"`
}

func decodeData[T any](t *testing.T, rec *httptest.ResponseRecorder, want int) T {
	t.Helper()
	var doc struct {
		Data T `json:"data"`
	}
	if rec.Code != want {
		t.Fatalf("answered %d %s, want %d", rec.Code, rec.Body.String(), want)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Data
}

func (f *scheduleRunsFixture) post(path string, user uuid.UUID) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, nil)
	req.Header.Set("X-Test-User", user.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *scheduleRunsFixture) runNow(t *testing.T, user uuid.UUID) rawResource {
	t.Helper()
	return decodeData[rawResource](t, f.post("/ansible/schedules/"+f.schedule.ID.String()+"/actions/run-now", user), http.StatusOK)
}

func (f *scheduleRunsFixture) getSchedule(t *testing.T, user uuid.UUID) rawResource {
	t.Helper()
	return decodeData[rawResource](t, f.get(t, "/ansible/schedules/"+f.schedule.ID.String(), user), http.StatusOK)
}

func (f *scheduleRunsFixture) listedSchedule(t *testing.T, user uuid.UUID) rawResource {
	t.Helper()
	for _, r := range decodeData[[]rawResource](t, f.get(t, "/organizations/"+f.orgName+"/ansible/schedules?page[size]=100", user), http.StatusOK) {
		if r.ID == f.schedule.ID.String() {
			return r
		}
	}
	t.Fatal("the list has no workflow schedule")
	return rawResource{}
}

func (f *scheduleRunsFixture) lastRunID(t *testing.T) string {
	t.Helper()
	id := f.scheduleRow(t, f.schedule.ID.String()).LastWorkflowJobID
	if id == nil {
		t.Fatal("the schedule records no workflow job")
	}
	return id.String()
}

// historyMembers are the attributes that describe a schedule's runs.
var historyMembers = []string{"recent-runs", "recent-runs-truncated", "recent-run-counts", "latest-failure"}

// wantRunsWithheld checks that a schedule that has run shows its last status and time, and no run,
// history or count of runs.
func wantRunsWithheld(t *testing.T, where string, r rawResource, status string) {
	t.Helper()
	if got, ok := r.Relationships["last-workflow-job"]; ok {
		t.Errorf("%s: last-workflow-job is %s, want it absent", where, got)
	}
	for _, name := range append([]string{"run-count"}, historyMembers...) {
		if got, ok := r.Attributes[name]; ok {
			t.Errorf("%s: %s is %s, want it absent", where, name, got)
		}
	}
	if got := string(r.Attributes["last-run-status"]); got != `"`+status+`"` {
		t.Errorf("%s: last-run-status is %s, want %s", where, got, status)
	}
	if _, ok := r.Attributes["last-run-at"]; !ok {
		t.Errorf("%s: last-run-at is absent", where)
	}
}

// AC-06: the last workflow job, null included, and the run history are served to a caller who may
// read the workflow's runs. Any other caller who may read the schedule gets the last status and time
// and none of those members, on the get and the list.
func TestWorkflowSchedule_RunsNeedReadOnTheWorkflow(t *testing.T) {
	f := setupScheduleRuns(t)
	wantVisible := func(t *testing.T, where string, r rawResource, lastJob string) {
		t.Helper()
		if got := string(r.Relationships["last-workflow-job"]); got != lastJob {
			t.Errorf("%s: last-workflow-job is %q, want %q", where, got, lastJob)
		}
		for _, name := range historyMembers {
			if _, ok := r.Attributes[name]; !ok {
				t.Errorf("%s: %s is absent", where, name)
			}
		}
	}
	reads := map[string]func(*testing.T, uuid.UUID) rawResource{"get": f.getSchedule, "list": f.listedSchedule}

	for where, read := range reads {
		wantVisible(t, where+" before a run", read(t, f.owner.ID), `{"data":null}`)
	}
	if got := string(f.getSchedule(t, f.owner.ID).Attributes["latest-failure"]); got != "null" {
		t.Errorf("latest-failure without a failure is %q, want null", got)
	}

	ran := f.runNow(t, f.owner.ID)
	last := `{"data":{"id":"` + f.lastRunID(t) + `","type":"ansible-workflow-jobs"}}`
	wantVisible(t, "run now", ran, last)
	for where, read := range reads {
		wantVisible(t, where, read(t, f.owner.ID), last)
		wantVisible(t, where+" by a template reader", read(t, f.templateReader), last)

		if got := string(read(t, f.owner.ID).Attributes["run-count"]); got != "1" {
			t.Errorf("%s: run-count is %s, want 1", where, got)
		}
		wantRunsWithheld(t, where+" by a caller without read on the workflow", read(t, f.inventoryReader), "running")
	}
}

// AC-06: a deleted workflow leaves no project to check read on and takes its runs with it, so the
// schedule keeps its last status and names no run to anyone.
func TestWorkflowSchedule_ADeletedWorkflowWithholdsTheRuns(t *testing.T) {
	f := setupScheduleRuns(t)
	f.runNow(t, f.owner.ID)
	// As a project delete removes it, which a run in progress does not refuse.
	if err := f.db.Delete(&models.AnsibleWorkflow{}, "id = ?", f.workflow.ID).Error; err != nil {
		t.Fatal(err)
	}
	f.lastRunID(t) // the row still holds the deleted run's ID
	for caller, user := range map[string]uuid.UUID{"the owner": f.owner.ID, "a template reader": f.templateReader, "an inventory reader": f.inventoryReader} {
		wantRunsWithheld(t, "get by "+caller, f.getSchedule(t, user), "running")
		wantRunsWithheld(t, "list by "+caller, f.listedSchedule(t, user), "running")
	}
}

// AC-06: the runs of a workflow schedule are not read for a caller who may not read them.
func TestWorkflowSchedule_WithheldRunsAreNotRead(t *testing.T) {
	f := setupScheduleRuns(t)
	f.runNow(t, f.owner.ID)
	reads := 0
	name := "test:count-run-reads:" + uuid.NewString()
	if err := f.db.Callback().Row().After("gorm:row").Register(name, func(tx *gorm.DB) {
		if strings.Contains(tx.Statement.SQL.String(), "FROM ansible_workflow_jobs") && slices.Contains(tx.Statement.Vars, any(f.schedule.ID)) {
			reads++
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Row().Remove(name) })
	f.getSchedule(t, f.owner.ID)
	f.listedSchedule(t, f.owner.ID)
	if reads != 2 {
		t.Fatalf("%d reads of the schedule's runs for the owner's get and list, want 2", reads)
	}
	reads = 0
	f.getSchedule(t, f.inventoryReader)
	f.listedSchedule(t, f.inventoryReader)
	if reads != 0 {
		t.Errorf("%d reads of the schedule's runs for a caller who may not see them, want none", reads)
	}
}

// A Run now that the workflow refuses is a conflict with its reason, as a direct launch answers it,
// and the schedule records the failed run.
func TestWorkflowSchedule_RunNowAnswersARefusalAsAConflict(t *testing.T) {
	f := setupScheduleRuns(t)
	f.runNow(t, f.owner.ID)
	if err := f.db.Delete(&models.AnsibleWorkflowNode{}, "workflow_id = ?", f.workflow.ID).Error; err != nil {
		t.Fatal(err)
	}
	direct := f.post("/ansible/workflows/"+f.workflow.ID.String()+"/launch", f.owner.ID)
	rec := f.post("/ansible/schedules/"+f.schedule.ID.String()+"/actions/run-now", f.owner.ID)
	if rec.Code != http.StatusConflict || rec.Body.String() != direct.Body.String() {
		t.Errorf("Run now answered %d %s, want the direct launch's %d %s", rec.Code, rec.Body.String(), direct.Code, direct.Body.String())
	}
	r := f.getSchedule(t, f.owner.ID)
	if got := string(r.Attributes["last-run-status"]); got != `"failed"` {
		t.Errorf("last-run-status is %s after the refusal, want failed", got)
	}
	if got := string(r.Relationships["last-workflow-job"]); got != `{"data":null}` {
		t.Errorf("last-workflow-job is %s after the refusal, want null", got)
	}
}

// AC-06: the other schedule types keep their history for every caller who may read them, and carry
// no last-workflow-job.
func TestWorkflowSchedule_OtherTypesAreUnchanged(t *testing.T) {
	f := setupScheduleRuns(t)
	r := decodeData[rawResource](t, f.get(t, "/ansible/schedules/"+f.scheduleID, f.inventoryReader), http.StatusOK)
	for _, name := range historyMembers {
		if _, ok := r.Attributes[name]; !ok {
			t.Errorf("%s is absent on a job template schedule", name)
		}
	}
	if got, ok := r.Relationships["last-workflow-job"]; ok {
		t.Errorf("a job template schedule carries last-workflow-job %s", got)
	}
}

// AC-05 and AC-06: a scheduled workflow run names its schedule and the slot it ran for, null for Run
// now, on the get and the list; a direct launch has neither member. The schedule is left out for a
// caller who may not read schedules, and stays named once it is deleted.
func TestWorkflowJob_NamesItsSchedule(t *testing.T) {
	f := setupScheduleRuns(t)
	direct := decodeData[rawResource](t, f.post("/ansible/workflows/"+f.workflow.ID.String()+"/launch", f.owner.ID), http.StatusCreated)
	f.runNow(t, f.owner.ID)
	byHand := f.lastRunID(t)
	slot := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	tick := &models.AnsibleWorkflowJob{
		ID: uuid.New(), WorkflowID: f.workflow.ID, Name: f.workflow.Name, Status: "successful", ScheduleID: &f.schedule.ID, ScheduledFor: &slot,
	}
	f.seed(t, tick)

	get := func(t *testing.T, id string, user uuid.UUID) rawResource {
		t.Helper()
		return decodeData[rawResource](t, f.get(t, "/ansible/workflow-jobs/"+id, user), http.StatusOK)
	}
	list := func(t *testing.T, id string, user uuid.UUID) rawResource {
		t.Helper()
		for _, r := range decodeData[[]rawResource](t, f.get(t, "/ansible/workflows/"+f.workflow.ID.String()+"/jobs", user), http.StatusOK) {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("the list has no run %s", id)
		return rawResource{}
	}
	check := func(t *testing.T, where string, r rawResource, schedule, scheduledFor string) {
		t.Helper()
		if got := string(r.Relationships["schedule"]); got != schedule {
			t.Errorf("%s: schedule is %q, want %q", where, got, schedule)
		}
		if got := string(r.Attributes["scheduled-for"]); got != scheduledFor {
			t.Errorf("%s: scheduled-for is %q, want %q", where, got, scheduledFor)
		}
	}
	named := `{"data":{"id":"` + f.schedule.ID.String() + `","type":"schedules"}}`
	at := `"` + slot.Format(time.RFC3339) + `"`
	checkAll := func(t *testing.T, when string) {
		t.Helper()
		for where, read := range map[string]func(*testing.T, string, uuid.UUID) rawResource{"get": get, "list": list} {
			where += when
			check(t, where+" of the tick run", read(t, tick.ID.String(), f.owner.ID), named, at)
			check(t, where+" of the Run now", read(t, byHand, f.owner.ID), named, "null")
			check(t, where+" of the direct launch", read(t, direct.ID, f.owner.ID), "", "")
			check(t, where+" by a caller who may not read schedules", read(t, tick.ID.String(), f.projectReader), "", at)
		}
	}
	check(t, "launch", direct, "", "")
	if rec := f.get(t, "/ansible/schedules/"+f.schedule.ID.String(), f.projectReader); rec.Code != http.StatusForbidden {
		t.Fatalf("the project reader reads the schedule: %d", rec.Code)
	}
	checkAll(t, "")
	if err := f.db.Where("id = ?", f.schedule.ID).Delete(&models.AnsibleSchedule{}).Error; err != nil {
		t.Fatal(err)
	}
	checkAll(t, " after the schedule's deletion")
}
