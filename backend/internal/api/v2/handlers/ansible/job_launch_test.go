// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a job records about its launch and how the job resource serves it (#1620, D1). The paths that do
// not start in this package's handlers are proven in core (job_launch_integration_test.go), a push in
// the handlers package.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestJobLaunchTypeAndActor_|TestJobResponse_LaunchType'

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

// jobLaunchFixture is the error envelope fixture with a workflow of one job template step.
type jobLaunchFixture struct {
	*errorEnvelopeFixture
	template models.AnsibleJobTemplate
	workflow *models.AnsibleWorkflow
}

func setupJobLaunch(t *testing.T) *jobLaunchFixture {
	t.Helper()
	f := &jobLaunchFixture{errorEnvelopeFixture: setupErrorEnvelope(t)}
	var sched models.AnsibleSchedule
	if err := f.db.Take(&sched, "id = ?", f.scheduleID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Take(&f.template, "id = ?", *sched.JobTemplateID).Error; err != nil {
		t.Fatal(err)
	}
	f.workflow = &models.AnsibleWorkflow{
		ID: uuid.New(), OrganizationID: f.orgID, ProjectID: f.projectID, Name: "joblaunch-" + uuid.NewString()[:8], AllowSimultaneous: true,
	}
	t.Cleanup(func() {
		runs := f.db.Model(&models.AnsibleWorkflowJob{}).Select("id").Where("workflow_id = ?", f.workflow.ID)
		f.db.Where("workflow_job_id IN (?)", runs).Delete(&models.AnsibleWorkflowNodeJob{})
		f.db.Where("workflow_id = ?", f.workflow.ID).Delete(&models.AnsibleSchedule{})
		f.db.Where("workflow_id = ?", f.workflow.ID).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("workflow_id = ?", f.workflow.ID).Delete(&models.AnsibleWorkflowNode{})
		f.db.Where("id = ?", f.workflow.ID).Delete(&models.AnsibleWorkflow{})
	})
	for _, row := range []any{f.workflow, &models.AnsibleWorkflowNode{
		ID: uuid.New(), WorkflowID: f.workflow.ID, NodeType: models.WorkflowNodeTypeJobTemplate, JobTemplateID: &f.template.ID, Identifier: "deploy",
	}} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	return f
}

// runNow presses Run now on a schedule as the fixture's owner and returns the schedule it leaves.
func (f *jobLaunchFixture) runNow(t *testing.T, scheduleID string) models.AnsibleSchedule {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/ansible/schedules/"+scheduleID+"/actions/run-now", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Run now = %d, want 200: %s", rec.Code, rec.Body)
	}
	var ran models.AnsibleSchedule
	if err := f.db.Take(&ran, "id = ?", scheduleID).Error; err != nil {
		t.Fatal(err)
	}
	return ran
}

func isUser(id *uuid.UUID, user *models.User) bool { return id != nil && *id == user.ID }

func TestJobLaunchTypeAndActor_EveryPath(t *testing.T) {
	f := setupJobLaunch(t)

	t.Run("a schedule's Run now", func(t *testing.T) {
		ran := f.runNow(t, f.scheduleID)
		var job models.AnsibleJob
		if err := f.db.Take(&job, "id = ?", ran.LastJobID).Error; err != nil {
			t.Fatal(err)
		}
		if job.LaunchType != "manual" || !isUser(job.CreatedBy, f.owner) || job.ScheduleID == nil || *job.ScheduleID != ran.ID {
			t.Errorf("the job records launch type %q, actor %v and schedule %v, want manual, the caller %s and the schedule %s", job.LaunchType, job.CreatedBy, job.ScheduleID, f.owner.ID, ran.ID)
		}
	})

	t.Run("a scheduled workflow's Run now", func(t *testing.T) {
		// Somebody else created the schedule: the run is the caller's all the same.
		creator := uuid.New()
		sched := &models.AnsibleSchedule{
			ID: uuid.New(), OrganizationID: f.orgID, Name: "joblaunch-" + uuid.NewString()[:8], Type: models.ScheduleTypeWorkflow,
			Status: models.ScheduleStatusEnabled, CronExpression: "0 2 * * *", Timezone: "UTC", WorkflowID: &f.workflow.ID, CreatedBy: &creator,
		}
		if err := f.db.Create(sched).Error; err != nil {
			t.Fatal(err)
		}
		ran := f.runNow(t, sched.ID.String())
		var run models.AnsibleWorkflowJob
		if err := f.db.Take(&run, "id = ?", ran.LastWorkflowJobID).Error; err != nil {
			t.Fatal(err)
		}
		if run.LaunchType != "manual" || !isUser(run.LaunchedBy, f.owner) {
			t.Errorf("the run records launch type %q and actor %v, want manual and the caller %s", run.LaunchType, run.LaunchedBy, f.owner.ID)
		}
		var job models.AnsibleJob
		if err := f.db.Take(&job, "workflow_job_id = ?", run.ID).Error; err != nil {
			t.Fatalf("finding the job of the run: %v", err)
		}
		if job.LaunchType != "workflow" || !isUser(job.CreatedBy, f.owner) {
			t.Errorf("the node's job records launch type %q and actor %v, want workflow and the caller %s", job.LaunchType, job.CreatedBy, f.owner.ID)
		}
	})

	t.Run("a provisioning callback", func(t *testing.T) {
		if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template.ID).
			Updates(map[string]any{"allow_callbacks": true, "host_config_key": "callback-key"}).Error; err != nil {
			t.Fatal(err)
		}
		host := &models.AnsibleInventoryHost{InventoryID: f.template.InventoryID, Name: "joblaunch-" + uuid.NewString()[:8], Hostname: "10.87.3.6", Enabled: true}
		if err := f.db.Create(host).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			f.db.Where("inventory_id = ? AND name = ?", host.InventoryID, host.Name).Delete(&models.AnsibleInventoryHost{})
		})
		templates, inventories := repository.NewAnsibleJobTemplateRepository(f.db), repository.NewAnsibleInventoryRepository(f.db)
		jobs := ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db), inventories, templates,
			repository.NewProjectRepository(f.db), nil)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Params = gin.Params{{Key: "id", Value: f.template.ID.String()}}
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(`{"host_config_key":"callback-key"}`))
		c.Request.RemoteAddr = host.Hostname + ":4000"
		NewProvisioningCallbackHandler(templates, inventories, jobs).Handle(c)
		if rec.Code != http.StatusCreated {
			t.Fatalf("callback = %d, want 201: %s", rec.Code, rec.Body)
		}
		var job models.AnsibleJob
		if err := f.db.Take(&job, "template_id = ? AND callback_address = ?", f.template.ID, host.Hostname).Error; err != nil {
			t.Fatal(err)
		}
		if job.LaunchType != "callback" || job.CreatedBy != nil {
			t.Errorf("the job records launch type %q and actor %v, want callback and none", job.LaunchType, job.CreatedBy)
		}
	})
}

// jobDocs reads one job, or every job of a list, as the fixture's owner.
func (f *jobLaunchFixture) jobDocs(t *testing.T, path string) map[string]jobDoc {
	t.Helper()
	rec := f.get(t, path, f.owner.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body)
	}
	var body struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	var docs []jobDoc
	if body.Data[0] != '[' {
		body.Data = append(append(json.RawMessage("["), body.Data...), ']')
	}
	if err := json.Unmarshal(body.Data, &docs); err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]jobDoc, len(docs))
	for _, doc := range docs {
		byID[doc.ID] = doc
	}
	return byID
}

// AC-03: the job resource returns what the launch stored, wherever a job is read.
func TestJobResponse_LaunchTypeAndWorkflow(t *testing.T) {
	f := setupJobLaunch(t)
	f.router.GET("/projects/:id/ansible/jobs", f.jobs.ListByProject)

	// The launch a schedule's tick makes (core's scheduler_attribution_test.go runs the tick itself).
	scheduleID, slot := uuid.MustParse(f.scheduleID), time.Now().Add(-time.Minute)
	ticked, err := f.jobService.LaunchFromTemplateWithOverrides(t.Context(), f.template.ID,
		ansiblesvc.TemplateLaunchOverrides{LaunchType: models.JobLaunchScheduled, ScheduleID: &scheduleID, ScheduledFor: &slot}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sched := &models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: f.orgID, Name: "joblaunch-" + uuid.NewString()[:8], Type: models.ScheduleTypeWorkflow,
		Status: models.ScheduleStatusEnabled, CronExpression: "0 2 * * *", Timezone: "UTC", WorkflowID: &f.workflow.ID,
	}
	if err := f.db.Create(sched).Error; err != nil {
		t.Fatal(err)
	}
	run := f.runNow(t, sched.ID.String()).LastWorkflowJobID
	var node models.AnsibleJob
	if err := f.db.Take(&node, "workflow_job_id = ?", run).Error; err != nil {
		t.Fatal(err)
	}
	// A value this release does not know is returned as it is stored.
	unknown := f.insertJob(t, nil, nil)
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", unknown.ID).Update("launch_type", "x").Error; err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		job        uuid.UUID
		launchType string
		run        *uuid.UUID
	}{{ticked.ID, "scheduled", nil}, {node.ID, "workflow", run}, {unknown.ID, "x", nil}} {
		for _, path := range []string{
			"/ansible/jobs/" + tc.job.String(),
			"/organizations/" + f.orgName + "/ansible/jobs?page[size]=100",
			"/organizations/" + f.orgName + "/ansible/jobs?page[size]=100&filter[job-template-id]=" + f.template.ID.String(),
			"/projects/" + f.projectID.String() + "/ansible/jobs?page[size]=100",
		} {
			doc, ok := f.jobDocs(t, path)[tc.job.String()]
			if !ok {
				t.Errorf("%s does not return the %s job", path, tc.launchType)
				continue
			}
			if got := doc.Attributes["launch-type"]; got != tc.launchType {
				t.Errorf("%s: launch-type is %v, want %q", path, got, tc.launchType)
			}
			rel, has := doc.Relationships["workflow-job"]
			if has != (tc.run != nil) || (has && (rel.Data == nil || rel.Data.Type != "ansible-workflow-jobs" || rel.Data.ID != tc.run.String())) {
				t.Errorf("%s: the %s job's workflow-job is %+v (present %v), want %v", path, tc.launchType, rel.Data, has, tc.run)
			}
		}
	}
}
