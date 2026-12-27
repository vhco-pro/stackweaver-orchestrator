// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job that is pending or running keeps itself and its job template from being deleted (A-05 and
// A-06 in docs/internal/analysis/lost-update-race-audit.md). Builds on the fixture in
// delete_conflict_integration_test.go.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestTemplateDelete|TestJobDelete'

//go:build integration

package ansible

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func templateUnfinishedDetail(n int) string {
	return fmt.Sprintf("Cannot delete job template: %d of its job(s) have not finished. "+
		"Wait for the jobs to finish. A user with permission to execute a job can cancel it. After cancellation, wait for the execution to stop.", n)
}

const jobUnfinishedDetail = "Wait for the job to finish before deleting it. A user with permission to execute the job can cancel it. After cancellation, wait for the execution to stop."

func (f *credentialDeleteFixture) schedule(t *testing.T, templateID uuid.UUID) uuid.UUID {
	t.Helper()
	s := &models.AnsibleSchedule{ID: uuid.New(), OrganizationID: f.org, Name: "creddel-sched-" + f.sfx, Type: models.ScheduleTypeJobTemplate, JobTemplateID: &templateID, CronExpression: "0 2 * * *"}
	if err := f.db.Create(s).Error; err != nil {
		t.Fatalf("seeding the schedule: %v", err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleSchedule{}, "id = ?", s.ID) })
	return s.ID
}

// A refused delete keeps the template, its schedule and its whole job history.
func TestTemplateDelete_UnfinishedJobConflicts(t *testing.T) {
	for _, status := range []models.AnsibleJobStatus{models.AnsibleJobStatusPending, models.AnsibleJobStatusRunning} {
		t.Run(string(status), func(t *testing.T) {
			f := setupCredentialDelete(t)
			tmpl := f.template(t)
			schedule := f.schedule(t, tmpl)
			f.job(t, &tmpl)
			f.jobIn(t, &tmpl, status)

			code, body := f.delete(t, "/ansible/job-templates/"+tmpl.String())
			assertConflict(t, code, body, templateUnfinishedDetail(1))
			if n := f.count(t, "SELECT count(*) FROM ansible_jobs WHERE template_id = ?", tmpl); n != 2 {
				t.Errorf("%d job(s) of the template left, want 2", n)
			}
			if n := f.count(t, "SELECT count(*) FROM ansible_schedules WHERE id = ?", schedule); n != 1 {
				t.Errorf("the refused delete removed the template's schedule")
			}
		})
	}
}

// A job launched while the delete runs is counted: the delete's row lock waits for its insert.
func TestTemplateDelete_LateJobConflicts(t *testing.T) {
	f := setupCredentialDelete(t)
	tmpl := f.template(t)
	past := f.job(t, &tmpl)
	late := &models.AnsibleJob{
		ID: uuid.New(), ProjectID: f.project, PlaybookID: &f.playbook, InventoryID: f.inv, TemplateID: &tmpl,
		Name: "creddel-late-job-" + f.sfx, Status: models.AnsibleJobStatusPending,
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleJob{}, "id = ?", late.ID) })
	code, body := f.deleteWhileInserting(t, "/ansible/job-templates/"+tmpl.String(), `%FROM "ansible_job_templates"%FOR UPDATE%`,
		func(tx *gorm.DB) error { return tx.Create(late).Error })
	assertConflict(t, code, body, templateUnfinishedDetail(1))
	if n := f.count(t, "SELECT count(*) FROM ansible_jobs WHERE id IN (?, ?) AND template_id = ?", past.ID, late.ID, tmpl); n != 2 {
		t.Errorf("%d of the template's 2 jobs left", n)
	}
}

func TestTemplateDelete_TakesItsFinishedJobsAndSchedules(t *testing.T) {
	f := setupCredentialDelete(t)
	tmpl := f.template(t)
	schedule := f.schedule(t, tmpl)
	job := f.job(t, &tmpl)
	if code, body := f.delete(t, "/ansible/job-templates/"+tmpl.String()); code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (%s)", code, body)
	}
	for table, id := range map[string]uuid.UUID{"ansible_job_templates": tmpl, "ansible_schedules": schedule, "ansible_jobs": job.ID} {
		if n := f.count(t, "SELECT count(*) FROM "+table+" WHERE id = ?", id); n != 0 {
			t.Errorf("a row of %s survived the template's delete", table)
		}
	}
}

func TestJobDelete_OnlyFinishedJobs(t *testing.T) {
	for status, want := range map[models.AnsibleJobStatus]int{
		models.AnsibleJobStatusPending:    http.StatusConflict,
		models.AnsibleJobStatusRunning:    http.StatusConflict,
		models.AnsibleJobStatusCanceled:   http.StatusNoContent,
		models.AnsibleJobStatusSuccessful: http.StatusNoContent,
	} {
		t.Run(string(status), func(t *testing.T) {
			f := setupCredentialDelete(t)
			job := f.jobIn(t, nil, status)
			code, body := f.delete(t, "/ansible/jobs/"+job.ID.String())
			if want == http.StatusConflict {
				assertConflict(t, code, body, jobUnfinishedDetail)
			} else if code != want {
				t.Fatalf("status = %d, want %d (%s)", code, want, body)
			}
			left := int64(0)
			if want == http.StatusConflict {
				left = 1
			}
			if n := f.count(t, "SELECT count(*) FROM ansible_jobs WHERE id = ?", job.ID); n != left {
				t.Errorf("%d job row(s) left, want %d", n, left)
			}
			if n := f.count(t, "SELECT count(*) FROM ansible_job_events WHERE job_id = ?", job.ID); n != left {
				t.Errorf("%d event(s) left, want %d", n, left)
			}
		})
	}
}

func TestTemplateDelete_UnsettledWorkflowStepConflicts(t *testing.T) {
	f := setupCredentialDelete(t)
	template := f.template(t)
	job := f.job(t, &template)
	workflow := &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.org, ProjectID: f.project, Name: "creddel-workflow-" + f.sfx}
	run := &models.AnsibleWorkflowJob{ID: uuid.New(), WorkflowID: workflow.ID, Name: "active", Status: models.WorkflowRunRunning}
	step := &models.AnsibleWorkflowNodeJob{
		ID: uuid.New(), WorkflowJobID: run.ID, Status: models.WorkflowNodeJobRunning,
		LaunchedJobIDs: datatypes.JSONSlice[uuid.UUID]{job.ID},
	}
	for _, row := range []any{workflow, run, step} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(row) })
	}
	if err := f.db.Model(job).Update("workflow_job_id", run.ID).Error; err != nil {
		t.Fatal(err)
	}

	code, body := f.delete(t, "/ansible/job-templates/"+template.String())
	assertConflict(t, code, body, "A workflow step is still collecting a job's result. Try deleting the job template again once the step finishes.")
}
