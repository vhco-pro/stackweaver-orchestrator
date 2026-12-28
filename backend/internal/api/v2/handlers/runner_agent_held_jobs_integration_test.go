// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// recordedReleases records each template it is asked to release for, with the status its finished
// job then has in the database.
type recordedReleases struct {
	f         *agentPrepFixture
	job       uuid.UUID
	templates []uuid.UUID
	statuses  []models.AnsibleJobStatus
}

func (r *recordedReleases) ReleaseNextHeld(_ context.Context, templateID uuid.UUID) {
	var job models.AnsibleJob
	r.f.db.Select("status").First(&job, "id = ?", r.job)
	r.templates = append(r.templates, templateID)
	r.statuses = append(r.statuses, job.Status)
}

// The completion of a template's job releases the template's next held job, after the completion
// is committed; a job without a template has nothing to release.
func TestJobComplete_ReleasesTheTemplatesNextHeldJob(t *testing.T) {
	f := setupAgentPrepFixture(t)
	releases := &recordedReleases{f: f}
	f.heldJobs = releases
	r, svc := f.jobDataRouter(t)

	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	tmpl := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.projectA, PlaybookID: pb.ID, InventoryID: f.inventory, Name: "held-" + uuid.NewString()[:8]}
	if err := f.db.Create(tmpl).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleJobTemplate{}, "id = ?", tmpl.ID) })
	complete := func(job *models.AnsibleJob) {
		t.Helper()
		releases.job = job.ID
		execution := &models.RunnerJobExecution{RunnerID: f.runnerA1.ID, JobType: models.JobTypeAnsibleJob, JobID: job.ID, Status: models.JobExecutionStatusRunning}
		if err := f.db.Create(execution).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(&models.RunnerJobExecution{}, "id = ?", execution.ID) })
		if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
			t.Fatalf("mint: %d", code)
		}
		code, _, body := f.doJobData(t, r, "job", jobDataCall{
			method: http.MethodPost, path: "/api/v2/runner/jobs/" + job.ID.String() + "/complete",
			body: map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "completed"},
		})
		if code != http.StatusOK {
			t.Fatalf("complete: %d %s", code, body)
		}
	}

	complete(f.seedJob(t, nil, f.runnerA1))
	if len(releases.templates) != 0 {
		t.Errorf("a job without a template released for %v", releases.templates)
	}
	job := f.seedJob(t, nil, f.runnerA1)
	if err := f.db.Model(job).Update("template_id", tmpl.ID).Error; err != nil {
		t.Fatal(err)
	}
	complete(job)
	if len(releases.templates) != 1 || releases.templates[0] != tmpl.ID {
		t.Fatalf("released for templates %v, want %s once", releases.templates, tmpl.ID)
	}
	if releases.statuses[0] != models.AnsibleJobStatusSuccessful {
		t.Errorf("the job was %s when the next one was released, want it committed as successful", releases.statuses[0])
	}
}

// A job that ends because its launcher could not start it releases the template's next held job too.
func TestJobComplete_AFailedStartReleasesTheNextHeldJob(t *testing.T) {
	f := setupWorkItemRunner(t)
	releases := &recordedReleases{f: f.agentPrepFixture}
	f.h.SetHeldJobReleaser(releases)
	r := f.launcherRouter()
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	tmpl := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.projectA, PlaybookID: pb.ID, InventoryID: f.inventory, Name: "held-" + uuid.NewString()[:8]}
	if err := f.db.Create(tmpl).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleJobTemplate{}, "id = ?", tmpl.ID) })
	job := f.seedQueuedJob(t)
	if err := f.db.Model(job).Update("template_id", tmpl.ID).Error; err != nil {
		t.Fatal(err)
	}
	releases.job = job.ID
	f.startA1(t, job.ID.String())
	rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Attempt: 1, Status: "failed", ErrorMessage: "the launcher could not start the job",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("failed start = %d %s", rec.Code, rec.Body.String())
	}
	if len(releases.templates) != 1 || releases.templates[0] != tmpl.ID {
		t.Fatalf("released for templates %v, want %s once", releases.templates, tmpl.ID)
	}
	if releases.statuses[0] != models.AnsibleJobStatusFailed {
		t.Errorf("the job was %s when the next one was released, want it committed as failed", releases.statuses[0])
	}
}

// A canceled job holds its serialized template until the launcher confirms that it stopped.
func TestJobComplete_AStoppedJobReleasesTheNextHeldJob(t *testing.T) {
	f := setupClaimRouteFixture(t)
	job, _ := f.startedAnsibleJob(t)
	releases := &recordedReleases{f: f.agentPrepFixture, job: job}
	f.handler.SetHeldJobReleaser(releases)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	template := &models.AnsibleJobTemplate{ProjectID: f.projectA, PlaybookID: pb.ID, InventoryID: f.inventory, Name: "held-" + uuid.NewString()[:8]}
	if err := f.db.Create(template).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJob{}).Where("id = ?", job).Update("template_id", nil)
		f.db.Delete(template)
	})
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job).Update("template_id", template.ID).Error; err != nil {
		t.Fatal(err)
	}
	endings["canceled"].end(t, f, job)
	if len(releases.templates) != 0 {
		t.Fatal("cancellation released another job before the launcher stopped")
	}
	for range 2 {
		rec := f.do(t, f.token, http.MethodPost, "/jobs/"+job.String()+"/complete", runnercontract.JobCompleteRequest{
			RunnerID: f.runnerA1.ID.String(), Status: "failed", Attempt: 1, ErrorMessage: "stopped after a restart",
		})
		if rec.Code != http.StatusConflict || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal {
			t.Fatalf("stop report = %d %s, want a terminal conflict", rec.Code, rec.Body.String())
		}
	}
	f.wantExecution(t, "after the stop", job, models.JobExecutionStatusCanceled)
	if len(releases.templates) != 1 || releases.templates[0] != template.ID {
		t.Errorf("released for templates %v, want %s once after stop", releases.templates, template.ID)
	}
}
