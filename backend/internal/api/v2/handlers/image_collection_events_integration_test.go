// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The events of a job's image collections (#1600, D2, AC-02 and AC-04) through the routes an executor
// reports to: they are stored on the job with their text, and a job whose setting cannot take effect
// ends failed with the reason.

//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestImageCollections_EventsAreStoredOnTheJob(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := f.eventsRouter()
	job := f.seedJob(t, nil, f.runnerA1)
	posts := []JobEventRequest{
		{Event: "image_collection", Task: "Image collection", Stdout: "Using the job image's azure.azcollection 3.20.0 (project setting); the repository's requirement azure.azcollection 2.7.0 was not installed\n"},
		{Event: "image_collection_failed", Task: "Image Collection Unavailable", Stderr: "The project takes acme.missing from the job image, and the image does not contain it.\n", Failed: true},
	}
	for _, p := range posts {
		if rec := postJobEvent(t, r, "a1", job.ID, p); rec.Code >= http.StatusBadRequest {
			t.Fatalf("posting %s = %d: %s", p.Event, rec.Code, rec.Body.String())
		}
	}
	stored := f.jobEvents(t, job.ID)
	if len(stored) != len(posts) {
		t.Fatalf("the job has %d events, want %d", len(stored), len(posts))
	}
	for i, p := range posts {
		if got := stored[i]; got.Event != p.Event || got.Task != p.Task || got.Stdout != p.Stdout || got.Stderr != p.Stderr || got.Failed != p.Failed {
			t.Errorf("event %d = %+v, want %+v", i, got, p)
		}
	}
}

func TestImageCollections_FailedCompletionKeepsTheReason(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.promotionRouter(newSnapshotStore())
	job := f.seedJob(t, nil, f.runnerA1)
	if err := f.db.Create(&models.RunnerJobExecution{RunnerID: f.runnerA1.ID, JobType: models.JobTypeAnsibleJob, JobID: job.ID, Status: models.JobExecutionStatusRunning}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("job_id = ?", job.ID).Delete(&models.RunnerJobExecution{}) })
	if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
		t.Fatalf("mint = %d", code)
	}
	const reason = "The project takes acme.tools from the job image, and the repository carries its own copy in collections/ansible_collections/acme/tools, which Ansible prefers."
	body := runnercontract.JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "failed", ErrorMessage: reason}
	rec := runnerDo(t, r, "job", http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/complete", body)
	if rec.Code >= http.StatusBadRequest {
		t.Fatalf("complete = %d: %s", rec.Code, rec.Body.String())
	}
	var stored models.AnsibleJob
	if err := f.db.First(&stored, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Status != models.AnsibleJobStatusFailed || stored.ErrorMessage != reason {
		t.Errorf("the job is %s with %q, want failed with the reason", stored.Status, stored.ErrorMessage)
	}
}
