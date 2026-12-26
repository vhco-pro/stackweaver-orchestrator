// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// executing has a launcher run the run's jobs, so that a cancel has to wait for their stop. It returns
// what ends the executions.
func (f *runControlFixture) executing(t *testing.T, runID string) (stop func()) {
	t.Helper()
	runner := &models.Runner{ID: uuid.New(), Name: "run-control-" + uuid.NewString()[:8], OrganizationID: &f.orgID}
	f.must(t, f.db.Create(runner).Error)
	t.Cleanup(func() {
		f.db.Where("runner_id = ?", runner.ID).Delete(&models.RunnerJobExecution{})
		f.db.Where("id = ?", runner.ID).Delete(&models.Runner{})
	})
	now := time.Now()
	for _, job := range f.jobsOf(t, runID) {
		f.must(t, f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("status", models.AnsibleJobStatusRunning).Error)
		f.must(t, f.db.Create(&models.RunnerJobExecution{
			RunnerID: runner.ID, JobType: models.JobTypeAnsibleJob, JobID: job.ID, Status: models.JobExecutionStatusRunning, StartedAt: &now,
		}).Error)
	}
	return func() {
		t.Helper()
		f.must(t, f.db.Model(&models.RunnerJobExecution{}).Where("runner_id = ?", runner.ID).
			Updates(map[string]any{"status": models.JobExecutionStatusCanceled, "finished_at": time.Now()}).Error)
		f.handler.engine.ProcessRunningWorkflows(t.Context())
	}
}

// storedRun is a run as stored, without the marker that another test's scheduler tick leaves on
// every run that ended.
func (f *runControlFixture) storedRun(t *testing.T, runID string) models.AnsibleWorkflowJob {
	t.Helper()
	var run models.AnsibleWorkflowJob
	f.must(t, f.db.Preload("NodeJobs").First(&run, "id = ?", runID).Error)
	run.NotifiedFinishedAt, run.UpdatedAt = nil, time.Time{}
	return run
}

// AC-02: a cancel answers as D2's table says for each state, and a repeated cancel changes nothing.
func TestWorkflowCancelRoute_AnswersPerState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		reach      func(t *testing.T, f *runControlFixture, runID string)
		wantCode   int
		wantStatus string
		unchanged  bool // the first cancel changes nothing either
	}{
		{"pending", func(t *testing.T, f *runControlFixture, runID string) {
			f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("id = ?", runID).Updates(map[string]any{"status": models.WorkflowRunPending, "started_at": nil}).Error)
		}, http.StatusOK, models.WorkflowRunCanceled, false},
		{"running", func(*testing.T, *runControlFixture, string) {}, http.StatusOK, models.WorkflowRunRunning, false},
		{"running with a cancel requested", func(t *testing.T, f *runControlFixture, runID string) {
			f.call(t, f.admin, http.MethodPost, "/ansible/workflow-jobs/"+runID+"/actions/cancel", "", http.StatusOK)
		}, http.StatusOK, models.WorkflowRunRunning, true},
		{"canceled", func(t *testing.T, f *runControlFixture, runID string) {
			f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("id = ?", runID).Update("status", models.WorkflowRunCanceled).Error)
		}, http.StatusOK, models.WorkflowRunCanceled, true},
		{"successful", func(t *testing.T, f *runControlFixture, runID string) {
			f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("id = ?", runID).Update("status", models.WorkflowRunSuccessful).Error)
		}, http.StatusConflict, models.WorkflowRunSuccessful, true},
		{"failed", func(t *testing.T, f *runControlFixture, runID string) {
			f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("id = ?", runID).Update("status", models.WorkflowRunFailed).Error)
		}, http.StatusConflict, models.WorkflowRunFailed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupRunControl(t)
			w := f.newWorkflow(t)
			f.templateNode(t, w, "play", "")
			run := f.launch(t, w)
			f.executing(t, run)
			tc.reach(t, f, run)

			cancel := func(user uuid.UUID) models.AnsibleWorkflowJob {
				t.Helper()
				body := f.call(t, user, http.MethodPost, "/ansible/workflow-jobs/"+run+"/actions/cancel", "", tc.wantCode)
				stored := f.storedRun(t, run)
				if stored.Status != tc.wantStatus {
					t.Errorf("the run is %q after the cancel, want %q", stored.Status, tc.wantStatus)
				}
				if tc.wantCode != http.StatusOK {
					return stored
				}
				var doc struct {
					Data rawResource `json:"data"`
				}
				f.must(t, json.Unmarshal(body, &doc))
				if doc.Data.ID != run || text(doc.Data.Attributes["status"]) != tc.wantStatus {
					t.Errorf("the cancel answered the run %s as %s, want %s as %q", doc.Data.ID, doc.Data.Attributes["status"], run, tc.wantStatus)
				}
				return stored
			}

			before := f.storedRun(t, run)
			first := cancel(f.admin)
			if tc.unchanged && !reflect.DeepEqual(first, before) {
				t.Errorf("the cancel changed the run from %+v to %+v", before, first)
			}
			if !tc.unchanged && (first.CancelRequestedAt == nil || first.CanceledBy == nil || *first.CanceledBy != f.admin) {
				t.Errorf("the cancel recorded %v by %v, want a time by %s", first.CancelRequestedAt, first.CanceledBy, f.admin)
			}
			if second := cancel(f.member); !reflect.DeepEqual(second, first) {
				t.Errorf("the repeated cancel changed the run from %+v to %+v", first, second)
			}
		})
	}
}

func TestWorkflowCancelRoute_RefusesWhatIsNotARunToCancel(t *testing.T) {
	f := setupRunControl(t)
	f.call(t, f.admin, http.MethodPost, "/ansible/workflow-jobs/not-an-id/actions/cancel", "", http.StatusBadRequest)
	f.call(t, f.admin, http.MethodPost, "/ansible/workflow-jobs/"+uuid.NewString()+"/actions/cancel", "", http.StatusNotFound)
	w := f.newWorkflow(t)
	f.approvalNode(t, w, "gate")
	run := f.launch(t, w)
	reader := f.newMember(t, nil, "read")
	f.readRun(t, reader, run)
	f.call(t, reader, http.MethodPost, "/ansible/workflow-jobs/"+run+"/actions/cancel", "", http.StatusForbidden)
	if got := f.storedRun(t, run); got.CancelRequestedAt != nil {
		t.Error("a caller without the permission canceled the run")
	}
}
