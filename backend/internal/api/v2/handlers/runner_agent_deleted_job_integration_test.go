// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/launcher"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/datatypes"
)

func (f *claimRouteFixture) execution(t *testing.T, job uuid.UUID) models.RunnerJobExecution {
	t.Helper()
	var execution models.RunnerJobExecution
	if err := f.db.First(&execution, "job_id = ?", job).Error; err != nil {
		t.Fatal(err)
	}
	return execution
}

// deleteJob removes the row of a job that may still run, as the delete of its project does.
func (f *claimRouteFixture) deleteJob(t *testing.T, job uuid.UUID) {
	t.Helper()
	if err := f.db.Delete(&models.AnsibleJob{}, "id = ?", job).Error; err != nil {
		t.Fatal(err)
	}
}

// workflowRunOf stores a running workflow run whose one step launched the job, and returns its id.
func (f *claimRouteFixture) workflowRunOf(t *testing.T, job uuid.UUID) uuid.UUID {
	t.Helper()
	now := time.Now()
	workflow := &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.orgA, ProjectID: f.projectA, Name: "deleted-job-" + uuid.NewString()[:8]}
	run := &models.AnsibleWorkflowJob{ID: uuid.New(), WorkflowID: workflow.ID, Name: workflow.Name, Status: models.WorkflowRunRunning, StartedAt: &now}
	step := &models.AnsibleWorkflowNodeJob{
		ID: uuid.New(), WorkflowJobID: run.ID, Status: models.WorkflowNodeJobRunning, StartedAt: &now, NodeType: models.WorkflowNodeTypeJobTemplate,
		Identifier: "play", AnsibleJobID: &job, LaunchedJobIDs: datatypes.NewJSONSlice([]uuid.UUID{job}),
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", step.ID).Delete(&models.AnsibleWorkflowNodeJob{})
		f.db.Where("id = ?", run.ID).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("id = ?", workflow.ID).Delete(&models.AnsibleWorkflow{})
	})
	for _, row := range []any{workflow, run, step} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	return run.ID
}

// A canceled workflow run whose job was deleted while it ran ends with the executor's own completion,
// not at the bound on waiting for one.
func TestRunnerCompletion_ADeletedJobReleasesItsWorkflowRun(t *testing.T) {
	f := setupClaimRouteFixture(t)
	job, token := f.startedAnsibleJob(t)
	run := f.workflowRunOf(t, job)
	jobs := repository.NewAnsibleJobRepository(f.db)
	engine := ansible.NewWorkflowEngineService(repository.NewAnsibleWorkflowRepository(f.db), jobs,
		ansible.NewJobService(jobs, repository.NewAnsiblePlaybookRepository(f.db), repository.NewAnsibleInventoryRepository(f.db),
			repository.NewAnsibleJobTemplateRepository(f.db), repository.NewProjectRepository(f.db), nil), nil, nil)
	cancel := func(want string) {
		t.Helper()
		got, err := engine.CancelWorkflowJob(t.Context(), run, nil) // a repeated cancel is a pass over the run
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != want {
			t.Fatalf("the run is %q, want %q", got.Status, want)
		}
	}
	f.deleteJob(t, job)
	cancel(models.WorkflowRunRunning)

	server := httptest.NewServer(f.router)
	defer server.Close()
	client := executor.NewClient(server.URL, token.Token, f.runnerA1.ID.String())
	err := client.Complete(t.Context(), job.String(), runnercontract.JobCompleteRequest{Status: "canceled", Attempt: 1})
	var status *executor.StatusError
	if !errors.As(err, &status) || status.Code != http.StatusNotFound || status.ErrorCode != runnercontract.ErrorCodeJobDeleted {
		t.Errorf("the completion of a deleted job answered %v, want 404 %s", err, runnercontract.ErrorCodeJobDeleted)
	}
	// So that the launcher does not report the job again.
	if code := client.ExitCode("canceled"); code != executor.ExitStopped {
		t.Errorf("the executor exits with %d, want %d", code, executor.ExitStopped)
	}
	cancel(models.WorkflowRunCanceled)
	var step models.AnsibleWorkflowNodeJob
	if err := f.db.First(&step, "workflow_job_id = ?", run).Error; err != nil {
		t.Fatal(err)
	}
	if step.StatusReason != "" {
		t.Errorf("the step gives the reason %q for a stop that was reported", step.StatusReason)
	}
}

// The completion of a deleted job settles its execution with the reported outcome, once, and stores
// nothing else of it.
func TestRunnerCompletion_ADeletedJobSettlesItsExecution(t *testing.T) {
	for reported, want := range map[string]models.JobExecutionStatus{
		"canceled": models.JobExecutionStatusCanceled, "failed": models.JobExecutionStatusFailed, "completed": models.JobExecutionStatusCompleted,
	} {
		t.Run(reported, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			job, token := f.startedAnsibleJob(t)
			f.deleteJob(t, job)
			report := runnercontract.JobCompleteRequest{Status: reported, CacheManifest: &runnercontract.CacheManifest{
				Entries: []runnercontract.CacheEntry{{Kind: runnercontract.CacheKindCollection, Name: "example.tools", Version: "1.2.3"}},
			}}
			if rec := f.report(t, job, token, report); rec.Code != http.StatusNotFound || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobDeleted {
				t.Errorf("complete = %d %s, want 404 %s", rec.Code, rec.Body.String(), runnercontract.ErrorCodeJobDeleted)
			}
			settled := f.execution(t, job)
			if settled.Status != want || settled.FinishedAt == nil {
				t.Errorf("the execution is %q, finished %v; want %q with a time", settled.Status, settled.FinishedAt, want)
			}
			var promotions int64
			if err := f.db.Model(&models.CachePromotion{}).Where("job_id = ?", job.String()).Count(&promotions).Error; err != nil {
				t.Fatal(err)
			}
			if live := f.jobTokenRows(t, models.JobTypeAnsibleJob, job.String()); promotions != 0 || live != 0 {
				t.Errorf("the completion left %d cache promotions and %d live job tokens, want none", promotions, live)
			}
			if rec := f.report(t, job, token, runnercontract.JobCompleteRequest{Status: "failed"}); rec.Code != http.StatusForbidden {
				t.Errorf("a second completion = %d %s, want 403", rec.Code, rec.Body.String())
			}
			if again := f.execution(t, job); again.Status != want || !again.FinishedAt.Equal(*settled.FinishedAt) {
				t.Errorf("a second completion made the execution %q at %v", again.Status, again.FinishedAt)
			}
		})
	}
}

// A completion that is not the execution's own leaves it running.
func TestRunnerCompletion_ADeletedJobKeepsAnotherLaunchersExecution(t *testing.T) {
	f := setupClaimRouteFixture(t)
	job, token := f.startedAnsibleJob(t)
	f.deleteJob(t, job)
	if err := f.db.Model(&models.RunnerJobExecution{}).Where("job_id = ?", job).Update("runner_id", f.runnerA2.ID).Error; err != nil {
		t.Fatal(err)
	}
	if rec := f.report(t, job, token, runnercontract.JobCompleteRequest{Status: "canceled"}); rec.Code != http.StatusForbidden {
		t.Errorf("complete = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if execution := f.execution(t, job); execution.Status != models.JobExecutionStatusRunning || execution.FinishedAt != nil {
		t.Errorf("the execution is %q, finished %v; want it running", execution.Status, execution.FinishedAt)
	}
}

// A completion of an earlier attempt, which arrives after the same launcher claimed the job again and the
// job was deleted, leaves the execution of the later attempt running. The later attempt's own report
// settles it. An execution with an unknown attempt stays unsettled.
func TestRunnerCompletion_ADeletedJobKeepsALaterAttemptsExecution(t *testing.T) {
	reports := map[string]func(t *testing.T, f *claimRouteFixture, job uuid.UUID, token runnercontract.JobToken){
		"with the job token": func(t *testing.T, f *claimRouteFixture, job uuid.UUID, token runnercontract.JobToken) {
			t.Helper()
			f.report(t, job, token, runnercontract.JobCompleteRequest{Status: "failed"})
		},
		"with the launcher's key": func(t *testing.T, f *claimRouteFixture, job uuid.UUID, _ runnercontract.JobToken) {
			t.Helper()
			f.do(t, f.token, http.MethodPost, "/jobs/"+job.String()+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Status: "failed", Attempt: 1, ErrorMessage: "stopped after a restart",
			})
		},
	}
	for name, report := range reports {
		for attempt, want := range map[int]models.JobExecutionStatus{
			2: models.JobExecutionStatusRunning, 1: models.JobExecutionStatusFailed, 0: models.JobExecutionStatusRunning,
		} {
			t.Run(fmt.Sprintf("%s, an execution of attempt %d", name, attempt), func(t *testing.T) {
				f := setupClaimRouteFixture(t)
				job, token := f.startedAnsibleJob(t)
				if got := f.execution(t, job).Attempt; got != 1 {
					t.Errorf("the claim stored attempt %d on its execution, want 1", got)
				}
				f.deleteJob(t, job)
				if err := f.db.Model(&models.RunnerJobExecution{}).Where("job_id = ?", job).Update("attempt", attempt).Error; err != nil {
					t.Fatal(err)
				}
				report(t, f, job, token)
				f.wantExecution(t, "after the report of attempt 1", job, want)
			})
		}
	}
}

// endings are the ways a job can be over while its playbook still runs, with what a completion of it
// answers.
var endings = map[string]struct {
	end        func(t *testing.T, f *claimRouteFixture, job uuid.UUID)
	code       int
	withKey    int    // the answer to the launcher's own key
	withKeyErr string // its error code
}{
	"deleted": {
		end:     func(t *testing.T, f *claimRouteFixture, job uuid.UUID) { t.Helper(); f.deleteJob(t, job) },
		code:    http.StatusNotFound,
		withKey: http.StatusNotFound, withKeyErr: runnercontract.ErrorCodeJobDeleted,
	},
	"canceled": {
		end: func(t *testing.T, f *claimRouteFixture, job uuid.UUID) {
			t.Helper()
			if ok, err := repository.NewAnsibleJobRepository(f.db).CancelIfActive(job, time.Now()); err != nil || !ok {
				t.Fatalf("canceling the job: %t, %v", ok, err)
			}
		},
		code:    http.StatusOK,
		withKey: http.StatusConflict, withKeyErr: runnercontract.ErrorCodeJobTerminal,
	},
}

func (f *claimRouteFixture) wantExecution(t *testing.T, when string, job uuid.UUID, want models.JobExecutionStatus) {
	t.Helper()
	if got := f.execution(t, job); got.Status != want || (got.FinishedAt != nil) != (want != models.JobExecutionStatusRunning) {
		t.Errorf("%s the execution is %q, finished %v; want %q", when, got.Status, got.FinishedAt, want)
	}
}

// The launcher reports the time limit of a job before it stops the job. That report does not settle the
// execution of a deleted or canceled job, which a workflow run waits for; the one that follows the stop
// does. The executor's own timer is reported after the play was stopped.
func TestRunnerCompletion_ATimeoutReportIsNoStop(t *testing.T) {
	for name, ending := range endings {
		for _, phase := range []string{runnercontract.TimeoutPhaseJob, ""} {
			t.Run(name+", phase "+phase, func(t *testing.T) {
				f := setupClaimRouteFixture(t)
				job, token := f.startedAnsibleJob(t)
				ending.end(t, f, job)
				if rec := f.report(t, job, token, runnercontract.JobCompleteRequest{Status: "failed", TimedOut: true, TimeoutPhase: phase}); rec.Code != ending.code {
					t.Errorf("the timeout report = %d %s, want %d", rec.Code, rec.Body.String(), ending.code)
				}
				f.wantExecution(t, "after the timeout report", job, models.JobExecutionStatusRunning)
				if rec := f.report(t, job, token, runnercontract.JobCompleteRequest{Status: "canceled"}); rec.Code != ending.code {
					t.Errorf("the report of the stop = %d %s, want %d", rec.Code, rec.Body.String(), ending.code)
				}
				f.wantExecution(t, "after the stop", job, models.JobExecutionStatusCanceled)
			})
		}
		t.Run(name+", the play's timer", func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			job, token := f.startedAnsibleJob(t)
			ending.end(t, f, job)
			f.report(t, job, token, runnercontract.JobCompleteRequest{Status: "failed", TimedOut: true, TimeoutPhase: runnercontract.TimeoutPhasePlay})
			if got := f.execution(t, job); got.FinishedAt == nil {
				t.Errorf("the execution is %q after the play was stopped, want it settled", got.Status)
			}
		})
	}
}

// A launcher that restarted holds no job token. It reports with its own key that the placement of a
// deleted or canceled job has stopped, which settles that launcher's execution and no other.
func TestRunnerCompletion_ALauncherReportsAStopWithItsKey(t *testing.T) {
	stop := func(t *testing.T, f *claimRouteFixture, job uuid.UUID, attempt int) (int, string) {
		t.Helper()
		rec := f.do(t, f.token, http.MethodPost, "/jobs/"+job.String()+"/complete", runnercontract.JobCompleteRequest{
			RunnerID: f.runnerA1.ID.String(), Status: "failed", Attempt: attempt, ErrorMessage: "stopped after a restart",
		})
		return rec.Code, errorCode(t, rec.Body.Bytes())
	}
	for name, ending := range endings {
		t.Run(name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			job, _ := f.startedAnsibleJob(t)
			ending.end(t, f, job)
			for range 2 { // an answer that is lost is asked for again
				if code, errCode := stop(t, f, job, 1); code != ending.withKey || errCode != ending.withKeyErr {
					t.Errorf("the report = %d %s, want %d %s", code, errCode, ending.withKey, ending.withKeyErr)
				}
			}
			if got := f.execution(t, job); got.FinishedAt == nil {
				t.Errorf("the execution is %q, want it settled", got.Status)
			}
		})
		t.Run(name+", the execution of another launcher", func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			job, _ := f.startedAnsibleJob(t)
			ending.end(t, f, job)
			for column, row := range map[string]any{"job_id = ?": &models.RunnerJobExecution{}, "id = ?": &models.AnsibleJob{}} {
				if err := f.db.Model(row).Where(column, job).Update("runner_id", f.runnerA2.ID).Error; err != nil {
					t.Fatal(err)
				}
			}
			stop(t, f, job, 1)
			f.wantExecution(t, "after another launcher's report", job, models.JobExecutionStatusRunning)
		})
	}
	t.Run("a job that runs", func(t *testing.T) {
		f := setupClaimRouteFixture(t)
		job, _ := f.startedAnsibleJob(t)
		if code, errCode := stop(t, f, job, 1); code != http.StatusConflict || errCode != runnercontract.ErrorCodeJobAdmitted {
			t.Errorf("the report = %d %s, want 409 %s", code, errCode, runnercontract.ErrorCodeJobAdmitted)
		}
		f.wantExecution(t, "after the refused report", job, models.JobExecutionStatusRunning)
	})
	t.Run("another attempt of a canceled job", func(t *testing.T) {
		f := setupClaimRouteFixture(t)
		job, _ := f.startedAnsibleJob(t)
		endings["canceled"].end(t, f, job)
		stop(t, f, job, 2)
		f.wantExecution(t, "after the report of another attempt", job, models.JobExecutionStatusRunning)
	})
}

// A launcher's report of a run that was deleted with its workspace ends there: the answer is final, so
// the launcher frees the slot it holds.
func TestRunnerCompletion_ADeletedRunIsFinal(t *testing.T) {
	f := setupClaimRouteFixture(t)
	id, _, token := f.startCompletion(t, startRouteCases[2])
	var run models.Run
	if err := f.db.First(&run, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if err := repository.NewWorkspaceRepository(f.db).Delete(run.WorkspaceID); err != nil {
		t.Fatal(err)
	}
	var left int64
	if err := f.db.Model(&models.Run{}).Where("id = ?", id).Count(&left).Error; err != nil || left != 0 {
		t.Fatalf("the workspace's deletion left %d runs (%v)", left, err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/register") {
			if err := json.NewEncoder(w).Encode(runnercontract.RegisterResponse{RunnerID: f.runnerA1.ID.String(), RunnerAPIKey: f.token}); err != nil {
				t.Error(err)
			}
			return
		}
		f.router.ServeHTTP(w, r)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := launcher.NewClient(server.URL, "")
	if _, err := client.Register(ctx, runnercontract.RegisterRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := client.FailWith(ctx, id, token.Token, "killed", runnercontract.JobTokenRequest{Attempt: 1, Phase: "plan", RunType: "plan"}); err != nil {
		t.Errorf("the launcher keeps the report: %v", err)
	}
}

func TestRunnerCompletion_AStaleDeletedJobReportKeepsTheLaterToken(t *testing.T) {
	f := setupClaimRouteFixture(t)
	job, first := f.startedAnsibleJob(t)
	id := job.String()
	entered, release := make(chan struct{}), make(chan struct{})
	f.beforeComplete = func(c *gin.Context) {
		if principal, ok := callingJob(c); ok && principal.Attempt == 1 {
			close(entered)
			<-release
		}
	}
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	old := make(chan *httptest.ResponseRecorder, 1)
	go func() { old <- f.report(t, job, first, runnercontract.JobCompleteRequest{Status: "failed"}) }()
	select {
	case <-entered:
	case rec := <-old:
		t.Fatalf("the first report did not authenticate: HTTP %d %s", rec.Code, rec.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("the first report did not reach the handler")
	}
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job).
		Updates(map[string]any{"status": models.AnsibleJobStatusPending, "runner_id": nil, "started_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	start := f.expected(startRouteCases[0])
	start.Attempt = 2
	if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", start); rec.Code != http.StatusOK {
		t.Fatalf("starting attempt 2: HTTP %d %s", rec.Code, rec.Body.String())
	}
	rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/token", runnercontract.JobTokenRequest{Attempt: 2})
	var second runnercontract.JobToken
	if rec.Code != http.StatusOK {
		t.Fatalf("minting the second token: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &second); err != nil || second.Token == "" {
		t.Fatalf("reading the second token: %v", err)
	}
	f.deleteJob(t, job)
	close(release)
	released = true
	if rec := <-old; rec.Code != http.StatusNotFound {
		t.Fatalf("the first report answered HTTP %d %s", rec.Code, rec.Body.String())
	}
	f.wantExecution(t, "after the first report", job, models.JobExecutionStatusRunning)
	rec = f.do(t, second.Token, http.MethodPost, "/jobs/"+id+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Attempt: 2, Status: "failed",
	})
	if rec.Code != http.StatusNotFound {
		t.Errorf("the second report answered HTTP %d %s, want job deleted", rec.Code, rec.Body.String())
	}
	f.wantExecution(t, "after the second report", job, models.JobExecutionStatusFailed)
}

// The token of a deleted job is good for the report of its end and nothing else: every request is
// answered that the job is deleted, which stops the executor.
func TestDeletedJob_ItsTokenOnlyReportsTheEnd(t *testing.T) {
	f := setupClaimRouteFixture(t)
	group := f.router.Group("/api/v2/runner", middleware.RunnerAuth(repository.NewRunnerRepository(f.db), nil))
	group.GET("/jobs/:id/artifacts", f.handler.GetJobArtifacts)
	group.GET("/jobs/:id/blob/*name", f.handler.GetJobBlob)
	job, token := f.startedAnsibleJob(t)
	f.deleteJob(t, job)
	at := "/jobs/" + job.String()
	for _, request := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, at + "/status", nil},
		{http.MethodGet, at + "/artifacts", nil},
		{http.MethodGet, at + "/blob/cache/collection/" + strings.Repeat("a", 64), nil},
		{http.MethodPost, at + "/output", runnercontract.JobOutputRequest{RunnerID: f.runnerA1.ID.String(), Output: "late"}},
		{http.MethodPost, at + "/events", map[string]any{"event": "runner_output", "stdout": "late"}},
		{http.MethodPost, at + "/complete", runnercontract.JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Attempt: 1, Status: "canceled"}},
	} {
		answer := f.do(t, token.Token, request.method, request.path, request.body)
		if answer.Code != http.StatusNotFound || !strings.Contains(answer.Body.String(), runnercontract.ErrorCodeJobDeleted) {
			t.Errorf("%s %s = %d %s, want 404 %s", request.method, request.path, answer.Code, answer.Body, runnercontract.ErrorCodeJobDeleted)
		}
	}
	f.wantExecution(t, "after the report", job, models.JobExecutionStatusCanceled)
}
