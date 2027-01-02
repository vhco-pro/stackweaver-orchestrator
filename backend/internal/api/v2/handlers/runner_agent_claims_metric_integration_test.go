// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

const claimsTotal = "stackweaver_work_claims_total"

func TestRunQueueDurationOnFirstClaim(t *testing.T) {
	f := setupClaimsFixture(t)
	ws := &models.Workspace{
		ProjectID: f.projectA, Name: "queue-metrics-" + uuid.NewString(),
		ExecutionMode: "agent", AgentPoolID: &f.poolA,
	}
	if err := f.db.Create(ws).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", ws.ID).Delete(&models.Workspace{}) })
	allowWorkspace(t, f.db, f.poolA, ws.ID)

	for _, name := range []string{"since_creation", "since_queued_at"} {
		t.Run(name, func(t *testing.T) {
			// Give each case a fresh registry even though they use the same authenticated route.
			f.metrics = metrics.New()
			f.handler.SetMetrics(f.metrics)
			now := time.Now().UTC().Truncate(time.Microsecond)
			run := &models.Run{
				WorkspaceID: ws.ID, Status: models.RunStatusPending,
				Operation: models.RunOperationPlanOnly, CreatedAt: now.Add(-10 * time.Minute),
			}
			queued := run.CreatedAt
			if name == "since_queued_at" {
				queued = now.Add(-2 * time.Minute)
				run.QueuedAt = &queued
			}
			if err := repository.NewRunRepository(f.db).Create(run); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Where("workspace_id = ?", ws.ID).Delete(&models.StateLock{})
				f.db.Where("id = ?", run.ID).Delete(&models.Run{})
			})
			if run.AgentPoolID == nil || *run.AgentPoolID != f.poolA {
				t.Fatalf("new run pool = %v, want pool %s stamped at creation", run.AgentPoolID, f.poolA)
			}

			start := func(want int) {
				t.Helper()
				rec := f.do(t, f.token, http.MethodPost, "/jobs/"+run.ID+"/start", runnercontract.JobStartRequest{
					RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: "plan", RunType: "plan",
				})
				if rec.Code != want {
					t.Fatalf("start: HTTP %d, want %d: %s", rec.Code, want, rec.Body)
				}
			}
			f.handler.pauseRegistration = true
			start(http.StatusServiceUnavailable)
			f.handler.pauseRegistration = false
			f.wantQueueSample(t, "tofu_run", 0, 0)
			start(http.StatusOK)
			var claimed models.Run
			if err := f.db.Take(&claimed, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if claimed.DispatchedAt == nil {
				t.Fatal("the successful claim has no dispatch time")
			}
			seconds := claimed.DispatchedAt.Sub(queued).Seconds()
			f.wantQueueSample(t, "tofu_run", 1, seconds)
			start(http.StatusOK)
			f.wantQueueSample(t, "tofu_run", 1, seconds)
		})
	}
}

func TestClaimQueueDurationForAnsibleAndSync(t *testing.T) {
	for _, kind := range claimKinds {
		if kind.label == "tofu_run" {
			continue
		}
		t.Run(kind.label, func(t *testing.T) {
			f := setupClaimsFixture(t)
			id, table := f.seedStart(t, kind.cfg)
			queued := time.Now().UTC().Truncate(time.Microsecond).Add(-2 * time.Minute)
			if err := f.db.Table(table).Where("id = ?", id).Update("queued_at", queued).Error; err != nil {
				t.Fatal(err)
			}
			start := func(attempt int) int {
				request := f.expected(kind.cfg)
				request.Attempt = attempt
				return f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", request).Code
			}

			restore := f.failCommitAfter(t, 0)
			code := start(1)
			restore()
			if code != http.StatusInternalServerError {
				t.Fatalf("start with failed commit: HTTP %d, want 500", code)
			}
			f.wantQueueSample(t, kind.label, 0, 0)
			if code := start(1); code != http.StatusOK {
				t.Fatalf("start: HTTP %d, want 200", code)
			}
			var stored struct{ StartedAt *time.Time }
			if err := f.db.Table(table).Select("started_at").Where("id = ?", id).Take(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if stored.StartedAt == nil {
				t.Fatal("the successful claim has no start time")
			}
			seconds := stored.StartedAt.Sub(queued).Seconds()
			f.wantQueueSample(t, kind.label, 1, seconds)
			if code := start(1); code != http.StatusOK {
				t.Fatalf("replayed start: HTTP %d, want 200", code)
			}
			f.wantQueueSample(t, kind.label, 1, seconds)

			report := f.startupFailure(kind.cfg)
			report.Unplaced = true
			beforeReport := time.Now().Truncate(time.Microsecond)
			f.complete(t, f.token, id, http.StatusOK, report)
			var requeued struct{ QueuedAt *time.Time }
			if err := f.db.Table(table).Select("queued_at").Where("id = ?", id).Take(&requeued).Error; err != nil {
				t.Fatal(err)
			}
			if requeued.QueuedAt == nil || requeued.QueuedAt.Before(beforeReport) {
				t.Errorf("queued_at after requeue = %v, want the time of the report", requeued.QueuedAt)
			}
			if code := start(2); code != http.StatusOK {
				t.Fatalf("start after requeue: HTTP %d, want 200", code)
			}
			if err := f.db.Table(table).Select("started_at").Where("id = ?", id).Take(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if stored.StartedAt == nil || requeued.QueuedAt == nil {
				t.Fatal("the second claim has no start time or requeue time")
			}
			f.wantQueueSample(t, kind.label, 2, seconds+stored.StartedAt.Sub(*requeued.QueuedAt).Seconds())
		})
	}
}

func TestClaimQueueDurationAfterLostCapture(t *testing.T) {
	f := setupClaimsFixture(t)
	run, _ := f.seedStart(t, startRouteCases[2])
	queued := time.Now().UTC().Truncate(time.Microsecond).Add(-2 * time.Minute)
	item := models.WorkItem{
		OrganizationID: f.orgA, AgentPoolID: &f.poolA, RunID: &run,
		Kind: models.WorkItemConfigurationSnapshot, QueuedAt: &queued,
	}
	if err := f.db.Create(&item).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", item.ID).Delete(&models.WorkItem{}) })

	start := func(attempt int) models.WorkItem {
		t.Helper()
		request := f.expected(startRouteCases[1])
		request.Attempt = attempt
		if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+item.ID+"/start", request); rec.Code != http.StatusOK {
			t.Fatalf("starting attempt %d: HTTP %d: %s", attempt, rec.Code, rec.Body)
		}
		var claimed models.WorkItem
		if err := f.db.Take(&claimed, "id = ?", item.ID).Error; err != nil {
			t.Fatal(err)
		}
		if claimed.StartedAt == nil {
			t.Fatal("the successful claim has no start time")
		}
		return claimed
	}
	first := start(1)
	firstWait := first.StartedAt.Sub(queued).Seconds()
	f.wantQueueSample(t, "work_item", 1, firstWait)

	runner := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID)
	if err := runner.Update("status", models.RunnerStatusOffline).Error; err != nil {
		t.Fatal(err)
	}
	out := f.settle(t)
	if !slices.Contains(out.RedispatchedWorkItems, item.ID) {
		t.Fatal("recovery did not return the capture to pending")
	}
	var recovered models.WorkItem
	if err := f.db.Take(&recovered, "id = ?", item.ID).Error; err != nil {
		t.Fatal(err)
	}
	if recovered.QueuedAt == nil || !recovered.QueuedAt.After(queued) || !recovered.QueuedAt.Equal(recovered.UpdatedAt) {
		t.Fatalf("queue time after recovery = %v, want the recovery time %v", recovered.QueuedAt, recovered.UpdatedAt)
	}
	if err := runner.Update("status", models.RunnerStatusOnline).Error; err != nil {
		t.Fatal(err)
	}
	second := start(2)
	f.wantQueueSample(t, "work_item", 2, firstWait+second.StartedAt.Sub(*recovered.QueuedAt).Seconds())
}

// claimsFixture is a claim fixture whose handler counts what it commits.
type claimsFixture struct {
	*claimRouteFixture
	metrics *metrics.Metrics
}

func setupClaimsFixture(t *testing.T) claimsFixture {
	t.Helper()
	f := claimsFixture{setupClaimRouteFixture(t), metrics.New()}
	f.handler.SetMetrics(f.metrics)
	return f
}

func (f claimsFixture) wantQueueSample(t *testing.T, kind string, count uint64, seconds float64) {
	t.Helper()
	scrape := metricstest.Scrape(t, f.metrics.Handler())
	for _, series := range scrape["stackweaver_work_queue_duration_seconds"].GetMetric() {
		labels := series.GetLabel()
		if len(labels) != 1 || labels[0].GetName() != "kind" {
			t.Fatalf("queue duration labels = %v, want only kind", labels)
		}
		if labels[0].GetValue() != kind {
			continue
		}
		h := series.GetHistogram()
		if h.GetSampleCount() != count || h.GetSampleSum() != seconds {
			t.Errorf("%s queue duration count = %d, sum = %v, want %d and %v", kind, h.GetSampleCount(), h.GetSampleSum(), count, seconds)
		}
		return
	}
	if count != 0 {
		t.Errorf("queue duration has no histogram for %s, want %d sample(s)", kind, count)
	}
}

// identifiers are the names and the IDs of what the fixture's reports are about. The guard finds a
// UUID by itself, and not the ID of a run, a workspace or a work item.
func (f claimsFixture) identifiers(t *testing.T) []string {
	t.Helper()
	var out []string
	if err := f.db.Raw(`
		SELECT name FROM organizations WHERE id = @org
		UNION ALL SELECT name FROM agent_pools WHERE organization_id = @org
		UNION ALL SELECT name FROM runners WHERE organization_id = @org
		UNION ALL SELECT name FROM ansible_inventories WHERE organization_id = @org
		UNION ALL SELECT id FROM work_items WHERE organization_id = @org
		UNION ALL SELECT w.id FROM workspaces w JOIN projects p ON p.id = w.project_id WHERE p.organization_id = @org
		UNION ALL SELECT w.name FROM workspaces w JOIN projects p ON p.id = w.project_id WHERE p.organization_id = @org
		UNION ALL SELECT r.id FROM runs r JOIN workspaces w ON w.id = r.workspace_id JOIN projects p ON p.id = w.project_id WHERE p.organization_id = @org`,
		map[string]any{"org": f.orgA}).Scan(&out).Error; err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 || slices.Contains(out, "") {
		t.Fatalf("the names of the fixture are %q", out)
	}
	return out
}

// want compares every claim counted since the fixture was set up, by "kind outcome", and holds
// everything the metrics serve after those reports to the guard over their labels.
func (f claimsFixture) want(t *testing.T, when string, want map[string]float64) {
	t.Helper()
	served := metricstest.Scrape(t, f.metrics.Handler())
	for _, problem := range metricstest.LabelProblems(served, nil, f.identifiers(t)) {
		t.Errorf("%s: %s", when, problem)
	}
	got := map[string]float64{}
	for _, series := range served[claimsTotal].GetMetric() {
		labels := map[string]string{}
		for _, l := range series.GetLabel() {
			labels[l.GetName()] = l.GetValue()
		}
		if v := series.GetCounter().GetValue(); v != 0 {
			got[labels["kind"]+" "+labels["outcome"]] = v
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("%s: counted %v, want %v", when, got, want)
	}
}

// complete reports with token and fails the test unless the answer is code.
func (f claimsFixture) complete(t *testing.T, token, id string, code int, report runnercontract.JobCompleteRequest) {
	t.Helper()
	report.RunnerID = f.runnerA1.ID.String()
	if report.Attempt == 0 {
		report.Attempt = 1
	}
	if rec := f.do(t, token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code != code {
		t.Fatalf("the report = HTTP %d, want %d: %s", rec.Code, code, rec.Body)
	}
}

// failCommitAfter lets the handler commit the preceding transactions before injecting a rollback.
func (f claimsFixture) failCommitAfter(t *testing.T, commitsBeforeFailure int) (restore func()) {
	t.Helper()
	original, seen := f.handler.db, false
	scoped := original.Session(&gorm.Session{NewDB: true, Context: t.Context()})
	scoped.Statement.ConnPool = &completionCommitPool{
		ConnPool: original.Statement.ConnPool, seen: &seen, commitsBeforeFailure: commitsBeforeFailure,
	}
	f.handler.db = scoped
	return func() {
		f.handler.db = original
		if !seen {
			t.Error("the handler did not reach a commit")
		}
	}
}

// The three kinds of work, each with its label.
var claimKinds = []struct {
	label string
	cfg   startRouteCase
}{
	{"ansible_job", startRouteCases[0]},
	{"work_item", startRouteCases[1]},
	{"tofu_run", startRouteCases[2]},
}

func TestClaimsMetric_APlanAndItsApplyAreTwoClaims(t *testing.T) {
	f := setupClaimsFixture(t)
	plan, apply := startRouteCases[2], startRouteCases[4]
	id, _, token := f.startCompletion(t, plan)
	if err := f.db.Model(&models.Run{}).Where("id = ?", id).Update("auto_apply", true).Error; err != nil {
		t.Fatal(err)
	}
	f.complete(t, token.Token, id, http.StatusOK, runnercontract.JobCompleteRequest{Phase: "plan", Status: "completed", HasChanges: true, ResourceAdditions: 1})
	f.want(t, "after the plan", map[string]float64{"tofu_run completed": 1})

	start := f.expected(apply)
	start.Attempt = 2
	if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", start); rec.Code != http.StatusOK {
		t.Fatalf("starting the apply = HTTP %d: %s", rec.Code, rec.Body)
	}
	applyToken := f.jobToken(t, id, runnercontract.JobTokenRequest{Attempt: 2, Phase: "apply", RunType: "apply"})
	report := runnercontract.JobCompleteRequest{Attempt: 2, Phase: "apply", Status: "completed"}
	// An apply that stored no state is refused, and it is still the launcher's to report.
	f.complete(t, applyToken, id, http.StatusConflict, report)
	f.want(t, "after a refused report", map[string]float64{"tofu_run completed": 1})
	f.storeApplyState(t, apply, id)
	f.complete(t, applyToken, id, http.StatusOK, report)
	f.want(t, "after the apply", map[string]float64{"tofu_run completed": 2})
}

// The outcome is the one that was stored, whatever the report says.
func TestClaimsMetric_CountsWhatWasCommitted(t *testing.T) {
	t.Run("the reported outcome", func(t *testing.T) {
		for _, kind := range claimKinds {
			for _, status := range []string{"completed", "failed", "canceled"} {
				t.Run(kind.label+" "+status, func(t *testing.T) {
					f := setupClaimsFixture(t)
					id, _, token := f.startCompletion(t, kind.cfg)
					report := runnercontract.JobCompleteRequest{Phase: kind.cfg.phase, Status: status}
					if kind.cfg.kind == "work_item" && status == "completed" {
						report.WorkResult = &runnercontract.WorkResult{Inventory: json.RawMessage(`{"fleet":{"hosts":["one"]}}`)}
					}
					f.complete(t, token.Token, id, http.StatusOK, report)
					f.want(t, "after the report", map[string]float64{kind.label + " " + status: 1})
				})
			}
		}
	})
	t.Run("a run the API canceled meanwhile", func(t *testing.T) {
		f := setupClaimsFixture(t)
		id, _, token := f.startCompletion(t, startRouteCases[2])
		f.cancelAsTheAPIDoes(t, id)
		f.complete(t, token.Token, id, http.StatusOK, runnercontract.JobCompleteRequest{Phase: "plan", Status: "completed"})
		f.want(t, "after the report", map[string]float64{"tofu_run canceled": 1})
	})
	t.Run("a plan that cannot be applied", func(t *testing.T) {
		f := setupClaimsFixture(t)
		id, _, token := f.startCompletion(t, startRouteCases[2])
		if err := f.db.Model(&models.Run{}).Where("id = ?", id).Update("allow_empty_apply", true).Error; err != nil {
			t.Fatal(err)
		}
		f.complete(t, token.Token, id, http.StatusOK, runnercontract.JobCompleteRequest{Phase: "plan", Status: "completed"})
		if got := f.state(t, "runs", id).Status; got != string(models.RunStatusErrored) {
			t.Fatalf("the run is %s, want it errored: the plan was not read back", got)
		}
		f.want(t, "after the report", map[string]float64{"tofu_run failed": 1})
	})
	t.Run("a work item whose result cannot be applied", func(t *testing.T) {
		f := setupClaimsFixture(t)
		id, _, token := f.startCompletion(t, startRouteCases[1])
		f.complete(t, token.Token, id, http.StatusOK, runnercontract.JobCompleteRequest{
			Status: "completed", WorkResult: &runnercontract.WorkResult{Inventory: json.RawMessage(`"no inventory"`)},
		})
		if got := f.state(t, "work_items", id).Status; got != models.WorkItemStatusFailed {
			t.Fatalf("the work item is %s, want it failed: its result is no inventory", got)
		}
		f.want(t, "after the report", map[string]float64{"work_item failed": 1})
	})
	t.Run("a capture that uploaded nothing", func(t *testing.T) {
		f := setupClaimsFixture(t)
		run, _ := f.seedStart(t, startRouteCases[2])
		stage := models.TaskStage{RunID: run, Stage: models.TaskStagePostPlan}
		if err := f.db.Create(&stage).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(&models.TaskStage{}, "id = ?", stage.ID).Error; err != nil {
				t.Errorf("deleting fixture stage: %v", err)
			}
		})
		id, _, token := f.startCompletion(t, startRouteCases[1])
		if err := f.db.Model(&models.WorkItem{}).Where("id = ?", id).Updates(map[string]any{
			"kind": models.WorkItemConfigurationSnapshot, "run_id": run, "inventory_id": nil,
		}).Error; err != nil {
			t.Fatal(err)
		}
		f.complete(t, token.Token, id, http.StatusOK, runnercontract.JobCompleteRequest{Status: "completed"})
		if got := f.state(t, "work_items", id).Status; got != models.WorkItemStatusFailed {
			t.Fatalf("the capture is %s, want it failed: the run has no configuration", got)
		}
		if got := f.state(t, "runs", run).Status; got != string(models.RunStatusErrored) {
			t.Fatalf("run status = %s, want errored", got)
		}
		if err := f.db.First(&stage, "id = ?", stage.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stage.Status != models.TaskStageStatusCanceled {
			t.Errorf("failed capture left stage %s, want canceled", stage.Status)
		}
		f.want(t, "after the report", map[string]float64{"work_item failed": 1})
	})
	t.Run("a work item whose inventory was deleted", func(t *testing.T) {
		f := setupClaimsFixture(t)
		id, _, token := f.startCompletion(t, startRouteCases[1])
		// The row alone: the API's own deletion cancels the work item, and no report follows.
		if err := f.db.Where("id = ?", f.inventory).Delete(&models.AnsibleInventory{}).Error; err != nil {
			t.Fatal(err)
		}
		f.complete(t, token.Token, id, http.StatusOK, runnercontract.JobCompleteRequest{Status: "completed"})
		f.want(t, "after the report", map[string]float64{"work_item canceled": 1})
	})
}

func TestClaimsMetric_StartupFailures(t *testing.T) {
	for _, kind := range claimKinds {
		t.Run(kind.label+" goes back to its pool", func(t *testing.T) {
			f := setupClaimsFixture(t)
			id, _, _ := f.startCompletion(t, kind.cfg)
			report := f.startupFailure(kind.cfg)
			report.Unplaced = true
			f.complete(t, f.token, id, http.StatusOK, report)
			f.want(t, "after the report", map[string]float64{kind.label + " requeued": 1})
			f.complete(t, f.token, id, http.StatusConflict, report)
			f.want(t, "after its repetition", map[string]float64{kind.label + " requeued": 1})
		})
		t.Run(kind.label+" ends", func(t *testing.T) {
			f := setupClaimsFixture(t)
			id, _ := f.seedStart(t, kind.cfg)
			report := f.startupFailure(kind.cfg)
			f.complete(t, f.token, id, http.StatusOK, report)
			f.want(t, "after the report", map[string]float64{kind.label + " failed": 1})
			f.complete(t, f.token, id, http.StatusConflict, report)
			f.want(t, "after its repetition", map[string]float64{kind.label + " failed": 1})
		})
	}
}

func TestClaimsMetric_ARolledBackReportCountsNothing(t *testing.T) {
	for _, kind := range claimKinds {
		t.Run(kind.label, func(t *testing.T) {
			f := setupClaimsFixture(t)
			id, _, token := f.startCompletion(t, kind.cfg)
			report := runnercontract.JobCompleteRequest{Phase: kind.cfg.phase, Status: "failed"}
			restore := f.failCommitAfter(t, 0)
			f.complete(t, token.Token, id, http.StatusInternalServerError, report)
			restore()
			f.want(t, "after the failed commit", map[string]float64{})
			f.complete(t, token.Token, id, http.StatusOK, report)
			f.want(t, "after the retry", map[string]float64{kind.label + " failed": 1})
		})
		t.Run(kind.label+" at startup", func(t *testing.T) {
			f := setupClaimsFixture(t)
			id, table := f.seedStart(t, kind.cfg)
			queued := time.Now().UTC().Truncate(time.Microsecond).Add(-2 * time.Minute)
			if err := f.db.Table(table).Where("id = ?", id).Update("queued_at", queued).Error; err != nil {
				t.Fatal(err)
			}
			report := f.startupFailure(kind.cfg)
			precedingCommits := 0
			if kind.label != "work_item" {
				// Ansible and OpenTofu settle stopped work in a separate transaction before claiming.
				precedingCommits = 1
			}
			restore := f.failCommitAfter(t, precedingCommits)
			f.complete(t, f.token, id, http.StatusInternalServerError, report)
			restore()
			f.want(t, "after the failed commit", map[string]float64{})
			f.wantQueueSample(t, kind.label, 0, 0)

			f.complete(t, f.token, id, http.StatusOK, report)
			f.want(t, "after the retry", map[string]float64{kind.label + " failed": 1})
			claimTime := "started_at"
			if kind.label == "tofu_run" {
				claimTime = "dispatched_at"
			}
			var stored struct{ ClaimedAt *time.Time }
			if err := f.db.Table(table).Select(claimTime+" AS claimed_at").Where("id = ?", id).Take(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if stored.ClaimedAt == nil {
				t.Fatal("the successful startup failure report has no claim time")
			}
			seconds := stored.ClaimedAt.Sub(queued).Seconds()
			f.wantQueueSample(t, kind.label, 1, seconds)
			f.complete(t, f.token, id, http.StatusConflict, report)
			f.wantQueueSample(t, kind.label, 1, seconds)
		})
	}
}

func TestClaimsMetric_TheSameReportTwiceAtOnce(t *testing.T) {
	for _, kind := range claimKinds {
		t.Run(kind.label, func(t *testing.T) {
			f := setupClaimsFixture(t)
			id, _, token := f.startCompletion(t, kind.cfg)
			var both sync.WaitGroup
			both.Add(2)
			f.beforeComplete = func(*gin.Context) { both.Done(); both.Wait() }
			codes := make(chan int, 2)
			for range 2 {
				go func() {
					codes <- f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", runnercontract.JobCompleteRequest{
						RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: kind.cfg.phase, Status: "failed",
					}).Code
				}()
			}
			if a, b := <-codes, <-codes; a+b != http.StatusOK+http.StatusForbidden {
				t.Errorf("the reports were answered %d and %d, want 200 and 403", a, b)
			}
			f.want(t, "after both", map[string]float64{kind.label + " failed": 1})
		})
	}
}

// A job that is over still has a launcher to stop it. The claim ends with the report of that stop,
// whichever key carries it and whatever the answer, and not with the launcher's word that it will stop.
func TestClaimsMetric_AJobThatWasOver(t *testing.T) {
	for name, want := range map[string]string{"canceled": "ansible_job canceled", "deleted": "ansible_job failed"} {
		ending, ok := endings[name]
		if !ok {
			t.Fatalf("no ending %q", name)
		}
		t.Run(name+", with the job's token", func(t *testing.T) {
			f := setupClaimsFixture(t)
			job, token := f.startedAnsibleJob(t)
			ending.end(t, f.claimRouteFixture, job)
			f.report(t, job, token, runnercontract.JobCompleteRequest{Status: "failed", TimedOut: true, TimeoutPhase: runnercontract.TimeoutPhaseJob})
			f.want(t, "before the stop", map[string]float64{})
			for range 2 {
				f.report(t, job, token, runnercontract.JobCompleteRequest{Status: "failed"})
			}
			f.want(t, "after the stop, reported twice", map[string]float64{want: 1})
		})
		t.Run(name+", with the launcher's key", func(t *testing.T) {
			f := setupClaimsFixture(t)
			job, _ := f.startedAnsibleJob(t)
			ending.end(t, f.claimRouteFixture, job)
			for range 2 {
				f.complete(t, f.token, job.String(), ending.withKey, runnercontract.JobCompleteRequest{Status: "failed"})
			}
			f.want(t, "after the stop, reported twice", map[string]float64{want: 1})
		})
	}
}

// Without metrics the handler answers as it does with them.
func TestClaimsMetric_Off(t *testing.T) {
	f := setupClaimRouteFixture(t)
	id, _, token := f.startCompletion(t, startRouteCases[0])
	if rec := f.report(t, uuid.MustParse(id), token, runnercontract.JobCompleteRequest{Status: "completed"}); rec.Code != http.StatusOK {
		t.Errorf("the report = HTTP %d: %s", rec.Code, rec.Body)
	}
}

func (f claimsFixture) jobToken(t *testing.T, id string, req runnercontract.JobTokenRequest) string {
	t.Helper()
	rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/token", req)
	var token runnercontract.JobToken
	if err := json.Unmarshal(rec.Body.Bytes(), &token); err != nil || token.Token == "" {
		t.Fatalf("token = HTTP %d (%v)", rec.Code, err)
	}
	return token.Token
}
