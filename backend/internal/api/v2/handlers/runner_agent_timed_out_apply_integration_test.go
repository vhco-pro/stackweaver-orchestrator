// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

const timeoutReason = "the job exceeded its timeout of 1h0m0s and is being stopped"

// reportTimeout is the launcher's report at the deadline: the job token authenticates it, and the
// launcher's own key beside it proves who sent it.
func (a *lateApply) reportTimeout(t *testing.T, byLauncher bool) {
	t.Helper()
	headers := map[string]string{}
	if byLauncher {
		headers[runnercontract.LauncherKeyHeader] = a.claimRouteFixture.token
	}
	rec := a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: a.runnerA1.ID.String(), Status: "failed", ExitCode: 1, ErrorMessage: timeoutReason, Attempt: 1, Phase: "apply",
		TimedOut: true, TimeoutPhase: runnercontract.TimeoutPhaseJob, ReportedByLauncher: true,
	}, headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("the timeout report: %d %s", rec.Code, rec.Body)
	}
}

// reportStop is the launcher's report, with its own key, that nothing of the job runs any more.
func (a *lateApply) reportStop(t *testing.T, change func(*runnercontract.JobCompleteRequest)) int {
	t.Helper()
	req := runnercontract.JobCompleteRequest{
		RunnerID: a.runnerA1.ID.String(), Attempt: 1, Phase: "apply", Status: "failed", ExitCode: 1,
		ErrorMessage: "the job was stopped", ReportedByLauncher: true, Stopped: true,
	}
	if change != nil {
		change(&req)
	}
	return a.do(t, a.claimRouteFixture.token, http.MethodPost, "/jobs/"+a.runID+"/complete", req).Code
}

func (a *lateApply) held(t *testing.T) bool {
	t.Helper()
	workspace := a.workspace(t)
	return a.db.Transaction(func(tx *gorm.DB) error { return repository.RefuseRunHoldingState(tx, workspace) }) != nil
}

func (a *lateApply) run(t *testing.T) models.Run {
	t.Helper()
	var run models.Run
	if err := a.db.Take(&run, "id = ?", a.runID).Error; err != nil {
		t.Fatal(err)
	}
	return run
}

// A launcher reports a timeout before it stops OpenTofu. The run ends at once, and its workspace stays
// held until the launcher reports the stop, which wakes the run that waited (#1477).
func TestTimedOutApply_FreesItsWorkspaceWhenItStopped(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	pool := a.run(t).AgentPoolID
	if pool == nil {
		t.Fatal("the fixture's run has no pool")
	}
	waiting := &models.Run{WorkspaceID: a.workspace(t), Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply, AgentPoolID: pool}
	if err := a.db.Create(waiting).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.db.Delete(&models.Run{}, "id = ?", waiting.ID) })
	var woken []uuid.UUID
	repository.SetRunWaker(func(pool uuid.UUID, _ bool) { woken = append(woken, pool) })
	t.Cleanup(func() { repository.SetRunWaker(nil) })

	a.reportTimeout(t, true)
	run := a.run(t)
	if run.Status != models.RunStatusErrored || run.ErrorMessage != timeoutReason {
		t.Errorf("the run is %s (%q), want it errored by its timeout", run.Status, run.ErrorMessage)
	}
	if !a.held(t) {
		t.Fatal("the workspace is free although OpenTofu is still stopping")
	}
	// The state that the interrupted OpenTofu saves is its run's own, so the hold does not refuse it.
	if code, refusal := a.upload(t, 1, true, "interrupted"); code != http.StatusOK || !a.currentStateHas(t, "interrupted") {
		t.Errorf("the state of the stopping apply: %d %q, want it current", code, refusal)
	}
	if !a.held(t) || len(woken) != 0 {
		t.Errorf("held = %t and %d pools woken before the stop was reported, want true and none", a.held(t), len(woken))
	}

	for name, change := range map[string]func(*runnercontract.JobCompleteRequest){
		"another attempt": func(r *runnercontract.JobCompleteRequest) { r.Attempt = 2 },
		"another phase":   func(r *runnercontract.JobCompleteRequest) { r.Phase = "plan" },
		"no proof":        func(r *runnercontract.JobCompleteRequest) { r.Stopped = false },
	} {
		if code := a.reportStop(t, change); code < 400 || !a.held(t) {
			t.Errorf("a stop report with %s: %d, held %t; want it refused and the workspace held", name, code, a.held(t))
		}
	}
	if code := a.reportStop(t, nil); code != http.StatusConflict {
		t.Errorf("the stop report: %d, want the 409 of a job that is over", code)
	}
	if a.held(t) {
		t.Error("the workspace is still held after the stop was reported")
	}
	var attempt models.ApplyAttempt
	if err := a.db.Take(&attempt, "run_id = ?", a.runID).Error; err != nil || attempt.StoppedAt == nil {
		t.Errorf("the attempt's stop is recorded as %v (%v), want a time", attempt.StoppedAt, err)
	}
	if len(woken) != 1 || woken[0] != *pool {
		t.Errorf("woke %v, want the waiting run's pool %s once", woken, *pool)
	}
	if after := a.run(t); after.Status != models.RunStatusErrored || after.ErrorMessage != timeoutReason || !after.CompletedAt.Equal(*run.CompletedAt) {
		t.Errorf("the stop report changed the run to %s (%q)", after.Status, after.ErrorMessage)
	}
	if code := a.reportStop(t, nil); code != http.StatusConflict || a.held(t) {
		t.Errorf("a repeated stop report: %d, held %t; want 409 and a free workspace", code, a.held(t))
	}
}

// Only the launcher can promise a second report. An executor that reports a timeout has ended OpenTofu.
func TestTimedOutApply_AnExecutorsReportFreesTheWorkspace(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	a.reportTimeout(t, false)
	if a.held(t) {
		t.Error("the workspace is held for a stop that nobody will report")
	}
}

// A canceled apply that also runs out of time while it stops stays canceled and holds its workspace, and
// its executor can still report.
func TestTimedOutApply_AfterACancel(t *testing.T) {
	for name, finish := range map[string]func(*testing.T, *lateApply){
		"its executor reports": func(t *testing.T, a *lateApply) {
			t.Helper()
			rec := a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: a.runnerA1.ID.String(), Status: "canceled", ExitCode: 1, Attempt: 1, Phase: "apply",
			})
			if rec.Code != http.StatusOK {
				t.Errorf("the executor's report: %d %s", rec.Code, rec.Body)
			}
		},
		"its launcher reports the stop": func(t *testing.T, a *lateApply) { t.Helper(); a.reportStop(t, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			if ok, err := repository.NewRunRepository(a.db).Cancel(a.runID, []models.RunStatus{models.RunStatusApplying}); err != nil || !ok {
				t.Fatalf("cancel: %t, %v", ok, err)
			}
			a.reportTimeout(t, true)
			if run := a.run(t); run.Status != models.RunStatusCancelled || !a.held(t) {
				t.Errorf("the run is %s, held %t; want it canceled and holding", run.Status, a.held(t))
			}
			finish(t, a)
			if a.held(t) {
				t.Error("the workspace is still held after the stop")
			}
		})
	}
}

// The sweep may end the run before its launcher's own report arrives. The launcher's reports then change
// nothing about the run, and the stop still frees the workspace.
func TestTimedOutApply_SweptBeforeItsLauncherReports(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	if ok, err := repository.NewRunRepository(a.db).MarkAsFailed(a.runID, models.RunStatusApplying, "swept"); err != nil || !ok {
		t.Fatalf("the sweep: %t, %v", ok, err)
	}
	if !a.held(t) {
		t.Fatal("the sweep freed the workspace of an apply that nobody stopped")
	}
	if code := a.reportStop(t, nil); code != http.StatusConflict || a.held(t) {
		t.Errorf("the stop report: %d, held %t; want 409 and a free workspace", code, a.held(t))
	}
	if run := a.run(t); run.Status != models.RunStatusErrored || run.ErrorMessage != "swept" {
		t.Errorf("the run is %s (%q), want it left as the sweep ended it", run.Status, run.ErrorMessage)
	}
}
