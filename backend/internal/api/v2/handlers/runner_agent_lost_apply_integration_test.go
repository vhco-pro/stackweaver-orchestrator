// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// lose does what the monitor does to a launcher that fell silent during the apply. The executor works on.
func (a *lateApply) lose(t *testing.T) {
	t.Helper()
	lock := models.StateLock{WorkspaceID: a.workspace(t), LockID: repository.RunStateLockID(a.runID), Operation: "apply", LockedBy: &a.runID, ExpiresAt: time.Now().Add(time.Hour)}
	if err := a.db.Where("workspace_id = ?", lock.WorkspaceID).FirstOrCreate(&lock).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.db.Where("workspace_id = ?", lock.WorkspaceID).Delete(&models.StateLock{}) })
	if err := a.db.Model(&models.Runner{}).Where("id = ?", a.runnerA1.ID).Update("status", models.RunnerStatusOffline).Error; err != nil {
		t.Fatal(err)
	}
	runners := repository.NewRunnerRepository(a.db)
	if _, err := runners.ApplyLostLauncherOutcomeFor([]uuid.UUID{a.runnerA1.ID}); err != nil {
		t.Fatal(err)
	}
	if err := repository.NewRunRepository(a.db).ReleaseEndedStateLock(lock.WorkspaceID, a.runID); err != nil {
		t.Fatal(err)
	}
	if err := a.keys.RevokeJobTokens(models.JobTypeTofuRun, a.runID); err != nil {
		t.Fatal(err)
	}
	if _, err := runners.ReleaseLostHolds([]uuid.UUID{a.runnerA1.ID}); err != nil {
		t.Fatal(err)
	}
	if !a.held(t) {
		t.Fatal("the workspace is free although its apply may still be at work")
	}
}

// The final state of a lost apply becomes current before its workspace is free. A snapshot frees nothing,
// because the apply goes on.
func TestLostApply_DeliversBeforeItsWorkspaceIsFree(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	a.lose(t)
	if code, refusal := a.upload(t, 1, false, "snapshot"); code != http.StatusOK || !a.held(t) {
		t.Fatalf("a snapshot: %d %q, held %t; want it accepted and the workspace kept", code, refusal, a.held(t))
	}
	if code, refusal := a.upload(t, 2, true, "final"); code != http.StatusOK {
		t.Fatalf("the final state: %d %q", code, refusal)
	}
	if !a.currentStateHas(t, "final") || a.held(t) {
		t.Errorf("after the final state: current %t, held %t; want it current and the workspace free", a.currentStateHas(t, "final"), a.held(t))
	}
	if run := a.run(t); run.Status != models.RunStatusErrored {
		t.Errorf("the run is %s, want it left errored", run.Status)
	}
}

// A slow host can start the container long after its token was made. The executor then has the whole run
// timeout, and the workspace is kept for as long when its launcher is lost.
func TestLostApply_CountsFromTheStartOfTheWork(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	a.router.GET("/api/v2/runner/jobs/:id/artifacts", middleware.RunnerAuth(repository.NewRunnerRepository(a.db), nil), middleware.JobData(), a.handler.GetJobArtifacts)
	late := time.Now().Add(-repository.LostApplyGrace - time.Hour)
	a.update(t, &models.Run{}, a.runID, map[string]any{"apply_deadline": late})
	a.update(t, &models.ApplyAttempt{}, a.attemptOf(t).ID.String(), map[string]any{"state_deadline": time.Now().Add(time.Minute)})
	rec := a.do(t, a.token, http.MethodGet, "/jobs/"+a.runID+"/artifacts", nil, map[string]string{runnercontract.ArtifactSequenceHeader: "1"})
	var got runnercontract.TofuArtifacts
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("GET /artifacts: %d %s", rec.Code, rec.Body)
	}
	deadline := a.run(t).ApplyDeadline
	if got.TimeLimitSeconds < 60 || deadline == nil || (time.Until(*deadline)-time.Duration(got.TimeLimitSeconds)*time.Second).Abs() > 30*time.Second {
		t.Fatalf("the executor has %d seconds and the workspace is kept for %v; want the run timeout for both", got.TimeLimitSeconds, deadline)
	}
	if delivery := a.attemptOf(t).StateDeadline; delivery.Sub(deadline.Add(models.ApplyStateGrace)).Abs() > 30*time.Second {
		t.Fatalf("its state can be delivered until %v, want %v after %v", delivery, models.ApplyStateGrace, deadline)
	}
	a.lose(t)
}

// An executor whose launcher is gone asks for its run's status with the expired token, and the answer tells it
// to stop. That answer can be lost, so the apply keeps the time of its whole run until the executor says that
// it is stopping. From then on it has the time of a stop.
func TestLostApply_ToldToStop(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	a.lose(t)
	before := a.run(t).ApplyDeadline
	if before == nil || !before.After(time.Now()) {
		t.Fatalf("the apply's deadline is %v, want the time its run has left", before)
	}
	status := func(headers map[string]string) time.Time {
		t.Helper()
		rec := a.do(t, a.token, http.MethodGet, "/jobs/"+a.runID+"/status", nil, headers)
		if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTokenRevoked {
			t.Fatalf("GET /status: %d %s, want 403 %s", rec.Code, rec.Body, runnercontract.ErrorCodeJobTokenRevoked)
		}
		deadline := a.run(t).ApplyDeadline
		if deadline == nil || !a.held(t) {
			t.Fatalf("its deadline is %v and it is held %t; want it held until a deadline", deadline, a.held(t))
		}
		return *deadline
	}
	if got := status(nil); !got.Equal(*before) {
		t.Errorf("an answer that may be lost moved the deadline from %v to %v", before, got)
	}
	stopping := map[string]string{runnercontract.StoppingHeader: "true"}
	told := status(stopping)
	if time.Since(told) > time.Minute || told.After(time.Now()) {
		t.Errorf("the executor is stopping and its deadline is %v, want now", told)
	}
	if again := status(stopping); !again.Equal(told) {
		t.Errorf("saying it again moved the deadline from %v to %v", told, again)
	}
}

// A person cancels an apply whose launcher is online, so its job token still works. The executor's word that it
// stops counts then too: when its host dies after that, the workspace waits for a stop, not for a whole run.
func TestLostApply_StoppingCountsWhileTheTokenWorks(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	stopping := map[string]string{runnercontract.StoppingHeader: "true"}
	deadline := func() time.Time {
		t.Helper()
		got := a.run(t).ApplyDeadline
		if got == nil {
			t.Fatal("the apply has no deadline")
		}
		return *got
	}
	before := deadline()
	if rec := a.do(t, a.token, http.MethodGet, "/jobs/"+a.runID+"/status", nil, stopping); rec.Code != http.StatusOK || !deadline().Equal(before) {
		t.Fatalf("for an apply that goes on: %d, deadline %v, want it left at %v", rec.Code, deadline(), before)
	}
	a.update(t, &models.Run{}, a.runID, map[string]any{"status": models.RunStatusCancelled, "completed_at": time.Now(), "holds_state": true})
	if rec := a.do(t, a.token, http.MethodGet, "/jobs/"+a.runID+"/status", nil); errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal || !deadline().Equal(before) {
		t.Fatalf("the cancel's answer: %d, deadline %v, want it left at %v", rec.Code, deadline(), before)
	}
	rec := a.do(t, a.token, http.MethodGet, "/jobs/"+a.runID+"/status", nil, stopping)
	if got := deadline(); errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal || got.After(time.Now()) || time.Since(got) > time.Minute || !a.held(t) {
		t.Errorf("the executor is stopping: %d, deadline %v, held %t; want now, and held", rec.Code, got, a.held(t))
	}
}

// The executor says that it is stopping until an answer shows that the API recorded it.
func TestLostApply_StoppingIsSaidAgainAfterAFailedWrite(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	a.lose(t)
	failures := 1
	const name = "test:fail_stopping"
	if err := a.db.Callback().Update().Before("gorm:update").Register(name, func(tx *gorm.DB) {
		if values, ok := tx.Statement.Dest.(map[string]any); ok && values["apply_deadline"] != nil && failures > 0 {
			failures--
			_ = tx.AddError(errors.New("the database is away"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.db.Callback().Update().Remove(name) })
	stopping := map[string]string{runnercontract.StoppingHeader: "true"}
	if rec := a.do(t, a.token, http.MethodGet, "/jobs/"+a.runID+"/status", nil, stopping); rec.Code != http.StatusInternalServerError || failures != 0 {
		t.Errorf("a failed write is answered with %d %s, want 500", rec.Code, rec.Body)
	}
	if rec := a.do(t, a.token, http.MethodGet, "/jobs/"+a.runID+"/status", nil, stopping); rec.Code != http.StatusForbidden || a.run(t).ApplyDeadline.After(time.Now()) {
		t.Errorf("said again: %d, deadline %v; want 403 and now", rec.Code, a.run(t).ApplyDeadline)
	}
}

// The executor's own report ends the hold at once. Another run's token, and a caller that says it is the
// launcher, end nothing.
func TestLostApply_ReportsItsEnd(t *testing.T) {
	for name, stateLost := range map[string]bool{"with its state delivered": false, "with a state it could not deliver": true} {
		t.Run(name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			a, other := startLateApply(t, f), startLateApply(t, f)
			a.lose(t)
			report := runnercontract.JobCompleteRequest{
				RunnerID: a.runnerA1.ID.String(), Status: "failed", ErrorMessage: "stopped", Attempt: 1, Phase: "apply", StateLost: stateLost,
			}
			if other.do(t, other.token, http.MethodPost, "/jobs/"+a.runID+"/complete", report); !a.held(t) {
				t.Fatal("the token of another run freed the workspace")
			}
			for what, change := range map[string]func(*runnercontract.JobCompleteRequest){
				"another attempt":    func(r *runnercontract.JobCompleteRequest) { r.Attempt = 2 },
				"the plan":           func(r *runnercontract.JobCompleteRequest) { r.Phase = "plan" },
				"an unknown outcome": func(r *runnercontract.JobCompleteRequest) { r.Status = "running" },
			} {
				wrong := report
				change(&wrong)
				if a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+"/complete", wrong); !a.held(t) || a.attemptOf(t).ClosedAt != nil {
					t.Fatalf("a report of %s ended the apply", what)
				}
			}
			byLauncher := report
			byLauncher.ReportedByLauncher = true
			if a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+"/complete", byLauncher); !a.held(t) {
				t.Fatal("a report in the launcher's name, without its key, freed the workspace")
			}
			rec := a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+"/complete", report)
			if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTokenRevoked {
				t.Errorf("the report: %d %s, want 403 %s", rec.Code, rec.Body, runnercontract.ErrorCodeJobTokenRevoked)
			}
			if a.held(t) {
				t.Error("the workspace is still held after the executor said that it stopped")
			}
			undelivered, err := repository.NewRunRepository(a.db).ApplyUndelivered(t.Context(), a.workspace(t), "run-next")
			if err != nil || undelivered != stateLost {
				t.Errorf("its state counts as undelivered: %t, %v; want %t", undelivered, err, stateLost)
			}
		})
	}
}

// The monitor can end the run between the sign-in of the executor's report and its handling. The report counts
// like one with an expired token, and a wrong one frees nothing.
func TestLostApply_ReportsItsEndWhileTheRunEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		phase string
		held  bool
	}{"of the apply": {"apply", false}, "of the plan": {"plan", true}} {
		t.Run(name, func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			a.router.POST("/api/v2/runner/late/:id/complete", middleware.RunnerAuth(repository.NewRunnerRepository(a.db), nil),
				func(*gin.Context) { a.lose(t) }, a.handler.JobComplete)
			rec := a.do(t, a.token, http.MethodPost, "/late/"+a.runID+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: a.runnerA1.ID.String(), Status: "failed", ErrorMessage: "stopped", Attempt: 1, Phase: tc.phase, StateLost: true,
			})
			if rec.Code < http.StatusBadRequest || a.held(t) != tc.held {
				t.Errorf("the report: %d %s, held %t; want a refusal and held %t", rec.Code, rec.Body, a.held(t), tc.held)
			}
			if got := a.attemptOf(t).CloseReason; (got == models.ApplyAttemptClosedWithoutState) == tc.held {
				t.Errorf("the attempt closed with %q", got)
			}
		})
	}
}

// A launcher that comes back with its container reports the stop on the normal path, and the hold ends.
func TestLostApply_ItsLauncherComesBack(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	a.lose(t)
	if err := a.db.Model(&models.Runner{}).Where("id = ?", a.runnerA1.ID).Updates(map[string]any{"status": models.RunnerStatusOnline, "last_heartbeat_at": time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	a.do(t, a.claimRouteFixture.token, http.MethodPost, "/jobs/"+a.runID+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: a.runnerA1.ID.String(), Attempt: 1, Phase: "apply", Status: "failed", ReportedByLauncher: true, Stopped: true,
	})
	if a.held(t) {
		t.Error("the workspace is still held after the launcher reported the stop")
	}
	if code, refusal := a.upload(t, 1, true, "late"); code != http.StatusOK || !a.currentStateHas(t, "late") {
		t.Errorf("the state after the report: %d %q, want it current", code, refusal)
	}
}

// An apply whose hold is over can deliver while the next run plans. Its final state is kept then and the next
// plan does not know of it, so it still counts as undelivered.
func TestLostApply_KeptWhileTheNextRunPlans(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	a.lose(t)
	if err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).Update("apply_deadline", time.Now().Add(-repository.LostApplyGrace-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := repository.NewRunnerRepository(a.db).ReleaseLostHolds([]uuid.UUID{a.runnerA1.ID}); err != nil || a.held(t) {
		t.Fatalf("after the limit: held %t, %v; want the workspace free", a.held(t), err)
	}
	next := "run-planning"
	if err := a.db.Create(&models.StateLock{WorkspaceID: a.workspace(t), LockID: repository.RunStateLockID(next), Operation: "plan", LockedBy: &next, ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	code, refusal := a.upload(t, 1, true, "late")
	if code == http.StatusOK || refusal != runnercontract.ErrorCodeStateHeld {
		t.Fatalf("the late state: %d %q, want it refused as held", code, refusal)
	}
	body := []byte(`{"version":4}`)
	sum := sha256.Sum256(body)
	if rec := a.keepFrom(t, bytes.NewReader(body), sum[:], refusal, runnercontract.StateSequenceHeader, "1", runnercontract.StateFinalHeader, "true"); rec.Code >= http.StatusMultipleChoices {
		t.Fatalf("keeping the late state: %d %s", rec.Code, rec.Body)
	}
	if got := a.attemptOf(t).CloseReason; got != models.ApplyAttemptClosedByFinalKeep {
		t.Fatalf("the attempt closed with %q, want %q", got, models.ApplyAttemptClosedByFinalKeep)
	}
	if missing, err := repository.NewRunRepository(a.db).ApplyUndelivered(t.Context(), a.workspace(t), next); err != nil || !missing {
		t.Errorf("a state that was only kept counts as undelivered: %t, %v; want true", missing, err)
	}
}

// endedApply is one way an apply attempt ended, for TestPlanAfterAnEndedApply.
type endedApply struct {
	reason   string
	status   models.RunStatus
	again    bool  // a further attempt of the run before it in the list
	accepted int64 // the sequence of its last snapshot that became current
	kept     int64 // the sequence of a snapshot that was only kept
	deleted  bool  // somebody deleted that snapshot after the apply
}

// Each way the applies before a plan can have ended, against the three who can apply that plan. When a state
// is missing, a run that would apply by itself waits, a saved plan from before is discarded, and a person is
// told so and can go on. Otherwise all three apply.
func TestPlanAfterAnEndedApply(t *testing.T) {
	plan, err := os.ReadFile("../../../services/autoapply/testdata/create.json")
	if err != nil {
		t.Fatal(err)
	}
	const errored, canceled, applied = models.RunStatusErrored, models.RunStatusCancelled, models.RunStatusApplied
	lost := endedApply{status: errored}
	for name, tc := range map[string]struct {
		ends    []endedApply
		moved   bool // the workspace's state has changed since
		missing bool
	}{
		"it said nothing":                                                {ends: []endedApply{lost}, missing: true},
		"its time to deliver passed":                                     {ends: []endedApply{{reason: models.ApplyAttemptClosedByDeadline, status: errored}}, missing: true},
		"its launcher was deleted":                                       {ends: []endedApply{{reason: models.ApplyAttemptClosedByLauncherDeletion, status: canceled}}, missing: true},
		"it could store its state nowhere":                               {ends: []endedApply{{reason: models.ApplyAttemptClosedWithoutState, status: errored}}, missing: true},
		"it succeeded and could store its state nowhere":                 {ends: []endedApply{{reason: models.ApplyAttemptClosedWithoutState, status: applied}}, missing: true},
		"its final state was only kept":                                  {ends: []endedApply{{reason: models.ApplyAttemptClosedByFinalKeep, status: errored}}, missing: true},
		"it succeeded and its final state was only kept":                 {ends: []endedApply{{reason: models.ApplyAttemptClosedByFinalKeep, status: applied}}, missing: true},
		"it reported its end, its last state only kept":                  {ends: []endedApply{{reason: models.ApplyAttemptClosedByCompletion, status: errored, accepted: 1, kept: 2}}, missing: true},
		"it reported its end, its last state only kept and then deleted": {ends: []endedApply{{reason: models.ApplyAttemptClosedByCompletion, status: errored, accepted: 1, kept: 2, deleted: true}}, missing: true},
		"its final state was only kept and then deleted":                 {ends: []endedApply{{reason: models.ApplyAttemptClosedByFinalKeep, status: errored, accepted: 1, kept: 2, deleted: true}}, missing: true},
		"OpenTofu was killed after a state was delivered":                {ends: []endedApply{{reason: models.ApplyAttemptClosedWithoutState, status: errored, accepted: 1}}, missing: true},
		"it reported its end, a later state than the kept":               {ends: []endedApply{{reason: models.ApplyAttemptClosedByCompletion, status: errored, accepted: 2, kept: 1}}},
		"it reported its end":                                            {ends: []endedApply{{reason: models.ApplyAttemptClosedByCompletion, status: errored}}},
		"it succeeded":                                                   {ends: []endedApply{{reason: models.ApplyAttemptClosedByCompletion, status: applied}}},
		"its final state arrived":                                        {ends: []endedApply{{reason: models.ApplyAttemptClosedByFinalState, status: errored}}},
		"it never started":                                               {ends: []endedApply{{reason: models.ApplyAttemptClosedUnstarted, status: canceled}}},
		"it said nothing, the state changed since":                       {ends: []endedApply{lost}, moved: true},
		"lost, then its next attempt never started":                      {ends: []endedApply{lost, {reason: models.ApplyAttemptClosedUnstarted, status: canceled, again: true}}, missing: true},
		"lost, then its next attempt failed":                             {ends: []endedApply{lost, {reason: models.ApplyAttemptClosedByCompletion, status: errored, again: true}}, missing: true},
		"lost, then another run never started":                           {ends: []endedApply{lost, {reason: models.ApplyAttemptClosedUnstarted, status: canceled}}, missing: true},
		"lost, then another run failed":                                  {ends: []endedApply{lost, {reason: models.ApplyAttemptClosedByCompletion, status: errored}}, missing: true},
	} {
		for who, auto := range map[string]bool{"auto-apply and a saved plan": true, "a person": false} {
			t.Run(name+"/"+who, func(t *testing.T) {
				f := setupClaimRouteFixture(t)
				id, _, token := f.startCompletion(t, startRouteCases[2])
				workspace := (&lateApply{claimRouteFixture: f, runID: id}).workspace(t)
				f.seedEndedApplies(t, workspace, tc.ends)
				if tc.moved {
					f.update(t, &models.Workspace{}, workspace, map[string]any{"state_generation": gorm.Expr("state_generation + 1")})
				}
				f.update(t, &models.Run{}, id, map[string]any{"auto_apply": auto, "auto_apply_explicit": true})
				rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", runnercontract.JobCompleteRequest{
					RunnerID: f.runnerA1.ID.String(), Status: "completed", Attempt: 1, Phase: "plan", HasChanges: true, PlanJSON: string(plan),
				})
				if rec.Code != http.StatusOK {
					t.Fatalf("complete: %d %s", rec.Code, rec.Body)
				}
				var run models.Run
				if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
					t.Fatal(err)
				}
				status, detail := models.RunStatusPlanned, ""
				if tc.missing {
					detail = repository.UndeliveredApplyDetail
				} else if auto {
					status = models.RunStatusApplying
				}
				if run.Status != status || run.StatusDetail != detail {
					t.Errorf("the next run is %s with %q, want %s with %q", run.Status, run.StatusDetail, status, detail)
				}
				runs := repository.NewRunRepository(f.db)
				if !auto {
					if ok, reason, err := runs.AdvanceWaitingPlan(id, []models.RunStatus{models.RunStatusPlanned}, models.RunStatusApplying, nil); !ok || err != nil {
						t.Errorf("a person confirms it = %t, %q, %v; want it applied", ok, reason, err)
					}
					return
				}
				f.update(t, &models.Run{}, id, map[string]any{"status": models.RunStatusDiscarded})
				saved := f.savedPlanFrom(t, workspace, time.Now().Add(-time.Hour))
				want := ""
				if tc.missing {
					want = repository.MissedApplyDetail
				}
				ok, reason, err := runs.AdvanceWaitingPlan(saved, []models.RunStatus{models.RunStatusPlannedAndSaved}, models.RunStatusApplying, nil)
				if ok == tc.missing || reason != want || err != nil {
					t.Errorf("confirming a saved plan from before = %t, %q, %v; want %t, %q", ok, reason, err, !tc.missing, want)
				}
			})
		}
	}
}

func (f *claimRouteFixture) update(t *testing.T, model any, id string, values map[string]any) {
	t.Helper()
	if err := f.db.Model(model).Where("id = ?", id).Updates(values).Error; err != nil {
		t.Fatal(err)
	}
}

// savedPlanFrom stores a saved plan that was finished at planned.
func (f *claimRouteFixture) savedPlanFrom(t *testing.T, workspace string, planned time.Time) string {
	t.Helper()
	run := &models.Run{WorkspaceID: workspace, Status: models.RunStatusPlannedAndSaved, Operation: models.RunOperationPlanAndApply, SavePlan: true, Attempt: 1, CreatedAt: planned, PlanCompletedAt: &planned}
	if err := f.db.Create(run).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.Run{}, "id = ?", run.ID) })
	return run.ID
}

// seedEndedApplies stores applies that ended one after the other in the last ten minutes, each on the
// workspace's current state.
func (f *claimRouteFixture) seedEndedApplies(t *testing.T, workspace string, ends []endedApply) {
	t.Helper()
	var generation int64
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", workspace).Pluck("state_generation", &generation).Error; err != nil {
		t.Fatal(err)
	}
	var run *models.Run
	for i, end := range ends {
		at := time.Now().Add(time.Duration(i-10) * time.Minute)
		if end.again {
			run.Attempt++
			f.update(t, &models.Run{}, run.ID, map[string]any{"attempt": run.Attempt, "status": end.status, "completed_at": at})
		} else {
			run = &models.Run{WorkspaceID: workspace, Status: end.status, Operation: models.RunOperationPlanAndApply, Attempt: 1, CreatedAt: at, CompletedAt: &at}
			if err := f.db.Create(run).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Where("run_id = ?", run.ID).Delete(&models.KeptState{})
				f.db.Delete(&models.Run{}, "id = ?", run.ID)
			})
		}
		attempt := &models.ApplyAttempt{
			RunID: run.ID, Attempt: run.Attempt, WorkspaceID: workspace, OrganizationID: f.orgA, LauncherID: f.runnerA1.ID,
			StartingGeneration: generation, StateDeadline: time.Now().Add(time.Hour), LastSequence: end.accepted, CreatedAt: at,
		}
		byReport := end.reason == models.ApplyAttemptClosedByCompletion || end.reason == models.ApplyAttemptClosedWithoutState
		if end.reason != "" && !byReport {
			attempt.ClosedAt, attempt.CloseReason = &at, end.reason
		}
		if err := f.db.Create(attempt).Error; err != nil {
			t.Fatal(err)
		}
		if end.kept > 0 {
			f.seedKept(t, attempt, end.kept)
		}
		if byReport {
			if err := repository.NewApplyAttemptRepository(f.db).CloseOnCompletion(t.Context(), run.ID, run.Attempt, end.reason == models.ApplyAttemptClosedWithoutState, at); err != nil {
				t.Fatal(err)
			}
		}
		if end.deleted {
			if err := f.db.Where("run_id = ?", run.ID).Delete(&models.KeptState{}).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
}

// seedKept stores a snapshot of the attempt that was only kept.
func (f *claimRouteFixture) seedKept(t *testing.T, attempt *models.ApplyAttempt, sequence int64) {
	t.Helper()
	now, digest := time.Now(), sha256.Sum256([]byte(attempt.RunID))
	if err := f.db.Create(&models.KeptState{
		RunID: attempt.RunID, Attempt: attempt.Attempt, WorkspaceID: attempt.WorkspaceID, OrganizationID: attempt.OrganizationID, Digest: digest[:], Sequence: &sequence,
		Reason: runnercontract.ErrorCodeStateHeld, Status: models.KeptStateKept, KeptAt: &now,
	}).Error; err != nil {
		t.Fatal(err)
	}
}
