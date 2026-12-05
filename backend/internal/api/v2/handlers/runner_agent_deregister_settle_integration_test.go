// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A launcher that deregisters after stopping its jobs leaves each stopped executor time to save its
// state and report, before the API settles the work it left as lost.
//
// The settlement runs scoped to the fixture's launcher (ApplyLostLauncherOutcomeFor), so it touches
// no other test's rows. Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestDeregister_

//go:build integration

package handlers

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// deregister is the launcher's own deregistration on its way out, after its drain stopped its jobs.
func (f *agentPrepFixture) deregister(t *testing.T, r *gin.Engine) {
	t.Helper()
	if rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/deregister", map[string]any{"runner_id": f.runnerA1.ID.String()}); rec.Code != http.StatusOK {
		t.Fatalf("deregister: status %d (%s)", rec.Code, rec.Body.String())
	}
}

// settle is the monitor's settlement pass, for the fixture's launcher only.
func (f *agentPrepFixture) settle(t *testing.T) repository.LostLauncherOutcome {
	t.Helper()
	out, err := repository.NewRunnerRepository(f.db).ApplyLostLauncherOutcomeFor([]uuid.UUID{f.runnerA1.ID})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// reverify verifies the job token again, as RunnerAuth does on every request, and registers the key
// it resolves to under name: a revoked or expired token fails here.
func (f *agentPrepFixture) reverify(t *testing.T, svc *apikey.Service, tok runnercontract.JobToken, name string) {
	t.Helper()
	key, err := svc.VerifyAPIKey(tok.Token)
	if err != nil {
		t.Fatalf("the job token no longer verifies: %v", err)
	}
	f.keys[name] = key
}

func lostRunIDs(runs []repository.LostRun) []string {
	ids := make([]string, 0, len(runs))
	for _, r := range runs {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestDeregister_AStoppedApplyStillSavesItsStateBeforeSettlement(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)

	run := f.seedApplyingRun(t)
	code, tok := f.mintJobToken(t, r, svc, "a1", run.ID, "job")
	if code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	f.deregister(t, r)
	// The monitor's next pass, while the stopped executor is still saving.
	if out := f.settle(t); slices.Contains(lostRunIDs(out.FailedRuns), run.ID) {
		t.Fatal("the monitor settled the apply of a launcher that has only just deregistered")
	}
	base := "/api/v2/runner/jobs/" + run.ID
	for _, call := range []jobDataCall{
		{method: http.MethodPost, path: base + "/state", body: f.stateUpload()},
		{method: http.MethodPost, path: base + "/complete", body: map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "failed", "exit_code": 1}},
	} {
		f.reverify(t, svc, tok, "job")
		if code, ecode, body := f.doJobData(t, r, "job", call); code != http.StatusOK {
			t.Errorf("%s %s after the launcher deregistered: status %d code %q, want 200 (%s)", call.method, call.path, code, ecode, body)
		}
	}
	var versions int64
	if err := f.db.Model(&models.StateVersion{}).Where("run_id = ?", run.ID).Count(&versions).Error; err != nil {
		t.Fatal(err)
	}
	if versions != 1 {
		t.Errorf("state versions of the stopped apply = %d, want 1", versions)
	}
	var reloaded models.Run
	if err := f.db.First(&reloaded, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.ErrorMessage == repository.LostDuringApply {
		t.Error("the apply that reported its end is recorded as lost")
	}
}

func TestDeregister_AStoppedAnsibleJobStillReportsBeforeSettlement(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)

	job := f.seedJob(t, nil, f.runnerA1)
	if err := f.db.Create(&models.RunnerJobExecution{RunnerID: f.runnerA1.ID, JobType: models.JobTypeAnsibleJob, JobID: job.ID, Status: models.JobExecutionStatusRunning}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("job_id = ?", job.ID).Delete(&models.RunnerJobExecution{}) })
	code, tok := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "ansible")
	if code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	f.deregister(t, r)
	if out := f.settle(t); slices.Contains(out.FailedJobs, job.ID) {
		t.Fatal("the monitor settled the job of a launcher that has only just deregistered")
	}
	f.reverify(t, svc, tok, "ansible")
	call := jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + job.ID.String() + "/complete", body: map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "failed", "exit_code": 1}}
	if code, ecode, body := f.doJobData(t, r, "ansible", call); code != http.StatusOK {
		t.Fatalf("completion after the launcher deregistered: status %d code %q, want 200 (%s)", code, ecode, body)
	}
	var reloaded models.AnsibleJob
	if err := f.db.First(&reloaded, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if reloaded.ErrorMessage == repository.LostDuringJob {
		t.Error("the job that reported its end is recorded as lost")
	}
}

func TestDeregister_WorkThatNeverReportsIsSettledOnceTheGraceEnds(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.jobDataRouter(t)

	run := f.seedApplyingRun(t)
	f.deregister(t, r)
	var runner models.Runner
	if err := f.db.First(&runner, "id = ?", f.runnerA1.ID).Error; err != nil {
		t.Fatal(err)
	}
	if runner.SettleAfter == nil || time.Until(*runner.SettleAfter) < repository.DeregisterSettleGrace-time.Minute {
		t.Fatalf("settle_after after deregistering = %v, want about %s from now", runner.SettleAfter, repository.DeregisterSettleGrace)
	}
	// The grace has passed and nothing reported.
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("settle_after", time.Now().Add(-time.Second)).Error; err != nil {
		t.Fatal(err)
	}
	if out := f.settle(t); !slices.Contains(lostRunIDs(out.FailedRuns), run.ID) {
		t.Error("the apply of a launcher whose grace has ended was not settled")
	}
}

// A launcher that comes back ends the grace its deregistration set, so work it starts afterwards and
// then loses is settled at once, as for any launcher that disappears.
func TestDeregister_ALauncherThatReturnsEndsItsGrace(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.jobDataRouter(t)

	f.deregister(t, r)
	if err := repository.NewRunnerRepository(f.db).UpdateHeartbeat(f.runnerA1.ID, models.RunnerStatusOnline, 0); err != nil {
		t.Fatal(err)
	}
	var runner models.Runner
	if err := f.db.First(&runner, "id = ?", f.runnerA1.ID).Error; err != nil {
		t.Fatal(err)
	}
	if runner.SettleAfter != nil {
		t.Errorf("settle_after after the launcher's heartbeat = %v, want none", runner.SettleAfter)
	}
}
