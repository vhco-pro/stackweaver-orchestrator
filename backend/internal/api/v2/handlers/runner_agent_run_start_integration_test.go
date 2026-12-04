// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Starting a run's phase keeps the claim it made (#933, D2, D3, AC9): the run stays claimed for
// dispatch and assigned to the runner that started it, on the plan and on the apply phase. The
// defect this was written against, found by the live pass of a lost launcher: JobStart claimed
// the run, then saved the row it had loaded before the claim, which wrote dispatched_at back to
// NULL. A started run then looked unstarted: the stale-reservation release took its runner away
// (every later call of its executor was refused) and the lost-launcher outcome never saw it.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestJobStart_KeepsTheDispatchClaim(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.attemptRouter()
	for name, status := range map[string]models.RunStatus{"plan": models.RunStatusPending, "apply": models.RunStatusApplying} {
		t.Run(name, func(t *testing.T) {
			run := f.seedRun(t, f.runnerA1)
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).
				Updates(map[string]any{"status": status, "runner_id": nil, "operation": models.RunOperationPlanAndApply}).Error; err != nil {
				t.Fatal(err)
			}
			rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()})
			if rec.Code != http.StatusOK {
				t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
			}
			var got models.Run
			if err := f.db.First(&got, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if got.DispatchedAt == nil {
				t.Error("the started run is no longer claimed for dispatch")
			}
			if got.RunnerID == nil || *got.RunnerID != f.runnerA1.ID {
				t.Errorf("the started run is assigned to %v, want a1", got.RunnerID)
			}
		})
	}
}

// A runner marked offline can claim before its next heartbeat. No peer is told it is lost while the
// claim is active; once the claim is settled it is named again.
func TestJobStart_AnActiveClaimKeepsAnOfflineRunnerUnnamed(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.attemptRouter()
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).
		Updates(map[string]any{"status": models.RunStatusApplying, "runner_id": nil, "dispatched_at": nil, "operation": models.RunOperationPlanAndApply}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).
		Updates(map[string]any{"status": models.RunnerStatusOffline, "last_heartbeat_at": time.Now().Add(-2 * time.Minute)}).Error; err != nil {
		t.Fatal(err)
	}
	peer := *f.runnerA1
	peer.ID = f.runnerA2.ID
	repo := repository.NewRunnerRepository(f.db)
	named := func() bool {
		t.Helper()
		lost, err := repo.LostPeers(&peer, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(lost, f.runnerA1.ID.String())
	}
	if !named() {
		t.Fatal("the offline runner is not named lost before its claim")
	}
	rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}
	if named() {
		t.Error("a runner with an active claim is named lost, so a peer may stop its work")
	}
	// As the monitor's lost-launcher outcome, for this run alone: that one settles every runner's work.
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("status", models.RunStatusErrored).Error; err != nil {
		t.Fatal(err)
	}
	if !named() {
		t.Error("the offline runner is not named once its claim is settled")
	}
}

// A canceled apply's executor may still save state with the job token it was issued, so its offline
// runner is not named lost until it reports, which revokes the token.
func TestLostPeers_ACanceledApplyThatMayStillReportKeepsItsRunnerUnnamed(t *testing.T) {
	f := setupClaimRouteFixture(t)
	var cfg startRouteCase
	for _, c := range startRouteCases {
		if c.phase == "apply" && c.runType == "apply" {
			cfg = c
		}
	}
	id, table := f.seedStart(t, cfg)
	if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(cfg)); rec.Code != http.StatusOK {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}
	rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/token", runnercontract.JobTokenRequest{Attempt: 1, Phase: cfg.phase, RunType: cfg.runType})
	if rec.Code != http.StatusOK {
		t.Fatalf("token: %d %s", rec.Code, rec.Body.String())
	}
	var token runnercontract.JobToken
	if err := json.Unmarshal(rec.Body.Bytes(), &token); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Table(table).Where("id = ?", id).Update("status", models.RunStatusCancelled).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("status", models.RunnerStatusOffline).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("last_heartbeat_at", time.Now().Add(-2*time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	peer := *f.runnerA1
	peer.ID = f.runnerA2.ID
	repo := repository.NewRunnerRepository(f.db)
	named := func() bool {
		t.Helper()
		lost, err := repo.LostPeers(&peer, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(lost, f.runnerA1.ID.String())
	}
	if named() {
		t.Error("a runner whose canceled apply may still save state is named lost")
	}
	if rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Status: "canceled", ExitCode: 3, Attempt: 1, Phase: cfg.phase,
	}); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
	if !named() {
		t.Error("the offline runner is not named once its canceled apply has reported")
	}
}
