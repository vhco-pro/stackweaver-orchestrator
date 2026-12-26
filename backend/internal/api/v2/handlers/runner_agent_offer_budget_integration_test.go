// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the free places one heartbeat fills: work of every kind shares them, a
// launcher's own reservations use them first, and a reservation nobody claims returns to its pool.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestOfferBudget

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// heartbeatFor is the ids offered to runner when it names free places beside running jobs.
func heartbeatFor(t *testing.T, r *gin.Engine, key string, runner uuid.UUID, running, free int) []string {
	t.Helper()
	rec := runnerDo(t, r, key, http.MethodPost, "/api/v2/runner/heartbeat", runnercontract.HeartbeatRequest{
		RunnerID: runner.String(), Status: "online", CurrentJobs: running, AvailableCapacity: free,
	})
	var resp runnercontract.HeartbeatResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &resp) != nil {
		t.Fatalf("heartbeat as %s: %d %s", key, rec.Code, rec.Body.String())
	}
	ids := make([]string, 0, len(resp.PendingJobs))
	for _, o := range resp.PendingJobs {
		ids = append(ids, o.JobID)
	}
	return ids
}

// runsBothEngines makes runner a launcher for both engines with places for capacity jobs.
func (f *agentPrepFixture) runsBothEngines(t *testing.T, runner *models.Runner, capacity int) {
	t.Helper()
	if err := f.db.Model(&models.Runner{}).Where("id = ?", runner.ID).
		Updates(map[string]any{"runner_type": models.RunnerTypeCombined, "max_concurrent_jobs": capacity}).Error; err != nil {
		t.Fatal(err)
	}
}

// setColumns writes columns of one row as given, updated_at included.
func (f *agentPrepFixture) setColumns(t *testing.T, model any, id any, columns map[string]any) {
	t.Helper()
	if err := f.db.Model(model).Where("id = ?", id).UpdateColumns(columns).Error; err != nil {
		t.Fatal(err)
	}
}

// waitingRun is a run of pool A that waits for its plan, created age ago and reserved by holder when
// one is given.
func (f *agentPrepFixture) waitingRun(t *testing.T, age time.Duration, holder *models.Runner) *models.Run {
	t.Helper()
	run := f.seedRun(t, f.runnerA1)
	var runnerID any
	if holder != nil {
		runnerID = holder.ID
	}
	f.setColumns(t, &models.Run{}, run.ID, map[string]any{
		"status": models.RunStatusPending, "attempt": 0, "runner_id": runnerID, "created_at": time.Now().Add(-age),
	})
	return run
}

func TestOfferBudget_ARunningRunTakesAPlaceFromAnsibleJobs(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.runsBothEngines(t, f.runnerA1, 2)
	f.seedRun(t, f.runnerA1)
	f.seedQueuedJob(t)
	f.seedQueuedJob(t)

	if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 1, 1); len(got) != 1 {
		t.Errorf("a launcher with one free place was offered %v, want one job", got)
	}
	var reserved int64
	if err := f.db.Model(&models.AnsibleJob{}).Where("runner_id = ?", f.runnerA1.ID).Count(&reserved).Error; err != nil {
		t.Fatal(err)
	}
	if reserved != 1 {
		t.Errorf("%d jobs are reserved for a launcher with one free place, want 1", reserved)
	}
	if got := heartbeatFor(t, f.r, "a2", f.runnerA2.ID, 0, 1); len(got) != 1 {
		t.Errorf("the pool's other launcher was offered %v, want the job the first has no place for", got)
	}
}

func TestOfferBudget_HeldWorkOfEveryKindSharesThePlaces(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.runsBothEngines(t, f.runnerA1, 2)
	now := time.Now()
	f.seedJobRow(t, &models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &f.poolA, QueuedAt: &now, RunnerID: &f.runnerA1.ID})
	oldest := f.waitingRun(t, time.Hour, f.runnerA1)

	if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 0, 1); !slices.Equal(got, []string{oldest.ID}) {
		t.Errorf("a launcher with one free place and two reservations was offered %v, want the oldest, %s", got, oldest.ID)
	}
	if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 0, 2); len(got) != 2 {
		t.Errorf("with two free places it was offered %v, want both reservations", got)
	}
}

func TestOfferBudget_AHostedLauncherSharesThePlacesToo(t *testing.T) {
	f := setupHostedRunnerFixture(t)
	f.runsBothEngines(t, f.runner, 2)
	org, runID := f.hostedOrgRun(t, "budget")
	var pool models.AgentPool
	var project models.Project
	if err := f.db.First(&pool, "organization_id = ?", org).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.First(&project, "organization_id = ?", org).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	job := f.seedJobRow(t, &models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &pool.ID, QueuedAt: &now, RunnerID: &f.runner.ID})
	f.setColumns(t, &models.AnsibleJob{}, job.ID, map[string]any{"project_id": project.ID})
	f.setColumns(t, &models.Run{}, runID, map[string]any{"runner_id": f.runner.ID, "created_at": now.Add(-time.Hour)})

	if got := heartbeatFor(t, f.r, "hosted", f.runner.ID, 0, 1); !slices.Equal(got, []string{runID}) {
		t.Errorf("a hosted launcher with one free place and two reservations was offered %v, want the oldest, %s", got, runID)
	}
}

// A VCS-backed run waits for its configuration snapshot, so a backlog of another kind must not keep
// an older work item or run waiting.
func TestOfferBudget_TheOldestWorkOfAnyKindGoesFirst(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.runsBothEngines(t, f.runnerA1, 3)
	f.seedQueuedJob(t)
	run := f.waitingRun(t, time.Hour, nil)
	snapshot, err := f.items.RequestPlaybookSnapshot(t.Context(), f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached}), "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, snapshot)
	f.setColumns(t, &models.WorkItem{}, snapshot.ID, map[string]any{"created_at": time.Now().Add(-2 * time.Hour)})

	if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 0, 1); !slices.Equal(got, []string{snapshot.ID}) {
		t.Fatalf("the first offer is %v, want the oldest work, %s", got, snapshot.ID)
	}
	if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 0, 2); !slices.Equal(got, []string{snapshot.ID, run.ID}) {
		t.Errorf("with a second place it was offered %v, want the held snapshot and then the run %s", got, run.ID)
	}
}

func TestOfferBudget_AnUnclaimedReservationReturnsToThePool(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.runsBothEngines(t, f.runnerA1, 1)
	f.runsBothEngines(t, f.runnerA2, 2)
	now := time.Now()
	held := func() *models.AnsibleJob {
		return f.seedJobRow(t, &models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &f.poolA, QueuedAt: &now, RunnerID: &f.runnerA1.ID})
	}
	fresh, overdue, overdueRun := held(), held(), f.waitingRun(t, time.Hour, f.runnerA1)
	f.setColumns(t, &models.AnsibleJob{}, overdue.ID, map[string]any{"updated_at": now.Add(-2 * time.Minute)})
	f.setColumns(t, &models.Run{}, overdueRun.ID, map[string]any{"updated_at": now.Add(-2 * time.Minute)})

	// The launcher is full, so it is offered nothing and claims nothing.
	if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 1, 0); len(got) != 0 {
		t.Fatalf("a full launcher was offered %v", got)
	}
	got := heartbeatFor(t, f.r, "a2", f.runnerA2.ID, 0, 2)
	if len(got) != 2 || !slices.Contains(got, overdue.ID.String()) || !slices.Contains(got, overdueRun.ID) {
		t.Errorf("the pool's other launcher was offered %v, want the overdue job %s and run %s, not the fresh reservation %s", got, overdue.ID, overdueRun.ID, fresh.ID)
	}
}

// lockState makes another run hold the state of run's workspace.
func (f *agentPrepFixture) lockState(t *testing.T, run *models.Run) {
	t.Helper()
	lock := &models.StateLock{WorkspaceID: run.WorkspaceID, LockID: repository.RunStateLockID("run-other"), Operation: "plan-and-apply", ExpiresAt: time.Now().Add(time.Hour)}
	if err := f.db.Create(lock).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.StateLock{}, "id = ?", lock.ID) })
}

// A run that waits for its workspace's state takes no place, reserved or not: the work behind it runs.
func TestOfferBudget_ARunBehindAStateLockLetsOthersPass(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		f := setupWorkItemRunner(t)
		f.runsBothEngines(t, f.runnerA1, 1)
		var holder *models.Runner
		if reserved {
			holder = f.runnerA1
		}
		blocked := f.waitingRun(t, time.Hour, holder)
		f.setColumns(t, &models.Run{}, blocked.ID, map[string]any{"operation": models.RunOperationPlanAndApply})
		f.lockState(t, blocked)
		job := f.seedQueuedJob(t)
		if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 0, 1); !slices.Equal(got, []string{job.ID.String()}) {
			t.Errorf("reserved %v: the launcher was offered %v, want the Ansible job %s behind the blocked run", reserved, got, job.ID)
		}

		// A plan-only run writes no state, so it does not wait.
		planOnly := f.waitingRun(t, 2*time.Hour, nil)
		f.lockState(t, planOnly)
		f.runsBothEngines(t, f.runnerA2, 1)
		if got := heartbeatFor(t, f.r, "a2", f.runnerA2.ID, 0, 1); !slices.Equal(got, []string{planOnly.ID}) {
			t.Errorf("reserved %v: the second launcher was offered %v, want the plan-only run %s", reserved, got, planOnly.ID)
		}
	}
}

// A launcher that came back for OpenTofu only is not offered the Ansible job it held before.
func TestOfferBudget_HeldWorkFitsTheLaunchersEngines(t *testing.T) {
	f := setupWorkItemRunner(t)
	now := time.Now()
	held := f.seedJobRow(t, &models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &f.poolA, QueuedAt: &now, RunnerID: &f.runnerA1.ID, CreatedAt: now.Add(-time.Hour)})
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("runner_type", models.RunnerTypeTofu).Error; err != nil {
		t.Fatal(err)
	}
	run := f.waitingRun(t, time.Minute, nil)
	if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 0, 1); !slices.Equal(got, []string{run.ID}) {
		t.Errorf("an OpenTofu launcher that holds Ansible job %s was offered %v, want run %s", held.ID, got, run.ID)
	}
}

// One reservation the launcher may no longer claim costs it that offer, not the others.
func TestOfferBudget_ARefusedOfferLeavesTheOthers(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.runsBothEngines(t, f.runnerA1, 2)
	now := time.Now()
	held := func(pool uuid.UUID) *models.AnsibleJob {
		return f.seedJobRow(t, &models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &pool, QueuedAt: &now, RunnerID: &f.runnerA1.ID})
	}
	held(f.runnerA3.PoolID())
	mine := held(f.poolA)
	if got := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 0, 2); !slices.Equal(got, []string{mine.ID.String()}) {
		t.Errorf("the launcher was offered %v, want the job it may claim, %s", got, mine.ID)
	}
}

// A launcher that could not start a job in time reports the failure after another launcher took the
// job. The report ends nothing, and its answer tells the launcher to stop repeating it.
func TestOfferBudget_ALateFailureReportLeavesATakenJob(t *testing.T) {
	for _, cfg := range startRouteCases {
		t.Run(cfg.name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			id, table := f.seedStart(t, cfg)
			if err := f.db.Table(table).Where("id::text = ?", id).Update("runner_id", f.runnerA2.ID).Error; err != nil {
				t.Fatal(err)
			}
			before := f.unplacedRow(t, table, id)
			rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: cfg.phase, Status: "failed", ErrorMessage: "the start was not answered",
			})
			if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal {
				t.Errorf("the report = HTTP %d %s, want 403 with the final code", rec.Code, rec.Body)
			}
			if after := f.unplacedRow(t, table, id); after.Status != before.Status || after.Attempt != before.Attempt {
				t.Errorf("the job went from %+v to %+v", before, after)
			}
		})
	}
}

// A release passes over a job whose claim is being decided, and does not wait for it.
func TestOfferBudget_AReleaseLeavesAJobBeingClaimed(t *testing.T) {
	f := setupClaimRouteFixture(t)
	id, table := f.seedStart(t, startRouteCases[0])
	if err := f.db.Exec("UPDATE "+table+" SET runner_id = ?, updated_at = now() - interval '1 hour' WHERE id::text = ?", f.runnerA1.ID, id).Error; err != nil {
		t.Fatal(err)
	}
	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, created, err := repository.NewAnsibleJobRepository(tx).ClaimAttempt(t.Context(), uuid.MustParse(id), f.runnerA1.ID, settings.TimeoutLimits{}, f.expected(startRouteCases[0]))
		if err != nil || !created {
			t.Fatalf("claim: created %v, %v", created, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		return repository.ReleaseUnclaimedReservations(f.db.WithContext(ctx), f.runnerA1.ID, time.Minute)
	})
	if err != nil {
		t.Fatalf("releasing beside a claim: %v", err)
	}
	if row := f.unplacedRow(t, table, id); row.Status != "running" || row.RunnerID == nil {
		t.Errorf("after the race the job is %+v, want it running on its launcher", row)
	}
}
