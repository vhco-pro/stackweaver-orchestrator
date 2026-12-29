// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/redis/go-redis/v9"
)

type logLifetimeFixture struct {
	*agentPrepFixture
	redis *miniredis.Miniredis
	store *snapshotStore
	keys  *apikey.Service
	r     *gin.Engine
}

func setupLogLifetime(t *testing.T) *logLifetimeFixture {
	t.Helper()
	f := setupAgentPrepFixture(t)
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store := newSnapshotStore()
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db: f.db, runnerRepo: repository.NewRunnerRepository(f.db), jobExecRepo: repository.NewRunnerJobExecutionRepository(f.db),
		ansibleJobRepo: repository.NewAnsibleJobRepository(f.db), storageClient: store, apiKeyService: keys,
	}
	h.SetLogBuffer(logbuffer.NewRedisLogBuffer(client))
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/output", h.JobOutput)
		authed.POST("/jobs/:id/complete", h.JobComplete)
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
	})
	return &logLifetimeFixture{agentPrepFixture: f, redis: mr, store: store, keys: keys, r: r}
}

// TestJobComplete_ArchivesTheLiveLogAndLetsItExpire streams a run's output through Redis and
// completes the run: object storage holds the whole log, and the live copy lasts minutes, not a day.
func TestJobComplete_ArchivesTheLiveLogAndLetsItExpire(t *testing.T) {
	f := setupLogLifetime(t)
	mr, store, keys, r := f.redis, f.store, f.keys, f.r
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(run).Updates(map[string]any{
		"dispatched_at": time.Now(), "claimed_phase": "plan", "claimed_run_type": "plan", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code := postOutput(t, r, f.runnerA1.ID.String(), run.ID, "plan", "Plan: 1 to add\n"); code != http.StatusOK {
		t.Fatalf("output: %d", code)
	}
	key := "run:logs:" + run.ID + ":plan"
	if ttl := mr.TTL(key); ttl != 24*time.Hour {
		t.Fatalf("lifetime while the run streams = %s, want 24h", ttl)
	}
	if code, _ := f.mintJobToken(t, r, keys, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("minting the executor token: %d", code)
	}
	if rec := runnerDo(t, r, "job", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/complete", map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "completed"}); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}

	if ttl := mr.TTL(key); ttl != 2*time.Minute {
		t.Errorf("lifetime after the run completed = %s, want two minutes", ttl)
	}
	log := storedText(t, store, "runs/"+run.ID+"/logs/plan.log")
	if !strings.HasPrefix(log, logbuffer.MarkerSTX+"Plan: 1 to add\n") || !strings.HasSuffix(log, logbuffer.MarkerETX) {
		t.Errorf("archived log = %q, want the whole framed log", log)
	}
}

// An apply that is lost with its launcher does not end its log. The attempt that a person re-queues
// goes on with it, and its completion archives the output of both.
func TestRequeuedApply_GoesOnWithTheLiveLog(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.seedRun(t, f.runnerA1)
	applying := map[string]any{
		"status": models.RunStatusApplying, "runner_id": f.runnerA1.ID, "dispatched_at": time.Now(),
		"operation": models.RunOperationPlanAndApply, "claimed_phase": "apply", "phase_attempt": 1,
		"claimed_run_type": runnercontract.ExecutableRunType(models.RunOperationPlanAndApply, "apply"),
	}
	claim := func() {
		t.Helper()
		if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(applying).Error; err != nil {
			t.Fatal(err)
		}
	}
	output := func(text string) int {
		t.Helper()
		return postOutput(t, f.r, f.runnerA1.ID.String(), run.ID, "apply", text)
	}
	claim()
	if code := output("lost\n"); code != http.StatusOK {
		t.Fatalf("output of the first attempt: %d", code)
	}

	runners, runs := repository.NewRunnerRepository(f.db), repository.NewRunRepository(f.db)
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("status", models.RunnerStatusOffline).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := runners.ApplyLostLauncherOutcomeFor([]uuid.UUID{f.runnerA1.ID}); err != nil {
		t.Fatal(err)
	}
	var lost models.Run
	if err := f.db.Take(&lost, "id = ?", run.ID).Error; err != nil || lost.Status != models.RunStatusErrored {
		t.Fatalf("the lost apply is %s, %v", lost.Status, err)
	}
	if ok, err := runs.RequeueLostApply(run.ID); err != nil || !ok {
		t.Fatalf("re-queuing: %t, %v", ok, err)
	}
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("status", models.RunnerStatusOnline).Error; err != nil {
		t.Fatal(err)
	}
	var requeued models.Run
	if err := f.db.Take(&requeued, "id = ?", run.ID).Error; err != nil || requeued.Status != models.RunStatusApplying || requeued.RunnerID != nil || requeued.DispatchedAt != nil {
		t.Fatalf("the re-queued apply is %s, runner %v, dispatched %v, %v", requeued.Status, requeued.RunnerID, requeued.DispatchedAt, err)
	}
	applying["attempt"], applying["phase_attempt"] = 2, 2
	claim()
	if code := output("again\n"); code != http.StatusOK {
		t.Fatalf("output of the second attempt: %d", code)
	}
	if code, token := f.mintJobToken(t, f.r, f.keys, "a1", run.ID, "job"); code != http.StatusOK || token.Attempt != 2 {
		t.Fatalf("minting the second attempt's token: %d, attempt %d", code, token.Attempt)
	}
	// A completed apply has stored its state.
	version := models.StateVersion{WorkspaceID: run.WorkspaceID, RunID: &run.ID, Version: 1}
	if err := f.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", version.ID).Delete(&models.StateVersion{}) })
	var claimed models.Run
	if err := f.db.Take(&claimed, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	recordAttemptState(t, f.db, &claimed, f.orgA, f.runnerA1.ID, version.ID)
	if rec := runnerDo(t, f.r, "job", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/complete", map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "completed"}); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
	if log := storedText(t, f.store, "runs/"+run.ID+"/logs/apply.log"); !strings.HasPrefix(log, logbuffer.MarkerSTX+"lost\nagain\n") || !strings.HasSuffix(log, logbuffer.MarkerETX) {
		t.Errorf("archived log = %q, want the output of both attempts", log)
	}
}
