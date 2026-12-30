// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/tofuexec"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/redis/go-redis/v9"
)

type logLifetimeFixture struct {
	*agentPrepFixture
	redis   *miniredis.Miniredis
	buffer  *logbuffer.RedisLogBuffer
	handler *RunnerAgentHandler
	store   *snapshotStore
	keys    *apikey.Service
	r       *gin.Engine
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
	buffer := logbuffer.NewRedisLogBuffer(client)
	h.SetLogBuffer(buffer)
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/output", h.JobOutput)
		authed.POST("/jobs/:id/complete", h.JobComplete)
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
	})
	return &logLifetimeFixture{agentPrepFixture: f, redis: mr, buffer: buffer, handler: h, store: store, keys: keys, r: r}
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
	t.Run("Redis available", func(t *testing.T) { testRequeuedApplyLog(t, false) })
	t.Run("Redis unavailable", func(t *testing.T) { testRequeuedApplyLog(t, true) })
}

func testRequeuedApplyLog(t *testing.T, outage bool) {
	t.Helper()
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
	output := func(text string, offset int) int {
		t.Helper()
		return runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", map[string]any{
			"runner_id": f.runnerA1.ID.String(), "stream": "apply", "output": text, "offset": offset,
		}).Code
	}
	claim()
	if code := output("lost\n", 0); code != http.StatusOK {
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
	if outage {
		f.redis.SetError("LOADING Redis is loading the dataset in memory")
	}
	if code := output("again\n", 0); code != http.StatusOK {
		t.Fatalf("output of the second attempt: %d", code)
	}
	want := logbuffer.MarkerSTX + "lost\nagain\n"
	if outage {
		// The API can reach an older Redis log again before this attempt finishes.
		f.redis.SetError("")
		if code := output("again\n", 0); code != http.StatusOK {
			t.Fatalf("replaying the new attempt's first chunk: %d", code)
		}
		if code := output("more\n", len("again\n")); code != http.StatusOK {
			t.Fatalf("appending after Redis returns: %d", code)
		}
		want = logbuffer.MarkerSTX + "again\nmore\n"
		runsAPI, owner := logReaderAPI(t, f, "apply")
		got := authzRequest(t, runsAPI, http.MethodGet, "/api/v2/runs/"+run.ID+"/logs/apply", owner, nil)
		if got.Code != http.StatusOK || got.Body.String() != want {
			t.Errorf("reading the new attempt's live log: %d %q, want %q", got.Code, got.Body, want)
		}
		f.redis.SetError("LOADING Redis is loading the dataset in memory")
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
	if log := storedText(t, f.store, "runs/"+run.ID+"/logs/apply.log"); log != want+logbuffer.MarkerETX {
		t.Errorf("archived log = %q, want %q", log, want+logbuffer.MarkerETX)
	}
}

func TestRunOutput_CompletesWithStorageWhenRedisStartsDown(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "false")
	for _, restore := range []bool{false, true} {
		name := "Redis stays down"
		if restore {
			name = "Redis returns before finalization"
		}
		t.Run(name, func(t *testing.T) {
			f := setupLogLifetime(t)
			if restore {
				// Keep the port reserved while Redis refuses commands.
				f.redis.SetError("LOADING Redis is loading the dataset in memory")
			} else {
				f.redis.Close()
			}
			run := f.seedRun(t, f.runnerA1)
			post := func(output string, offset, want int) {
				t.Helper()
				rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", map[string]any{
					"runner_id": f.runnerA1.ID.String(), "stream": "plan", "output": output, "offset": offset,
				})
				if rec.Code != want {
					t.Fatalf("posting %q at offset %d: %d %s, want %d", output, offset, rec.Code, rec.Body, want)
				}
			}
			api, owner := logReaderAPI(t, f, "plan")
			read := func(query, want string) {
				t.Helper()
				got := authzRequest(t, api, http.MethodGet, "/api/v2/runs/"+run.ID+"/logs/plan"+query, owner, nil)
				if got.Code != http.StatusOK || got.Body.String() != want {
					t.Errorf("reading the phase log: %d %q, want %q", got.Code, got.Body, want)
				}
			}
			post("one", 0, http.StatusOK)
			read("?offset=1&limit=2", "on")
			if restore {
				f.redis.SetError("")
			}
			post("one", 0, http.StatusOK)
			post("overlap", 2, http.StatusConflict)
			post("after", 3, http.StatusOK)
			read("?offset=5", "after\n")
			completePlanLog(t, f, run)
			read("", "\x02one\nafter\n\x03")
			if got, want := storedText(t, f.store, models.RunLogKey(run.ID, "plan")), "\x02one\nafter\n\x03"; got != want {
				t.Errorf("archived log = %q, want %q", got, want)
			}
		})
	}
}

func TestRunOutput_RetriesAfterRedisOutage(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.seedRun(t, f.runnerA1)
	setPlanClaim(t, f, run)
	if code, _ := f.mintJobToken(t, f.r, f.keys, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("minting the executor token: %d", code)
	}

	const version = "0.0.0-logreplaytest"
	const (
		opening      = "OpenTofu " + version + " from the image\n"
		engineOutput = "engine output\n"
	)
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "tofu"), []byte(`#!/bin/sh
case "$1" in
version) echo '{"terraform_version":"`+version+`"}' ;;
init) echo '{"backend":{"type":"local","config":{"path":null,"workspace_dir":null}}}' > "$TF_DATA_DIR/terraform.tfstate" ;;
plan) echo 'engine output' ;;
show) echo '{}' ;;
esac
`), 0o700); err != nil {
		t.Fatal(err)
	}

	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/artifacts"):
			_ = json.NewEncoder(w).Encode(runnercontract.TofuArtifacts{ContractVersion: runnercontract.Version, TofuVersion: version})
			return
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/git-credential"):
			w.WriteHeader(http.StatusNoContent)
			return
		case strings.HasSuffix(r.URL.Path, "/status"):
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "planning"})
			return
		}
		r.Header.Set("X-Test-Key", "job")
		var req runnercontract.JobOutputRequest
		if strings.HasSuffix(r.URL.Path, "/output") {
			body, err := io.ReadAll(r.Body)
			if err != nil || json.Unmarshal(body, &req) != nil {
				t.Errorf("reading executor output: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
		}
		var attempt int32
		if req.Output == engineOutput {
			attempt = attempts.Add(1)
			if req.Offset == nil || *req.Offset != int64(len(opening)) {
				t.Errorf("engine batch changed its offset on attempt %d", attempt)
			}
			if attempt == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if attempt == 2 {
				f.redis.SetError("LOADING Redis is loading the dataset in memory")
			}
		}
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, r)
		switch attempt {
		case 2:
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("outage chunk answered %d, want 503", rec.Code)
			}
			f.redis.SetError("")
		case 3:
			if rec.Code != http.StatusOK {
				t.Errorf("stored chunk answered %d, want 200", rec.Code)
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	defer srv.Close()
	client := executor.NewClient(srv.URL, "unused", f.runnerA1.ID.String())
	result := tofuexec.Execute(t.Context(), client, tofuexec.Job{ID: run.ID, RunType: "plan-only"}, tofuexec.Options{Console: io.Discard})
	if result.Status != "completed" || client.ExitCode(result.Status) != 0 {
		t.Fatalf("execution and completion: %+v", result)
	}
	if got := attempts.Load(); got != 4 {
		t.Errorf("engine chunk took %d attempts, want 4", got)
	}
	if got, want := storedText(t, f.store, models.RunLogKey(run.ID, "plan")), logbuffer.MarkerSTX+opening+engineOutput+logbuffer.MarkerETX; got != want {
		t.Errorf("archived log = %q, want %q", got, want)
	}
}

func setPlanClaim(t *testing.T, f *logLifetimeFixture, run *models.Run) {
	t.Helper()
	if err := f.db.Model(run).Updates(map[string]any{
		"dispatched_at": time.Now(), "claimed_phase": "plan", "claimed_run_type": "plan", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
}

func completePlanLog(t *testing.T, f *logLifetimeFixture, run *models.Run) {
	t.Helper()
	setPlanClaim(t, f, run)
	if code, _ := f.mintJobToken(t, f.r, f.keys, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("minting the executor token: %d", code)
	}
	rec := runnerDo(t, f.r, "job", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/complete", map[string]any{
		"runner_id": f.runnerA1.ID.String(), "status": "completed",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("completing the run: %d %s", rec.Code, rec.Body)
	}
}

type unavailableLogStat struct {
	storage.Client
}

func (unavailableLogStat) Stat(context.Context, string) (storage.ObjectInfo, error) {
	return storage.ObjectInfo{}, errors.New("object storage unavailable")
}

func TestRunOutput_ContinuesRedisLogDuringStorageOutage(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.seedRun(t, f.runnerA1)
	post := func(output string, offset int) {
		t.Helper()
		rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", map[string]any{
			"runner_id": f.runnerA1.ID.String(), "stream": "plan", "output": output, "offset": offset,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("posting %q at offset %d: %d %s", output, offset, rec.Code, rec.Body)
		}
	}
	post("one", 0)
	f.handler.storageClient = unavailableLogStat{f.store}
	post("two", 3)
	f.handler.storageClient = f.store
	completePlanLog(t, f, run)
	if got, want := storedText(t, f.store, models.RunLogKey(run.ID, "plan")), "\x02one\ntwo\n\x03"; got != want {
		t.Errorf("archived log = %q, want %q", got, want)
	}
}

func TestRunOutput_ContinuesAfterRedisLosesTheLog(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.seedRun(t, f.runnerA1)
	rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", map[string]any{
		"runner_id": f.runnerA1.ID.String(), "stream": "plan", "output": "after", "offset": 42,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("recovery answered %d %s", rec.Code, rec.Body)
	}
	if got, err := f.redis.Get("run:logs:" + run.ID + ":plan"); err != nil || !strings.Contains(got, "42 bytes of output are missing before this chunk") {
		t.Errorf("stored output = %q, %v, want the missing byte count", got, err)
	}
}

func TestRunOutput_RecordsCapacityRefusalOnlyOnce(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.seedRun(t, f.runnerA1)
	post := func(output string, offset int) {
		t.Helper()
		rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", map[string]any{
			"runner_id": f.runnerA1.ID.String(), "stream": "plan", "output": output, "offset": offset,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("posting %q at offset %d: %d %s", output, offset, rec.Code, rec.Body)
		}
	}
	post("one", 0)
	f.redis.Server().SetPreHook(func(peer *server.Peer, cmd string, args ...string) bool {
		if strings.HasPrefix(strings.ToUpper(cmd), "EVAL") && slices.Contains(args, "lost\n") {
			peer.WriteError("OOM command not allowed when used memory > 'maxmemory'.")
			return true
		}
		return false
	})
	post("lost", 3)
	post("lost", 3)
	f.redis.Server().SetPreHook(nil)
	post("after", 7)
	got, err := f.redis.Get("run:logs:" + run.ID + ":plan")
	want := logbuffer.MarkerSTX + "one\n\n[stackweaver: 5 bytes of output are missing here: Redis had no room for them]\nafter\n"
	if err != nil || got != want {
		t.Errorf("stored output = %q, %v, want %q", got, err, want)
	}
}

func logReaderAPI(t *testing.T, f *logLifetimeFixture, phase string) (*gin.Engine, uuid.UUID) {
	t.Helper()
	owner := f.operatorOwner(t)
	orgs := repository.NewOrganizationRepository(f.db)
	runs := terraform.NewRunHandlerV2(repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db),
		orgs, auth.NewService(repository.NewUserRepository(f.db)), f.store, nil, nil, nil, f.buffer, nil,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		nil, nil, nil, nil, nil, nil)
	api := storedAsSentRouter()
	if phase == "plan" {
		api.GET("/api/v2/runs/:id/logs/plan", runs.GetPlanLogs)
	} else {
		api.GET("/api/v2/runs/:id/logs/apply", runs.GetApplyLogs)
	}
	return api, owner
}

type failingReservationStore struct{ storage.Client }

func (s failingReservationStore) Put(ctx context.Context, key string, data []byte) error {
	if len(data) == 0 {
		return errors.New("storing the reservation: storage is down")
	}
	return s.Client.Put(ctx, key, data)
}

type blockingLogStat struct {
	storage.Client
	calls int
}

func (s *blockingLogStat) Stat(ctx context.Context, _ string) (storage.ObjectInfo, error) {
	s.calls++
	<-ctx.Done()
	return storage.ObjectInfo{}, ctx.Err()
}

func TestRunOutput_StartsRedisLogWhenStorageFails(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		name := "reservation Put fails"
		if blocked {
			name = "first Stat hangs"
		}
		t.Run(name, func(t *testing.T) {
			f := setupLogLifetime(t)
			run := f.seedRun(t, f.runnerA1)
			if blocked {
				f.handler.storageClient = &blockingLogStat{Client: f.store}
			} else {
				f.handler.storageClient = failingReservationStore{f.store}
			}
			postPositionedLog(t, f, run, "one", 0)
			postPositionedLog(t, f, run, "two", 3)
			f.handler.storageClient = f.store
			completePlanLog(t, f, run)
			if got := storedText(t, f.store, models.RunLogKey(run.ID, "plan")); got != "\x02one\ntwo\n\x03" {
				t.Errorf("archived log = %q", got)
			}
		})
	}
}

func TestRunOutput_SkipsStorageStatForLiveRedisLog(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.seedRun(t, f.runnerA1)
	postPositionedLog(t, f, run, "one", 0)
	store := &blockingLogStat{Client: f.store}
	f.handler.storageClient = store
	postPositionedLog(t, f, run, "two", 3)
	if store.calls != 0 {
		t.Errorf("a live Redis log made %d Stat calls", store.calls)
	}
	f.handler.storageClient = f.store
	completePlanLog(t, f, run)
	if got := storedText(t, f.store, models.RunLogKey(run.ID, "plan")); got != "\x02one\ntwo\n\x03" {
		t.Errorf("archived log = %q", got)
	}
}

func postPositionedLog(t *testing.T, f *logLifetimeFixture, run *models.Run, output string, offset int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	raw, err := json.Marshal(map[string]any{
		"runner_id": f.runnerA1.ID.String(), "stream": "plan", "output": output, "offset": offset,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Key", "a1")
	rec := httptest.NewRecorder()
	f.r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || ctx.Err() != nil {
		t.Fatalf("posting %q at offset %d: %d %s (context: %v)", output, offset, rec.Code, rec.Body, ctx.Err())
	}
}

func TestLogArchiveSweep_SealsFallbackAfterCompletionStorageError(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "completed"
		status := models.RunStatusPlannedAndFinished
		if canceled {
			name = "cancelled"
			status = models.RunStatusCancelled
		}
		t.Run(name, func(t *testing.T) {
			f := setupLogLifetime(t)
			run := f.seedRun(t, f.runnerA1)
			setPlanClaim(t, f, run)
			f.handler.logLimits = logbuffer.Limits{MaxBytes: 128, TailBytes: 64}
			f.redis.SetError("LOADING Redis is loading the dataset in memory")
			postPositionedLog(t, f, run, "head", 0)
			postPositionedLog(t, f, run, strings.Repeat("x", 256), 4)
			postPositionedLog(t, f, run, "last line", 260)
			f.redis.SetError("")
			now := time.Now()
			if err := f.db.Model(run).Updates(map[string]any{"status": status, "plan_completed_at": now, "completed_at": now}).Error; err != nil {
				t.Fatal(err)
			}
			f.handler.storageClient = unavailableLogStat{f.store}
			f.handler.finalizeCompletedClaim(t.Context(), completedClaim{
				kind: models.JobTypeTofuRun, id: run.ID, phase: "plan", cancelMarker: canceled, organization: f.orgA,
			})
			if _, size, err := f.buffer.Open(t.Context(), run.ID, "plan", 0, 0); err != nil || size != 0 {
				t.Errorf("completion created a Redis log of %d bytes: %v", size, err)
			}
			f.ago(t, run.ID, 3*time.Minute)
			f.redis.SetError("LOADING Redis is loading the dataset in memory")
			// A fresh sweeper has no in-memory state from the writer or completion.
			sweeper := &logarchive.Sweeper{DB: f.db, Store: f.store, Logs: f.buffer}
			if err := sweeper.Sweep(t.Context()); err == nil || !strings.Contains(err.Error(), "LOADING Redis") {
				t.Fatalf("sweeping with Redis unavailable: %v", err)
			}
			// Read the result before Redis returns, so this assertion depends
			// on the fallback retry running during the outage.
			api, owner := logReaderAPI(t, f, "plan")
			got := authzRequest(t, api, http.MethodGet, "/api/v2/runs/"+run.ID+"/logs/plan", owner, nil)
			want := "\x02head\n\n[stackweaver: 257 bytes of output were dropped; the end of the output follows]\nlast line\n"
			if canceled {
				want += "\n" + cancelMarker + "\n"
			}
			want += "\x03"
			if got.Code != http.StatusOK || got.Body.String() != want {
				t.Errorf("reading the sealed fallback: %d %q, want %q", got.Code, got.Body, want)
			}
			f.redis.SetError("")
			if err := sweeper.Sweep(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := storedText(t, f.store, models.RunLogKey(run.ID, "plan")); got != want {
				t.Errorf("log after a second sweep = %q, want %q", got, want)
			}
		})
	}
}
