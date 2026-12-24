// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/redis/go-redis/v9"
)

func (f *logLifetimeFixture) sweeper(t *testing.T, store storage.Client) *logarchive.Sweeper {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: f.redis.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return &logarchive.Sweeper{DB: f.db, Logs: logbuffer.NewRedisLogBuffer(client), Store: store}
}

// ago moves the times a sweep judges a run by into the past.
func (f *logLifetimeFixture) ago(t *testing.T, runID string, d time.Duration) {
	t.Helper()
	at := time.Now().Add(-d)
	if err := f.db.Model(&models.Run{}).Where("id = ?", runID).UpdateColumn("updated_at", at).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Run{}).Where("id = ? AND plan_completed_at IS NOT NULL", runID).UpdateColumn("plan_completed_at", at).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *logLifetimeFixture) streamPlan(t *testing.T) *models.Run {
	t.Helper()
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(run).Updates(map[string]any{
		"dispatched_at": time.Now(), "claimed_phase": "plan", "claimed_run_type": "plan", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code := postOutput(t, f.r, f.runnerA1.ID.String(), run.ID, "plan", "one\n"); code != http.StatusOK {
		t.Fatalf("output: %d", code)
	}
	return run
}

type brokenStore struct{ storage.Client }

func (brokenStore) PutStream(context.Context, string, io.Reader, int64) error {
	return errors.New("storage is down")
}

// A run that ended without a completion report keeps its log: the sweep archives it, once the phase
// has been over for a while and not before.
func TestLogArchiveSweep_ArchivesARunThatNeverReported(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.streamPlan(t)
	archive := models.RunPartialLogKey(run.ID, "plan")
	s := f.sweeper(t, f.store)
	sweep := func() {
		t.Helper()
		if err := s.Sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	absent := func(when string) {
		t.Helper()
		if _, err := f.store.Get(t.Context(), archive); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("the log of a run %s was archived: %v", when, err)
		}
	}

	f.ago(t, run.ID, time.Hour)
	sweep()
	absent("that is planning")

	if ok, err := repository.NewRunRepository(f.db).MarkAsFailed(run.ID, models.RunStatusPlanning, "timed out"); err != nil || !ok {
		t.Fatalf("failing the run: %t, %v", ok, err)
	}
	sweep()
	absent("that ended just now")

	f.ago(t, run.ID, 3*time.Minute)
	sweep()
	if got, want := storedText(t, f.store, archive), logbuffer.MarkerSTX+"one\n"+logbuffer.MarkerETX; got != want {
		t.Errorf("archived log = %q, want %q", got, want)
	}
}

// A plan whose log could not be archived when it completed is archived by the sweep, while the run
// waits for its apply.
func TestLogArchiveSweep_RetriesAFailedArchive(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.streamPlan(t)
	client := redis.NewClient(&redis.Options{Addr: f.redis.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	h := &RunnerAgentHandler{db: f.db, storageClient: brokenStore{f.store}}
	h.SetLogBuffer(logbuffer.NewRedisLogBuffer(client))
	h.finalizeCompletedClaim(t.Context(), completedClaim{kind: models.JobTypeTofuRun, id: run.ID, phase: "plan"})
	if err := f.db.Model(run).Updates(map[string]any{"status": models.RunStatusPlanned, "plan_completed_at": time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	f.ago(t, run.ID, 3*time.Minute)

	if err := f.sweeper(t, brokenStore{f.store}).Sweep(t.Context()); err == nil {
		t.Error("a sweep that could not archive a log reported no error")
	}
	if err := f.sweeper(t, f.store).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, want := storedText(t, f.store, models.RunLogKey(run.ID, "plan")), logbuffer.MarkerSTX+"one\n"+logbuffer.MarkerETX; got != want {
		t.Errorf("archived log = %q, want %q", got, want)
	}
}

// The caller of a completion may stop waiting for the answer. The log is archived all the same.
func TestJobComplete_ArchivesTheLogOfACallerThatLeft(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.streamPlan(t)
	client := redis.NewClient(&redis.Options{Addr: f.redis.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	h := &RunnerAgentHandler{db: f.db, storageClient: f.store}
	h.SetLogBuffer(logbuffer.NewRedisLogBuffer(client))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h.finalizeCompletedClaim(ctx, completedClaim{kind: models.JobTypeTofuRun, id: run.ID, phase: "plan"})
	if got, want := storedText(t, f.store, models.RunLogKey(run.ID, "plan")), logbuffer.MarkerSTX+"one\n"+logbuffer.MarkerETX; got != want {
		t.Errorf("archived log = %q, want %q", got, want)
	}
}

// A sweep between two attempts of an apply does not cost the second attempt its output.
func TestLogArchiveSweep_LetsARequeuedApplyGoOn(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.seedRun(t, f.runnerA1)
	applying := map[string]any{
		"status": models.RunStatusApplying, "runner_id": f.runnerA1.ID, "dispatched_at": time.Now(),
		"operation": models.RunOperationPlanAndApply, "claimed_phase": "apply", "phase_attempt": 1,
	}
	attempt := func(text string) {
		t.Helper()
		if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(applying).Error; err != nil {
			t.Fatal(err)
		}
		if code := postOutput(t, f.r, f.runnerA1.ID.String(), run.ID, "apply", text); code != http.StatusOK {
			t.Fatalf("output %q: %d", text, code)
		}
	}
	lose := func() {
		t.Helper()
		runners := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID)
		if err := runners.Update("status", models.RunnerStatusOffline).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := repository.NewRunnerRepository(f.db).ApplyLostLauncherOutcomeFor([]uuid.UUID{f.runnerA1.ID}); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("status", models.RunnerStatusOnline).Error; err != nil {
			t.Fatal(err)
		}
		f.ago(t, run.ID, 3*time.Minute)
		if err := f.sweeper(t, f.store).Sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	archived := func(want string) {
		t.Helper()
		if got := storedText(t, f.store, models.RunPartialLogKey(run.ID, "apply")); got != logbuffer.MarkerSTX+want+logbuffer.MarkerETX {
			t.Fatalf("archived log = %q, want %q", got, want)
		}
	}

	attempt("first\n")
	lose()
	archived("first\n")
	if ok, err := repository.NewRunRepository(f.db).RequeueLostApply(run.ID); err != nil || !ok {
		t.Fatalf("re-queuing: %t, %v", ok, err)
	}
	applying["attempt"], applying["phase_attempt"] = 2, 2
	attempt("second\n")
	lose()
	archived("first\nsecond\n")
}

// The tasks after an apply can hold a run for days. The log of its apply is archived meanwhile.
func TestLogArchiveSweep_ArchivesAnApplyBeforeItsTasksEnd(t *testing.T) {
	f := setupLogLifetime(t)
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(run).Updates(map[string]any{
		"status": models.RunStatusApplying, "operation": models.RunOperationPlanAndApply,
		"dispatched_at": time.Now(), "claimed_phase": "apply", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code := postOutput(t, f.r, f.runnerA1.ID.String(), run.ID, "apply", "one\n"); code != http.StatusOK {
		t.Fatalf("output: %d", code)
	}
	client := redis.NewClient(&redis.Options{Addr: f.redis.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	if err := logbuffer.NewRedisLogBuffer(client).Finalize(t.Context(), run.ID, "apply"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(run).Update("status", models.RunStatusPostApplyRunning).Error; err != nil {
		t.Fatal(err)
	}
	f.ago(t, run.ID, 3*time.Minute)
	if err := f.sweeper(t, f.store).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, want := storedText(t, f.store, models.RunLogKey(run.ID, "apply")), logbuffer.MarkerSTX+"one\n"+logbuffer.MarkerETX; got != want {
		t.Errorf("archived log = %q, want %q", got, want)
	}
}

// deletingStore runs before while a log is on its way to storage.
type deletingStore struct {
	*snapshotStore
	before func()
}

func (s deletingStore) PutStream(ctx context.Context, key string, r io.Reader, size int64) error {
	s.before()
	return s.snapshotStore.PutStream(ctx, key, r, size)
}

// A log that reaches storage after its run was deleted is removed, by the sweep and by a completion.
func TestLogArchive_LeavesNothingOfADeletedRun(t *testing.T) {
	for _, by := range []string{"sweep", "completion"} {
		t.Run(by, func(t *testing.T) {
			f := setupLogLifetime(t)
			run := f.streamPlan(t)
			store := deletingStore{f.store, func() {
				if err := f.db.Delete(&models.Run{}, "id = ?", run.ID).Error; err != nil {
					t.Error(err)
				}
			}}
			if by == "sweep" {
				if err := f.db.Model(run).Update("status", models.RunStatusErrored).Error; err != nil {
					t.Fatal(err)
				}
				f.ago(t, run.ID, 3*time.Minute)
				if err := f.sweeper(t, store).Sweep(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				client := redis.NewClient(&redis.Options{Addr: f.redis.Addr()})
				t.Cleanup(func() { _ = client.Close() })
				h := &RunnerAgentHandler{db: f.db, storageClient: store}
				h.SetLogBuffer(logbuffer.NewRedisLogBuffer(client))
				h.finalizeCompletedClaim(t.Context(), completedClaim{kind: models.JobTypeTofuRun, id: run.ID, phase: "plan"})
			}
			left, err := f.store.List(t.Context(), models.RunStoragePrefix(run.ID))
			if err != nil || len(left) != 0 {
				t.Errorf("left in storage: %v, %v", left, err)
			}
		})
	}
}
