// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Run now and the reasons to skip an occurrence (late and overlapping schedule occurrences, D1 and
// D2): a user's Run now is never skipped, and the jobs it starts skip no timed occurrence.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestScheduleRunNowSkips

//go:build integration

package ansible

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest/testschema"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// scheduleJobs counts the schedule's jobs, those a Run now started and those of a timed occurrence.
func (f *errorEnvelopeFixture) scheduleJobs(t *testing.T, id string) (runNow, timed int) {
	t.Helper()
	var jobs []models.AnsibleJob
	if err := f.db.Where("schedule_id = ?", id).Find(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	for i := range jobs {
		if jobs[i].ScheduledFor == nil {
			runNow++
		} else {
			timed++
		}
	}
	return runNow, timed
}

// wantNoSkip checks that the schedule never skipped an occurrence.
func (f *errorEnvelopeFixture) wantNoSkip(t *testing.T, id string) {
	t.Helper()
	var skips int64
	if err := f.db.Model(&models.AnsibleScheduleSkip{}).Where("schedule_id = ?", id).Count(&skips).Error; err != nil {
		t.Fatal(err)
	}
	if row := f.scheduleRow(t, id); skips != 0 || row.LastSkippedAt != nil {
		t.Errorf("the schedule has %d skips, the last at %v, want none", skips, row.LastSkippedAt)
	}
}

// tickUntil runs the scheduler, which ticks when it starts, until done.
func (f *errorEnvelopeFixture) tickUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	f.schedules.schedulerService.Start()
	defer f.schedules.schedulerService.Stop()
	for deadline := time.Now().Add(20 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the scheduler did not get to: %s", what)
		}
	}
}

// AC-07: Run now starts a job whatever the limit, while an occurrence waits, and again and again; and
// its waiting jobs do not make a timed occurrence skip.
func TestScheduleRunNowSkips_NothingAndCausesNone(t *testing.T) {
	// The scheduler acts on every organization of its database, so it gets one of the test's own.
	f := setupErrorEnvelopeOn(t, testschema.Throwaway(t, "runnow_", nil))
	id := f.scheduleID
	runNow := func(t *testing.T, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/ansible/schedules/"+id+"/actions/run-now", http.NoBody)
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		if f.router.ServeHTTP(rec, req); rec.Code != http.StatusOK {
			t.Fatalf("Run now answered %d %s", rec.Code, rec.Body)
		}
		if got, _ := f.scheduleJobs(t, id); got != want {
			t.Fatalf("Run now left %d jobs, want %d", got, want)
		}
		f.wantNoSkip(t, id)
	}

	overdue := time.Now().Add(-3 * time.Hour).Truncate(time.Second)
	f.setTiming(t, id, map[string]any{"next_run_at": overdue})
	runNow(t, 1)
	if next := f.scheduleRow(t, id).NextRunAt; next == nil || !next.Equal(overdue) {
		t.Errorf("Run now moved the next run to %v, want %v", next, overdue)
	}

	schedule := uuid.MustParse(id)
	waiting := f.insertJob(t, &schedule, &overdue)
	if err := f.db.Model(&waiting).Update("status", models.AnsibleJobStatusPending).Error; err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		runNow(t, 2+i)
	}

	// Only the jobs of Run now wait, held or queued, when the next occurrence comes due.
	if err := f.db.Delete(&waiting).Error; err != nil {
		t.Fatal(err)
	}
	due := time.Now().Add(-time.Second)
	f.setTiming(t, id, map[string]any{"next_run_at": due})
	f.tickUntil(t, "the due occurrence", func() bool {
		next := f.scheduleRow(t, id)
		return next.NextRunAt != nil && next.NextRunAt.After(time.Now()) && next.RunCount == 5
	})
	if _, timed := f.scheduleJobs(t, id); timed != 1 {
		t.Errorf("the timed occurrence started %d jobs while only Run now jobs wait, want 1", timed)
	}
	f.wantNoSkip(t, id)
}
