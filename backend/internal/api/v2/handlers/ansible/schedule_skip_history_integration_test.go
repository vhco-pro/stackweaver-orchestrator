// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The skipped occurrences in a schedule's recent runs (late and overlapping schedule occurrences, D4).
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestScheduleSkipHistory

//go:build integration

package ansible

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// skipOccurrence records that the schedule skipped the occurrence that was due at due, age ago.
func skipOccurrence(t *testing.T, db *gorm.DB, schedule uuid.UUID, age time.Duration, due time.Time, reason string) time.Time {
	t.Helper()
	at := time.Now().Add(-age).Truncate(time.Second)
	if err := repository.RecordScheduleSkip(db, models.AnsibleScheduleSkip{ScheduleID: schedule, ScheduledFor: due, SkippedAt: at, Reason: reason}); err != nil {
		t.Fatal(err)
	}
	return at
}

// AC-11: a skip is an entry of its own at the time it was skipped, between the runs, also for a slot
// that was due before the window, and it is no failure.
func TestScheduleSkipHistory_SkipsAreAmongTheRuns(t *testing.T) {
	f := setupErrorEnvelope(t)
	s := uuid.MustParse(f.scheduleID)
	failed := f.runJob(t, s, 3*time.Hour, models.AnsibleJobStatusFailed, nil, 0, 0)
	longAgo := time.Now().AddDate(0, 0, -5).Truncate(time.Second)
	late := skipOccurrence(t, f.db, s, 2*time.Hour, longAgo, models.ScheduleSkipLate)
	ran := f.runJob(t, s, time.Hour, models.AnsibleJobStatusSuccessful, nil, 0, 0)
	queuedDue := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
	queued := skipOccurrence(t, f.db, s, 30*time.Minute, queuedDue, models.ScheduleSkipPreviousQueued)
	// Skipped before the window, and of another schedule.
	skipOccurrence(t, f.db, s, 25*time.Hour, longAgo, models.ScheduleSkipLate)
	skipOccurrence(t, f.db, uuid.MustParse(f.enabledSourceSchedule), time.Hour, longAgo, models.ScheduleSkipLate)

	got := f.scheduleRuns(t, f.scheduleID)
	type entry struct{ kind, status, at, due, reason string }
	var entries []entry
	for _, run := range got.RecentRuns {
		e := entry{kind: run.Kind, status: run.Status, at: run.CreatedAt, reason: run.Reason}
		if run.ScheduledFor != nil {
			e.due = *run.ScheduledFor
		}
		if run.ID == "" || (run.Kind == "skipped" && run.FinishedAt != nil) {
			t.Errorf("the entry %+v has no id or has an end", run)
		}
		if run.Kind == "job" {
			e.at = run.ID // the time is the row's own; the id says which run it is
		}
		entries = append(entries, e)
	}
	want := []entry{
		{"skipped", "skipped", jsonapi.FormatTime(queued), jsonapi.FormatTime(queuedDue), "previous_occurrence_queued"},
		{"job", "successful", ran.ID.String(), "", ""},
		{"skipped", "skipped", jsonapi.FormatTime(late), jsonapi.FormatTime(longAgo), "late"},
		{"job", "failed", failed.ID.String(), "", ""},
	}
	if !slices.Equal(entries, want) {
		t.Errorf("the recent runs are\n%+v, want\n%+v", entries, want)
	}
	if c := got.RecentRunCounts; c.Skipped != 2 || c.Failed != 1 || c.Successful != 1 {
		t.Errorf("the counts are %+v, want 2 skipped, 1 failed and 1 successful", c)
	}
	if got.LatestFailure == nil || got.LatestFailure.ID != failed.ID.String() {
		t.Errorf("the latest failure is %+v, want job %s", got.LatestFailure, failed.ID)
	}
}

// AC-11: runs and skips share the newest 100 entries, and the counts cover the whole window.
func TestScheduleSkipHistory_ShareTheLimitWithTheRuns(t *testing.T) {
	f := setupErrorEnvelope(t)
	s := uuid.MustParse(f.scheduleID)
	oldest := f.runJob(t, s, 20*time.Hour, models.AnsibleJobStatusFailed, nil, 0, 0)
	for i := range 60 {
		age := time.Duration(120-2*i) * time.Minute
		f.runJob(t, s, age, models.AnsibleJobStatusSuccessful, nil, 0, 0)
		skipOccurrence(t, f.db, s, age-time.Minute, time.Now(), models.ScheduleSkipPreviousQueued)
	}
	got := f.scheduleRuns(t, f.scheduleID)
	skipped := 0
	for i, run := range got.RecentRuns {
		if run.Kind == "skipped" {
			skipped++
		}
		if i > 0 && got.RecentRuns[i-1].CreatedAt < run.CreatedAt {
			t.Errorf("entry %d is newer than the one before it", i)
		}
	}
	if len(got.RecentRuns) != 100 || skipped != 50 || !got.RecentRunsTruncated {
		t.Errorf("%d entries with %d skips, truncated %v; want 100 with 50, truncated", len(got.RecentRuns), skipped, got.RecentRunsTruncated)
	}
	if c := got.RecentRunCounts; c.Skipped != 60 || c.Successful != 60 || c.Failed != 1 {
		t.Errorf("the counts are %+v, want 60 skipped, 60 successful and 1 failed", c)
	}
	if got.LatestFailure == nil || got.LatestFailure.ID != oldest.ID.String() {
		t.Errorf("the latest failure is %+v, want job %s", got.LatestFailure, oldest.ID)
	}
}

// A schedule that skips every minute fills the entries, and the counts still say that it ran.
func TestScheduleSkipHistory_ARunBehindAHundredSkips(t *testing.T) {
	f := setupErrorEnvelope(t)
	s := uuid.MustParse(f.scheduleID)
	f.runJob(t, s, 3*time.Hour, models.AnsibleJobStatusSuccessful, nil, 0, 0)
	for i := range 100 {
		skipOccurrence(t, f.db, s, time.Duration(i+1)*time.Minute, time.Now(), models.ScheduleSkipPreviousQueued)
	}
	got := f.scheduleRuns(t, f.scheduleID)
	for _, run := range got.RecentRuns {
		if run.Kind != "skipped" {
			t.Errorf("the entries have the %s %s, want the newest 100 skips alone", run.Kind, run.ID)
		}
	}
	if c := got.RecentRunCounts; len(got.RecentRuns) != 100 || !got.RecentRunsTruncated || c.Successful != 1 || c.Skipped != 100 {
		t.Errorf("%d entries, truncated %v, counts %+v; want 100, truncated, 1 successful and 100 skipped", len(got.RecentRuns), got.RecentRunsTruncated, c)
	}
}

// AC-09: the schedule says when and why it last skipped, and nothing before it ever did.
func TestScheduleSkipHistory_TheLastSkip(t *testing.T) {
	f := setupErrorEnvelope(t)
	got := f.scheduleRuns(t, f.scheduleID)
	if got.LastOccurrenceSkipped == nil || *got.LastOccurrenceSkipped {
		t.Errorf("last-occurrence-skipped of a schedule that skipped nothing is %v, want false", got.LastOccurrenceSkipped)
	}
	if got.LastSkippedAt != nil || got.LastSkipReason != nil || got.RecentRunCounts.Skipped != 0 {
		t.Errorf("a schedule that skipped nothing says %v for %v, %d skips", got.LastSkippedAt, got.LastSkipReason, got.RecentRunCounts.Skipped)
	}
	at := skipOccurrence(t, f.db, uuid.MustParse(f.scheduleID), time.Hour, time.Now(), models.ScheduleSkipLate)
	got = f.scheduleRuns(t, f.scheduleID)
	if got.LastSkippedAt == nil || *got.LastSkippedAt != jsonapi.FormatTime(at) || got.LastSkipReason == nil || *got.LastSkipReason != "late" {
		t.Errorf("the last skip is %v for %v, want %s for late", got.LastSkippedAt, got.LastSkipReason, jsonapi.FormatTime(at))
	}
}
