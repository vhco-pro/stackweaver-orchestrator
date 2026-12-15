// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Schedule edits, enables and disables run under the schedule's lock and write only their own
// columns (#1322): an edit never re-enables a schedule someone just disabled, and an enable never
// puts back an expression someone just changed.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestScheduleUpdate'

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

func (f *requestContractFixture) storedSchedule(t *testing.T) models.AnsibleSchedule {
	t.Helper()
	var row models.AnsibleSchedule
	if err := f.db.First(&row, "id = ?", f.scheduleID).Error; err != nil {
		t.Fatalf("reading the schedule: %v", err)
	}
	return row
}

// scheduleRowExcept is the stored schedule as JSON without the named columns, to compare what an
// action left alone.
func (f *requestContractFixture) scheduleRowExcept(t *testing.T, columns ...string) string {
	t.Helper()
	q := "SELECT (to_jsonb(s)"
	for _, c := range columns {
		q += " - '" + c + "'"
	}
	q += ")::text FROM ansible_schedules s WHERE id = ?"
	var row string
	if err := f.db.Raw(q, f.scheduleID).Scan(&row).Error; err != nil {
		t.Fatalf("reading the schedule row: %v", err)
	}
	return row
}

func (f *requestContractFixture) patchSchedule(t *testing.T, attrs string) (int, []byte) {
	t.Helper()
	code, _, body := f.call(t, http.MethodPatch, "/ansible/schedules/"+f.scheduleID,
		`{"data":{"type":"schedules","attributes":`+attrs+`}}`)
	return code, body
}

// wantNextRunAt checks next_run_at is the next hour:00 UTC after now.
func wantNextRunAt(t *testing.T, got *time.Time, hour int) {
	t.Helper()
	if got == nil {
		t.Fatalf("next_run_at is NULL, want the next %02d:00 UTC", hour)
	}
	now := time.Now().UTC()
	want := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, time.UTC)
	if !want.After(now) {
		want = want.AddDate(0, 0, 1)
	}
	if !got.UTC().Equal(want) {
		t.Errorf("next_run_at %v, want %v", got.UTC(), want)
	}
}

// AC-04: a rename behind a concurrent disable leaves the schedule disabled and its cursor as it was.
func TestScheduleUpdate_ARenameKeepsAConcurrentDisable(t *testing.T) {
	f := setupRequestContract(t)
	before := f.storedSchedule(t)

	holder := holdRow(t, f.db, "ansible_schedules", f.scheduleID, "status = 'disabled'")
	var code int
	var body []byte
	done := inBackground(func() { code, body = f.patchSchedule(t, `{"name":"renamed behind a disable"}`) })
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	row := f.storedSchedule(t)
	if row.Status != models.ScheduleStatusDisabled {
		t.Errorf("status %q, want disabled kept from the concurrent writer", row.Status)
	}
	if row.Name != "renamed behind a disable" {
		t.Errorf("name %q, want the rename", row.Name)
	}
	if (row.NextRunAt == nil) != (before.NextRunAt == nil) || (row.NextRunAt != nil && !row.NextRunAt.Equal(*before.NextRunAt)) {
		t.Errorf("next_run_at %v, want unchanged %v", row.NextRunAt, before.NextRunAt)
	}
}

// AC-04: an expression change behind a concurrent disable stays disabled and computes its cursor
// from the new expression.
func TestScheduleUpdate_AnExpressionChangeKeepsAConcurrentDisable(t *testing.T) {
	f := setupRequestContract(t)

	holder := holdRow(t, f.db, "ansible_schedules", f.scheduleID, "status = 'disabled'")
	var code int
	var body []byte
	done := inBackground(func() { code, body = f.patchSchedule(t, `{"cron-expression":"0 3 * * *"}`) })
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	row := f.storedSchedule(t)
	if row.Status != models.ScheduleStatusDisabled {
		t.Errorf("status %q, want disabled", row.Status)
	}
	if row.CronExpression != "0 3 * * *" {
		t.Errorf("cron %q, want 0 3 * * *", row.CronExpression)
	}
	wantNextRunAt(t, row.NextRunAt, 3)
}

// AC-04 (R-4 F-07): a PATCH that resends a due schedule's stored expression and zone keeps its
// cursor, so a retried request never moves the due occurrence past its tick.
func TestScheduleUpdate_ResendingTheStoredTimingKeepsTheCursor(t *testing.T) {
	f := setupRequestContract(t)
	due := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	if err := f.db.Exec("UPDATE ansible_schedules SET next_run_at = ? WHERE id = ?", due, f.scheduleID).Error; err != nil {
		t.Fatal(err)
	}
	before := f.storedSchedule(t)

	code, body := f.patchSchedule(t, `{"cron-expression":"`+before.CronExpression+`","timezone":"`+before.Timezone+`"}`)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	if row := f.storedSchedule(t); row.NextRunAt == nil || !row.NextRunAt.Equal(due) {
		t.Errorf("next_run_at %v after resending the stored timing, want the due %v", row.NextRunAt, due)
	}
}

// AC-05 (R-4 F-08): enable and disable answer with the schedule their own transaction stored, with
// no read of it after the commit.
func TestScheduleUpdate_ActionsAnswerFromTheirOwnTransaction(t *testing.T) {
	f := setupRequestContract(t)
	reads := watchReadsAfterWrite(t, f.db, "ansible_schedules")
	for _, action := range []struct{ path, want string }{{"disable", "disabled"}, {"enable", "enabled"}} {
		reads.reset()
		code, _, body := f.call(t, http.MethodPost, "/ansible/schedules/"+f.scheduleID+"/actions/"+action.path, "")
		if code != http.StatusOK {
			t.Fatalf("%s = %d (%s)", action.path, code, body)
		}
		if !strings.Contains(string(body), `"status":"`+action.want+`"`) {
			t.Errorf("%s answered %s, want status %s", action.path, body, action.want)
		}
		if n := reads.count(); n != 0 {
			t.Errorf("%s: %d read(s) of the schedule after its write, outside the transaction; want none", action.path, n)
		}
	}
}

// AC-05: an enable behind a concurrent expression change keeps the new expression and computes
// its cursor from it; enable and disable change only their own columns.
func TestScheduleUpdate_EnableKeepsAConcurrentExpression(t *testing.T) {
	f := setupRequestContract(t)
	if err := f.db.Exec("UPDATE ansible_schedules SET status = 'disabled' WHERE id = ?", f.scheduleID).Error; err != nil {
		t.Fatal(err)
	}

	holder := holdRow(t, f.db, "ansible_schedules", f.scheduleID, "cron_expression = '0 4 * * *'")
	var code int
	var body []byte
	done := inBackground(func() {
		code, _, body = f.call(t, http.MethodPost, "/ansible/schedules/"+f.scheduleID+"/actions/enable", "")
	})
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("enable = %d (%s)", code, body)
	}
	row := f.storedSchedule(t)
	if row.Status != models.ScheduleStatusEnabled || row.CronExpression != "0 4 * * *" {
		t.Errorf("status %q cron %q, want enabled with the concurrent 0 4 * * *", row.Status, row.CronExpression)
	}
	wantNextRunAt(t, row.NextRunAt, 4)

	untouched := f.scheduleRowExcept(t, "status", "updated_at")
	if code, _, body := f.call(t, http.MethodPost, "/ansible/schedules/"+f.scheduleID+"/actions/disable", ""); code != http.StatusOK {
		t.Fatalf("disable = %d (%s)", code, body)
	}
	if got := f.scheduleRowExcept(t, "status", "updated_at"); got != untouched {
		t.Errorf("disable changed more than status and updated_at:\n before %s\n after  %s", untouched, got)
	}
	if row := f.storedSchedule(t); row.Status != models.ScheduleStatusDisabled {
		t.Errorf("status %q after disable", row.Status)
	}

	untouched = f.scheduleRowExcept(t, "status", "next_run_at", "updated_at")
	if code, _, body := f.call(t, http.MethodPost, "/ansible/schedules/"+f.scheduleID+"/actions/enable", ""); code != http.StatusOK {
		t.Fatalf("enable = %d (%s)", code, body)
	}
	if got := f.scheduleRowExcept(t, "status", "next_run_at", "updated_at"); got != untouched {
		t.Errorf("enable changed more than status, next_run_at and updated_at:\n before %s\n after  %s", untouched, got)
	}
}
