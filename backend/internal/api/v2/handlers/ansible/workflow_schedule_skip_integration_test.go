// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

// AC-11: a schedule says when and why it last skipped an occurrence to a caller who may read the
// workflow's runs, and to no other.
func TestWorkflowSchedule_ASkipNeedsReadOnTheWorkflow(t *testing.T) {
	f := setupScheduleRuns(t)
	members := []string{"last-skipped-at", "last-skip-reason"}
	wantAbsent := func(t *testing.T, what string, r rawResource) {
		t.Helper()
		for _, name := range members {
			if got, ok := r.Attributes[name]; ok {
				t.Errorf("%s has %s %s, want it absent", what, name, got)
			}
		}
	}
	wantAbsent(t, "a schedule that skipped nothing", f.getSchedule(t, f.owner.ID))

	skipped := time.Now().Truncate(time.Second)
	if err := f.db.Model(f.schedule).Updates(map[string]any{"last_skipped_at": skipped, "last_skip_reason": models.ScheduleSkipQueueFull}).Error; err != nil {
		t.Fatal(err)
	}
	for where, read := range map[string]func(*testing.T, uuid.UUID) rawResource{"get": f.getSchedule, "list": f.listedSchedule} {
		for what, user := range map[string]uuid.UUID{"the owner": f.owner.ID, "a template reader": f.templateReader} {
			got := read(t, user).Attributes
			if at, reason := text(got["last-skipped-at"]), text(got["last-skip-reason"]); at != jsonapi.FormatTime(skipped) || reason != "queue_full" {
				t.Errorf("the %s of %s says skipped at %q for %q, want %q for queue_full", where, what, at, reason, jsonapi.FormatTime(skipped))
			}
		}
		wantAbsent(t, "the "+where+" of a caller without read on the workflow", read(t, f.inventoryReader))
	}
}

// AC-11: Run now queues behind a run and answers a full queue as a launch does.
func TestWorkflowSchedule_RunNowQueuesUntilTheQueueIsFull(t *testing.T) {
	f := setupScheduleRuns(t)
	if err := f.db.Model(f.workflow).Update("allow_simultaneous", false).Error; err != nil {
		t.Fatal(err)
	}
	for i := range 21 {
		want := models.WorkflowRunPending
		if i == 0 {
			want = models.WorkflowRunRunning
		}
		if got := text(f.runNow(t, f.owner.ID).Attributes["last-run-status"]); got != want {
			t.Fatalf("Run now %d recorded a run that is %q, want %q", i+1, got, want)
		}
	}
	stored := func() models.AnsibleSchedule {
		var row models.AnsibleSchedule
		if err := f.db.First(&row, "id = ?", f.schedule.ID).Error; err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := stored()
	rec := f.post("/ansible/schedules/"+f.schedule.ID.String()+"/actions/run-now", f.owner.ID)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "20 runs waiting") {
		t.Errorf("Run now at a full queue answered %d %s, want 409 that names the 20 waiting runs", rec.Code, rec.Body)
	}
	if after := stored(); before.RunCount != 21 || !reflect.DeepEqual(after, before) {
		t.Errorf("the refused Run now changed the schedule from %+v to %+v", before, after)
	}
}
