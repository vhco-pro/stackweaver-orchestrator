// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Who sees a schedule's skipped occurrences (late and overlapping schedule occurrences, D4): on a
// workflow schedule a caller who may read the workflow's runs, on any other type every caller who may
// read the schedule.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestScheduleSkipVisibility

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// readSchedule reads the schedule as user on the get and from the list.
func (f *scheduleRunsFixture) readSchedule(t *testing.T, id string, user uuid.UUID) map[string]rawResource {
	t.Helper()
	out := map[string]rawResource{"get": decodeData[rawResource](t, f.get(t, "/ansible/schedules/"+id, user), http.StatusOK)}
	for _, r := range decodeData[[]rawResource](t, f.get(t, "/organizations/"+f.orgName+"/ansible/schedules?page[size]=100", user), http.StatusOK) {
		if r.ID == id {
			out["list"] = r
		}
	}
	if _, ok := out["list"]; !ok {
		t.Fatalf("the list has no schedule %s", id)
	}
	return out
}

func wantSkipVisible(t *testing.T, where string, r rawResource, reason string) {
	t.Helper()
	var runs []ScheduleRunJSON
	var counts ScheduleRunCountsJSON
	if err := json.Unmarshal(r.Attributes["recent-runs"], &runs); err != nil {
		t.Fatalf("%s: recent-runs is %s: %v", where, r.Attributes["recent-runs"], err)
	}
	if err := json.Unmarshal(r.Attributes["recent-run-counts"], &counts); err != nil {
		t.Fatalf("%s: recent-run-counts is %s: %v", where, r.Attributes["recent-run-counts"], err)
	}
	if len(runs) != 1 || runs[0].Kind != "skipped" || runs[0].Reason != reason || counts.Skipped != 1 {
		t.Errorf("%s: the recent runs are %+v with counts %+v, want one skip for %s", where, runs, counts, reason)
	}
	if text(r.Attributes["last-skip-reason"]) != reason || text(r.Attributes["last-skipped-at"]) == "" {
		t.Errorf("%s: the last skip is %s at %s, want %s", where, r.Attributes["last-skip-reason"], r.Attributes["last-skipped-at"], reason)
	}
	if got := string(r.Attributes["last-occurrence-skipped"]); got != "true" {
		t.Errorf("%s: last-occurrence-skipped is %q, want true", where, got)
	}
}

func wantSkipWithheld(t *testing.T, where string, r rawResource) {
	t.Helper()
	for _, name := range append([]string{"last-skipped-at", "last-skip-reason", "last-occurrence-skipped"}, historyMembers...) {
		if got, ok := r.Attributes[name]; ok {
			t.Errorf("%s: %s is %s, want it absent", where, name, got)
		}
	}
}

// AC-12: a workflow schedule's skips need read on the workflow's runs.
func TestScheduleSkipVisibility_AWorkflowScheduleNeedsReadOnTheWorkflow(t *testing.T) {
	f := setupScheduleRuns(t)
	skipOccurrence(t, f.db, f.schedule.ID, time.Hour, time.Now().Add(-3*time.Hour), models.ScheduleSkipLate)
	id := f.schedule.ID.String()
	for who, user := range map[string]uuid.UUID{"the owner": f.owner.ID, "a template reader": f.templateReader} {
		for where, r := range f.readSchedule(t, id, user) {
			wantSkipVisible(t, where+" by "+who, r, "late")
		}
	}
	for where, r := range f.readSchedule(t, id, f.inventoryReader) {
		wantSkipWithheld(t, where+" by a caller without read on the workflow", r)
	}

	// A deleted workflow leaves no project to check read on.
	if err := f.db.Delete(&models.AnsibleWorkflow{}, "id = ?", f.workflow.ID).Error; err != nil {
		t.Fatal(err)
	}
	for where, r := range f.readSchedule(t, id, f.owner.ID) {
		wantSkipWithheld(t, where+" by the owner after the workflow was deleted", r)
	}
}

// AC-12: the skips of any other type come with the schedule, as its runs do.
func TestScheduleSkipVisibility_OtherTypesComeWithTheSchedule(t *testing.T) {
	f := setupScheduleRuns(t)
	for kind, id := range map[string]string{"job_template": f.scheduleID, "inventory_source": f.enabledSourceSchedule} {
		skipOccurrence(t, f.db, uuid.MustParse(id), time.Hour, time.Now().Add(-3*time.Hour), models.ScheduleSkipLate)
		for who, user := range map[string]uuid.UUID{"the owner": f.owner.ID, "an inventory reader": f.inventoryReader} {
			for where, r := range f.readSchedule(t, id, user) {
				wantSkipVisible(t, kind+" "+where+" by "+who, r, "late")
			}
		}
	}
}
