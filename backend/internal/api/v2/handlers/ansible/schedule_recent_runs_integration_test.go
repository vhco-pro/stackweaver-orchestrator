// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A schedule's recent-runs, recent-runs-truncated, recent-run-counts and latest-failure (the
// Schedules spec, S2 and AC-08): the runs it created in the last 24 hours, a sliced launch counted
// once by its first slice, syncs by their work item, followed syncs left out.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestScheduleRecentRuns

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

type scheduleAttrs struct {
	RecentRuns          []ScheduleRunJSON     `json:"recent-runs"`
	RecentRunsTruncated bool                  `json:"recent-runs-truncated"`
	RecentRunCounts     ScheduleRunCountsJSON `json:"recent-run-counts"`
	LatestFailure       *ScheduleFailureJSON  `json:"latest-failure"`
	LastRunFollowed     *bool                 `json:"last-run-followed"`
}

func (f *errorEnvelopeFixture) scheduleRuns(t *testing.T, id string) scheduleAttrs {
	t.Helper()
	rec := f.get(t, "/ansible/schedules/"+id, f.owner.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET schedule: %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct {
			Attributes scheduleAttrs `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Data.Attributes
}

// runJob writes one job of a schedule, aged by age, as a slice of group when group is set.
func (f *errorEnvelopeFixture) runJob(t *testing.T, schedule uuid.UUID, age time.Duration, status models.AnsibleJobStatus, group *uuid.UUID, slice, slices int) models.AnsibleJob {
	t.Helper()
	job := f.insertJob(t, &schedule, nil)
	updates := map[string]any{"created_at": time.Now().Add(-age), "status": status, "slice_number": slice, "slice_count": slices, "slice_group_id": group}
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Updates(updates).Error; err != nil {
		t.Fatal(err)
	}
	return job
}

func TestScheduleRecentRuns_Jobs(t *testing.T) {
	f := setupErrorEnvelope(t)
	s := uuid.MustParse(f.scheduleID)
	ok, fail := models.AnsibleJobStatusSuccessful, models.AnsibleJobStatusFailed

	// Inside and outside the window.
	inside := f.runJob(t, s, 23*time.Hour, ok, nil, 0, 0)
	f.runJob(t, s, 25*time.Hour, fail, nil, 0, 0)

	// A sliced launch with a pending slice, one with a failed slice, one with a slice missing, one
	// with canceled and successful slices.
	groups := map[string][]models.AnsibleJobStatus{
		"pending":  {ok, models.AnsibleJobStatusPending},
		"failed":   {ok, fail},
		"missing":  {ok},
		"canceled": {ok, models.AnsibleJobStatusCanceled},
	}
	want := map[string]string{"pending": "pending", "failed": "failed", "missing": "failed", "canceled": "failed"}
	firstOf := map[string]string{}
	age := 10 * time.Hour
	for name, statuses := range groups {
		g := uuid.New()
		for i, st := range statuses {
			job := f.runJob(t, s, age-time.Duration(i)*time.Second, st, &g, i+1, 2)
			if i == 0 {
				firstOf[name] = job.ID.String()
			}
		}
		age -= time.Minute
	}
	// A launch straddling the cutoff: its first slice is just outside, its second just inside.
	straddle := uuid.New()
	f.runJob(t, s, 24*time.Hour+time.Minute, ok, &straddle, 1, 2)
	straddleSecond := f.runJob(t, s, 24*time.Hour-time.Minute, ok, &straddle, 2, 2)
	// A manual relaunch of a scheduled slice keeps the group but carries no schedule.
	relaunched := f.insertJob(t, nil, nil)
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", relaunched.ID).Updates(map[string]any{"slice_group_id": straddle, "status": fail}).Error; err != nil {
		t.Fatal(err)
	}

	got := f.scheduleRuns(t, f.scheduleID)
	byID := map[string]ScheduleRunJSON{}
	for _, r := range got.RecentRuns {
		byID[r.ID] = r
		if r.Kind != "job" {
			t.Errorf("run %s kind %q, want job", r.ID, r.Kind)
		}
	}
	if len(got.RecentRuns) != 5 {
		t.Errorf("%d runs, want 5 (one job and four launches): %+v", len(got.RecentRuns), got.RecentRuns)
	}
	if _, ok := byID[inside.ID.String()]; !ok {
		t.Errorf("the run 23 h ago is missing")
	}
	if _, ok := byID[straddleSecond.ID.String()]; ok {
		t.Errorf("the launch straddling the cutoff is counted")
	}
	for name, id := range firstOf {
		if r, ok := byID[id]; !ok || r.Status != want[name] {
			t.Errorf("launch %s: %+v (listed %v), want status %s", name, r, ok, want[name])
		}
	}
	if c := got.RecentRunCounts; c.Successful != 1 || c.Pending != 1 || c.Failed != 3 {
		t.Errorf("counts %+v, want 1 successful, 1 pending, 3 failed", c)
	}
	for i := 1; i < len(got.RecentRuns); i++ {
		if got.RecentRuns[i-1].CreatedAt < got.RecentRuns[i].CreatedAt {
			t.Errorf("runs not newest first at %d", i)
		}
	}
	if got.LatestFailure == nil || got.LatestFailure.Kind != "job" {
		t.Errorf("latest failure %+v", got.LatestFailure)
	}
}

func TestScheduleRecentRuns_TruncationKeepsTheFailure(t *testing.T) {
	f := setupErrorEnvelope(t)
	s := uuid.MustParse(f.scheduleID)
	oldest := f.runJob(t, s, 20*time.Hour, models.AnsibleJobStatusFailed, nil, 0, 0)
	for i := range 100 {
		f.runJob(t, s, time.Duration(100-i)*time.Minute, models.AnsibleJobStatusSuccessful, nil, 0, 0)
	}
	got := f.scheduleRuns(t, f.scheduleID)
	if len(got.RecentRuns) != 100 || !got.RecentRunsTruncated {
		t.Errorf("%d runs, truncated %v; want 100 and true", len(got.RecentRuns), got.RecentRunsTruncated)
	}
	if got.RecentRunCounts.Successful != 100 || got.RecentRunCounts.Failed != 1 {
		t.Errorf("counts %+v, want 100 successful and 1 failed", got.RecentRunCounts)
	}
	if got.LatestFailure == nil || got.LatestFailure.ID != oldest.ID.String() {
		t.Errorf("latest failure %+v, want %s", got.LatestFailure, oldest.ID)
	}
}

func TestScheduleRecentRuns_SyncsAndWorkflows(t *testing.T) {
	f := setupErrorEnvelope(t)
	s := uuid.MustParse(f.enabledSourceSchedule)
	item := func(t *testing.T, scheduleID *uuid.UUID, status string, age time.Duration) models.WorkItem {
		t.Helper()
		src := uuid.MustParse(f.sourceID)
		inv := uuid.MustParse(f.inventoryID)
		w := models.WorkItem{
			ID: fmt.Sprintf("wi-recent-%s", uuid.NewString()[:12]), OrganizationID: f.orgID, ProjectID: &f.projectID,
			Kind: models.WorkItemDynamicSourceSync, InventoryID: &inv, InventorySourceID: &src, TriggeredBy: "schedule",
			ScheduleID: scheduleID, Status: status, CreatedAt: time.Now().Add(-age),
		}
		if err := f.db.Create(&w).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", w.ID).Delete(&models.WorkItem{}) })
		return w
	}
	queued := item(t, &s, models.WorkItemStatusPending, time.Hour)
	got := f.scheduleRuns(t, f.enabledSourceSchedule)
	if len(got.RecentRuns) != 1 || got.RecentRuns[0].ID != queued.ID || got.RecentRuns[0].Kind != "inventory-sync" || got.RecentRuns[0].Status != "pending" {
		t.Fatalf("queued: %+v", got.RecentRuns)
	}
	// A launcher claims it: the history row attaches and the run keeps its place.
	syncRun := uuid.New()
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", queued.ID).Updates(map[string]any{"status": models.WorkItemStatusRunning, "sync_run_id": syncRun}).Error; err != nil {
		t.Fatal(err)
	}
	canceled := item(t, &s, models.WorkItemStatusCanceled, 30*time.Minute)
	item(t, nil, models.WorkItemStatusFailed, 10*time.Minute) // followed or manual: not this schedule's
	got = f.scheduleRuns(t, f.enabledSourceSchedule)
	if len(got.RecentRuns) != 2 || got.RecentRuns[0].ID != canceled.ID || got.RecentRuns[0].Status != "canceled" ||
		got.RecentRuns[1].ID != queued.ID || got.RecentRuns[1].Status != "running" {
		t.Errorf("after claim and cancel: %+v", got.RecentRuns)
	}
	if got.RecentRunCounts.Running != 1 || got.RecentRunCounts.Canceled != 1 || got.LatestFailure != nil {
		t.Errorf("counts %+v, latest failure %+v", got.RecentRunCounts, got.LatestFailure)
	}

	// A workflow schedule has none, and the attributes are present, empty.
	other := models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: f.orgID, Name: "recent-wf-" + uuid.NewString()[:8], Type: models.ScheduleTypeWorkflow,
		Status: models.ScheduleStatusEnabled, CronExpression: "0 2 * * *", Timezone: "UTC",
	}
	if err := f.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.AnsibleSchedule{}) })
	got = f.scheduleRuns(t, other.ID.String())
	if got.RecentRuns == nil || len(got.RecentRuns) != 0 || got.RecentRunsTruncated || got.RecentRunCounts != (ScheduleRunCountsJSON{}) || got.LatestFailure != nil {
		t.Errorf("workflow schedule: %+v", got)
	}

	// The list carries the same attributes.
	rec := f.get(t, "/organizations/"+f.orgName+"/ansible/schedules?page[size]=100", f.owner.ID)
	var list struct {
		Data []struct {
			ID         string        `json:"id"`
			Attributes scheduleAttrs `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, d := range list.Data {
		if d.ID == f.enabledSourceSchedule && len(d.Attributes.RecentRuns) != 2 {
			t.Errorf("list: %+v", d.Attributes)
		}
	}
}

// TestScheduleLastRunFollowed: last-run-followed says whether the schedule's last work item is one
// it did not create, whatever its age (AC-08), on the get and the list.
func TestScheduleLastRunFollowed(t *testing.T) {
	f := setupErrorEnvelope(t)
	s := uuid.MustParse(f.enabledSourceSchedule)
	other := uuid.New()
	item := func(t *testing.T, scheduleID *uuid.UUID) string {
		t.Helper()
		src, inv := uuid.MustParse(f.sourceID), uuid.MustParse(f.inventoryID)
		w := models.WorkItem{
			ID: fmt.Sprintf("wi-followed-%s", uuid.NewString()[:12]), OrganizationID: f.orgID, ProjectID: &f.projectID,
			Kind: models.WorkItemDynamicSourceSync, InventoryID: &inv, InventorySourceID: &src, TriggeredBy: "schedule",
			ScheduleID: scheduleID, Status: models.WorkItemStatusCompleted, CreatedAt: time.Now().Add(-72 * time.Hour),
		}
		if err := f.db.Create(&w).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", w.ID).Delete(&models.WorkItem{}) })
		return w.ID
	}
	list := func(t *testing.T) *bool {
		t.Helper()
		rec := f.get(t, "/organizations/"+f.orgName+"/ansible/schedules?page[size]=100", f.owner.ID)
		var doc struct {
			Data []struct {
				ID         string        `json:"id"`
				Attributes scheduleAttrs `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		for _, d := range doc.Data {
			if d.ID == f.enabledSourceSchedule {
				return d.Attributes.LastRunFollowed
			}
		}
		t.Fatalf("the list has no schedule %s", f.enabledSourceSchedule)
		return nil
	}
	for _, c := range []struct {
		name string
		last *string
		want bool
	}{
		{"its own sync three days ago", ptr(item(t, &s)), false},
		{"another schedule's sync three days ago", ptr(item(t, &other)), true},
		{"a sync a person started three days ago", ptr(item(t, nil)), true},
		{"no last work item", nil, false},
	} {
		if err := f.db.Model(&models.AnsibleSchedule{}).Where("id = ?", s).Update("last_work_item_id", c.last).Error; err != nil {
			t.Fatal(err)
		}
		if got := f.scheduleRuns(t, f.enabledSourceSchedule).LastRunFollowed; got == nil || *got != c.want {
			t.Errorf("%s: get last-run-followed %v, want %v", c.name, got, c.want)
		}
		if got := list(t); got == nil || *got != c.want {
			t.Errorf("%s: list last-run-followed %v, want %v", c.name, got, c.want)
		}
	}
}

func ptr[T any](v T) *T { return &v }
