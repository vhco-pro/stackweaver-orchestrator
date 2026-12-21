// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The schedule resource fixes of the Schedules spec (AC-09, AC-10): PATCH sets, changes and clears
// start-date-time and end-date-time and writes only what it was sent, a name-only PATCH keeps a due
// next run, the list advertises the PATCH attributes, a workflow schedule returns its workflow,
// and filter[inventory-source-id] narrows the list within the organization.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestSchedulePatch

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func (f *errorEnvelopeFixture) patchSchedule(t *testing.T, id string, attrs map[string]any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"data": map[string]any{"type": "schedules", "id": id, "attributes": attrs}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPatch, "/ansible/schedules/"+id, strings.NewReader(string(body)))
	req.Header.Set("X-Test-User", f.owner.ID.String())
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	var doc struct {
		Data struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	return rec, doc.Data.Attributes
}

func (f *errorEnvelopeFixture) scheduleRow(t *testing.T, id string) models.AnsibleSchedule {
	t.Helper()
	var s models.AnsibleSchedule
	if err := f.db.Where("id = ?", id).Take(&s).Error; err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSchedulePatch_Dates(t *testing.T) {
	f := setupErrorEnvelope(t)
	day := time.Now().UTC().Truncate(24 * time.Hour)
	start, end := day.Add(48*time.Hour), day.Add(96*time.Hour)

	rec, attrs := f.patchSchedule(t, f.scheduleID, map[string]any{"start-date-time": start.Format(time.RFC3339), "end-date-time": end.Format(time.RFC3339)})
	if rec.Code != http.StatusOK || attrs["start-date-time"] != start.Format(time.RFC3339) || attrs["end-date-time"] != end.Format(time.RFC3339) {
		t.Fatalf("set: %d %v", rec.Code, attrs)
	}
	// The schedule runs at 02:00 UTC: the first run is on the start date.
	if want := start.Add(2 * time.Hour).Format(time.RFC3339); attrs["next-run-at"] != want {
		t.Errorf("next-run-at after setting the window: %v, want %s", attrs["next-run-at"], want)
	}

	later := end.Add(24 * time.Hour)
	if rec, attrs = f.patchSchedule(t, f.scheduleID, map[string]any{"end-date-time": later.Format(time.RFC3339)}); rec.Code != http.StatusOK ||
		attrs["end-date-time"] != later.Format(time.RFC3339) || attrs["start-date-time"] != start.Format(time.RFC3339) {
		t.Errorf("change the end, keep the start: %d %v", rec.Code, attrs)
	}

	// An end before the stored start is refused, and nothing is written.
	before := start.Add(-time.Hour)
	if rec, _ = f.patchSchedule(t, f.scheduleID, map[string]any{"end-date-time": before.Format(time.RFC3339)}); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "end-date-time must not be before start-date-time") {
		t.Errorf("end before the stored start: %d %s", rec.Code, rec.Body.String())
	}
	if row := f.scheduleRow(t, f.scheduleID); row.EndDateTime == nil || !row.EndDateTime.Equal(later) {
		t.Errorf("a refused PATCH wrote the end date: %v", row.EndDateTime)
	}

	// null clears; next-run-at is recomputed from now.
	rec, attrs = f.patchSchedule(t, f.scheduleID, map[string]any{"start-date-time": nil, "end-date-time": nil})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body.String())
	}
	for _, name := range []string{"start-date-time", "end-date-time"} {
		if v, ok := attrs[name]; ok && v != nil {
			t.Errorf("%s still set: %v", name, v)
		}
	}
	if row := f.scheduleRow(t, f.scheduleID); row.StartDateTime != nil || row.EndDateTime != nil {
		t.Errorf("stored window %v to %v after clearing, want none", row.StartDateTime, row.EndDateTime)
	}
	next, err := time.Parse(time.RFC3339, attrs["next-run-at"].(string))
	if err != nil || next.After(time.Now().Add(25*time.Hour)) {
		t.Errorf("next-run-at after clearing: %v %v", attrs["next-run-at"], err)
	}
}

func TestSchedulePatch_NameKeepsADueRunAndWritesOnlyItsColumns(t *testing.T) {
	f := setupErrorEnvelope(t)
	due := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	if err := f.db.Model(&models.AnsibleSchedule{}).Where("id = ?", f.scheduleID).Update("next_run_at", due).Error; err != nil {
		t.Fatal(err)
	}
	if rec, attrs := f.patchSchedule(t, f.scheduleID, map[string]any{"name": "renamed-" + uuid.NewString()[:8]}); rec.Code != http.StatusOK || attrs["next-run-at"] != due.Format(time.RFC3339) {
		t.Fatalf("rename: %d next-run-at %v, want the due %s", rec.Code, attrs["next-run-at"], due.Format(time.RFC3339))
	}
	row := f.scheduleRow(t, f.scheduleID)
	if row.NextRunAt == nil || !row.NextRunAt.Equal(due) {
		t.Errorf("stored next_run_at %v, want the due %s kept for the tick", row.NextRunAt, due)
	}
	// The write names only the columns the PATCH changed: a status the row holds that the PATCH
	// did not send stays as the row has it, even when it changed after the handler read it.
	if err := f.db.Model(&models.AnsibleSchedule{}).Where("id = ?", f.scheduleID).Update("status", models.ScheduleStatusDisabled).Error; err != nil {
		t.Fatal(err)
	}
	if rec, _ := f.patchSchedule(t, f.scheduleID, map[string]any{"description": "kept disabled"}); rec.Code != http.StatusOK {
		t.Fatalf("describe: %d", rec.Code)
	}
	if row := f.scheduleRow(t, f.scheduleID); row.Status != models.ScheduleStatusDisabled {
		t.Errorf("status %s after a description PATCH, want disabled", row.Status)
	}
	if err := f.db.Model(&models.AnsibleSchedule{}).Where("id = ?", f.scheduleID).Update("status", models.ScheduleStatusEnabled).Error; err != nil {
		t.Fatal(err)
	}
	// Changing the expression recomputes it.
	if _, attrs := f.patchSchedule(t, f.scheduleID, map[string]any{"cron-expression": "0 3 * * *"}); attrs["next-run-at"] == due.Format(time.RFC3339) {
		t.Errorf("an expression change kept the old next run")
	}
}

func TestSchedulePatch_ListMetaWorkflowAndSourceFilter(t *testing.T) {
	f := setupErrorEnvelope(t)
	rec := f.get(t, "/organizations/"+f.orgName+"/ansible/schedules", f.owner.ID)
	var list struct {
		Data []struct {
			ID            string `json:"id"`
			Relationships map[string]struct {
				Data *struct{ Type, ID string } `json:"data"`
			} `json:"relationships"`
		} `json:"data"`
		Meta struct {
			PatchAttributes []string `json:"schedule-patch-attributes"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	has := map[string]bool{}
	for _, a := range list.Meta.PatchAttributes {
		has[a] = true
	}
	for _, want := range []string{"name", "description", "cron-expression", "timezone", "config", "start-date-time", "end-date-time"} {
		if !has[want] {
			t.Errorf("schedule-patch-attributes %v lacks %s", list.Meta.PatchAttributes, want)
		}
	}

	// A workflow schedule returns its workflow.
	wf := models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.orgID, ProjectID: f.projectID, Name: "patch-wf-" + uuid.NewString()[:8]}
	if err := f.db.Create(&wf).Error; err != nil {
		t.Fatal(err)
	}
	ws := models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: f.orgID, Name: "patch-wf-" + uuid.NewString()[:8], Type: models.ScheduleTypeWorkflow,
		Status: models.ScheduleStatusEnabled, CronExpression: "0 2 * * *", Timezone: "UTC", WorkflowID: &wf.ID,
	}
	if err := f.db.Create(&ws).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", ws.ID).Delete(&models.AnsibleSchedule{})
		f.db.Where("id = ?", wf.ID).Delete(&models.AnsibleWorkflow{})
	})
	got := f.get(t, "/ansible/schedules/"+ws.ID.String(), f.owner.ID)
	var one struct {
		Data struct {
			Relationships map[string]struct {
				Data *struct{ Type, ID string } `json:"data"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &one); err != nil {
		t.Fatal(err)
	}
	if rel := one.Data.Relationships["workflow"]; rel.Data == nil || rel.Data.Type != "ansible-workflows" || rel.Data.ID != wf.ID.String() {
		t.Errorf("workflow relationship %+v", rel.Data)
	}

	// filter[inventory-source-id]: the source's schedules in this organization only.
	rec = f.get(t, "/organizations/"+f.orgName+"/ansible/schedules?filter[inventory-source-id]="+f.sourceID, f.owner.ID)
	list.Data = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Data) != 1 || list.Data[0].ID != f.enabledSourceSchedule {
		t.Errorf("filter by source: %d schedules, want only %s", len(list.Data), f.enabledSourceSchedule)
	}
	rec = f.get(t, "/organizations/"+f.orgName+"/ansible/schedules?filter[inventory-source-id]="+f.otherSourceID, f.owner.ID)
	list.Data = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if rec.Code != http.StatusOK || len(list.Data) != 0 {
		t.Errorf("another organization's source: %d, %d schedules", rec.Code, len(list.Data))
	}
	if rec = f.get(t, "/organizations/"+f.orgName+"/ansible/schedules?filter[inventory-source-id]=nope", f.owner.ID); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed source id: %d", rec.Code)
	}
}
