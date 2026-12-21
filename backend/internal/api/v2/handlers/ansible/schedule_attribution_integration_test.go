// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job a schedule started is served with the `schedule` relationship and `scheduled-for` (the
// Schedules spec, S2 and AC-06); any other job without either. Which launches record the schedule
// is pinned in core (core/services/ansible/scheduler_attribution_test.go); these cases pin how the
// job resource serves it, on the job read and on the organization jobs list.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestScheduleAttribution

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

type jobDoc struct {
	Type          string         `json:"type"`
	ID            string         `json:"id"`
	Attributes    map[string]any `json:"attributes"`
	Relationships map[string]struct {
		Data *struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"data"`
	} `json:"relationships"`
}

// insertJob writes a job of the fixture's project straight into the table.
func (f *errorEnvelopeFixture) insertJob(t *testing.T, scheduleID *uuid.UUID, scheduledFor *time.Time) models.AnsibleJob {
	t.Helper()
	var s models.AnsibleSchedule
	if err := f.db.Where("id = ?", f.scheduleID).Take(&s).Error; err != nil {
		t.Fatal(err)
	}
	var template models.AnsibleJobTemplate
	if err := f.db.Where("id = ?", *s.JobTemplateID).Take(&template).Error; err != nil {
		t.Fatal(err)
	}
	job := models.AnsibleJob{
		ID: uuid.New(), ProjectID: f.projectID, InventoryID: template.InventoryID, PlaybookID: &template.PlaybookID,
		TemplateID: &template.ID, Name: "attribution-" + uuid.NewString()[:8], JobType: models.AnsibleJobTypeRun,
		Status: models.AnsibleJobStatusSuccessful, ScheduleID: scheduleID, ScheduledFor: scheduledFor,
	}
	if err := f.db.Create(&job).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", job.ID).Delete(&models.AnsibleJob{}) })
	return job
}

func TestScheduleAttribution_JobResource(t *testing.T) {
	f := setupErrorEnvelope(t)
	scheduleID := uuid.MustParse(f.scheduleID)
	slot := time.Date(2027, time.March, 28, 1, 0, 0, 0, time.UTC)
	cron := f.insertJob(t, &scheduleID, &slot)
	runNow := f.insertJob(t, &scheduleID, nil)
	manual := f.insertJob(t, nil, nil)

	check := func(t *testing.T, where string, doc jobDoc, wantSchedule bool, wantSlot any) {
		t.Helper()
		rel, has := doc.Relationships["schedule"]
		if has != wantSchedule || (wantSchedule && (rel.Data == nil || rel.Data.Type != "schedules" || rel.Data.ID != f.scheduleID)) {
			t.Errorf("%s job %s: schedule relationship %+v (present %v), want present %v", where, doc.ID, rel.Data, has, wantSchedule)
		}
		// A job a schedule started carries scheduled-for (null for Run now); one no schedule
		// started is served without it.
		if got, ok := doc.Attributes["scheduled-for"]; ok != wantSchedule || got != wantSlot {
			t.Errorf("%s job %s: scheduled-for %v (present %v), want %v (present %v)", where, doc.ID, got, ok, wantSlot, wantSchedule)
		}
	}
	cases := []struct {
		job          models.AnsibleJob
		wantSchedule bool
		wantSlot     any
	}{
		{cron, true, "2027-03-28T01:00:00Z"},
		{runNow, true, nil},
		{manual, false, nil},
	}
	for _, c := range cases {
		rec := f.get(t, "/ansible/jobs/"+c.job.ID.String(), f.owner.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET job: %d %s", rec.Code, rec.Body.String())
		}
		var one struct{ Data jobDoc }
		if err := json.Unmarshal(rec.Body.Bytes(), &one); err != nil {
			t.Fatal(err)
		}
		check(t, "read", one.Data, c.wantSchedule, c.wantSlot)
	}

	rec := f.get(t, "/organizations/"+f.orgName+"/ansible/jobs?page[size]=100", f.owner.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET jobs: %d %s", rec.Code, rec.Body.String())
	}
	var list struct{ Data []jobDoc }
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, doc := range list.Data {
		for _, c := range cases {
			if doc.ID == c.job.ID.String() {
				check(t, "list", doc, c.wantSchedule, c.wantSlot)
				seen++
			}
		}
	}
	if seen != len(cases) {
		t.Errorf("the organization list served %d of the %d jobs", seen, len(cases))
	}
}
