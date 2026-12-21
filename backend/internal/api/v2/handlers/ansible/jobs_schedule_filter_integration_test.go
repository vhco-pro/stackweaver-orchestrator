// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// filter[schedule-id] on the organization jobs list (the Schedules spec, S2 and AC-07): only the
// named schedule's jobs, bounded by the organization, with pagination meta.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestJobsScheduleFilter

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestJobsScheduleFilter(t *testing.T) {
	f := setupErrorEnvelope(t)
	a := uuid.MustParse(f.scheduleID)
	b := uuid.MustParse(f.disabledTemplateSchedule)
	aJobs := []models.AnsibleJob{f.insertJob(t, &a, nil), f.insertJob(t, &a, nil)}
	f.insertJob(t, &b, nil)
	f.insertJob(t, nil, nil)

	// A schedule of the second organization with a job of its own.
	var other models.Organization
	if err := f.db.Where("name = ?", f.otherOrg).Take(&other).Error; err != nil {
		t.Fatal(err)
	}
	c := models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: other.ID, Name: "jobsfilter-" + uuid.NewString()[:8], Type: models.ScheduleTypeWorkflow,
		Status: models.ScheduleStatusEnabled, CronExpression: "0 2 * * *", Timezone: "UTC",
	}
	if err := f.db.Create(&c).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", c.ID).Delete(&models.AnsibleSchedule{}) })

	type listDoc struct {
		Data []jobDoc `json:"data"`
		Meta struct {
			Pagination struct {
				TotalCount int `json:"total-count"`
			} `json:"pagination"`
		} `json:"meta"`
	}
	list := func(t *testing.T, scheduleID string) (int, listDoc) {
		t.Helper()
		rec := f.get(t, "/organizations/"+f.orgName+"/ansible/jobs?filter[schedule-id]="+scheduleID, f.owner.ID)
		var doc listDoc
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, doc
	}

	code, doc := list(t, a.String())
	if code != http.StatusOK || len(doc.Data) != len(aJobs) || doc.Meta.Pagination.TotalCount != len(aJobs) {
		t.Fatalf("filter A: %d, %d jobs, total %d; want 200 and %d", code, len(doc.Data), doc.Meta.Pagination.TotalCount, len(aJobs))
	}
	for _, j := range doc.Data {
		if rel := j.Relationships["schedule"]; rel.Data == nil || rel.Data.ID != a.String() {
			t.Errorf("job %s is not schedule A's", j.ID)
		}
	}
	if code, doc := list(t, c.ID.String()); code != http.StatusOK || len(doc.Data) != 0 || doc.Meta.Pagination.TotalCount != 0 {
		t.Errorf("another organization's schedule: %d, %d jobs; want 200 and none", code, len(doc.Data))
	}
	if code, _ := list(t, "not-a-uuid"); code != http.StatusBadRequest {
		t.Errorf("malformed id: %d, want 400", code)
	}
}
