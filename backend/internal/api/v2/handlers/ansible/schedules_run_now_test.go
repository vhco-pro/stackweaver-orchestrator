// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for
// details.

// Run now on an inventory source schedule (#885, AC1, AC2): the handler answers at once with the
// schedule resource, carrying the run it requested as pending and the work item behind it as the
// last-work-item relationship. The sync is a work item that a launcher runs; nothing in the API
// process runs ansible-inventory, which a stand-in on PATH would notice.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestScheduleRunNow_

//go:build integration

package ansible

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/security/runenv"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestScheduleRunNow_DetachedPlaybookAnswersConflict(t *testing.T) {
	f := setupErrorEnvelope(t)
	playbook := models.AnsiblePlaybook{ProjectID: f.projectID, Name: "detached-" + uuid.NewString()[:8], VCSRepository: "acme/playbooks"}
	require.NoError(t, f.db.Create(&playbook).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(&playbook).Error) })
	schedule := models.AnsibleSchedule{
		OrganizationID: f.orgID, Name: playbook.Name, Type: models.ScheduleTypePlaybookSync, PlaybookID: &playbook.ID,
		CronExpression: "0 2 * * *", Timezone: "UTC", Status: models.ScheduleStatusEnabled,
	}
	require.NoError(t, f.db.Create(&schedule).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(&schedule).Error) })
	t.Cleanup(func() {
		require.NoError(t, f.db.Where("playbook_id = ?", playbook.ID).Delete(&models.WorkItem{}).Error)
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/ansible/schedules/"+schedule.ID.String()+"/actions/run-now", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusConflict, rec.Code)
	require.Contains(t, rec.Body.String(), "no VCS source")
}

func TestScheduleRunNow_InventorySourceAnswersWithTheRequestedWorkItem(t *testing.T) {
	f := setupErrorEnvelope(t)

	// A stand-in for ansible-inventory that leaves a mark if anything in this process runs it.
	bin, record := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ansible-inventory"), []byte("#!/bin/sh\ntouch \"$SYNC_TEST_RECORD/ran\"\nprintf '{}'\n"), 0o700); err != nil { //nolint:gosec // an executable is the point
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SYNC_TEST_RECORD", record)
	t.Setenv(runenv.PassthroughVar, "SYNC_TEST_RECORD")

	req := httptest.NewRequest(http.MethodPost, "/ansible/schedules/"+f.enabledSourceSchedule+"/actions/run-now", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("run-now = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}

	var doc struct {
		Data struct {
			Type          string         `json:"type"`
			ID            string         `json:"id"`
			Attributes    map[string]any `json:"attributes"`
			Relationships map[string]struct {
				Data *struct {
					Type string `json:"type"`
					ID   string `json:"id"`
				} `json:"data"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding the answer: %v; body: %s", err, rec.Body.String())
	}
	if doc.Data.Type != "schedules" || doc.Data.ID != f.enabledSourceSchedule {
		t.Errorf("answer is %s %s, want the schedule resource", doc.Data.Type, doc.Data.ID)
	}
	if got := doc.Data.Attributes["last-run-status"]; got != "pending" {
		t.Errorf("last-run-status = %v, want pending: the sync has only been requested", got)
	}

	var items []models.WorkItem
	if err := f.db.Where("inventory_source_id = ?", f.sourceID).Find(&items).Error; err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].TriggeredBy != "schedule" || items[0].Kind != models.WorkItemDynamicSourceSync {
		t.Fatalf("work items for the source: %+v, want one dynamic_source_sync triggered by schedule", items)
	}
	rel, ok := doc.Data.Relationships["last-work-item"]
	if !ok || rel.Data == nil || rel.Data.Type != "work-items" || rel.Data.ID != items[0].ID {
		t.Errorf("last-work-item = %+v, want work-items %s", rel.Data, items[0].ID)
	}

	if _, err := os.Stat(filepath.Join(record, "ran")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ansible-inventory ran in the API process (stat error: %v)", err)
	}
}

// Run now on a job template schedule whose template keeps being edited across all ten launch
// attempts answers the same 409 Conflict as a direct template launch, stores no job and records no
// run on the schedule.
func TestScheduleRunNow_TemplateChangedAnswersConflict(t *testing.T) {
	f := setupErrorEnvelope(t)

	var before models.AnsibleSchedule
	if err := f.db.First(&before, "id = ?", f.scheduleID).Error; err != nil {
		t.Fatalf("reading the schedule: %v", err)
	}
	if before.JobTemplateID == nil {
		t.Fatal("schedule has no job template")
	}
	templateID := *before.JobTemplateID

	// checkTarget reads the template once with preloads, then LaunchUnattended tries ten launches.
	const edits = 11
	remaining, n := edits, 0
	cbName, editing := "test:run-now-edit-template-"+uuid.NewString()[:8], false
	if err := f.db.Callback().Query().After("gorm:after_query").Register(cbName, func(tx *gorm.DB) {
		if editing || remaining == 0 || tx.Statement.Table != "ansible_job_templates" || len(tx.Statement.Preloads) == 0 {
			return
		}
		remaining--
		n++
		editing = true
		defer func() { editing = false }()
		if err := tx.Session(&gorm.Session{NewDB: true, Context: context.Background()}).
			Model(&models.AnsibleJobTemplate{}).Where("id = ?", templateID).
			Update("limit", fmt.Sprintf("web%d", n)).Error; err != nil {
			t.Errorf("editing the template: %v", err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Callback().Query().Remove(cbName); err != nil {
			t.Error(err)
		}
		if remaining != 0 {
			t.Errorf("%d edits were not made, so Run now read the template less often than expected", remaining)
		}
	})

	req := httptest.NewRequest(http.MethodPost, "/ansible/schedules/"+f.scheduleID+"/actions/run-now", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("run-now = %d, want 409; body: %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Errors []struct {
			Status string `json:"status"`
			Title  string `json:"title"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Errors) != 1 {
		t.Fatalf("answer is not a JSON:API error document with one error: %v; body: %s", err, rec.Body.String())
	}
	if got := doc.Errors[0]; got.Status != "409" || got.Title != "Conflict" || got.Detail != templateChangedDetail {
		t.Errorf("error = %+v, want status 409, title Conflict, detail %q", got, templateChangedDetail)
	}

	var jobs int64
	if err := f.db.Model(&models.AnsibleJob{}).Where("schedule_id = ?", f.scheduleID).Count(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	if jobs != 0 {
		t.Errorf("refused Run now stored %d job(s), want 0", jobs)
	}

	var after models.AnsibleSchedule
	if err := f.db.First(&after, "id = ?", f.scheduleID).Error; err != nil {
		t.Fatalf("reading the schedule after Run now: %v", err)
	}
	if after.RunCount != before.RunCount || after.LastRunStatus != before.LastRunStatus ||
		after.LastRunAt != nil || after.LastJobID != nil {
		t.Errorf("refused Run now recorded a run: count=%d status=%q lastAt=%v lastJob=%v, want unchanged (count=%d status=%q)",
			after.RunCount, after.LastRunStatus, after.LastRunAt, after.LastJobID, before.RunCount, before.LastRunStatus)
	}
}
