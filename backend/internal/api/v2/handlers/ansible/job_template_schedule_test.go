// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Nothing reads a job template's own schedule, so a write that asks for one is refused instead of
// stored. Schedules are resources of their own.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped. Run with:
//
//	go -C backend test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run TestJobTemplateSchedule_

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestJobTemplateSchedule_RefusedOnWrite(t *testing.T) {
	f := setupNeighbourScope(t)
	orgTemplates, _, _ := f.templateWrites()
	write := func(t *testing.T, method, path string, extra map[string]any, own map[string]string) (int, []byte) {
		t.Helper()
		attrs := neighbourName()
		for k, v := range extra {
			attrs[k] = v
		}
		return f.call(t, method, path, neighbourDocument(t, "ansible-job-templates", attrs, own, nil))
	}
	refused := func(t *testing.T, code int, body []byte, attribute string) {
		t.Helper()
		var doc struct {
			Errors []struct {
				Detail string `json:"detail"`
				Source struct {
					Pointer string `json:"pointer"`
				} `json:"source"`
			} `json:"errors"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || code != http.StatusUnprocessableEntity || len(doc.Errors) != 1 {
			t.Fatalf("status = %d, want 422 with one error (%s)", code, body)
		}
		if got, want := doc.Errors[0].Source.Pointer, "/data/attributes/"+attribute; got != want {
			t.Errorf("source.pointer = %q, want %q", got, want)
		}
		if !strings.Contains(doc.Errors[0].Detail, "/ansible/schedules") {
			t.Errorf("detail = %q, want it to name where schedules are created", doc.Errors[0].Detail)
		}
	}
	playbook := f.own("playbook", f.playbook)
	asks := []struct {
		name, attribute string
		attrs           map[string]any
	}{
		{"enabled", "schedule-enabled", map[string]any{"schedule-enabled": true, "schedule-cron": "0 2 * * *"}},
		{"a cron alone", "schedule-cron", map[string]any{"schedule-enabled": false, "schedule-cron": "0 2 * * *"}},
	}

	// What the provider sends for a template without a schedule.
	code, body := write(t, http.MethodPost, orgTemplates, map[string]any{"schedule-enabled": false, "schedule-cron": ""}, playbook)
	created := createdResource(t, code, body)
	path := "/api/v2/ansible/job-templates/" + created.ID

	for _, ask := range asks {
		t.Run("create "+ask.name, func(t *testing.T) {
			before := f.stored(t)
			code, body := write(t, http.MethodPost, orgTemplates, ask.attrs, playbook)
			refused(t, code, body, ask.attribute)
			if after := f.stored(t); after != before {
				t.Errorf("refused create stored rows: %+v, want %+v", after, before)
			}
		})
		t.Run("update "+ask.name, func(t *testing.T) {
			code, body := write(t, http.MethodPatch, path, ask.attrs, nil)
			refused(t, code, body, ask.attribute)
		})
	}

	t.Run("an update clears what an earlier release stored", func(t *testing.T) {
		template := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", created.ID)
		if err := template.Updates(map[string]any{"schedule_enabled": true, "schedule_cron": "0 2 * * *"}).Error; err != nil {
			t.Fatal(err)
		}
		if code, body := write(t, http.MethodPatch, path, map[string]any{"schedule-enabled": false, "schedule-cron": ""}, nil); code != http.StatusOK {
			t.Fatalf("PATCH status = %d (%s)", code, body)
		}
		var row models.AnsibleJobTemplate
		if err := f.db.First(&row, "id = ?", created.ID).Error; err != nil {
			t.Fatal(err)
		}
		if row.ScheduleEnabled || row.ScheduleCron != "" {
			t.Errorf("stored schedule = %t %q, want none", row.ScheduleEnabled, row.ScheduleCron)
		}
	})
}
