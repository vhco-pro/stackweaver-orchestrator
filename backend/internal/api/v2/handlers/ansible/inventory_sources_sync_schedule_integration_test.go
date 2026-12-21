// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The inventory source's sync-schedule attribute is gone (the Schedules spec, AC-11): it never ran.
// A non-empty value on create or update is refused with a 400 that names inventory_source
// schedules; an empty string or null is accepted and ignored; the resource no longer has it.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventorySourceSyncSchedule

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

const syncScheduleRefusal = "sync-schedule is not accepted: create a schedule of type inventory_source for this source"

func (f *errorEnvelopeFixture) sendSource(t *testing.T, method, path string, attrs map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	data := map[string]any{"type": "inventory-sources", "attributes": attrs}
	body, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	req.Header.Set("X-Test-User", f.owner.ID.String())
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func TestInventorySourceSyncSchedule_Refused(t *testing.T) {
	f := setupErrorEnvelope(t)
	create := func(value any) *httptest.ResponseRecorder {
		attrs := map[string]any{"name": "syncsched-" + uuid.NewString()[:8], "source-type": "custom", "sync-schedule": value}
		if value == "omit" {
			delete(attrs, "sync-schedule")
		}
		return f.sendSource(t, http.MethodPost, "/ansible/inventories/"+f.inventoryID+"/sources", attrs)
	}

	if rec := create("0 * * * *"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), syncScheduleRefusal) {
		t.Errorf("create with a cron: %d %s", rec.Code, rec.Body.String())
	}
	for _, value := range []any{"", nil, "omit"} {
		rec := create(value)
		if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
			t.Errorf("create with %v: %d %s", value, rec.Code, rec.Body.String())
			continue
		}
		if strings.Contains(rec.Body.String(), "sync-schedule") {
			t.Errorf("create with %v answers sync-schedule: %s", value, rec.Body.String())
		}
	}

	update := func(value any) *httptest.ResponseRecorder {
		return f.sendSource(t, http.MethodPatch, "/ansible/inventory-sources/"+f.sourceID, map[string]any{"sync-schedule": value})
	}
	if rec := update("0 * * * *"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), syncScheduleRefusal) {
		t.Errorf("update with a cron: %d %s", rec.Code, rec.Body.String())
	}
	for _, value := range []any{"", nil} {
		if rec := update(value); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "sync-schedule") {
			t.Errorf("update with %v: %d %s", value, rec.Code, rec.Body.String())
		}
	}
	if rec := f.get(t, "/ansible/inventory-sources/"+f.sourceID, f.owner.ID); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "sync-schedule") {
		t.Errorf("read: %d %s", rec.Code, rec.Body.String())
	}
}
