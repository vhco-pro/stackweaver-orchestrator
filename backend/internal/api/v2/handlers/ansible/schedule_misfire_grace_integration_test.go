// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// misfire-grace, a schedule's limit on lateness in seconds (late and overlapping schedule occurrences,
// D4).
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestScheduleMisfireGrace

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// createSchedule posts a schedule with the attributes merged over a valid one.
func (f *errorEnvelopeFixture) createSchedule(t *testing.T, attrs map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	attrs["job-template-id"] = f.scheduleTemplateID(t)
	req := httptest.NewRequest(http.MethodPost, "/organizations/"+f.orgName+"/ansible/schedules", strings.NewReader(scheduleBody(t, attrs)))
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// graceOf reads misfire-grace, which every schedule has, from a schedule document.
func graceOf(t *testing.T, rec *httptest.ResponseRecorder, status int) (id string, seconds int) {
	t.Helper()
	var doc struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				MisfireGrace *int `json:"misfire-grace"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != status || doc.Data.Attributes.MisfireGrace == nil {
		t.Fatalf("the answer is %d %s, want %d with misfire-grace", rec.Code, rec.Body, status)
	}
	return doc.Data.ID, *doc.Data.Attributes.MisfireGrace
}

// AC-10: a create without the attribute, or with null, stores one hour, and with it that value.
func TestScheduleMisfireGrace_Create(t *testing.T) {
	f := setupErrorEnvelope(t)
	for name, c := range map[string]struct {
		attrs map[string]any
		want  int
	}{
		"absent": {map[string]any{}, 3600}, "null": {map[string]any{"misfire-grace": nil}, 3600},
		"no limit": {map[string]any{"misfire-grace": 0}, 0}, "the least": {map[string]any{"misfire-grace": 60}, 60},
		"the most": {map[string]any{"misfire-grace": 604800}, 604800},
	} {
		t.Run(name, func(t *testing.T) {
			id, got := graceOf(t, f.createSchedule(t, c.attrs), http.StatusCreated)
			if got != c.want {
				t.Errorf("the create answered %d, want %d", got, c.want)
			}
			if _, got = graceOf(t, f.get(t, "/ansible/schedules/"+id, f.owner.ID), http.StatusOK); got != c.want {
				t.Errorf("the schedule has %d, want %d", got, c.want)
			}
		})
	}
}

// AC-10: an update without the attribute keeps the value and null resets it.
func TestScheduleMisfireGrace_Update(t *testing.T) {
	f := setupErrorEnvelope(t)
	for _, step := range []struct {
		attrs map[string]any
		want  int
	}{
		{map[string]any{"misfire-grace": 90}, 90},
		{map[string]any{"description": "still ninety"}, 90},
		{map[string]any{"misfire-grace": nil}, 3600},
		{map[string]any{"misfire-grace": 0}, 0},
		{map[string]any{"name": "no-limit-kept"}, 0},
	} {
		rec, _ := f.patchSchedule(t, f.scheduleID, step.attrs)
		if _, got := graceOf(t, rec, http.StatusOK); got != step.want {
			t.Errorf("after the update %v the limit is %d, want %d", step.attrs, got, step.want)
		}
	}
}

// AC-10: a value out of range answers 422 at the attribute, and nothing is stored. So does a value that
// is no whole number of seconds, whatever JSON it is.
func TestScheduleMisfireGrace_RefusesAValueOutOfRange(t *testing.T) {
	f := setupErrorEnvelope(t)
	before := f.scheduleRow(t, f.scheduleID)
	for _, value := range []any{
		-1, 1, 59, 604801,
		"", "3600", 90.5, true,
		[]int{90},
		map[string]any{"seconds": 90},
		json.RawMessage("99999999999999999999"), json.RawMessage("1e400"),
	} {
		attrs := func() map[string]any { return map[string]any{"name": "refused-grace", "misfire-grace": value} }
		patched, _ := f.patchSchedule(t, f.scheduleID, attrs())
		for what, rec := range map[string]*httptest.ResponseRecorder{"create": f.createSchedule(t, attrs()), "update": patched} {
			var doc struct {
				Errors []struct {
					Status string `json:"status"`
					Source struct {
						Pointer string `json:"pointer"`
					} `json:"source"`
				} `json:"errors"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusUnprocessableEntity ||
				len(doc.Errors) != 1 || doc.Errors[0].Status != "422" || doc.Errors[0].Source.Pointer != "/data/attributes/misfire-grace" {
				t.Errorf("a %s with %v answered %d %s, want 422 at the attribute", what, value, rec.Code, rec.Body)
			}
		}
	}
	if after := f.scheduleRow(t, f.scheduleID); after.Name != before.Name || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Errorf("a refused update changed the schedule to %+v", after)
	}
	var stored int64
	if err := f.db.Table("ansible_schedules").Where("organization_id = ? AND name = 'refused-grace'", f.orgID).Count(&stored).Error; err != nil || stored != 0 {
		t.Errorf("%d schedules were stored by refused creates (%v), want none", stored, err)
	}
}

// A body that is not JSON stays 400, also when it breaks in the attribute.
func TestScheduleMisfireGrace_MalformedJSON(t *testing.T) {
	f := setupErrorEnvelope(t)
	const body = `{"data":{"type":"schedules","attributes":{"misfire-grace":36x0}}}`
	for method, path := range map[string]string{
		http.MethodPost: "/organizations/" + f.orgName + "/ansible/schedules", http.MethodPatch: "/ansible/schedules/" + f.scheduleID,
	} {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a %s that is not JSON answered %d %s, want 400", method, rec.Code, rec.Body)
		}
	}
}

// AC-10: the list names the attribute for a create and an update, and returns it on every schedule.
func TestScheduleMisfireGrace_List(t *testing.T) {
	f := setupErrorEnvelope(t)
	rec := f.get(t, "/organizations/"+f.orgName+"/ansible/schedules", f.owner.ID)
	var list struct {
		Data []struct {
			Attributes struct {
				MisfireGrace *int `json:"misfire-grace"`
			} `json:"attributes"`
		} `json:"data"`
		Meta struct {
			Create []string `json:"schedule-create-attributes"`
			Patch  []string `json:"schedule-patch-attributes"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Data) == 0 {
		t.Fatalf("the list answered %d %s", rec.Code, rec.Body)
	}
	if !slices.Contains(list.Meta.Create, "misfire-grace") || !slices.Contains(list.Meta.Patch, "misfire-grace") {
		t.Errorf("the list's meta is %+v, want misfire-grace for a create and an update", list.Meta)
	}
	for i := range list.Data {
		if got := list.Data[i].Attributes.MisfireGrace; got == nil || *got != 3600 {
			t.Errorf("schedule %d of the list has misfire-grace %v, want 3600", i, got)
		}
	}
}
