// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A schedule can be created disabled in one request (#1324): status on create, enabled by default,
// and advertised in the list meta so a client can tell an API that accepts it from one that ignores
// it.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestScheduleCreateStatus'

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func (f *requestContractFixture) createSchedule(t *testing.T, statusAttr string) (int, []byte, string) {
	t.Helper()
	name := "create-status-" + uuid.NewString()[:6]
	attrs := `"name":"` + name + `","schedule-type":"job_template","job-template-id":"` + f.templateID + `","cron-expression":"0 2 * * *","timezone":"UTC"`
	if statusAttr != "" {
		attrs += `,"status":` + statusAttr
	}
	code, _, body := f.call(t, http.MethodPost, "/organizations/"+f.orgName+"/ansible/schedules",
		`{"data":{"type":"schedules","attributes":{`+attrs+`}}}`)
	return code, body, name
}

func (f *requestContractFixture) scheduleByName(t *testing.T, name string) (models.AnsibleSchedule, bool) {
	t.Helper()
	var rows []models.AnsibleSchedule
	if err := f.db.Where("name = ?", name).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		return models.AnsibleSchedule{}, false
	}
	return rows[0], true
}

func TestScheduleCreateStatus(t *testing.T) {
	f := setupRequestContract(t)

	code, body, name := f.createSchedule(t, `"disabled"`)
	if code != http.StatusCreated {
		t.Fatalf("create disabled = %d (%s)", code, body)
	}
	if row, ok := f.scheduleByName(t, name); !ok || row.Status != models.ScheduleStatusDisabled {
		t.Errorf("stored status %q (found %v), want disabled", row.Status, ok)
	}
	var doc contractDoc
	_ = json.Unmarshal(body, &doc)
	var res contractResource
	_ = json.Unmarshal(doc.Data, &res)
	if res.Attributes["status"] != "disabled" {
		t.Errorf("response status %v, want disabled", res.Attributes["status"])
	}

	code, body, name = f.createSchedule(t, "")
	if code != http.StatusCreated {
		t.Fatalf("create without status = %d (%s)", code, body)
	}
	if row, _ := f.scheduleByName(t, name); row.Status != models.ScheduleStatusEnabled {
		t.Errorf("stored status %q without status, want enabled", row.Status)
	}

	// A null status means not sent, as for every optional attribute (R-4 F-05).
	code, body, name = f.createSchedule(t, "null")
	if code != http.StatusCreated {
		t.Fatalf("create with status null = %d (%s)", code, body)
	}
	if row, _ := f.scheduleByName(t, name); row.Status != models.ScheduleStatusEnabled {
		t.Errorf("stored status %q with status null, want enabled", row.Status)
	}

	code, body, name = f.createSchedule(t, `"paused"`)
	if code != http.StatusBadRequest {
		t.Errorf("create with status paused = %d (%s), want 400", code, body)
	}
	if _, ok := f.scheduleByName(t, name); ok {
		t.Error("a refused create stored a schedule")
	}

	code, _, body = f.call(t, http.MethodGet, "/organizations/"+f.orgName+"/ansible/schedules", "")
	if code != http.StatusOK {
		t.Fatalf("list = %d (%s)", code, body)
	}
	var list struct {
		Meta struct {
			CreateAttributes []string `json:"schedule-create-attributes"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(list.Meta.CreateAttributes, "status") {
		t.Errorf("list meta schedule-create-attributes %v, want it to include status", list.Meta.CreateAttributes)
	}
}
