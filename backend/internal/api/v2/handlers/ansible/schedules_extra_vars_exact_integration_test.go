// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func scheduleExtraVarsFixture(t *testing.T) (*errorEnvelopeFixture, uuid.UUID) {
	t.Helper()
	f := setupErrorEnvelope(t)
	template := *f.scheduleRow(t, f.scheduleID).JobTemplateID
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", template).Updates(map[string]any{
		"ask_variables_on_launch": true, "ask_limit_on_launch": true, "ask_tags_on_launch": true, "ask_skip_tags_on_launch": true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	return f, template
}

func scheduleExactDocument(attrs string) string {
	return `{"data":{"type":"schedules","attributes":` + attrs + `}}`
}

func scheduleExactRequest(f *errorEnvelopeFixture, method, path, attrs string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(scheduleExactDocument(attrs)))
	req.Header.Set("X-Test-User", f.owner.ID.String())
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func scheduleExactCreateAttrs(template uuid.UUID, config string) string {
	return fmt.Sprintf(`{"name":"exact-%s","schedule-type":"job_template","job-template-id":%q,"cron-expression":"0 2 * * *","timezone":"UTC"%s}`,
		uuid.NewString(), template.String(), config)
}

func TestScheduleExtraVarsExact_CreatePatchAndRead(t *testing.T) {
	f, template := scheduleExtraVarsFixture(t)
	collection := "/organizations/" + f.orgName + "/ansible/schedules"
	const config = `{"extra_vars":` + exactExtraVarsFixture + `,"limit":"web01","tags":"deploy","skip_tags":""}`
	rec := scheduleExactRequest(f, http.MethodPost, collection, scheduleExactCreateAttrs(template, `,"config":`+config))
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating the schedule: %d %s", rec.Code, rec.Body)
	}
	id := exactExtraVarsResource(t, rec.Body.Bytes()).ID
	path := "/ansible/schedules/" + id
	wantStored := func(first string) {
		t.Helper()
		rec := f.get(t, path, f.owner.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("getting the schedule: %d %s", rec.Code, rec.Body)
		}
		config, _ := exactExtraVarsResource(t, rec.Body.Bytes()).Attributes["config"].(map[string]any)
		vars, _ := config["extra_vars"].(map[string]any)
		wantExactExtraVars(t, "schedule GET", vars, first)
		if len(config) != 4 || config["limit"] != "web01" || config["tags"] != "deploy" || config["skip_tags"] != "" {
			t.Errorf("unexpected config: %v", config)
		}
		wantExtraVarsJSONB(t, f.db, "ansible_schedules", id, first)
	}
	wantStored(extraVarsFirstNumber)
	updated := strings.Replace(config, extraVarsFirstNumber, extraVarsUpdateNumber, 1)
	for _, attrs := range []string{`{"config":` + updated + `}`, `{"description":"keep config"}`, `{"config":null}`} {
		rec := scheduleExactRequest(f, http.MethodPatch, path, attrs)
		if rec.Code != http.StatusOK {
			t.Fatalf("patching the schedule with %s: %d %s", attrs, rec.Code, rec.Body)
		}
		wantStored(extraVarsUpdateNumber)
	}
	rec = scheduleExactRequest(f, http.MethodPost, path+"/actions/run-now", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("running the updated schedule: %d %s", rec.Code, rec.Body)
	}
	row := f.scheduleRow(t, id)
	if row.LastJobID == nil {
		t.Fatal("Run now created no job")
	}
	wantExtraVarsJSONB(t, f.db, "ansible_jobs", row.LastJobID.String(), extraVarsUpdateNumber)

	rec = scheduleExactRequest(f, http.MethodPatch, path, `{"config":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clearing config: %d %s", rec.Code, rec.Body)
	}
	for _, result := range []*httptest.ResponseRecorder{rec, f.get(t, path, f.owner.ID)} {
		config, ok := exactExtraVarsResource(t, result.Body.Bytes()).Attributes["config"].(map[string]any)
		if !ok || len(config) != 0 {
			t.Errorf("cleared config: %#v", config)
		}
	}
	if row := f.scheduleRow(t, id); len(row.Config) != 0 {
		t.Errorf("stored config after clearing: %v", row.Config)
	}
	for _, field := range []string{"", `,"config":null`, `,"config":{}`} {
		rec := scheduleExactRequest(f, http.MethodPost, collection, scheduleExactCreateAttrs(template, field))
		if rec.Code != http.StatusCreated {
			t.Fatalf("creating the schedule with %q: %d %s", field, rec.Code, rec.Body)
		}
		created := exactExtraVarsResource(t, rec.Body.Bytes())
		if config, ok := created.Attributes["config"].(map[string]any); !ok || len(config) != 0 {
			t.Errorf("config for %q = %#v, want {}", field, created.Attributes["config"])
		}
	}
}

func TestScheduleExtraVarsExact_RejectsUnstorableWrites(t *testing.T) {
	queue := &extraVarsWakeups{}
	f := setupPromptsWithQueue(t, queue)
	f.prompts(t, "ask-variables-on-launch", "ask-limit-on-launch")
	collection := "/api/v2/organizations/" + f.orgName + "/ansible/schedules"
	const control = `{"extra_vars":{"nested":{"values":[1e400]}},"limit":"web01"}`
	bad := strings.Replace(control, "1e400", "1e131072", 1)
	send := func(method, path, attrs string) (int, []byte) {
		return f.call(t, method, path, scheduleExactDocument(attrs))
	}
	wantRefusal := func(code int, body []byte) {
		t.Helper()
		if code != http.StatusUnprocessableEntity {
			t.Errorf("range refusal = %d %s", code, body)
			return
		}
		assertPointers(t, "schedule extra vars", body, "/data/attributes/config/extra_vars")
		if got := answeredErrors(t, "schedule extra vars", body)[0].Detail; !strings.Contains(got, "data.attributes.config.extra_vars") || !strings.Contains(got, "range") {
			t.Errorf("422 detail = %q, want the schedule extra vars field and range", got)
		}
	}
	code, body := send(http.MethodPost, collection, scheduleExactCreateAttrs(f.template, `,"config":{"limit":"web01"}`))
	id := createdResource(t, code, body).ID
	path := "/api/v2/ansible/schedules/" + id
	stored := func() string {
		t.Helper()
		var state string
		if err := f.db.Raw("SELECT to_jsonb(s)::text FROM ansible_schedules s WHERE id = ?", id).Scan(&state).Error; err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := f.rows(t, "SELECT count(*) FROM ansible_schedules WHERE organization_id = ?", f.org)
	original, wakeups := stored(), queue.calls
	wantRefusal(send(http.MethodPost, collection, scheduleExactCreateAttrs(f.template, `,"config":`+bad)))
	wantRefusal(send(http.MethodPatch, path, `{"name":"discard me","config":`+bad+`}`))

	for _, config := range []string{`{"extra_vars":[]}`, `[]`, ""} {
		code, body := send(http.MethodPost, collection, scheduleExactCreateAttrs(f.template, `,"config":`+config))
		assertStatus(t, "invalid config on create", code, body, http.StatusBadRequest)
		code, body = send(http.MethodPatch, path, `{"config":`+config+`}`)
		assertStatus(t, "invalid config on patch", code, body, http.StatusBadRequest)
	}
	if n := f.rows(t, "SELECT count(*) FROM ansible_schedules WHERE organization_id = ?", f.org); n != before {
		t.Errorf("rejected creates left %d schedules, want %d", n, before)
	}
	if got := stored(); got != original {
		t.Errorf("rejected patches changed the schedule: %s", got)
	}
	if jobs := f.rows(t, "SELECT count(*) FROM ansible_jobs WHERE project_id = ?", f.projectID); jobs != 0 || queue.calls != wakeups {
		t.Errorf("rejected writes created %d jobs and reached dispatch %d times", jobs, queue.calls-wakeups)
	}

	code, body = send(http.MethodPost, collection, scheduleExactCreateAttrs(f.template, `,"config":`+control))
	assertStatus(t, "storable control on create", code, body, http.StatusCreated)
	code, body = send(http.MethodPatch, path, `{"config":`+control+`}`)
	assertStatus(t, "storable control on patch", code, body, http.StatusOK)
	var number string
	if err := f.db.Raw("SELECT config #>> '{extra_vars,nested,values,0}' FROM ansible_schedules WHERE id = ?", id).Scan(&number).Error; err != nil {
		t.Fatal(err)
	}
	if number != "1"+strings.Repeat("0", 400) {
		t.Errorf("storable control stored %q, want the decimal value of 1e400", number)
	}
}
