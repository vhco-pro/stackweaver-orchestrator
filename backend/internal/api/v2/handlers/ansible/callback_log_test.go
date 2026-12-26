// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a provisioning callback came to is in the API's log, since the caller is told little (#1647).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package ansible_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	ansiblehandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/core/models"
)

// callbackDecisions are the records of a callback's outcome in log.
func callbackDecisions(t *testing.T, log string) []map[string]any {
	t.Helper()
	var decisions []map[string]any
	for line := range strings.Lines(log) {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decoding the log line %q: %v", line, err)
		}
		if record["outcome"] != nil {
			decisions = append(decisions, record)
		}
	}
	return decisions
}

// AC-14. A call that is refused before its template is read is logged too, with what could be read of it.
func TestCallback_DecisionLogOfUnreadableCalls(t *testing.T) {
	const marker = "marker-7d20"
	router := gin.New()
	router.POST("/callback/:id", ansiblehandlers.NewProvisioningCallbackHandler(nil, nil).Handle)
	id := uuid.NewString()
	for _, tt := range []struct {
		name, id, body, remote string
		want                   map[string]any
	}{
		{"no template ID", marker, `{"host_config_key":"` + marker + `"}`, callerAddress + ":4000", map[string]any{"address": callerAddress, "reason": "the template ID is not valid"}},
		{"no key", id, `{"note":"` + marker + `"}`, callerAddress + ":4000", map[string]any{"template": id, "address": callerAddress, "reason": "the call holds no readable host_config_key"}},
		{"a body that is no JSON", id, marker, callerAddress + ":4000", map[string]any{"template": id, "address": callerAddress, "reason": "the call holds no readable host_config_key"}},
		{"no address", id, `{"host_config_key":"` + marker + `"}`, marker, map[string]any{"template": id, "reason": "the caller's address is not readable"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			logger.InitWithOptions(logger.Options{Output: &log})
			defer logger.Init("")
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/callback/"+tt.id, strings.NewReader(tt.body))
			req.Header.Set("X-Forwarded-For", marker)
			req.RemoteAddr = tt.remote
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body)
			}
			decisions := callbackDecisions(t, log.String())
			if len(decisions) != 1 {
				t.Fatalf("the log has %d decisions, want one:\n%s", len(decisions), &log)
			}
			got := map[string]any{}
			for _, field := range []string{"template", "address", "reason", "job"} {
				if value, ok := decisions[0][field]; ok {
					got[field] = value
				}
			}
			if decisions[0]["outcome"] != "refused" || !maps.Equal(got, tt.want) {
				t.Errorf("the decision is %v, want it refused with %v", decisions[0], tt.want)
			}
			if strings.Contains(log.String(), marker) {
				t.Errorf("the log holds what the call sent:\n%s", &log)
			}
		})
	}
}

// AC-14.
func TestCallback_DecisionLog(t *testing.T) {
	f := newCallbackFixture(t)
	const bodyMarker, forwardedMarker = "body-marker-5f1c", "203.0.113.77"
	one, none, several := f.inventory(t, callerAddress), f.inventory(t, "192.0.2.8"), f.inventory(t, callerAddress, callerAddress)
	ranged := f.inventory(t, callerAddress)
	if err := f.db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ?", ranged.ID).Update("name", "web[1:3]").Error; err != nil {
		t.Fatal(err)
	}
	refreshes := f.inventory(t)
	if err := f.db.Model(refreshes).Update("type", models.InventoryTypeConstructed).Error; err != nil {
		t.Fatal(err)
	}
	existing := f.template(t, one, nil)
	f.wantJob(t, f.call(t, existing.ID, callerAddress, jsonBody, callbackKey), http.StatusCreated)

	for _, tt := range []struct {
		name     string
		template uuid.UUID
		key      string
		status   int
		outcome  string
		reason   string
	}{
		{"created", f.template(t, one, nil).ID, callbackKey, http.StatusCreated, "created", ""},
		{"existing", existing.ID, callbackKey, http.StatusOK, "existing", ""},
		{"waiting for its host", f.template(t, refreshes, nil).ID, callbackKey, http.StatusCreated, "waiting for its host", ""},
		{"no match", f.template(t, none, nil).ID, callbackKey, http.StatusBadRequest, "no match", ""},
		{"a host whose name is a range", f.template(t, ranged, nil).ID, callbackKey, http.StatusBadRequest, "no match", ""},
		{"several matches", f.template(t, several, nil).ID, callbackKey, http.StatusBadRequest, "several matches", ""},
		{"a wrong key", existing.ID, "wrong-key-marker", http.StatusForbidden, "refused", "the key is wrong"},
		{"a missing template", uuid.New(), callbackKey, http.StatusNotFound, "refused", "not found"},
		{"a disabled template", f.template(t, one, func(m *models.AnsibleJobTemplate) { m.Disabled = true }).ID, callbackKey, http.StatusConflict, "refused", "disabled"},
		{"a connection variable", f.template(t, one, func(m *models.AnsibleJobTemplate) {
			m.ExtraVars = models.InventoryVariables{"ansible_port": 2222}
		}).ID, callbackKey, http.StatusConflict, "refused", "ansible_port"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			logger.InitWithOptions(logger.Options{Output: &log})
			defer logger.Init("")
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/ansible/job-templates/"+tt.template.String()+"/callback",
				strings.NewReader(`{"host_config_key":"`+tt.key+`","note":"`+bodyMarker+`"}`))
			req.Header.Set("X-Forwarded-For", forwardedMarker)
			req.RemoteAddr = "[::ffff:" + callerAddress + "]:4000"
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.status, rec.Body)
			}
			var answer struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}

			decisions := callbackDecisions(t, log.String())
			if len(decisions) != 1 {
				t.Fatalf("the log has %d decisions, want one:\n%s", len(decisions), &log)
			}
			got := decisions[0]
			job, _ := got["job"].(string)
			if got["template"] != tt.template.String() || job != answer.Data.ID || got["address"] != callerAddress || got["outcome"] != tt.outcome {
				t.Errorf("the decision is %v, want template %s, job %q, address %s, outcome %s", got, tt.template, answer.Data.ID, callerAddress, tt.outcome)
			}
			if reason, _ := got["reason"].(string); !strings.Contains(reason, tt.reason) {
				t.Errorf("the reason is %q, want it to say %q", reason, tt.reason)
			}
			// The answer does not say why the host is passed over, so the log does.
			if passedOver := strings.Contains(log.String(), `Host \"web[1:3]\"`); passedOver != (tt.name == "a host whose name is a range") {
				t.Errorf("the log names the host that was passed over: %v\n%s", passedOver, &log)
			}
			for _, marker := range []string{callbackKey, tt.key, bodyMarker, forwardedMarker} {
				if strings.Contains(log.String(), marker) {
					t.Errorf("the log holds %q:\n%s", marker, &log)
				}
			}
		})
	}
}
