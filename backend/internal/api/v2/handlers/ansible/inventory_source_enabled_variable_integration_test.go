// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The enabled-var and enabled-value attributes of an inventory source, and the enabled-by-source
// relationship of a host (#1627, D1).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventorySourceEnabledVariable

//go:build integration

package ansible

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// call sends a request as the inventory's owner and returns its status, body and data object.
func (f *ansibleAuthzFixture) call(t *testing.T, method, path string, attributes map[string]any) (code int, body string, data map[string]any) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"data": map[string]any{"type": "inventory-sources", "attributes": attributes}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(raw))
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	var doc struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%s %s answered %d with %q: %v", method, path, rec.Code, rec.Body, err)
	}
	return rec.Code, rec.Body.String(), doc.Data
}

func TestInventorySourceEnabledVariable_API(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	sources := "/ansible/inventories/" + f.inventoryID + "/sources"
	// check fails unless the answer has the status and the two values.
	check := func(t *testing.T, step string, code, wantCode int, body string, data map[string]any, variable, value string) {
		t.Helper()
		if code != wantCode {
			t.Fatalf("%s answered %d, want %d: %s", step, code, wantCode, body)
		}
		attributes, _ := data["attributes"].(map[string]any)
		if attributes["enabled-var"] != variable || attributes["enabled-value"] != value {
			t.Fatalf("%s: enabled-var %v and enabled-value %v, want %q and %q", step, attributes["enabled-var"], attributes["enabled-value"], variable, value)
		}
	}
	create := func(name string, attributes map[string]any) (int, string, map[string]any) {
		attributes["name"], attributes["source-type"] = name, "aws"
		return f.call(t, http.MethodPost, sources, attributes)
	}

	code, body, data := create("plain", map[string]any{})
	check(t, "a create without them", code, http.StatusCreated, body, data, "", "")

	code, body, data = create("fleet", map[string]any{"enabled-var": "state.name", "enabled-value": "running"})
	check(t, "a create with both", code, http.StatusCreated, body, data, "state.name", "running")
	id, _ := data["id"].(string)
	source := "/ansible/inventory-sources/" + id
	read := func(t *testing.T, step, variable, value string) {
		t.Helper()
		code, body, data := f.call(t, http.MethodGet, source, nil)
		check(t, "a read after "+step, code, http.StatusOK, body, data, variable, value)
	}
	read(t, "the create", "state.name", "running")

	long, tooLong := strings.Repeat("é", 255), strings.Repeat("é", 256)
	both := map[string]any{"enabled-var": "state.name", "enabled-value": "running"}
	for _, tc := range []struct {
		name            string
		update          map[string]any
		variable, value string
	}{
		{"another attribute", map[string]any{"description": "changed"}, "state.name", "running"},
		{"the value cleared", map[string]any{"enabled-value": ""}, "state.name", ""},
		{"the value cleared with null", map[string]any{"enabled-value": nil}, "state.name", ""},
		{"the variable cleared", map[string]any{"enabled-var": ""}, "", ""},
		{"the variable cleared with null", map[string]any{"enabled-var": nil}, "", ""},
		{"both cleared", map[string]any{"enabled-var": "", "enabled-value": ""}, "", ""},
		{"the value alone", map[string]any{"enabled-value": "Up and running"}, "state.name", "Up and running"},
		{"the variable alone", map[string]any{"enabled-var": "tags.Émile-1"}, "tags.Émile-1", "running"},
		{"255 characters each", map[string]any{"enabled-var": long, "enabled-value": long}, long, long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body, data := f.call(t, http.MethodPatch, source, both)
			check(t, "setting both", code, http.StatusOK, body, data, "state.name", "running")
			code, body, data = f.call(t, http.MethodPatch, source, tc.update)
			check(t, "the update", code, http.StatusOK, body, data, tc.variable, tc.value)
			read(t, "the update", tc.variable, tc.value)
		})
	}

	if code, body, _ := f.call(t, http.MethodPatch, source, both); code != http.StatusOK {
		t.Fatalf("setting both answered %d: %s", code, body)
	}
	for _, tc := range []struct {
		name, attribute string
		send            map[string]any
	}{
		{"a value with the variable cleared", "enabled-value", map[string]any{"enabled-var": "", "enabled-value": "running"}},
		{"a value with the variable null", "enabled-value", map[string]any{"enabled-var": nil, "enabled-value": "running"}},
		{"an empty name", "enabled-var", map[string]any{"enabled-var": "state..name"}},
		{"a leading dot", "enabled-var", map[string]any{"enabled-var": ".state"}},
		{"a trailing dot", "enabled-var", map[string]any{"enabled-var": "state."}},
		{"a space", "enabled-var", map[string]any{"enabled-var": "state name"}},
		{"only a space", "enabled-var", map[string]any{"enabled-var": " "}},
		{"a no-break space", "enabled-var", map[string]any{"enabled-var": "state\u00a0name"}},
		{"a control character in the variable", "enabled-var", map[string]any{"enabled-var": "state\x00name"}},
		{"a control character in the value", "enabled-value", map[string]any{"enabled-var": "state", "enabled-value": "run\nning"}},
		{"a variable that is no text", "enabled-var", map[string]any{"enabled-var": 5}},
		{"a value that is no text", "enabled-value", map[string]any{"enabled-var": "state", "enabled-value": true}},
		{"a value that is a list", "enabled-value", map[string]any{"enabled-var": "state", "enabled-value": []string{"on"}}},
		{"a variable of 256 characters", "enabled-var", map[string]any{"enabled-var": tooLong}},
		{"a value of 256 characters", "enabled-value", map[string]any{"enabled-var": "state", "enabled-value": tooLong}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused := func(step string, code int, body string) {
				t.Helper()
				other := map[string]string{"enabled-var": "enabled-value", "enabled-value": "enabled-var"}[tc.attribute]
				var doc struct {
					Errors []struct {
						Status, Title, Detail string
						Source                struct{ Pointer string }
					} `json:"errors"`
				}
				if err := json.Unmarshal([]byte(body), &doc); err != nil || code != http.StatusUnprocessableEntity || len(doc.Errors) != 1 ||
					!strings.HasPrefix(doc.Errors[0].Detail, tc.attribute+" ") || doc.Errors[0].Source.Pointer != "/data/attributes/"+tc.attribute {
					t.Errorf("%s answered %d %s, want 422 that points at %s and not %s", step, code, body, tc.attribute, other)
				}
			}
			send := map[string]any{"description": "refused"}
			for key, value := range tc.send {
				send[key] = value
			}
			code, body, _ := f.call(t, http.MethodPatch, source, send)
			refused("the update", code, body)
			read(t, "a refused update", "state.name", "running")
			if _, body, data := f.call(t, http.MethodGet, source, nil); data["attributes"].(map[string]any)["description"] == "refused" {
				t.Errorf("the refused update changed the description: %s", body)
			}
			code, body, _ = create("refused", send)
			refused("the create", code, body)
		})
	}
	code, body, _ = create("refused", map[string]any{"enabled-value": "running"})
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, "enabled-value ") {
		t.Errorf("a create with a value alone answered %d %s, want 422 about enabled-value", code, body)
	}
	var kept int64
	if err := f.db.Model(&models.AnsibleInventorySource{}).Where("inventory_id = ? AND name = ?", f.inventoryID, "refused").Count(&kept).Error; err != nil || kept != 0 {
		t.Errorf("the refused creates left %d sources, %v", kept, err)
	}
}

// A custom source cannot sync, so it refuses the setting; clearing it is accepted (D1).
func TestInventorySourceEnabledVariable_CustomSource(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	sources := "/ansible/inventories/" + f.inventoryID + "/sources"
	attributes := func(more map[string]any) map[string]any {
		all := map[string]any{"name": "script", "source-type": "custom"}
		for key, value := range more {
			all[key] = value
		}
		return all
	}
	rule := map[string]any{"enabled-var": "state.name", "enabled-value": "running"}
	refused := func(step string, code int, body string) {
		t.Helper()
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, `"pointer":"/data/attributes/enabled-var"`) {
			t.Errorf("%s answered %d %s, want 422 at enabled-var", step, code, body)
		}
	}
	code, body, _ := f.call(t, http.MethodPost, sources, attributes(rule))
	refused("a create", code, body)
	code, body, data := f.call(t, http.MethodPost, sources, attributes(map[string]any{"enabled-var": "", "enabled-value": ""}))
	if code != http.StatusCreated {
		t.Fatalf("a create with empty values answered %d %s", code, body)
	}
	source := "/ansible/inventory-sources/" + data["id"].(string)
	code, body, _ = f.call(t, http.MethodPatch, source, rule)
	refused("an update", code, body)
	if code, body, _ = f.call(t, http.MethodPatch, source, map[string]any{"enabled-var": nil, "enabled-value": "", "description": "x"}); code != http.StatusOK {
		t.Errorf("an update that clears the setting answered %d %s", code, body)
	}
}

// The list says that sources have the setting, also when it is empty, so a client can offer it for the
// first source.
func TestInventorySourceEnabledVariable_ListSupports(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	list := func() string {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ansible/inventories/"+f.inventoryID+"/sources", nil)
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var doc struct {
			Data []json.RawMessage          `json:"data"`
			Meta map[string]json.RawMessage `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK || doc.Data == nil || len(doc.Meta["pagination"]) == 0 {
			t.Fatalf("the list answered %d %s", rec.Code, rec.Body)
		}
		return string(doc.Meta["supports"])
	}
	for _, when := range []string{"with a source", "without one"} {
		if got := list(); got != `["enabled-variable"]` {
			t.Errorf("%s the list supports %s, want enabled-variable", when, got)
		}
		if err := f.db.Where("inventory_id = ?", f.inventoryID).Delete(&models.AnsibleInventorySource{}).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func TestInventorySourceEnabledVariable_HostNamesItsSource(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	// related returns the relationship on the host's own answer and on the list's.
	related := func() (single, listed any) {
		t.Helper()
		code, body, data := f.call(t, http.MethodGet, "/ansible/hosts/"+f.hostID, nil)
		if code != http.StatusOK {
			t.Fatalf("reading the host answered %d: %s", code, body)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ansible/inventories/"+f.inventoryID+"/hosts", nil)
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var list struct {
			Data []struct {
				Relationships map[string]any `json:"relationships"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Data) != 1 {
			t.Fatalf("listing the hosts: %d, %v: %s", rec.Code, err, rec.Body)
		}
		relationships, _ := data["relationships"].(map[string]any)
		return relationships["enabled-by-source"], list.Data[0].Relationships["enabled-by-source"]
	}
	text := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	// Always present, so that a client can tell a host no source decided from an API without it.
	if single, listed := related(); text(single) != `{"data":null}` || text(listed) != `{"data":null}` {
		t.Errorf("a host no source decided: %s and in the list %s, want null data", text(single), text(listed))
	}
	if err := f.db.Model(&models.AnsibleInventoryHost{}).Where("id = ?", f.hostID).Update("enabled_by_source_id", f.sourceID).Error; err != nil {
		t.Fatal(err)
	}
	want := `{"data":{"id":"` + f.sourceID + `","type":"inventory-sources"}}`
	if single, listed := related(); text(single) != want || text(listed) != want {
		t.Errorf("a host the source decided: %s and in the list %s, want %s", text(single), text(listed), want)
	}
}
