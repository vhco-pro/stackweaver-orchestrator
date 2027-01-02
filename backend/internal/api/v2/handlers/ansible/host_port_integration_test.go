// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestHostPort_CreateUpdateReadAndRender(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	db := f.db
	inventoryID := uuid.MustParse(f.inventoryID)

	orgRepo := repository.NewOrganizationRepository(db)
	inventoryService := ansiblesvc.NewInventoryService(f.inventoryRepo, orgRepo)
	h := NewHostHandler(
		inventoryService,
		f.inventoryRepo,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db)),
	)
	router := storedAsSentRouter()
	router.GET("/api/v2/ansible/inventories/:id/hosts", h.List)
	router.POST("/api/v2/ansible/inventories/:id/hosts", h.Create)
	router.GET("/api/v2/ansible/hosts/:id", h.Get)
	router.PATCH("/api/v2/ansible/hosts/:id", h.Update)

	type rawHostDoc struct {
		Data struct {
			ID         string                     `json:"id"`
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
	}
	assertPortJSON := func(t *testing.T, label string, attrs map[string]json.RawMessage, want string) {
		t.Helper()
		raw, ok := attrs["port"]
		if !ok {
			t.Fatalf("%s: port attribute missing from %v", label, attrs)
		}
		if got := strings.TrimSpace(string(raw)); got != want {
			t.Errorf("%s: port = %s, want %s", label, got, want)
		}
	}

	post := func(t *testing.T, attrs map[string]any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-hosts", "attributes": attrs}})
		if err != nil {
			t.Fatal(err)
		}
		return storedAsSentCall(t, router, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/hosts", f.owner.ID, string(raw))
	}
	patch := func(t *testing.T, id string, attrs map[string]any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-hosts", "attributes": attrs}})
		if err != nil {
			t.Fatal(err)
		}
		return storedAsSentCall(t, router, http.MethodPatch, "/api/v2/ansible/hosts/"+id, f.owner.ID, string(raw))
	}
	get := func(t *testing.T, id string) rawHostDoc {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodGet, "/api/v2/ansible/hosts/"+id, f.owner.ID, "")
		if code != http.StatusOK {
			t.Fatalf("GET host %s = %d (%s)", id, code, body)
		}
		var doc rawHostDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("decoding GET host: %v", err)
		}
		return doc
	}

	// 1. Missing port and explicit null port on POST both store and return null.
	createCases := []struct {
		name     string
		attrs    map[string]any
		wantPort string
	}{
		{"missing", map[string]any{"name": "port-missing-" + uuid.NewString()[:8], "hostname": "10.20.0.1"}, "null"},
		{"null", map[string]any{"name": "port-null-" + uuid.NewString()[:8], "hostname": "10.20.0.2", "port": nil}, "null"},
		{"explicit-22", map[string]any{"name": "port-22-" + uuid.NewString()[:8], "hostname": "10.20.0.3", "port": 22}, "22"},
		{"explicit-2222", map[string]any{"name": "port-2222-" + uuid.NewString()[:8], "hostname": "10.20.0.4", "port": 2222}, "2222"},
	}
	createdIDs := map[string]string{}
	createdNames := map[string]string{}
	for _, tc := range createCases {
		t.Run("create/"+tc.name, func(t *testing.T) {
			code, body := post(t, tc.attrs)
			if code != http.StatusCreated {
				t.Fatalf("POST = %d, want 201 (%s)", code, body)
			}
			var doc rawHostDoc
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatalf("decoding POST response: %v", err)
			}
			assertPortJSON(t, "POST", doc.Data.Attributes, tc.wantPort)
			read := get(t, doc.Data.ID)
			assertPortJSON(t, "GET", read.Data.Attributes, tc.wantPort)
			createdIDs[tc.name] = doc.Data.ID
			createdNames[tc.name] = tc.attrs["name"].(string)
		})
	}

	t.Run("refuses long host names on create and update", func(t *testing.T) {
		name := strings.Repeat("a", 256)
		code, body := post(t, map[string]any{"name": name, "hostname": "192.0.2.10"})
		if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "name must be at most 255 characters") {
			t.Errorf("POST = %d (%s), want 422 with the name maximum", code, body)
		}
		code, body = patch(t, createdIDs["missing"], map[string]any{"name": name})
		if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "name must be at most 255 characters") {
			t.Errorf("PATCH = %d (%s), want 422 with the name maximum", code, body)
		}
	})

	t.Run("refuses long host addresses on create and update", func(t *testing.T) {
		address := strings.Repeat("a", 256)
		code, body := post(t, map[string]any{"name": "short-host", "hostname": address})
		t.Run("create", func(t *testing.T) {
			assertStatus(t, "host create", code, body, http.StatusUnprocessableEntity)
			assertPointers(t, "host create", body, "/data/attributes/hostname")
		})
		code, body = patch(t, createdIDs["missing"], map[string]any{"hostname": address})
		t.Run("update", func(t *testing.T) {
			assertStatus(t, "host update", code, body, http.StatusUnprocessableEntity)
			assertPointers(t, "host update", body, "/data/attributes/hostname")
		})
	})

	// 2. List returns null for none and the number for set ports.
	listCode, listBody := storedAsSentCall(t, router, http.MethodGet, "/api/v2/ansible/inventories/"+f.inventoryID+"/hosts?page[size]=100", f.owner.ID, "")
	if listCode != http.StatusOK {
		t.Fatalf("LIST = %d (%s)", listCode, listBody)
	}
	var listDoc struct {
		Data []struct {
			ID         string                     `json:"id"`
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(listBody, &listDoc); err != nil {
		t.Fatalf("decoding LIST: %v", err)
	}
	listedByID := map[string]map[string]json.RawMessage{}
	for _, item := range listDoc.Data {
		listedByID[item.ID] = item.Attributes
	}
	assertPortJSON(t, "LIST missing", listedByID[createdIDs["missing"]], "null")
	assertPortJSON(t, "LIST explicit-22", listedByID[createdIDs["explicit-22"]], "22")

	// 3. Rendering: missing/null render without ansible_port; 22 and 2222 render with ansible_port.
	asJSON, err := inventoryService.GenerateInventoryJSON(t.Context(), inventoryID)
	if err != nil {
		t.Fatalf("generating JSON inventory: %v", err)
	}
	var invDoc map[string]struct {
		Hosts map[string]map[string]any `json:"hosts"`
	}
	if err := json.Unmarshal([]byte(asJSON), &invDoc); err != nil {
		t.Fatalf("decoding JSON inventory: %v", err)
	}
	ungrouped := invDoc["ungrouped"].Hosts
	if _, has := ungrouped[createdNames["missing"]]["ansible_port"]; has {
		t.Errorf("missing-port host rendered ansible_port = %v, want none", ungrouped[createdNames["missing"]]["ansible_port"])
	}
	if _, has := ungrouped[createdNames["null"]]["ansible_port"]; has {
		t.Errorf("null-port host rendered ansible_port = %v, want none", ungrouped[createdNames["null"]]["ansible_port"])
	}
	if got := ungrouped[createdNames["explicit-22"]]["ansible_port"]; got != float64(22) {
		t.Errorf("port-22 host rendered ansible_port = %v, want 22", got)
	}
	if got := ungrouped[createdNames["explicit-2222"]]["ansible_port"]; got != float64(2222) {
		t.Errorf("port-2222 host rendered ansible_port = %v, want 2222", got)
	}

	asINI, err := inventoryService.GenerateInventoryINI(t.Context(), inventoryID)
	if err != nil {
		t.Fatalf("generating INI inventory: %v", err)
	}
	if strings.Contains(asINI, createdNames["missing"]+" ansible_host=10.20.0.1 ansible_port=") {
		t.Errorf("INI emitted ansible_port for missing-port host:\n%s", asINI)
	}
	if !strings.Contains(asINI, createdNames["explicit-22"]+" ansible_host=10.20.0.3 ansible_port=22\n") {
		t.Errorf("INI missing ansible_port=22 for explicit-22 host:\n%s", asINI)
	}

	// 4. PATCH: missing port keeps stored value; explicit 22 sets 22; null clears to none.
	t.Run("patch/missing-keeps-stored", func(t *testing.T) {
		id := createdIDs["explicit-2222"]
		code, body := patch(t, id, map[string]any{"description": "kept"})
		if code != http.StatusOK {
			t.Fatalf("PATCH = %d (%s)", code, body)
		}
		var doc rawHostDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		assertPortJSON(t, "PATCH response", doc.Data.Attributes, "2222")
		assertPortJSON(t, "GET after PATCH", get(t, id).Data.Attributes, "2222")
	})

	t.Run("patch/null-clears", func(t *testing.T) {
		id := createdIDs["explicit-2222"]
		code, body := patch(t, id, map[string]any{"port": nil})
		if code != http.StatusOK {
			t.Fatalf("PATCH = %d (%s)", code, body)
		}
		var doc rawHostDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		assertPortJSON(t, "PATCH response", doc.Data.Attributes, "null")
		assertPortJSON(t, "GET after PATCH", get(t, id).Data.Attributes, "null")
	})

	t.Run("patch/set-22", func(t *testing.T) {
		id := createdIDs["missing"]
		code, body := patch(t, id, map[string]any{"port": 22})
		if code != http.StatusOK {
			t.Fatalf("PATCH = %d (%s)", code, body)
		}
		var doc rawHostDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		assertPortJSON(t, "PATCH response", doc.Data.Attributes, "22")
		assertPortJSON(t, "GET after PATCH", get(t, id).Data.Attributes, "22")
	})

	// 5. Out-of-range ports (0, negative, > 65535) are refused on POST and PATCH.
	for _, bad := range []int{0, -1, 65536} {
		t.Run("refused-post", func(t *testing.T) {
			code, body := post(t, map[string]any{"name": "port-bad-" + uuid.NewString()[:8], "hostname": "10.20.0.9", "port": bad})
			if code != http.StatusUnprocessableEntity {
				t.Errorf("POST port=%d = %d (%s), want 422", bad, code, body)
			}
			if !strings.Contains(string(body), `"/data/attributes/port"`) {
				t.Errorf("POST port=%d error %s missing /data/attributes/port pointer", bad, body)
			}
		})
		t.Run("refused-patch", func(t *testing.T) {
			id := createdIDs["explicit-22"]
			code, body := patch(t, id, map[string]any{"port": bad})
			if code != http.StatusUnprocessableEntity {
				t.Errorf("PATCH port=%d = %d (%s), want 422", bad, code, body)
			}
			if !strings.Contains(string(body), `"/data/attributes/port"`) {
				t.Errorf("PATCH port=%d error %s missing /data/attributes/port pointer", bad, body)
			}
			assertPortJSON(t, "unchanged after refused PATCH", get(t, id).Data.Attributes, "22")
		})
	}

	// 6. Wrong JSON type for port in otherwise valid JSON answers 422 with /data/attributes/port;
	// malformed JSON still answers 400 (P-01).
	wrongTypes := []struct {
		label string
		value any
	}{
		{"string", "22"},
		{"bool", true},
		{"float", 22.5},
		{"object", map[string]any{"port": 22}},
		{"array", []int{22}},
	}
	for _, tc := range wrongTypes {
		t.Run("wrong-type-post/"+tc.label, func(t *testing.T) {
			code, body := post(t, map[string]any{"name": "port-type-" + uuid.NewString()[:8], "hostname": "10.20.0.10", "port": tc.value})
			if code != http.StatusUnprocessableEntity {
				t.Errorf("POST port=%#v = %d (%s), want 422", tc.value, code, body)
			}
			if !strings.Contains(string(body), `"/data/attributes/port"`) {
				t.Errorf("POST port=%#v error %s missing /data/attributes/port pointer", tc.value, body)
			}
		})
		t.Run("wrong-type-patch/"+tc.label, func(t *testing.T) {
			id := createdIDs["explicit-22"]
			code, body := patch(t, id, map[string]any{"port": tc.value})
			if code != http.StatusUnprocessableEntity {
				t.Errorf("PATCH port=%#v = %d (%s), want 422", tc.value, code, body)
			}
			if !strings.Contains(string(body), `"/data/attributes/port"`) {
				t.Errorf("PATCH port=%#v error %s missing /data/attributes/port pointer", tc.value, body)
			}
			assertPortJSON(t, "unchanged after wrong-type PATCH", get(t, id).Data.Attributes, "22")
		})
	}

	t.Run("malformed-json-post", func(t *testing.T) {
		code, _ := storedAsSentCall(t, router, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/hosts", f.owner.ID, `{"data":{"type":"ansible-hosts","attributes":{"name":"broken","port":"22"`)
		if code != http.StatusBadRequest {
			t.Errorf("malformed POST = %d, want 400", code)
		}
	})
	t.Run("malformed-json-patch", func(t *testing.T) {
		id := createdIDs["explicit-22"]
		code, _ := storedAsSentCall(t, router, http.MethodPatch, "/api/v2/ansible/hosts/"+id, f.owner.ID, `{"data":{"type":"ansible-hosts","attributes":{"port":"22"`)
		if code != http.StatusBadRequest {
			t.Errorf("malformed PATCH = %d, want 400", code)
		}
		assertPortJSON(t, "unchanged after malformed PATCH", get(t, id).Data.Attributes, "22")
	})
}
