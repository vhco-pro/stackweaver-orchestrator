// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The address and grouping options of an inventory source on the API: which values each source type
// accepts, what a new source gets, and what an empty value means. An AWS, Azure or GCP source reads
// them; a VMware source stores them as it always did.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventorySourceOptions

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

type sourceResponse struct {
	Data struct {
		ID         string         `json:"id"`
		Attributes map[string]any `json:"attributes"`
	} `json:"data"`
	Errors []struct {
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"errors"`
}

func readSourceResponse(t *testing.T, rec *httptest.ResponseRecorder) sourceResponse {
	t.Helper()
	var doc sourceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding %s: %v", rec.Body.String(), err)
	}
	return doc
}

func (f *errorEnvelopeFixture) createSource(t *testing.T, sourceType string, attrs map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	all := map[string]any{"name": "options-" + uuid.NewString()[:8], "source-type": sourceType}
	for k, v := range attrs {
		all[k] = v
	}
	return f.sendSource(t, http.MethodPost, "/ansible/inventories/"+f.inventoryID+"/sources", all)
}

func (f *errorEnvelopeFixture) mustCreateSource(t *testing.T, sourceType string, attrs map[string]any) sourceResponse {
	t.Helper()
	rec := f.createSource(t, sourceType, attrs)
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating a %s source with %v: %d %s", sourceType, attrs, rec.Code, rec.Body.String())
	}
	return readSourceResponse(t, rec)
}

func (f *errorEnvelopeFixture) updateSource(t *testing.T, id string, attrs map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	return f.sendSource(t, http.MethodPatch, "/ansible/inventory-sources/"+id, attrs)
}

func (f *errorEnvelopeFixture) readSource(t *testing.T, id string) map[string]any {
	t.Helper()
	rec := f.get(t, "/ansible/inventory-sources/"+id, f.owner.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("reading source %s: %d %s", id, rec.Code, rec.Body.String())
	}
	return readSourceResponse(t, rec).Data.Attributes
}

// wantRefusal checks a 400 whose detail names every one of parts.
func wantRefusal(t *testing.T, what string, rec *httptest.ResponseRecorder, parts ...string) {
	t.Helper()
	doc := readSourceResponse(t, rec)
	if rec.Code != http.StatusBadRequest || len(doc.Errors) != 1 {
		t.Errorf("%s: %d %s, want one 400 error", what, rec.Code, rec.Body.String())
		return
	}
	for _, part := range parts {
		if !strings.Contains(doc.Errors[0].Detail, part) {
			t.Errorf("%s: detail %q does not name %q", what, doc.Errors[0].Detail, part)
		}
	}
}

// cloudFilterKeys is the config key each cloud's refusal of instance-filters points to.
var cloudFilterKeys = map[string][]string{
	"aws":   {"config.filters"},
	"gcp":   {"config.filters"},
	"azure": {"config.locations", "config.resource_groups", "config.power_state_filter"},
}

func TestInventorySourceOptions_Cloud(t *testing.T) {
	f := setupErrorEnvelope(t)
	addresses := []string{"auto", "public_ip", "private_ip", "name", "dns_name"}
	for sourceType, filterKeys := range cloudFilterKeys {
		t.Run(sourceType, func(t *testing.T) {
			// Even a source testing default options needs a project to query on GCP.
			withScope := func(attrs map[string]any) map[string]any {
				if sourceType == "gcp" {
					attrs["config"] = map[string]any{"projects": []string{"example-prod"}}
				}
				return attrs
			}
			for what, attrs := range map[string]map[string]any{"absent": {}, "empty": {"hostname-var": "", "instance-filters": ""}} {
				doc := f.mustCreateSource(t, sourceType, withScope(attrs))
				if got := doc.Data.Attributes["hostname-var"]; got != "auto" {
					t.Errorf("hostname-var %s on create = %v, want auto", what, got)
				}
				if got := doc.Data.Attributes["group-by-region"]; got != true {
					t.Errorf("group-by-region %s on create = %v, want true", what, got)
				}
			}
			for _, address := range addresses {
				doc := f.mustCreateSource(t, sourceType, withScope(map[string]any{"hostname-var": address}))
				if got := f.readSource(t, doc.Data.ID)["hostname-var"]; got != address {
					t.Errorf("hostname-var %s on create reads back as %v", address, got)
				}
			}
			wantRefusal(t, "create with an unknown hostname-var",
				f.createSource(t, sourceType, withScope(map[string]any{"hostname-var": "PublicIp"})), append(addresses, "PublicIp")...)
			wantRefusal(t, "create with instance-filters",
				f.createSource(t, sourceType, withScope(map[string]any{"instance-filters": `[{"name":"x"}]`})), filterKeys...)

			id := f.mustCreateSource(t, sourceType, withScope(map[string]any{"hostname-var": "dns_name", "group-by-tag": "Role"})).Data.ID
			if rec := f.updateSource(t, id, map[string]any{"hostname-var": "", "instance-filters": "", "description": "edited"}); rec.Code != http.StatusOK {
				t.Fatalf("update with empty options: %d %s", rec.Code, rec.Body.String())
			}
			if got := f.readSource(t, id); got["hostname-var"] != "dns_name" || got["description"] != "edited" {
				t.Errorf("after an update with an empty hostname-var: hostname-var %v, description %v; want dns_name kept and the edit", got["hostname-var"], got["description"])
			}
			wantRefusal(t, "update with an unknown hostname-var", f.updateSource(t, id, map[string]any{"hostname-var": "fqdn"}), addresses...)
			wantRefusal(t, "update with instance-filters", f.updateSource(t, id, map[string]any{"instance-filters": "[]"}), filterKeys...)
			if got := f.readSource(t, id)["hostname-var"]; got != "dns_name" {
				t.Errorf("a refused update changed hostname-var to %v", got)
			}
			if rec := f.updateSource(t, id, map[string]any{"hostname-var": "public_ip"}); rec.Code != http.StatusOK {
				t.Fatalf("update hostname-var: %d %s", rec.Code, rec.Body.String())
			}
			if got := f.readSource(t, id)["hostname-var"]; got != "public_ip" {
				t.Errorf("hostname-var after an update = %v, want public_ip", got)
			}

			// A value stored by an earlier release is ignored by the sync, so it is not shown.
			if err := f.db.Model(&models.AnsibleInventorySource{}).Where("id = ?", id).Update("instance_filters", `[{"name":"x"}]`).Error; err != nil {
				t.Fatal(err)
			}
			if got := f.readSource(t, id)["instance-filters"]; got != nil && got != "" {
				t.Errorf("a stored instance-filters reads as %v, want empty", got)
			}
		})
	}
}

func TestInventorySourceOptions_GCPRequiresProjects(t *testing.T) {
	f := setupErrorEnvelope(t)
	wantRefusal(t, "create without config", f.createSource(t, "gcp", nil), "config.projects")
	id := f.mustCreateSource(t, "gcp", map[string]any{
		"config": map[string]any{"projects": []string{"example-prod", "example-dev"}},
	}).Data.ID

	for name, config := range map[string]map[string]any{
		"missing": {},
		"null":    {"projects": nil},
		"empty":   {"projects": []string{}},
		"blank":   {"projects": []string{" "}},
		"scalar":  {"projects": "example-prod"},
	} {
		t.Run(name, func(t *testing.T) {
			attrs := map[string]any{"config": config}
			wantRefusal(t, "create", f.createSource(t, "gcp", attrs), "config.projects")
			wantRefusal(t, "update", f.updateSource(t, id, attrs), "config.projects")
		})
	}
	if rec := f.updateSource(t, id, map[string]any{"description": "edited"}); rec.Code != http.StatusOK {
		t.Fatalf("updating the description: %d %s", rec.Code, rec.Body.String())
	}
	config := f.readSource(t, id)["config"]
	if got, err := json.Marshal(config); err != nil || string(got) != `{"projects":["example-prod","example-dev"]}` {
		t.Errorf("config after rejected writes = %s (%v), want both original projects", got, err)
	}

	if rec := f.updateSource(t, id, map[string]any{
		"config": map[string]any{"projects": []string{"example-new"}},
	}); rec.Code != http.StatusOK {
		t.Fatalf("updating the projects: %d %s", rec.Code, rec.Body.String())
	}
	config = f.readSource(t, id)["config"]
	if got, err := json.Marshal(config); err != nil || string(got) != `{"projects":["example-new"]}` {
		t.Errorf("config after replacing projects = %s (%v), want example-new", got, err)
	}
}

// TestInventorySourceOptions_VMware: nothing changes for a VMware source.
func TestInventorySourceOptions_VMware(t *testing.T) {
	f := setupErrorEnvelope(t)
	doc := f.mustCreateSource(t, "vmware", nil)
	if got := doc.Data.Attributes["hostname-var"]; got != "public_ip" {
		t.Errorf("default hostname-var = %v, want public_ip", got)
	}
	filters := `[{"name":"x"}]`
	doc = f.mustCreateSource(t, "vmware", map[string]any{"hostname-var": "guest.ipAddress", "instance-filters": filters})
	if got := f.readSource(t, doc.Data.ID); got["hostname-var"] != "guest.ipAddress" || got["instance-filters"] != filters {
		t.Errorf("created with hostname-var %v and instance-filters %v, want both as sent", got["hostname-var"], got["instance-filters"])
	}
	if rec := f.updateSource(t, doc.Data.ID, map[string]any{"hostname-var": "", "instance-filters": "[]"}); rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	if got := f.readSource(t, doc.Data.ID); got["hostname-var"] != "" || got["instance-filters"] != "[]" {
		t.Errorf("updated to hostname-var %q and instance-filters %v, want both as sent", got["hostname-var"], got["instance-filters"])
	}
}
