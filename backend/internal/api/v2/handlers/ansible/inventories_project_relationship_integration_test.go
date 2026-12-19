// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The inventory read and list name the inventory's project (#1340).
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventoryReadNamesProject

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestInventoryReadNamesProject(t *testing.T) {
	f := setupInventoryIdentity(t)
	orgScoped := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgID, Name: "invid-noproj-" + uuid.NewString()[:6], Type: models.InventoryTypeStatic}
	if err := f.db.Create(orgScoped).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", orgScoped.ID).Delete(&models.AnsibleInventory{}) })

	type relationship struct {
		Data *struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"data"`
	}
	type resource struct {
		ID            string                   `json:"id"`
		Relationships map[string]*relationship `json:"relationships"`
	}
	check := func(t *testing.T, where string, r resource, want *uuid.UUID) {
		t.Helper()
		rel, ok := r.Relationships["project"]
		switch {
		case !ok || rel == nil:
			t.Errorf("%s: inventory %s has no project member", where, r.ID)
		case want == nil && rel.Data != nil:
			t.Errorf("%s: inventory %s project = %+v, want null", where, r.ID, rel.Data)
		case want != nil && (rel.Data == nil || rel.Data.ID != want.String() || rel.Data.Type != "projects"):
			t.Errorf("%s: inventory %s project = %+v, want %s", where, r.ID, rel.Data, want)
		}
	}

	for _, tc := range []struct {
		id      uuid.UUID
		project *uuid.UUID
	}{{f.vcs, &f.projectID}, {orgScoped.ID, nil}} {
		code, body := f.call(t, http.MethodGet, "/api/v2/ansible/inventories/"+tc.id.String(), "")
		if code != http.StatusOK {
			t.Fatalf("GET inventory %s = %d (%s)", tc.id, code, body)
		}
		var doc struct {
			Data resource `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		check(t, "read", doc.Data, tc.project)
	}

	code, body := f.call(t, http.MethodGet, "/api/v2/organizations/"+f.orgName+"/ansible/inventories?page[size]=100", "")
	if code != http.StatusOK {
		t.Fatalf("list = %d (%s)", code, body)
	}
	var list struct {
		Data []resource `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, r := range list.Data {
		switch r.ID {
		case f.vcs.String():
			check(t, "list", r, &f.projectID)
			seen++
		case orgScoped.ID.String():
			check(t, "list", r, nil)
			seen++
		}
	}
	if seen != 2 {
		t.Errorf("list held %d of the two inventories: %s", seen, body)
	}
}
