// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The effective-variables preview, through the router the server mounts: a project-scoped key that
// may read the template gets no entry for an inherited organization set it may not read, and a
// token bound to another organization is refused.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestEffectiveVariables_RoutedTokenBoundary(t *testing.T) {
	f := setupScopedTokens(t)
	s := uuid.NewString()[:8]
	playbook := models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.project.ID, Name: "ev-pb-" + s, PlaybookPath: "site.yml"}
	inv := models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "ev-inv-" + s, Type: models.InventoryTypeStatic}
	tpl := models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.project.ID, PlaybookID: playbook.ID, InventoryID: inv.ID, Name: "ev-tpl-" + s,
		ExtraVars: models.InventoryVariables{"region": "eu-west"},
	}
	orgSet := models.VariableSet{ID: "varset-ev" + s + "00000", OrganizationID: f.org.ID, Name: "ev-org-" + s, Global: true, Scope: "organization"}
	orgVar := models.VariableSetVariable{ID: "var-evo" + s + "0000", VariableSetID: orgSet.ID, Key: "org_only_" + s, Value: "o", Category: "env"}
	clash := models.VariableSetVariable{ID: "var-evc" + s + "0000", VariableSetID: orgSet.ID, Key: "region", Value: "us", Category: "env"}
	for _, row := range []any{&playbook, &inv, &tpl, &orgSet, &orgVar, &clash} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	path := "/api/v2/ansible/job-templates/" + tpl.ID.String() + "/effective-variables"

	names := func(t *testing.T, token string) (map[string]any, map[string]bool) {
		t.Helper()
		rec := f.do(t, token, http.MethodGet, path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		var body struct {
			Meta struct {
				EV map[string]any `json:"effective-variables"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		list, _ := body.Meta.EV["entries"].([]any)
		for _, e := range list {
			entry, _ := e.(map[string]any)
			name, _ := entry["name"].(string)
			seen[name] = true
		}
		return body.Meta.EV, seen
	}

	t.Run("the owner's token sees the organization set", func(t *testing.T) {
		ev, seen := names(t, f.h.token)
		if ev["withheld"] != false || !seen[orgVar.Key] || !seen["region"] {
			t.Fatalf("owner preview = %v", ev)
		}
	})
	t.Run("a project-scoped key reads the template but not the inherited organization set", func(t *testing.T) {
		key := f.scopedKey(t, "project:"+f.project.ID.String()+":read")
		ev, seen := names(t, key)
		if ev["withheld"] != true {
			t.Fatalf("withheld = %v, want true", ev["withheld"])
		}
		if seen[orgVar.Key] || seen["region"] {
			t.Fatalf("a name the unreadable set defines reached a project-scoped key: %v", ev["entries"])
		}
	})
	t.Run("a token bound to another organization is refused", func(t *testing.T) {
		readStatus(t, f, otherOrgToken(t, f), path, http.StatusForbidden)
	})
}
