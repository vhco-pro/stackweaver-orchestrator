// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestWorkspaceAutoApplyPolicy(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	base := "/api/v2/organizations/" + f.orgName + "/workspaces"
	assertAttrs := func(t *testing.T, attrs map[string]any, policy string, hours int) {
		t.Helper()
		if attrs["auto-apply-policy"] != policy || attrs["plan-expiry-hours"] != float64(hours) {
			t.Errorf("response policy and expiry = %v, %v, want %s, %d", attrs["auto-apply-policy"], attrs["plan-expiry-hours"], policy, hours)
		}
	}
	assertStored := func(t *testing.T, id, policy string, hours int) {
		t.Helper()
		var ws models.Workspace
		if err := f.db.First(&ws, "id = ?", id).Error; err != nil {
			t.Fatalf("reading stored settings: %v", err)
		}
		if ws.AutoApplyPolicy != policy || ws.PlanExpiryHours != hours {
			t.Errorf("stored policy and expiry = %q, %d, want %s, %d", ws.AutoApplyPolicy, ws.PlanExpiryHours, policy, hours)
		}
	}

	id, _, attrs := f.create(t, nil)
	assertAttrs(t, attrs, "all-changes", 336)
	assertStored(t, id, "all-changes", 336)

	settings := []struct {
		policy string
		hours  int
	}{
		{policy: "all-changes", hours: 336},
		{policy: "creates-only", hours: 0},
		{policy: "creates-and-updates", hours: 8760},
	}
	for i, setting := range settings {
		t.Run(setting.policy, func(t *testing.T) {
			id, name, attrs := f.create(t, map[string]any{
				"auto-apply-policy": setting.policy,
				"plan-expiry-hours": setting.hours,
			})
			assertAttrs(t, attrs, setting.policy, setting.hours)
			assertStored(t, id, setting.policy, setting.hours)

			next := settings[(i+1)%len(settings)]
			current := setting
			for route, path := range f.updatePaths(id, name) {
				t.Run(route, func(t *testing.T) {
					code, _, attrs := f.do(t, http.MethodGet, path, nil)
					if code != http.StatusOK {
						t.Fatalf("GET = %d, want 200", code)
					}
					assertAttrs(t, attrs, current.policy, current.hours)
					code, _, attrs = f.do(t, http.MethodPatch, path, map[string]any{
						"auto-apply-policy": next.policy,
						"plan-expiry-hours": next.hours,
					})
					if code != http.StatusOK {
						t.Fatalf("PATCH settings = %d, want 200", code)
					}
					assertAttrs(t, attrs, next.policy, next.hours)
					assertStored(t, id, next.policy, next.hours)
					code, _, attrs = f.do(t, http.MethodPatch, path, map[string]any{"description": "changed"})
					if code != http.StatusOK {
						t.Fatalf("PATCH description = %d, want 200", code)
					}
					assertAttrs(t, attrs, next.policy, next.hours)
					assertStored(t, id, next.policy, next.hours)
				})
				current, next = next, current
			}
		})
	}

	t.Run("stock workspace update preserves native settings", func(t *testing.T) {
		id, _, _ := f.create(t, map[string]any{"auto-apply-policy": "creates-only", "plan-expiry-hours": 0})
		path := "/api/v2/workspaces/" + id
		code, _, attrs := f.do(t, http.MethodPatch, path, map[string]any{
			"description": "Managed by the TFE provider", "auto-apply": true,
		})
		if code != http.StatusOK || attrs["auto-apply"] != true {
			t.Fatalf("stock PATCH = %d, auto-apply %v", code, attrs["auto-apply"])
		}
		assertAttrs(t, attrs, "creates-only", 0)
		assertStored(t, id, "creates-only", 0)
	})

	t.Run("invalid values", func(t *testing.T) {
		id, name, _ := f.create(t, nil)
		invalid := map[string][]any{
			"auto-apply-policy": {"", "create-only", 123, nil},
			"plan-expiry-hours": {-1, 8761, 2.5, "12", nil},
		}
		for attribute, values := range invalid {
			for _, value := range values {
				code, _, _ := f.do(t, http.MethodPost, base, map[string]any{
					"name": "invalid-" + uuid.NewString()[:8], "project-id": f.projectID.String(), attribute: value,
				})
				if code != http.StatusUnprocessableEntity {
					t.Errorf("POST %s = %v returned %d, want 422", attribute, value, code)
				}
				for _, path := range f.updatePaths(id, name) {
					code, _, _ := f.do(t, http.MethodPatch, path, map[string]any{attribute: value})
					if code != http.StatusUnprocessableEntity {
						t.Errorf("PATCH %s with %s = %v returned %d, want 422", path, attribute, value, code)
					}
				}
			}
		}
		assertStored(t, id, "all-changes", 336)
	})

	t.Run("denied writes", func(t *testing.T) {
		member := models.User{ID: uuid.New(), ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
		membership := models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgID, UserID: member.ID}
		for _, row := range []any{&member, &membership} {
			if err := f.db.Create(row).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(row).Error; err != nil {
					t.Error(err)
				}
			})
		}
		id, name, _ := f.create(t, nil)
		check := func(method, path string) {
			t.Helper()
			attrs := map[string]any{"auto-apply-policy": "creates-only", "plan-expiry-hours": 0}
			if method == http.MethodPost {
				attrs["name"] = "denied-" + uuid.NewString()[:8]
				attrs["project-id"] = f.projectID.String()
			}
			body, err := json.Marshal(map[string]any{"data": map[string]any{"type": "workspaces", "attributes": attrs}})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(string(body)))
			req.Header.Set("X-Test-User", member.ID.String())
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s = %d, want 403", method, path, rec.Code)
			}
		}
		check(http.MethodPost, base)
		for _, path := range f.updatePaths(id, name) {
			check(http.MethodPatch, path)
		}
		assertStored(t, id, "all-changes", 336)
	})
}
