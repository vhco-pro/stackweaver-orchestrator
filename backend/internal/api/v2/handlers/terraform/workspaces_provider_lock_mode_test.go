// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/models"
)

func TestProviderLockModeWorkspace(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	member := &models.User{ID: uuid.New(), ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	if err := f.db.Create(member).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(member).Error; err != nil {
			t.Error(err)
		}
	})
	membership := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgID, UserID: member.ID}
	if err := f.db.Create(membership).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(membership).Error; err != nil {
			t.Error(err)
		}
	})
	base := "/api/v2/organizations/" + f.orgName + "/workspaces"
	_, _, inherited := f.create(t, nil)
	if inherited["provider-lock-mode"] != "inherit" {
		t.Errorf("omitted mode = %v", inherited["provider-lock-mode"])
	}
	id, name, attrs := f.create(t, map[string]any{"provider-lock-mode": "readonly"})
	if attrs["provider-lock-mode"] != "readonly" {
		t.Errorf("created mode = %v", attrs["provider-lock-mode"])
	}
	check := func(method, path string, body map[string]any, status int, want string) {
		t.Helper()
		code, _, attrs := f.do(t, method, path, body)
		if code != status || status == 200 && attrs["provider-lock-mode"] != want {
			t.Errorf("%s %s = %d mode %v, want %d %s", method, path, code, attrs["provider-lock-mode"], status, want)
		}
	}
	req := httptest.NewRequestWithContext(t.Context(), "POST", base, strings.NewReader(`{"data":{"type":"workspaces","attributes":{"name":"denied","provider-lock-mode":"readonly"}}}`))
	req.Header.Set("X-Test-User", member.ID.String())
	denied := httptest.NewRecorder()
	f.router.ServeHTTP(denied, req)
	if denied.Code != 403 {
		t.Errorf("member create = %d", denied.Code)
	}
	for _, value := range []any{"invalid", 42, "update", nil} {
		check("POST", base, map[string]any{"name": "new-" + uuid.NewString()[:8], "project-id": f.projectID.String(), "provider-lock-mode": value}, 422, "")
	}
	for _, path := range f.updatePaths(id, name) {
		check("GET", path, nil, 200, "readonly")
		for _, value := range []any{"invalid", 42, "update", nil} {
			check("PATCH", path, map[string]any{"provider-lock-mode": value}, 422, "")
		}
		check("PATCH", path, map[string]any{"provider-lock-mode": "inherit"}, 200, "inherit")
		check("GET", path, nil, 200, "inherit")
		check("PATCH", path, map[string]any{"provider-lock-mode": "readonly"}, 200, "readonly")
		check("PATCH", path, map[string]any{"description": "changed"}, 200, "readonly")
		req := httptest.NewRequestWithContext(t.Context(), "PATCH", path, strings.NewReader(`{"data":{"type":"workspaces","attributes":{"provider-lock-mode":"inherit"}}}`))
		req.Header.Set("X-Test-User", member.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Errorf("member %s = %d", path, rec.Code)
		}
		check("GET", path, nil, 200, "readonly")
	}
	body := captureGoTFEBody(t, func(client *tfe.Client) error {
		_, err := client.Workspaces.UpdateByID(t.Context(), id, tfe.WorkspaceUpdateOptions{Name: &name, AllowDestroyPlan: tfe.Bool(true), AutoApplyRunTrigger: tfe.Bool(false), FileTriggersEnabled: tfe.Bool(true), GlobalRemoteState: tfe.Bool(false), QueueAllRuns: tfe.Bool(false), SpeculativeEnabled: tfe.Bool(true), StructuredRunOutputEnabled: tfe.Bool(true), WorkingDirectory: tfe.String("")})
		return err
	})
	path := "/api/v2/workspaces/" + id
	req = httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Errorf("provider update = %d %s", rec.Code, rec.Body)
	}
	check("GET", path, nil, 200, "readonly")
}
