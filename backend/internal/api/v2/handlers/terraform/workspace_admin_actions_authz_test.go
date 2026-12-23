// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Changing a workspace's settings and deleting it need admin access to it, as in Terraform
// Enterprise, on the by-ID and the by-name routes alike. Write access runs, applies, edits
// variables and writes state; it does neither of these. By name, a caller outside the organization
// is answered as if the workspace did not exist.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func (f *forceUnlockFixture) send(t *testing.T, method, path, body string, asUser uuid.UUID) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("X-Test-User", asUser.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func TestWorkspaceAdminActions_Authz(t *testing.T) {
	f := setupForceUnlockFixture(t)
	callers := []struct {
		name  string
		admin bool
	}{
		{"owner", true},
		{"manage-all", true},
		{"project-admin", true},
		{"project-maintain", true},
		{"workspace-admin", true},
		{"project-write", false},
		{"workspace-write", false},
		{"project-read", false},
		{"outsider", false},
	}
	admin := "admin"
	for _, caller := range callers {
		// The delete routes consume the workspace, so each request gets its own, with the
		// workspace-level grant of the caller that has one.
		target := func(t *testing.T) *models.Workspace {
			t.Helper()
			id := uuid.NewString()[:8]
			ws := &models.Workspace{ID: "ws-aa" + id + "00000", ProjectID: f.projectID, Name: "aa-" + id}
			if err := f.db.Create(ws).Error; err != nil {
				t.Fatalf("seed workspace: %v", err)
			}
			t.Cleanup(func() {
				f.db.Where("workspace_id = ?", ws.ID).Delete(&models.TeamWorkspaceAccess{})
				f.db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
			})
			level := map[string]string{"workspace-admin": admin, "workspace-write": "write"}[caller.name]
			if level != "" {
				var member models.TeamMember
				if err := f.db.Where("user_id = ?", f.users[caller.name]).First(&member).Error; err != nil {
					t.Fatalf("load team of %s: %v", caller.name, err)
				}
				if err := f.db.Create(&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: member.TeamID, WorkspaceID: ws.ID, Access: &level}).Error; err != nil {
					t.Fatalf("grant %s: %v", level, err)
				}
			}
			return ws
		}
		for _, route := range []struct {
			name, method, suffix, body string
			byName                     bool
			ok                         int
		}{
			{"update by id", http.MethodPatch, "", `{"data":{"type":"workspaces","attributes":{"description":"changed"}}}`, false, http.StatusOK},
			{"update by name", http.MethodPatch, "", `{"data":{"type":"workspaces","attributes":{"description":"changed"}}}`, true, http.StatusOK},
			{"delete by id", http.MethodDelete, "", "", false, http.StatusNoContent},
			{"delete by name", http.MethodDelete, "", "", true, http.StatusNoContent},
			{"safe delete by id", http.MethodPost, "/actions/safe-delete", "", false, http.StatusNoContent},
			{"safe delete by name", http.MethodPost, "/actions/safe-delete", "", true, http.StatusNoContent},
		} {
			t.Run(caller.name+"/"+route.name, func(t *testing.T) {
				ws := target(t)
				path := "/api/v2/workspaces/" + ws.ID + route.suffix
				if route.byName {
					path = "/api/v2/organizations/" + f.org.Name + "/workspaces/" + ws.Name + route.suffix
				}
				want := http.StatusForbidden
				if caller.name == "outsider" && route.byName {
					want = http.StatusNotFound
				}
				if caller.admin {
					want = route.ok
				}
				if rec := f.send(t, route.method, path, route.body, f.users[caller.name]); rec.Code != want {
					t.Fatalf("%s %s = %d %s, want %d", route.method, path, rec.Code, rec.Body.String(), want)
				}
				if caller.admin {
					return
				}
				var stored models.Workspace
				if err := f.db.Where("id = ?", ws.ID).First(&stored).Error; err != nil {
					t.Fatalf("a refused request removed the workspace: %v", err)
				}
				if stored.Description != ws.Description {
					t.Errorf("a refused update stored description %q", stored.Description)
				}
			})
		}
	}
}

// A caller outside an organization cannot tell its workspace names from ones it does not have.
func TestWorkspaceByName_OutsiderSeesNoDifference(t *testing.T) {
	f := setupForceUnlockFixture(t)
	f.router.GET("/api/v2/organizations/:name/workspaces/:workspace_name", f.handler.GetByOrganizationAndName)
	var ws models.Workspace
	if err := f.db.Where("id = ?", f.workspaceID).First(&ws).Error; err != nil {
		t.Fatalf("load workspace: %v", err)
	}
	outsider := f.users["outsider"]
	base := "/api/v2/organizations/" + f.org.Name + "/workspaces"
	for _, req := range []struct{ method, body string }{
		{http.MethodGet, ""}, {http.MethodDelete, ""}, {http.MethodPatch, `{"data":`}, {http.MethodPatch, `{"data":{"attributes":{}}}`},
	} {
		existing := f.send(t, req.method, base+"/"+ws.Name, req.body, outsider)
		absent := f.send(t, req.method, base+"/absent", req.body, outsider)
		if existing.Code != http.StatusNotFound || existing.Code != absent.Code || existing.Body.String() != absent.Body.String() {
			t.Errorf("%s %q: existing answers %d %s, absent %d %s", req.method, req.body, existing.Code, existing.Body.String(), absent.Code, absent.Body.String())
		}
	}
	listed := f.send(t, http.MethodGet, base, "", outsider)
	unknown := f.send(t, http.MethodGet, "/api/v2/organizations/absent-"+ws.Name+"/workspaces", "", outsider)
	if listed.Code != http.StatusNotFound || listed.Body.String() != unknown.Body.String() {
		t.Errorf("list: another organization answers %d %s, an unknown one %d %s", listed.Code, listed.Body.String(), unknown.Code, unknown.Body.String())
	}
	if rec := f.send(t, http.MethodGet, base+"/"+ws.Name, "", f.users["project-read"]); rec.Code != http.StatusOK {
		t.Errorf("a reader = %d, want 200", rec.Code)
	}
}
