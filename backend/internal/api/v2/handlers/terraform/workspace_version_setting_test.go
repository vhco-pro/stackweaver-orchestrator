// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

const versionAttribute = "terraform-version"

// Use a session-local catalogue so the fixture can assert exact versions and
// an empty eligible set even if the test database has seeded release versions.
func setupWorkspaceVersionSettings(t *testing.T, eligible bool) *workspaceNamesFixture {
	t.Helper()
	f := setupWorkspaceNames(t)
	pool, err := f.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)
	if err := f.db.Exec("CREATE TEMP TABLE tofu_versions (LIKE public.tofu_versions INCLUDING ALL)").Error; err != nil {
		t.Fatal(err)
	}
	rows := []models.TofuVersion{
		{Version: "1.8.5", Enabled: eligible},
		{Version: "1.9.2", Enabled: eligible},
		{Version: "1.9.4", Enabled: eligible},
		{Version: "1.10.1", Enabled: eligible},
		{Version: "1.11.0-beta1", Enabled: true, Beta: true},
		{Version: "1.7.0", Enabled: true, Deprecated: true},
		{Version: "1.9.5"},
	}
	if err := f.db.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *workspaceNamesFixture) setStoredVersion(t *testing.T, id, value string) {
	t.Helper()
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Update("tofu_version", value).Error; err != nil {
		t.Fatal(err)
	}
}

func assertVersionRefusal(t *testing.T, rec *httptest.ResponseRecorder, value, reason string) {
	t.Helper()
	var response struct {
		Errors []struct {
			Status string
			Detail string
		}
	}
	err := json.Unmarshal(rec.Body.Bytes(), &response)
	if rec.Code != http.StatusUnprocessableEntity || err != nil || len(response.Errors) != 1 {
		t.Errorf("got %d %s, want a JSON:API 422 naming %q and %q", rec.Code, rec.Body.String(), value, reason)
		return
	}
	got := response.Errors[0]
	if got.Status != "422" || !strings.Contains(got.Detail, value) || !strings.Contains(got.Detail, reason) {
		t.Errorf("got %+v, want a 422 naming %q and %q", got, value, reason)
	}
}

func TestWorkspaceVersionSettingWrites(t *testing.T) {
	f := setupWorkspaceVersionSettings(t, true)
	const (
		invalid   = "not a version or constraint"
		unknown   = "unknown or disabled version"
		unmatched = "no enabled version satisfies it"
		initial   = "~> 1.9.0"
	)
	cases := []struct{ input, reason string }{
		{"1.9.2", ""},
		{"latest", ""},
		{initial, ""},
		{"~> 1.9", ""},
		{">= 1.8, < 1.9", ""},
		{"!= 1.9.4, ~> 1.9.0", ""},
		{"= 1.9.2", ""},
		{"  >=  1.8 , < 1.9  ", ""},
		{">= " + strings.Repeat(" ", 44) + "1.8", ""},
		{"9.9.9", unknown},
		{"1.9.5", unknown},
		{"v1.9.2", invalid},
		{"~> 2.0", unmatched},
		{"~> 1.7.0", unmatched},
		{"> 1.10.1", unmatched},
		{">> 1.9", invalid},
		{"1.9.2, < 2.0", invalid},
		{">= 1.11.0-beta1", invalid},
		{">= " + strings.Repeat(" ", 45) + "1.8", "longer than 50 characters"},
	}
	base := "/organizations/" + f.org.Name + "/workspaces"
	for _, route := range []string{"create", "by-name", "by-id"} {
		t.Run(route, func(t *testing.T) {
			for i, tc := range cases {
				t.Run(tc.input, func(t *testing.T) {
					name := fmt.Sprintf("setting-%s-%d", route, i)
					attributes := map[string]any{versionAttribute: tc.input}
					if route == "create" {
						attributes["name"] = name
						attributes["project-id"] = f.p1
						rec := f.do(f.owner, http.MethodPost, base, attributes)
						if tc.reason != "" {
							assertVersionRefusal(t, rec, tc.input, tc.reason)
							var count int64
							if err := f.db.Model(&models.Workspace{}).Where("project_id = ? AND name = ?", f.p1, name).Count(&count).Error; err != nil || count != 0 {
								t.Fatalf("refused create left %d workspaces, query error %v", count, err)
							}
							return
						}
						if rec.Code != http.StatusCreated {
							t.Fatalf("create = %d %s, want 201", rec.Code, rec.Body.String())
						}
						var doc struct{ Data struct{ ID string } }
						if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
							t.Fatal(err)
						}
						if got := storedVersion(t, f.db, doc.Data.ID); got != strings.TrimSpace(tc.input) {
							t.Errorf("stored %q, want %q", got, strings.TrimSpace(tc.input))
						}
						return
					}

					id := f.seed(t, f.org, f.p1, name)
					f.setStoredVersion(t, id, initial)
					path := base + "/" + name
					if route == "by-id" {
						path = "/workspaces/" + id
					}
					rec := f.do(f.owner, http.MethodPatch, path, attributes)
					want := strings.TrimSpace(tc.input)
					if tc.reason != "" {
						assertVersionRefusal(t, rec, tc.input, tc.reason)
						want = initial
					} else if rec.Code != http.StatusOK {
						t.Errorf("update = %d %s, want 200", rec.Code, rec.Body.String())
					}
					if got := storedVersion(t, f.db, id); got != want {
						t.Errorf("stored %q, want %q", got, want)
					}
				})
			}
		})
	}
}

func TestWorkspaceVersionSettingLatestWithNoMatch(t *testing.T) {
	f := setupWorkspaceVersionSettings(t, false)
	base := "/organizations/" + f.org.Name + "/workspaces"
	attrs := map[string]any{versionAttribute: "latest", "name": "unmatched", "project-id": f.p1}
	assertVersionRefusal(t, f.do(f.owner, http.MethodPost, base, attrs), "latest", "no enabled version satisfies it")
	var count int64
	if err := f.db.Model(&models.Workspace{}).Where("project_id = ? AND name = ?", f.p1, "unmatched").Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("refused create left %d workspaces, query error %v", count, err)
	}
	for route, name := range []string{"unmatched-by-name", "unmatched-by-id"} {
		id := f.seed(t, f.org, f.p1, name)
		f.setStoredVersion(t, id, "~> 1.9.0")
		path := []string{base + "/" + name, "/workspaces/" + id}[route]
		assertVersionRefusal(t, f.do(f.owner, http.MethodPatch, path, map[string]any{versionAttribute: "latest"}), "latest", "no enabled version satisfies it")
		if got := storedVersion(t, f.db, id); got != "~> 1.9.0" {
			t.Errorf("stored %q, want the original constraint", got)
		}
	}
}

func TestWorkspaceVersionSettingUpdatePresence(t *testing.T) {
	f := setupWorkspaceVersionSettings(t, true)
	const initial = "~> 1.9.0"
	for _, route := range []string{"by-name", "by-id"} {
		for _, tc := range []struct {
			name  string
			attrs map[string]any
			want  string
		}{
			{"null", map[string]any{versionAttribute: nil}, ""},
			{"absent", map[string]any{"description": "changed"}, initial},
			{"empty", map[string]any{versionAttribute: ""}, initial},
			{"value", map[string]any{versionAttribute: "  latest  "}, "latest"},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				name := route + "-" + tc.name
				id := f.seed(t, f.org, f.p1, name)
				f.setStoredVersion(t, id, initial)
				path := "/organizations/" + f.org.Name + "/workspaces/" + name
				if route == "by-id" {
					path = "/workspaces/" + id
				}
				rec := f.do(f.owner, http.MethodPatch, path, tc.attrs)
				if rec.Code != http.StatusOK {
					t.Fatalf("update = %d %s, want 200", rec.Code, rec.Body.String())
				}
				if got := storedVersion(t, f.db, id); got != tc.want {
					t.Errorf("stored %q, want %q", got, tc.want)
				}
			})
		}
	}
}

func TestWorkspaceVersionSettingCLIRefusal(t *testing.T) {
	f := setupWorkspaceVersionSettings(t, true)
	id := f.seed(t, f.org, f.p1, "cli-workspace")
	var body bytes.Buffer
	options := &tfe.WorkspaceUpdateOptions{TerraformVersion: tfe.String("9.9.9")}
	if err := tfejsonapi.MarshalPayload(&body, options); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPatch, "/workspaces/"+id, &body)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("X-Test-User", f.owner.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	assertVersionRefusal(t, rec, "9.9.9", "unknown or disabled version")
	if got := storedVersion(t, f.db, id); got != "" {
		t.Errorf("stored %q, want the workspace to keep inheriting", got)
	}
}

func TestWorkspaceVersionSettingUnchangedPinAllowsDescriptionUpdate(t *testing.T) {
	f := setupWorkspaceVersionSettings(t, true)
	const disabledPin = "1.9.2"
	const description = "Updated workspace description"
	if err := f.db.Model(&models.TofuVersion{}).Where("version = ?", disabledPin).Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	// Neither value could be saved as a change: the pin is disabled and no version satisfies the constraint.
	for kind, stored := range map[string]string{"pin": disabledPin, "constraint": "~> 2.0"} {
		for _, route := range []string{"by-name", "by-id"} {
			t.Run(kind+"/"+route, func(t *testing.T) {
				name := "unchanged-" + kind + "-" + route
				id := f.seed(t, f.org, f.p1, name)
				f.setStoredVersion(t, id, stored)
				path := "/organizations/" + f.org.Name + "/workspaces/" + name
				version := "  " + stored + "  "
				if route == "by-id" {
					path = "/workspaces/" + id
					version = stored
				}

				// The stock provider includes the configured version when saving a description change.
				var body bytes.Buffer
				options := &tfe.WorkspaceUpdateOptions{Description: tfe.String(description), TerraformVersion: tfe.String(version)}
				if err := tfejsonapi.MarshalPayload(&body, options); err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPatch, path, &body)
				req.Header.Set("Content-Type", "application/vnd.api+json")
				req.Header.Set("X-Test-User", f.owner.String())
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("update = %d %s, want 200", rec.Code, rec.Body.String())
				}
				var workspace models.Workspace
				if err := f.db.First(&workspace, "id = ?", id).Error; err != nil {
					t.Fatal(err)
				}
				if workspace.TofuVersion != stored || workspace.Description != description {
					t.Errorf("stored version %q and description %q, want %q and %q", workspace.TofuVersion, workspace.Description, stored, description)
				}
			})
		}
	}
}

func TestWorkspaceVersionSettingUnreadableCatalogue(t *testing.T) {
	f := setupWorkspaceVersionSettings(t, true)
	// Keep the session-local table and make its version projection unreadable.
	if err := f.db.Exec("ALTER TABLE pg_temp.tofu_versions RENAME COLUMN version TO unreadable_version").Error; err != nil {
		t.Fatal(err)
	}
	base := "/organizations/" + f.org.Name + "/workspaces"
	rec := f.do(f.owner, http.MethodPost, base, map[string]any{
		"name": "unreadable-catalogue", "project-id": f.p1, versionAttribute: "~> 1.9.0",
	})
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("create = %d %s, want 500", rec.Code, rec.Body.String())
	}
	var count int64
	if err := f.db.Model(&models.Workspace{}).Where("project_id = ?", f.p1).Count(&count).Error; err != nil || count != 0 {
		t.Errorf("create left %d workspaces, query error %v", count, err)
	}
	id := f.seed(t, f.org, f.p1, "still-inherits")
	for _, path := range []string{base + "/still-inherits", "/workspaces/" + id} {
		rec := f.do(f.owner, http.MethodPatch, path, map[string]any{versionAttribute: "latest"})
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("update %s = %d %s, want 500", path, rec.Code, rec.Body.String())
		}
		if got := storedVersion(t, f.db, id); got != "" {
			t.Errorf("stored %q, want inheritance", got)
		}
	}
}
