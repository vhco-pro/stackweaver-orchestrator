// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
)

func TestWorkspaceVersionSettingResource(t *testing.T) {
	t.Setenv(settings.EnvTofuDefaultVersion, "1.12.0")
	f := setupWorkspaceVersionSettings(t, true)
	f.router.GET("/organizations/:name/workspaces", f.h.ListByOrganization)
	f.router.GET("/organizations/:name/workspaces/:workspace_name", f.h.GetByOrganizationAndName)
	f.router.GET("/workspaces/:id", f.h.GetByID)
	base := "/organizations/" + f.org.Name + "/workspaces"
	decode := func(t *testing.T, rec *httptest.ResponseRecorder, status int, want string) tfe.Workspace {
		t.Helper()
		var ws tfe.Workspace
		if rec.Code != status {
			t.Fatalf("got %d %s, want %d", rec.Code, rec.Body.String(), status)
		}
		if err := tfejsonapi.UnmarshalPayload(rec.Body, &ws); err != nil {
			t.Fatal(err)
		}
		if ws.TerraformVersion != want {
			t.Errorf("terraform-version = %q, want %q", ws.TerraformVersion, want)
		}
		return ws
	}

	expected := map[string]string{}
	for _, tc := range []struct{ name, input, want string }{
		{"constraint", "~> 1.9.0", "~> 1.9.0"},
		{"whitespace", "  >=  1.8 , < 1.9  ", ">=  1.8 , < 1.9"},
		{"latest", "latest", "latest"},
		{"exact", "1.9.2", "1.9.2"},
		{"inherits", "", "1.12.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := map[string]any{"name": tc.name, "project-id": f.p1, versionAttribute: tc.input}
			created := f.do(f.owner, http.MethodPost, base, attrs)
			ws := decode(t, created, http.StatusCreated, tc.want)
			expected[ws.ID] = tc.want
			for _, path := range []string{base + "/" + tc.name, "/workspaces/" + ws.ID} {
				update := map[string]any{versionAttribute: tc.input}
				if tc.input == "" {
					update[versionAttribute] = nil
				}
				decode(t, f.do(f.owner, http.MethodPatch, path, update), http.StatusOK, tc.want)
				decode(t, f.do(f.owner, http.MethodGet, path, nil), http.StatusOK, tc.want)
			}
		})
	}
	rec := f.do(f.owner, http.MethodGet, base, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	list, err := tfejsonapi.UnmarshalManyPayload(rec.Body, reflect.TypeFor[*tfe.Workspace]())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range list {
		ws := entry.(*tfe.Workspace)
		if want, ok := expected[ws.ID]; !ok || ws.TerraformVersion != want {
			t.Errorf("workspace %s version = %q, want %q", ws.ID, ws.TerraformVersion, want)
		}
		delete(expected, ws.ID)
	}
	if len(expected) != 0 {
		t.Errorf("list omitted workspaces %v", expected)
	}
}

func TestWorkspaceVersionSettingOutputsOnlyRead(t *testing.T) {
	f := setupWorkspaceNames(t)
	f.router.GET("/workspaces/:id", f.h.GetByID)
	id := f.seed(t, f.org, f.p1, "outputs-only-version")
	f.setStoredVersion(t, id, "~> 1.9.0")
	team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "outputs-reviewers"}
	member := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: f.member}
	custom, outputs := "custom", "read-outputs"
	grant := &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: id, Access: &custom, StateVersions: &outputs}
	for _, row := range []any{team, member, grant} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(row) })
	}
	state := &models.StateVersion{WorkspaceID: id, Version: 1}
	if err := f.db.Create(state).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(state) })
	output := &models.StateVersionOutput{StateVersionID: state.ID, Name: "example", Type: `"string"`, Value: `"hello"`}
	if err := f.db.Create(output).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(output) })

	path := "/workspaces/" + id
	if rec := f.do(f.member, http.MethodGet, path, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("workspace read = %d %s, want 403", rec.Code, rec.Body.String())
	}
	rec := f.do(f.member, http.MethodGet, path+"?include=outputs", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("outputs read = %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct {
			Attributes map[string]json.RawMessage
		}
		Included []struct{ ID string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if _, found := doc.Data.Attributes[versionAttribute]; found || len(doc.Included) != 1 || doc.Included[0].ID != output.ID {
		t.Errorf("expected an identity-only workspace and the included output, got %+v", doc)
	}
}
