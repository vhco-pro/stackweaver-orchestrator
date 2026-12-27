// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestProviderLockModeProject(t *testing.T) {
	f := setupOrgVersionFixture(t)
	outside := setupOrgVersionFixture(t)
	org := f.createOrg(t, "lock-"+f.sfx)
	orgs, teams, projects := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewProjectHandlerV2(projects, orgs, teams, repository.NewAgentPoolRepository(f.db), repository.NewTagBindingRepository(f.db), auth.NewService(repository.NewUserRepository(f.db)), nil, rbac.NewServiceWithTeams(orgs, teams, projects))
	r := storedAsSentRouter()
	r.POST("/api/v2/organizations/:name/projects", h.Create)
	r.PATCH("/api/v2/organizations/:name/projects/:project_name", h.Update)
	r.PATCH("/api/v2/projects/:id", h.UpdateByID)
	r.GET("/api/v2/projects/:id", h.GetByID)
	base := "/api/v2/organizations/" + org.Name + "/projects"
	name := "project-" + f.sfx
	doc := func(value any) string {
		return storedAsSentDocument(t, "projects", map[string]any{"name": name, "provider-lock-mode": value})
	}
	check := func(method, path, body string, status int, want string) string {
		t.Helper()
		code, raw := storedAsSentCall(t, r, method, path, f.creator.ID, body)
		if code != status {
			t.Errorf("%s %s = %d %s, want %d", method, path, code, raw, status)
			return ""
		}
		if status == 422 {
			if !strings.Contains(string(raw), "/data/attributes/provider-lock-mode") {
				t.Errorf("wrong pointer %s", raw)
			}
			return ""
		}
		id, attrs := storedAsSentResource(t, raw)
		if attrs["provider-lock-mode"] != want {
			t.Errorf("%s %s mode = %v, want %s", method, path, attrs["provider-lock-mode"], want)
		}
		return id
	}
	code, _ := storedAsSentCall(t, r, "POST", base, outside.creator.ID, doc("readonly"))
	if code != 403 {
		t.Errorf("outsider create = %d", code)
	}
	for _, value := range []any{"invalid", 42, "update", nil} {
		check("POST", base, doc(value), 422, "")
	}
	id := check("POST", base, doc("readonly"), 201, "readonly")
	if id == "" {
		return
	}
	read := "/api/v2/projects/" + id
	check("GET", read, "", 200, "readonly")
	for _, path := range []string{base + "/" + name, read} {
		for _, value := range []any{"invalid", 42, "update", nil} {
			check("PATCH", path, doc(value), 422, "")
		}
		check("PATCH", path, doc("inherit"), 200, "inherit")
		check("GET", read, "", 200, "inherit")
		check("PATCH", path, doc("readonly"), 200, "readonly")
		check("PATCH", path, storedAsSentDocument(t, "projects", map[string]any{"description": "changed"}), 200, "readonly")
		code, _ := storedAsSentCall(t, r, http.MethodPatch, path, outside.creator.ID, doc("inherit"))
		if code != 404 {
			t.Errorf("outsider %s = %d", path, code)
		}
		check("GET", read, "", 200, "readonly")
	}
	var body strings.Builder
	if err := tfejsonapi.MarshalPayload(&body, &tfe.ProjectUpdateOptions{Name: &name, Description: tfe.String("provider")}); err != nil {
		t.Fatal(err)
	}
	check("PATCH", read, body.String(), 200, "readonly")
	check("GET", read, "", 200, "readonly")
}
