// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

// Every binding write rejects invalid tags with a pointer and stores nothing.
func TestTagBindingValidation(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := setupVCSInstallAuthzWithGitHub(t, nil)
	db := f.h.db
	// The harness migrates tables only. A move needs the trigger that keeps a workspace's organization.
	_, err := models.EnsureWorkspaceNamesInOrganization(db)
	require.NoError(t, err)
	seed := func(row any) {
		t.Helper()
		require.NoError(t, db.Create(row).Error)
	}
	var manager models.TeamMember
	require.NoError(t, db.Joins("JOIN teams ON teams.id = team_members.team_id").
		First(&manager, "teams.organization_id = ? AND teams.name = ?", f.org.ID, "vcs-admins").Error)
	owners := models.Team{OrganizationID: f.org.ID, Name: "owners"}
	seed(&owners)
	seed(&models.TeamMember{TeamID: owners.ID, UserID: manager.UserID})
	project, target := models.Project{OrganizationID: f.org.ID, Name: "tagged"}, models.Project{OrganizationID: f.org.ID, Name: "target"}
	seed(&project)
	seed(&target)
	// The repository makes an organization's first project its default; these rows are inserted directly.
	require.NoError(t, db.Model(&models.Organization{}).Where("id = ?", f.org.ID).UpdateColumn("default_project_id", project.ID).Error)
	workspace := models.Workspace{ProjectID: project.ID, Name: "tagged"}
	seed(&workspace)

	org := "/api/v2/organizations/" + f.org.Name
	projectPath, workspacePath := "/api/v2/projects/"+project.ID.String(), "/api/v2/workspaces/"+workspace.ID
	const related = `{"data":{"type":"TYPE","attributes":{ATTRS},"relationships":{"tag-bindings":{"data":[TAG]}MOVE}}}`
	document := func(kind, attributes, move string) string {
		return strings.NewReplacer("TYPE", kind, "ATTRS", attributes, "MOVE", move).Replace(related)
	}
	move := `,"project":{"data":{"type":"projects","id":"` + target.ID.String() + `"}}`
	routes := []struct{ name, method, path, body string }{
		{"create project", http.MethodPost, org + "/projects", document("projects", `"name":"new"`, "")},
		{"update project by name", http.MethodPatch, org + "/projects/tagged", document("projects", "", "")},
		{"update project by ID", http.MethodPatch, projectPath, document("projects", "", "")},
		{"project relationship add", http.MethodPost, projectPath + "/relationships/tag-bindings", `{"data":[TAG]}`},
		{"project relationship replace", http.MethodPatch, projectPath + "/relationships/tag-bindings", `{"data":[TAG]}`},
		{"project tag bindings", http.MethodPatch, projectPath + "/tag-bindings", `{"data":[TAG]}`},
		{"create workspace", http.MethodPost, org + "/workspaces", document("workspaces", `"name":"new"`, "")},
		{"update workspace by name", http.MethodPatch, org + "/workspaces/tagged", document("workspaces", "", "")},
		{"update workspace by ID", http.MethodPatch, workspacePath, document("workspaces", "", "")},
		{"move workspace", http.MethodPatch, workspacePath, document("workspaces", "", move)},
		{"workspace tag bindings", http.MethodPatch, workspacePath + "/tag-bindings", `{"data":[TAG]}`},
	}
	tag := func(key, value string) string {
		return `{"type":"tag-bindings","attributes":{"key":"` + key + `","value":"` + value + `"}}`
	}
	tags := func() (n int64) {
		require.NoError(t, db.Model(&models.TagBinding{}).Count(&n).Error)
		return n
	}
	before := tags()
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			pointer := "/data"
			if strings.Contains(route.body, "relationships") {
				pointer = "/data/relationships/tag-bindings"
			}
			for _, invalid := range []struct{ name, detail, body string }{
				{"key length", "A tag key can have at most 255 characters.", tag(strings.Repeat("k", 256), "v")},
				{"value length", `The value of tag \"env\" can have at most 255 characters.`, tag("env", strings.Repeat("v", 256))},
				{"blank key", "Each tag must have a key.", tag("  ", "v")},
				{"null in key", "A tag key or value cannot contain a null character.", tag(`env\u0000`, "v")},
				{"null in value", "A tag key or value cannot contain a null character.", tag("env", `v\u0000`)},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					rec := f.doBody(t, route.method, route.path, f.manager, strings.Replace(route.body, "TAG", invalid.body, 1))
					require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
					require.Contains(t, rec.Body.String(), invalid.detail)
					require.Contains(t, rec.Body.String(), `"pointer":"`+pointer+`"`)
				})
			}
		})
	}
	require.Equal(t, before, tags())

	// The limit counts characters, as the columns do.
	rec := f.doBody(t, http.MethodPatch, workspacePath+"/tag-bindings", f.manager, `{"data":[`+tag("env", strings.Repeat("é", 255))+`]}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
