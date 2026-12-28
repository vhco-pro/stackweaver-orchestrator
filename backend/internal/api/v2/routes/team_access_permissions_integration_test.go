// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

func TestTeamAccess_ManageFlags(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	seed := func(row any) { seedTFEReadRow(t, f.db, row) }
	member := func(name string, manageTeams bool, projectLevel string, workspaceAdmin bool) string {
		t.Helper()
		user := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
		team := &models.Team{OrganizationID: f.org.ID, Name: name, Visibility: "organization"}
		seed(user)
		seed(team)
		seed(&models.OrganizationMember{UserID: user.ID, OrganizationID: f.org.ID})
		seed(&models.TeamMember{UserID: user.ID, TeamID: team.ID})
		seed(&models.TeamOrganizationAccess{TeamID: team.ID, ManageTeams: manageTeams, ReadWorkspaces: projectLevel == "custom", ReadProjects: projectLevel == "custom"})
		grant := &models.TeamProjectAccess{TeamID: team.ID, ProjectID: f.project.ID, Access: &projectLevel}
		if projectLevel == "custom" {
			grant.ProjectSettings = new("read")
			grant.ProjectTeams = new("manage")
			grant.WorkspaceRuns = new("read")
		}
		seed(grant)
		if workspaceAdmin {
			seed(&models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: f.workspace.ID, Access: new("admin")})
		}
		key, token, err := f.keys.CreateUserToken(user.ID, name, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })
		return token
	}
	reader := member("reader", false, "read", false)
	teamManager := member("team-manager", true, "read", false)
	targetAdmin := member("target-admin", false, "admin", false)
	workspaceManager := member("workspace-manager", true, "read", true)
	delegated := member("delegated", true, "custom", false)

	other := &models.Organization{Name: "other-" + uuid.NewString()[:8]}
	seed(other)
	seed(&models.OrganizationMember{UserID: f.owner.ID, OrganizationID: other.ID})
	scoped := func(scope string) string {
		t.Helper()
		key, token, err := f.keys.CreateAPIKey(f.owner.ID, scope, []string{scope}, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })
		return token
	}
	orgScope := "org:" + f.org.ID.String() + ":"
	orgAdmin, orgWrite, orgRead := scoped(orgScope+"admin"), scoped(orgScope+"write"), scoped(orgScope+"read")
	projectAdmin := scoped("project:" + f.project.ID.String() + ":admin")
	otherOrg := scoped("org:" + other.ID.String() + ":admin")
	projectPath := "/api/v2/projects/" + f.project.ID.String()
	workspacePath := "/api/v2/workspaces/" + f.workspace.ID

	for _, tc := range []struct {
		name, token        string
		workspace, project bool
	}{
		{"owner", f.token, true, true},
		{"reader", reader, false, false},
		{"team manager only", teamManager, false, false},
		{"target admin only", targetAdmin, false, false},
		{"workspace manager", workspaceManager, true, false},
		{"delegated project manager", delegated, false, true},
		{"organization admin token", orgAdmin, true, true},
		{"organization write token", orgWrite, false, false},
		{"organization read token", orgRead, false, false},
		{"project admin token", projectAdmin, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, target := range f.targets() {
				t.Run(target.relationship, func(t *testing.T) {
					path, want := workspacePath, tc.workspace
					if target.relationship == "project" {
						path, want = projectPath, tc.project
					}
					resp := f.harness.do(t, tc.token, http.MethodGet, path, nil)
					require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
					var doc struct {
						Data struct {
							Attributes struct {
								Permissions map[string]bool
							}
						}
					}
					require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &doc))
					flag, present := doc.Data.Attributes.Permissions["can-manage-team-access"]
					require.True(t, present, "%s is missing can-manage-team-access", path)
					require.Equal(t, want, flag, path)

					team := &models.Team{OrganizationID: f.org.ID, Name: tc.name + " target " + target.relationship, Visibility: "organization"}
					seed(team)
					t.Cleanup(func() {
						require.NoError(t, f.db.Table(target.table).Where("team_id = ?", team.ID).Delete(nil).Error)
					})
					body := target.createBody(team.ID)
					if tc.token == delegated && target.relationship == "project" {
						body["data"].(map[string]any)["attributes"] = map[string]any{
							"access":           "custom",
							"project-access":   map[string]any{"settings": "read", "teams": "none", "variable-sets": "none"},
							"workspace-access": map[string]any{"runs": "read", "sentinel-mocks": "none", "state-versions": "none", "variables": "none"},
						}
					}
					createPath := "/api/v2/" + target.kind
					created := f.harness.do(t, tc.token, http.MethodPost, createPath, body)
					if !want {
						require.Equal(t, http.StatusForbidden, created.Code, created.Body.String())
						return
					}
					require.Equal(t, http.StatusCreated, created.Code, created.Body.String())
					if tc.token == delegated {
						before := f.harness.do(t, f.token, http.MethodGet, createPath+"?filter[project][id]="+target.targetID, nil)
						// Use a different team so this passes the duplicate check and reaches the cap.
						beyond := &models.Team{OrganizationID: f.org.ID, Name: "outside-cap", Visibility: "organization"}
						seed(beyond)
						t.Cleanup(func() {
							require.NoError(t, f.db.Table(target.table).Where("team_id = ?", beyond.ID).Delete(nil).Error)
						})
						body = target.createBody(beyond.ID)
						body["data"].(map[string]any)["attributes"] = map[string]any{"access": "admin"}
						denied := f.harness.do(t, tc.token, http.MethodPost, createPath, body)
						require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
						require.Contains(t, denied.Body.String(), "You can give a team only the access you have on this project yourself")
						after := f.harness.do(t, f.token, http.MethodGet, createPath+"?filter[project][id]="+target.targetID, nil)
						require.Equal(t, http.StatusOK, before.Code, before.Body.String())
						require.Equal(t, http.StatusOK, after.Code, after.Body.String())
						require.JSONEq(t, before.Body.String(), after.Body.String())
					}
				})
			}
		})
	}

	for _, path := range []string{workspacePath, projectPath} {
		outside := f.harness.do(t, otherOrg, http.MethodGet, path, nil)
		require.Equal(t, http.StatusNotFound, outside.Code, outside.Body.String())
	}
}
