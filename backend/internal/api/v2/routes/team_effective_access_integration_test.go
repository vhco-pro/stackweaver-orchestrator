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

func TestTeamAccess_EffectiveGrants(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	seed := func(row any) { seedTFEReadRow(t, f.db, row) }
	team := func(name, visibility string) uuid.UUID {
		row := &models.Team{OrganizationID: f.org.ID, Name: name, Visibility: visibility}
		seed(row)
		return row.ID
	}
	direct := team("direct", "organization")
	inert := team("inert", "organization")
	tasks := team("tasks", "organization")
	projectOnly := team("project-only", "organization")
	orgWorkspaces := team("org-workspaces", "organization")
	orgProjects := team("org-projects", "organization")
	secret := team("secret", "secret")
	var owners models.Team
	require.NoError(t, f.db.Where("organization_id = ? AND name = ?", f.org.ID, models.TeamNameOwners).Take(&owners).Error)
	teamIDs := map[string]uuid.UUID{
		"direct": direct, "inert": inert, "tasks": tasks, "project-only": projectOnly,
		"org-workspaces": orgWorkspaces, "org-projects": orgProjects, "secret": secret, "owners": owners.ID,
	}
	wsGrant := &models.TeamWorkspaceAccess{WorkspaceID: f.workspace.ID, TeamID: direct, Access: new("admin")}
	projectGrant := &models.TeamProjectAccess{ProjectID: f.project.ID, TeamID: direct, Access: new("write")}
	inertGrant := &models.TeamWorkspaceAccess{WorkspaceID: f.workspace.ID, TeamID: inert, Variables: new("none")}
	taskGrant := &models.TeamWorkspaceAccess{WorkspaceID: f.workspace.ID, TeamID: tasks, RunTasks: new(true)}
	projectRead := &models.TeamProjectAccess{ProjectID: f.project.ID, TeamID: projectOnly, Access: new("read")}
	secretGrant := &models.TeamProjectAccess{ProjectID: f.project.ID, TeamID: secret, Access: new("maintain")}
	for _, row := range []any{
		wsGrant, projectGrant, inertGrant, taskGrant, projectRead, secretGrant,
		&models.TeamOrganizationAccess{TeamID: orgWorkspaces, ReadWorkspaces: true},
		&models.TeamOrganizationAccess{TeamID: orgProjects, ManageProjects: true},
	} {
		seed(row)
	}

	member := func(teams ...uuid.UUID) string {
		t.Helper()
		user := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
		seed(user)
		seed(&models.OrganizationMember{UserID: user.ID, OrganizationID: f.org.ID})
		for _, id := range teams {
			seed(&models.TeamMember{UserID: user.ID, TeamID: id})
		}
		key, token, err := f.keys.CreateUserToken(user.ID, "effective-access-reader", nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })
		return token
	}
	reader := member(projectOnly)
	secretMember := member(projectOnly, secret)
	noRead := member(tasks)

	other := &models.Organization{Name: "other-" + uuid.NewString()[:8]}
	seed(other)
	seed(&models.OrganizationMember{UserID: f.owner.ID, OrganizationID: other.ID})
	orgToken := func(org uuid.UUID) string {
		t.Helper()
		key, token, err := f.keys.CreateAPIKey(f.owner.ID, "effective-"+org.String(), []string{"org:" + org.String() + ":read"}, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })
		return token
	}
	sameOrg := orgToken(f.org.ID)
	otherOrg := orgToken(other.ID)

	type grant struct {
		TeamID               string `json:"team-id"`
		TeamName             string `json:"team-name"`
		Source               string
		ProjectID            string `json:"project-id"`
		Access               string
		GrantID              string `json:"grant-id"`
		WorkspacePermissions *struct {
			RunTasks bool `json:"run-tasks"`
		} `json:"permissions"`
		OrganizationAccess *struct {
			ReadWorkspaces bool `json:"read-workspaces"`
			ManageProjects bool `json:"manage-projects"`
		} `json:"organization-access"`
	}
	projectID := f.project.ID.String()
	for _, tc := range []struct {
		name, path string
		public     []string
		project    bool
	}{
		{
			"workspace", "/api/v2/workspaces/" + f.workspace.ID + "/effective-team-access",
			[]string{"direct/workspace", "direct/project", "inert/workspace", "tasks/workspace", "project-only/project", "org-workspaces/organization", "owners/organization"},
			false,
		},
		{
			"project", "/api/v2/projects/" + projectID + "/effective-team-access",
			[]string{"direct/project", "project-only/project", "org-projects/organization", "owners/organization"},
			true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, caller := range []struct {
				name, token string
				wantSecret  bool
			}{
				{"owner", f.token, true},
				{"reader", reader, false},
				{"secret member", secretMember, true},
				{"org token", sameOrg, true},
			} {
				t.Run(caller.name, func(t *testing.T) {
					rec := f.harness.do(t, caller.token, http.MethodGet, tc.path, nil)
					require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
					var doc struct{ Data []struct{ Attributes grant } }
					require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
					var got []string
					for _, row := range doc.Data {
						g := row.Attributes
						require.Equal(t, teamIDs[g.TeamName].String(), g.TeamID)
						name := g.TeamName + "/" + g.Source
						got = append(got, name)
						if g.Source == "project" {
							require.Equal(t, projectID, g.ProjectID)
						}
						switch name {
						case "direct/workspace":
							require.Equal(t, "admin", g.Access)
							require.Equal(t, wsGrant.ID.String(), g.GrantID)
						case "direct/project":
							require.Equal(t, "write", g.Access)
							if tc.project {
								require.Equal(t, projectGrant.ID.String(), g.GrantID)
							} else {
								require.Empty(t, g.GrantID)
							}
						case "inert/workspace":
							require.Equal(t, "custom", g.Access)
							require.Equal(t, inertGrant.ID.String(), g.GrantID)
						case "tasks/workspace":
							require.Equal(t, "custom", g.Access)
							require.NotNil(t, g.WorkspacePermissions)
							require.True(t, g.WorkspacePermissions.RunTasks)
						case "org-workspaces/organization":
							require.NotNil(t, g.OrganizationAccess)
							require.True(t, g.OrganizationAccess.ReadWorkspaces)
						case "org-projects/organization":
							require.NotNil(t, g.OrganizationAccess)
							require.True(t, g.OrganizationAccess.ManageProjects)
						}
					}
					want := append([]string(nil), tc.public...)
					if caller.wantSecret {
						want = append(want, "secret/project")
					}
					require.ElementsMatch(t, want, got)
				})
			}
			denied := f.harness.do(t, noRead, http.MethodGet, tc.path, nil)
			require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, denied.Code, denied.Body.String())
			require.NotContains(t, denied.Body.String(), "project-only")
			outside := f.harness.do(t, otherOrg, http.MethodGet, tc.path, nil)
			require.Equal(t, http.StatusNotFound, outside.Code, outside.Body.String())
		})
	}
}

func captureEffectiveTeamAccess(t *testing.T, h *goldenHarness, path string) goldenFixture {
	t.Helper()
	target := seedTFEReadTarget(t, h.db, h.userID)
	team := &models.Team{OrganizationID: target.org.ID, Name: "infrastructure", Visibility: "organization"}
	seedTFEReadRow(t, h.db, team)
	for _, row := range []any{
		&models.TeamOrganizationAccess{TeamID: team.ID, ReadProjects: true, ReadWorkspaces: true},
		&models.TeamProjectAccess{TeamID: team.ID, ProjectID: target.project.ID, Access: new("custom"), WorkspaceLocking: new(true)},
		&models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: target.workspace.ID, RunTasks: new(true)},
	} {
		seedTFEReadRow(t, h.db, row)
	}
	return target.capture(t, h, h.router, path)
}
