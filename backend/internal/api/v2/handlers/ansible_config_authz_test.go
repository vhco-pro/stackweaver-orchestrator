// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The Ansible configuration reads as a signed-in session reaches them. A session is not held by
// the org wall, so the handler's own check is the only one it meets: a member of another
// organization and a member without Ansible access must both be refused. The caller is put in
// the context the way the auth middleware puts a verified JWT's user, with no token kind.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration
// +build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestAuthzAnsibleConfig_SessionReads(t *testing.T) {
	db := setupAuthzTestDB(t)
	sfx := uuid.NewString()[:8]

	orgA := &models.Organization{ID: uuid.New(), Name: "acfg-a-" + sfx}
	orgB := &models.Organization{ID: uuid.New(), Name: "acfg-b-" + sfx}
	project := &models.Project{ID: uuid.New(), OrganizationID: orgA.ID, Name: "acfg-" + sfx}
	otherProject := &models.Project{ID: uuid.New(), OrganizationID: orgA.ID, Name: "acfg-other-" + sfx}
	workspace := &models.Workspace{ID: "ws-acfg-" + sfx, Name: "acfg-" + sfx, ProjectID: project.ID}
	users := map[string]*models.User{}
	for _, name := range []string{"member", "reader", "outsider", "ansible manager", "workspace manager", "project writer"} {
		users[name] = &models.User{ID: uuid.New(), ZitadelSubject: "acfg-" + strings.ReplaceAll(name, " ", "-") + "-" + sfx, Email: "acfg-" + strings.ReplaceAll(name, " ", "-") + "-" + sfx + "@test.local"}
	}
	memberTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "acfg-members-" + sfx}
	readerTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "acfg-readers-" + sfx}
	outsiderTeam := &models.Team{ID: uuid.New(), OrganizationID: orgB.ID, Name: "owners"}
	orgConfig := &models.AnsibleConfig{ID: uuid.New(), OrganizationID: &orgA.ID, ConfigContent: "[defaults]\nforks=10\nremote_user=hidden-fixture\n", CreatedByID: users["reader"].ID, UpdatedByID: users["reader"].ID}
	projectConfig := &models.AnsibleConfig{ID: uuid.New(), ProjectID: &project.ID, ConfigContent: "[defaults]\nforks=5\nremote_user=hidden-fixture\n", CreatedByID: users["reader"].ID, UpdatedByID: users["reader"].ID}

	rows := []any{orgA, orgB, project, otherProject, workspace, memberTeam, readerTeam, outsiderTeam}
	for _, u := range users {
		rows = append(rows, u)
	}
	rows = append(rows,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: users["member"].ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: users["reader"].ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgB.ID, UserID: users["outsider"].ID},
		&models.TeamMember{ID: uuid.New(), TeamID: memberTeam.ID, UserID: users["member"].ID},
		&models.TeamMember{ID: uuid.New(), TeamID: readerTeam.ID, UserID: users["reader"].ID},
		&models.TeamMember{ID: uuid.New(), TeamID: outsiderTeam.ID, UserID: users["outsider"].ID},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: readerTeam.ID, ReadAnsible: true},
		orgConfig, projectConfig,
		&models.AnsibleConfig{ProjectID: &otherProject.ID, ConfigContent: "[defaults]\nforks=3\n", CreatedByID: users["reader"].ID, UpdatedByID: users["reader"].ID},
	)
	teamIDs := []uuid.UUID{memberTeam.ID, readerTeam.ID, outsiderTeam.ID}
	for _, name := range []string{"ansible manager", "workspace manager", "project writer"} {
		team := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "acfg-" + name + "-" + sfx}
		teamIDs = append(teamIDs, team.ID)
		rows = append(rows, team,
			&models.OrganizationMember{OrganizationID: orgA.ID, UserID: users[name].ID},
			&models.TeamMember{TeamID: team.ID, UserID: users[name].ID},
			&models.TeamOrganizationAccess{TeamID: team.ID, ManageAnsible: name == "ansible manager", ManageWorkspaces: name == "workspace manager"},
		)
		if name == "project writer" {
			access := "write"
			rows = append(rows, &models.TeamProjectAccess{TeamID: team.ID, ProjectID: project.ID, Access: &access})
		}
	}
	// Registered before seeding, so a seed that fails part way is still removed.
	t.Cleanup(func() {
		db.Where("organization_id = ? OR project_id IN ?", orgA.ID, []uuid.UUID{project.ID, otherProject.ID}).Delete(&models.AnsibleConfig{})
		db.Where("team_id IN ?", teamIDs).Delete(&models.TeamProjectAccess{})
		db.Where("team_id IN ?", teamIDs).Delete(&models.TeamOrganizationAccess{})
		db.Where("team_id IN ?", teamIDs).Delete(&models.TeamMember{})
		db.Where("id IN ?", teamIDs).Delete(&models.Team{})
		db.Where("id = ?", workspace.ID).Delete(&models.Workspace{})
		db.Where("id IN ?", []uuid.UUID{project.ID, otherProject.ID}).Delete(&models.Project{})
		db.Where("organization_id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.Organization{})
		for _, u := range users {
			db.Where("id = ?", u.ID).Delete(&models.User{})
		}
	})
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	orgRepo := repository.NewOrganizationRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	h := NewAnsibleConfigHandler(
		repository.NewAnsibleConfigRepository(db), orgRepo, projectRepo,
		rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo), db,
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(testUserAuth())
	router.GET("/api/v2/organizations/:name/ansible-config", h.GetByOrganization)
	router.GET("/api/v2/organizations/:name/ansible-config/effective", h.GetEffective)
	router.GET("/api/v2/projects/:id/ansible-config", h.GetByProject)
	router.PUT("/api/v2/organizations/:name/ansible-config", h.UpsertByOrganization)
	router.PUT("/api/v2/projects/:id/ansible-config", h.UpsertByProject)
	router.DELETE("/api/v2/organizations/:name/ansible-config", h.DeleteByOrganization)
	router.DELETE("/api/v2/projects/:id/ansible-config", h.DeleteByProject)

	paths := []string{
		"/api/v2/organizations/" + orgA.Name + "/ansible-config",
		"/api/v2/organizations/" + orgA.Name + "/ansible-config/effective?project_id=" + project.ID.String(),
		"/api/v2/projects/" + project.ID.String() + "/ansible-config",
	}
	for _, tc := range []struct {
		caller uuid.UUID
		name   string
		want   int
	}{
		{users["outsider"].ID, "a member of another organization", http.StatusNotFound},
		{users["member"].ID, "a member without Ansible access", http.StatusForbidden},
		{users["workspace manager"].ID, "a member who only manages workspaces", http.StatusForbidden},
		{uuid.Nil, "anonymous", http.StatusUnauthorized},
		{users["reader"].ID, "a member with Ansible read", http.StatusOK},
	} {
		for _, path := range paths {
			t.Run(tc.name+" "+path, func(t *testing.T) {
				rec := authzRequest(t, router, http.MethodGet, path, tc.caller, nil)
				if rec.Code != tc.want {
					t.Errorf("GET %s = %d, want %d.\nbody: %s", path, rec.Code, tc.want, rec.Body.String())
				}
			})
		}
	}
	for _, path := range paths {
		t.Run("reader sees redacted settings "+path, func(t *testing.T) {
			body := authzRequest(t, router, http.MethodGet, path, users["reader"].ID, nil).Body.String()
			if strings.Contains(body, "hidden-fixture") || !strings.Contains(body, "forks = ") || !strings.Contains(body, `"masked":true`) {
				t.Errorf("read did not show only safe settings: %s", body)
			}
		})
	}
	t.Run("project writer reads the effective project file", func(t *testing.T) {
		rec := authzRequest(t, router, http.MethodGet, paths[1], users["project writer"].ID, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hidden-fixture") {
			t.Errorf("GET effective config = %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("workspace fallback uses its own project", func(t *testing.T) {
		path := paths[0] + "/effective?workspace_id=" + workspace.ID
		for _, selector := range []string{"", "&project_id=" + project.ID.String()} {
			rec := authzRequest(t, router, http.MethodGet, path+selector, users["reader"].ID, nil)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), projectConfig.ID.String()) {
				t.Errorf("GET with %q = %d, want the workspace's project file: %s", selector, rec.Code, rec.Body.String())
			}
		}
		rec := authzRequest(t, router, http.MethodGet, path+"&project_id="+otherProject.ID.String(), users["reader"].ID, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET with conflicting selectors = %d, want 400: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("explicit project selector must be a nonzero ID", func(t *testing.T) {
		for _, selector := range []string{"", "mistyped", uuid.Nil.String()} {
			for _, query := range []string{"", "&workspace_id=" + workspace.ID} {
				path := paths[0] + "/effective?project_id=" + selector + query
				rec := authzRequest(t, router, http.MethodGet, path, users["reader"].ID, nil)
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Invalid project ID") {
					t.Errorf("GET %s = %d, want 400 for invalid project ID: %s", path, rec.Code, rec.Body.String())
				}
			}
		}
		path := paths[0] + "/effective?project_id=mistyped&workspace_id=" + workspace.ID
		for _, tc := range []struct {
			who  string
			want int
		}{
			{"project writer", http.StatusBadRequest},
			{"member", http.StatusForbidden},
			{"outsider", http.StatusNotFound},
		} {
			rec := authzRequest(t, router, http.MethodGet, path, users[tc.who].ID, nil)
			if rec.Code != tc.want {
				t.Errorf("GET malformed selector as %s = %d, want %d: %s", tc.who, rec.Code, tc.want, rec.Body.String())
			}
		}
	})
	body := func(content string) any {
		return map[string]any{"data": map[string]any{"type": "ansible-configs", "attributes": map[string]string{"config-content": content}}}
	}
	t.Run("project writer sees a masked organization fallback after deleting the override", func(t *testing.T) {
		writer := users["project writer"].ID
		if rec := authzRequest(t, router, http.MethodDelete, paths[2], writer, nil); rec.Code != http.StatusNoContent {
			t.Fatalf("DELETE project config = %d: %s", rec.Code, rec.Body.String())
		}
		rec := authzRequest(t, router, http.MethodGet, paths[1], writer, nil)
		got := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(got, orgConfig.ID.String()) ||
			!strings.Contains(got, `"masked":true`) || !strings.Contains(got, "forks = 10") || strings.Contains(got, "hidden-fixture") {
			t.Errorf("GET effective config = %d, want masked organization fallback: %s", rec.Code, got)
		}
		for _, caller := range []struct {
			name     string
			canWrite bool
		}{{"project writer", true}, {"reader", false}} {
			rec := authzRequest(t, router, http.MethodGet, paths[2], users[caller.name].ID, nil)
			want := `"can-write":false`
			if caller.canWrite {
				want = `"can-write":true`
			}
			if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), want) {
				t.Errorf("GET missing project config as %s = %d, want 404 with %s: %s", caller.name, rec.Code, want, rec.Body.String())
			}
		}
	})
	for _, tc := range []struct {
		who     string
		path    string
		content string
		want    int
	}{
		{"workspace manager", paths[0], "[defaults]\nforks=8", http.StatusForbidden},
		{"workspace manager", paths[2], "[defaults]\nforks=8", http.StatusForbidden},
		{"ansible manager", paths[0], "[defaults]\nforks=8", http.StatusOK},
		{"project writer", paths[2], "[defaults]\nforks=8", http.StatusOK},
		{"ansible manager", paths[0], "[defaults]\nremote_user = ********", http.StatusUnprocessableEntity},
		{"ansible manager", paths[0], "[galaxy_server.hub]\nurl = https://hub.example/\ntoken = '********'", http.StatusUnprocessableEntity},
		{"project writer", paths[2], "[galaxy_server.hub]\nurl = https://hub.example/\ntoken = ******** ; copied", http.StatusUnprocessableEntity},
		{"project writer", paths[2], "[galaxy_server.hub]\nurl = https://hub.example/\ntoken = \"********\" ; copied", http.StatusUnprocessableEntity},
		{"project writer", paths[2], "[galaxy_server.hub]\nurl = https://hub.example/\ntoken = \"********-replacement\" ; copied", http.StatusOK},
	} {
		t.Run(tc.who+" writes "+tc.path+tc.content, func(t *testing.T) {
			rec := authzRequest(t, router, http.MethodPut, tc.path, users[tc.who].ID, body(tc.content))
			if rec.Code != tc.want {
				t.Errorf("PUT = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusUnprocessableEntity && !strings.Contains(rec.Body.String(), "Replace the masked values") {
				t.Errorf("PUT did not refuse a mask marker: %s", rec.Body.String())
			}
			if tc.who == "workspace manager" {
				rec := authzRequest(t, router, http.MethodDelete, tc.path, users[tc.who].ID, nil)
				if rec.Code != http.StatusForbidden {
					t.Errorf("DELETE = %d, want 403: %s", rec.Code, rec.Body.String())
				}
			}
		})
	}
	for _, scope := range []struct {
		name, path, writer string
	}{
		{"organization", paths[0], "ansible manager"},
		{"project", paths[2], "project writer"},
	} {
		t.Run(scope.name+" writer can replace and delete unreadable content", func(t *testing.T) {
			writer := users[scope.writer].ID
			// The earlier deletion means the project write may have created a new ID.
			config := repository.NewAnsibleConfigRepository(db)
			var err error
			var row *models.AnsibleConfig
			if scope.name == "project" {
				row, err = config.GetByProject(project.ID)
			} else {
				row, err = config.GetByOrganization(orgA.ID)
			}
			if err != nil {
				t.Fatalf("reading the seeded config: %v", err)
			}
			damage := func() {
				t.Helper()
				if err := db.Exec("UPDATE ansible_configs SET config_content = ? WHERE id = ?", models.AnsibleConfigSealedPrefix, row.ID).Error; err != nil {
					t.Fatalf("damaging the seeded config: %v", err)
				}
			}
			damage()
			if rec := authzRequest(t, router, http.MethodGet, scope.path, writer, nil); rec.Code != http.StatusInternalServerError {
				t.Errorf("GET damaged config = %d, want 500: %s", rec.Code, rec.Body.String())
			}
			if rec := authzRequest(t, router, http.MethodPut, scope.path, writer, body("[defaults]\nforks=12")); rec.Code != http.StatusOK ||
				!strings.Contains(rec.Body.String(), "forks=12") || !strings.Contains(rec.Body.String(), row.ID.String()) {
				t.Errorf("PUT damaged config = %d, want 200 with replacement and the same ID: %s", rec.Code, rec.Body.String())
			}
			damage()
			if rec := authzRequest(t, router, http.MethodDelete, scope.path, writer, nil); rec.Code != http.StatusNoContent {
				t.Errorf("DELETE damaged config = %d, want 204: %s", rec.Code, rec.Body.String())
			}
			if rec := authzRequest(t, router, http.MethodGet, scope.path, writer, nil); rec.Code != http.StatusNotFound {
				t.Errorf("GET deleted config = %d, want 404: %s", rec.Code, rec.Body.String())
			}
		})
	}
}
