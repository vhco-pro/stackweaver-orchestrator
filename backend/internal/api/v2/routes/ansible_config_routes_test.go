// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The Ansible configuration reads, through the router the server mounts, with real API tokens.
// The routes require Ansible read access and only show the original file to a caller who
// can edit it. Effective configuration stays within the organization named in the route.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

var ansibleConfigReadErrors = []errorCase{
	{
		route:   "GET /api/v2/organizations/:name/ansible-config",
		name:    "no-organization-config",
		summary: "When the organization has no saved file, the response includes the caller's write permission for this scope.",
		status:  http.StatusNotFound,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodGet, w.path("/api/v2/organizations/:name/ansible-config"), nil)
		},
	},
	{
		route:   "GET /api/v2/projects/:id/ansible-config",
		name:    "no-project-config",
		summary: "When the project has no saved file, the response includes the caller's write permission for this scope.",
		status:  http.StatusNotFound,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodGet, w.path("/api/v2/projects/:id/ansible-config"), nil)
		},
	},
	{
		route:   "GET /api/v2/organizations/:name/ansible-config/effective",
		name:    "no-effective-config",
		summary: "No file is saved at any of the requested scopes.",
		status:  http.StatusNotFound,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodGet, w.path("/api/v2/organizations/:name/ansible-config/effective"), nil)
		},
	},
	{
		route:   "GET /api/v2/organizations/:name/ansible-config/effective",
		name:    "conflicting-selectors",
		summary: "The workspace belongs to a different project than the requested project.",
		status:  http.StatusBadRequest,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			project := platformEmptyProject(t, w)
			workspace := models.Workspace{ProjectID: project.ID, Name: project.Name}
			if err := w.db.Create(&workspace).Error; err != nil {
				t.Fatalf("creating the workspace: %v", err)
			}
			path := w.path("/api/v2/organizations/:name/ansible-config/effective")
			return w.jsonRequest(t, http.MethodGet, path+"?project_id="+w.id("projects")+"&workspace_id="+workspace.ID, nil)
		},
	},
}

func init() {
	registerErrorCases(ansibleConfigReadErrors...)
}

func TestGoldenAnsibleConfigReadErrors(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	h := setupGoldenHarness(t)
	listed := goldenListed(t)
	for _, ec := range ansibleConfigReadErrors {
		t.Run(ec.name, func(t *testing.T) {
			w := &writeRun{t: t, db: h.db, router: h.router, token: h.token, resolve: h}
			status, body := captureGoldenHTTP(t, h.router, ec.prepare(t, w))
			_, data, err := checkCaseResponse(ec, status, body)
			if err != nil {
				t.Fatal(err)
			}
			method, path, _ := strings.Cut(ec.route, " ")
			name := errorcases.CaseFileName(method, path, ec.name)
			if *updateGolden {
				if err := writeGoldenCaseFile(name, data); err != nil {
					t.Fatal(err)
				}
				return
			}
			committed, err := readGoldenCaseFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := compareCase(ec, name, committed, data, listed); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAnsibleConfigRoutes_ReadsRequireAnsibleRead(t *testing.T) {
	h := setupGoldenHarness(t)

	var owner models.User
	if err := h.db.Raw(`
		SELECT u.* FROM users u JOIN api_keys k ON k.user_id = u.id
		WHERE k.name = 'golden-harness' LIMIT 1`).Scan(&owner).Error; err != nil || owner.ID == uuid.Nil {
		t.Fatalf("find the harness user: %v", err)
	}
	var org models.Organization
	if err := h.db.Raw(`
		SELECT o.* FROM organizations o
		JOIN teams t ON t.organization_id = o.id AND t.name = 'owners'
		JOIN team_members tm ON tm.team_id = t.id AND tm.user_id = ?
		ORDER BY o.name LIMIT 1`, owner.ID).Scan(&org).Error; err != nil || org.ID == uuid.Nil {
		t.Fatalf("find an organization the harness user owns: %v", err)
	}

	// The harness database is a throwaway, dropped when the test ends.
	suffix := uuid.NewString()[:8]
	project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "acfg-" + suffix}
	otherOrg := models.Organization{ID: uuid.New(), Name: "acfg-other-" + suffix}
	otherOwners := models.Team{ID: uuid.New(), OrganizationID: otherOrg.ID, Name: "owners"}
	otherProject := models.Project{ID: uuid.New(), OrganizationID: otherOrg.ID, Name: "acfg-other-" + suffix}
	const otherContent = "[galaxy_server.other]\ntoken=other-organization-secret\n"
	rows := []any{
		&project, &otherOrg, &otherOwners, &otherProject,
		&models.TeamMember{TeamID: otherOwners.ID, UserID: owner.ID},
		&models.AnsibleConfig{ProjectID: &project.ID, ConfigContent: "[defaults]\nforks=5\nremote_user=reader-hidden-fixture\n", CreatedByID: owner.ID, UpdatedByID: owner.ID},
		&models.AnsibleConfig{ProjectID: &otherProject.ID, ConfigContent: otherContent, CreatedByID: owner.ID, UpdatedByID: owner.ID},
	}
	// The seeded organization may already hold an organization-level configuration.
	var orgConfigs int64
	h.db.Model(&models.AnsibleConfig{}).Where("organization_id = ? AND project_id IS NULL AND workspace_id IS NULL", org.ID).Count(&orgConfigs)
	if orgConfigs == 0 {
		rows = append(rows, &models.AnsibleConfig{OrganizationID: &org.ID, ConfigContent: "[defaults]\nforks=10\n", CreatedByID: owner.ID, UpdatedByID: owner.ID})
	}
	for _, row := range rows {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	keys := apikey.NewService(
		repository.NewAPIKeyRepository(h.db),
		repository.NewOrganizationRepository(h.db),
		repository.NewProjectRepository(h.db),
		repository.NewTeamRepository(h.db),
	)
	// member adds a user to the organization through a team with the given access, and returns
	// a user token for them.
	member := func(access models.TeamOrganizationAccess, projectAccess string) string {
		t.Helper()
		s := uuid.NewString()[:8]
		user := models.User{ID: uuid.New(), ZitadelSubject: "acfg-" + s, Email: "acfg-" + s + "@test.local"}
		team := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "acfg-" + s}
		access.ID, access.TeamID = uuid.New(), team.ID
		seed := []any{
			&user, &team, &access,
			&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: user.ID},
			&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
		}
		if projectAccess != "" {
			level := projectAccess
			seed = append(seed, &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: project.ID, Access: &level})
		}
		for _, row := range seed {
			if err := h.db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
		_, token, err := keys.CreateUserToken(user.ID, "acfg-"+s, nil)
		if err != nil {
			t.Fatalf("mint a user token: %v", err)
		}
		return token
	}
	orgToken := func(bound uuid.UUID, level string) string {
		t.Helper()
		_, token, err := keys.CreateAPIKey(owner.ID, "acfg-"+uuid.NewString()[:8], []string{"org:" + bound.String() + ":" + level}, nil)
		if err != nil {
			t.Fatalf("mint an organization token: %v", err)
		}
		return token
	}
	get := func(t *testing.T, token, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec
	}

	reads := map[string]string{
		"organization": "/api/v2/organizations/" + org.Name + "/ansible-config",
		"project":      "/api/v2/projects/" + project.ID.String() + "/ansible-config",
		"effective":    "/api/v2/organizations/" + org.Name + "/ansible-config/effective?project_id=" + project.ID.String(),
	}
	// A token bound to another organization is told nothing about whether this one exists.
	const ok, refused, absent = http.StatusOK, http.StatusForbidden, http.StatusNotFound
	callers := []struct {
		name  string
		token string
		want  map[string]int // by scope
	}{
		{
			"a member without Ansible access", member(models.TeamOrganizationAccess{}, ""),
			map[string]int{"organization": refused, "project": refused, "effective": refused},
		},
		// Project write access carries Ansible read for that project and its effective configuration.
		{
			"a project member", member(models.TeamOrganizationAccess{}, "write"),
			map[string]int{"organization": refused, "project": ok, "effective": ok},
		},
		{
			"a token bound to another organization", orgToken(otherOrg.ID, "admin"),
			map[string]int{"organization": absent, "project": absent, "effective": absent},
		},
		{
			"a member with Ansible read", member(models.TeamOrganizationAccess{ReadAnsible: true}, ""),
			map[string]int{"organization": ok, "project": ok, "effective": ok},
		},
		{
			"a member who manages workspaces", member(models.TeamOrganizationAccess{ManageWorkspaces: true}, ""),
			map[string]int{"organization": refused, "project": refused, "effective": refused},
		},
		{
			"the owner", h.token,
			map[string]int{"organization": ok, "project": ok, "effective": ok},
		},
	}
	for _, caller := range callers {
		for scope, path := range reads {
			t.Run(caller.name+"/"+scope, func(t *testing.T) {
				rec := get(t, caller.token, path)
				if want := caller.want[scope]; rec.Code != want {
					t.Errorf("GET %s = %d, want %d.\nbody: %s", path, rec.Code, want, rec.Body.String())
				}
			})
		}
	}

	t.Run("a read token cannot see the full file of its owner", func(t *testing.T) {
		rec := get(t, orgToken(org.ID, "read"), reads["project"])
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "reader-hidden-fixture") ||
			!strings.Contains(rec.Body.String(), `"masked":true`) {
			t.Errorf("GET with a read token = %d: %s", rec.Code, rec.Body.String())
		}
		rec = get(t, h.token, reads["project"])
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "reader-hidden-fixture") {
			t.Errorf("GET as the owner = %d: %s", rec.Code, rec.Body.String())
		}
	})

	// The organization's own token names another organization's project in the query.
	t.Run("effective configuration of another organization's project", func(t *testing.T) {
		path := "/api/v2/organizations/" + org.Name + "/ansible-config/effective?project_id=" + otherProject.ID.String()
		rec := get(t, orgToken(org.ID, "admin"), path)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404.\nbody: %s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "other-organization-secret") {
			t.Errorf("a token bound to %s read the configuration of %s", org.Name, otherOrg.Name)
		}
	})
}

// A save checks the Galaxy part of an ansible.cfg (#1648, D2). A refusal names the section, the line
// and the rule, quotes nothing of the file and leaves what was stored.
func TestAnsibleConfig_ValidatesGalaxyPartOnSave(t *testing.T) {
	h := setupGoldenHarness(t)

	var owner models.User
	if err := h.db.Raw(`
		SELECT u.* FROM users u JOIN api_keys k ON k.user_id = u.id
		WHERE k.name = 'golden-harness' LIMIT 1`).Scan(&owner).Error; err != nil || owner.ID == uuid.Nil {
		t.Fatalf("find the harness user: %v", err)
	}
	suffix := uuid.NewString()[:8]
	org := models.Organization{ID: uuid.New(), Name: "acfg-save-" + suffix}
	owners := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "acfg-save-" + suffix}
	for _, row := range []any{
		&org, &owners, &project, &models.TeamMember{TeamID: owners.ID, UserID: owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
	} {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	do := func(t *testing.T, method, path, content string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-configs", "attributes": map[string]any{"config-content": content}}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+h.token)
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec
	}

	const url = "url = https://hub.example.test\n"
	const wellFormed = "[defaults]\nforks = 7\n[galaxy]\nserver_list = hub\n[galaxy_server.hub]\n" + url + "token = eight888\n"
	for scope, path := range map[string]string{
		"organization": "/api/v2/organizations/" + org.Name + "/ansible-config",
		"project":      "/api/v2/projects/" + project.ID.String() + "/ansible-config",
	} {
		t.Run(scope, func(t *testing.T) {
			if rec := do(t, http.MethodPut, path, wellFormed); rec.Code != http.StatusOK {
				t.Fatalf("saving a well-formed file: %d (%s)", rec.Code, rec.Body.String())
			}
			for _, tc := range []struct{ name, content, want string }{
				{"a dash in a name", "[galaxy_server.marker-hub]\n" + url, "section galaxy_server, line 1: a server's section is named galaxy_server.<name>, and the name holds letters, digits and underscores"},
				{"names equal but for case", "[galaxy_server.hub]\n" + url + "[galaxy_server.HUB]\n" + url, "section galaxy_server.HUB, line 3: no two servers have the same name when case is ignored"},
				{"a continuation line", "[galaxy_server.hub]\n" + url + "token = marker-one\n  marker-two\n", "section galaxy_server.hub, line 4: every option stands on one line"},
				{"an option twice", "[galaxy_server.hub]\n" + url + "token = marker-one\ntoken = marker-two\n", "section galaxy_server.hub, line 4: a section sets token once"},
				{"an unknown option", "[galaxy_server.hub]\n" + url + "marker = one\n", "section galaxy_server.hub, line 3: a server's options are url, token, username, password, auth_url, client_id, client_secret, validate_certs, api_version, timeout"},
				{"no url", "[galaxy_server.hub]\ntoken = marker-one\n", "section galaxy_server.hub, line 1: a server has a url"},
				{"a url with user information", "[galaxy_server.hub]\nurl = https://robot:marker@hub.example.test\n", "section galaxy_server.hub, line 2: a server's url is written without a user name or password"},
				{"a short token", "[galaxy_server.hub]\n" + url + "token = marker7\n", "section galaxy_server.hub, line 3: a token is at least eight characters"},
				{"a list that names an undefined server", "[galaxy]\nserver_list = marker\n[galaxy_server.hub]\n" + url, "section galaxy, line 2: server_list names only servers this file defines"},
				{"a server's option in the shared section", "[defaults]\nforks = 3\n[DEFAULT]\ntoken = marker-one\n", "section DEFAULT, line 4: an option that a Galaxy server has stands in the section it is for, not in [DEFAULT]"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					rec := do(t, http.MethodPut, path, tc.content)
					var refusal struct {
						Errors []struct {
							Detail string `json:"detail"`
						} `json:"errors"`
					}
					if err := json.Unmarshal(rec.Body.Bytes(), &refusal); err != nil || rec.Code != http.StatusUnprocessableEntity ||
						len(refusal.Errors) != 1 || !strings.HasSuffix(refusal.Errors[0].Detail, tc.want) {
						t.Errorf("PUT = %d (%s, %v), want 422 with %q", rec.Code, rec.Body.String(), err, tc.want)
					}
					if strings.Contains(rec.Body.String(), "marker") {
						t.Errorf("the refusal quotes the file: %s", rec.Body.String())
					}
					var stored struct {
						Data struct {
							Attributes struct {
								Content string `json:"config-content"`
							} `json:"attributes"`
						} `json:"data"`
					}
					rec = do(t, http.MethodGet, path, "")
					if err := json.Unmarshal(rec.Body.Bytes(), &stored); err != nil || stored.Data.Attributes.Content != wellFormed {
						t.Errorf("GET after the refusal = %d, %q (%v), want the earlier file", rec.Code, stored.Data.Attributes.Content, err)
					}
				})
			}
		})
	}
}
