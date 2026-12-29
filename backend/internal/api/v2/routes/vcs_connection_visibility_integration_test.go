// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

type vcsBrowseTransport func(*http.Request) (*http.Response, error)

func (f vcsBrowseTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestVCSConnectionVisibility(t *testing.T) {
	const personalToken = "test-personal-token"
	const refusedToken = "test-refused-token"
	var ghCalls, adoCalls atomic.Int64
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer " + refusedToken:
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, `{"message":"Bad credentials: %s"}`, refusedToken)
			return
		}
		switch r.URL.Path {
		case "/app/installations/939/access_tokens":
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"token":"test","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		case "/installation/repositories":
			io.WriteString(w, `{"repositories":[{"id":1,"name":"infra","full_name":"source/infra"}]}`)
		case "/user/repos":
			if r.Header.Get("Authorization") != "Bearer "+personalToken {
				t.Error("authenticated user repository listing did not use the personal token")
			}
			io.WriteString(w, `[{"id":2,"name":"infra","full_name":"source/infra","private":true}]`)
		case "/users/source/repos":
			io.WriteString(w, `[{"id":3,"name":"public","full_name":"source/public"}]`)
		case "/repos/source/infra/branches":
			io.WriteString(w, `[{"name":"main"}]`)
		case "/repos/source/infra/contents/site.yml":
			io.WriteString(w, `{"type":"file","encoding":"base64","content":"YQ=="}`)
		case "/repos/source/infra/commits/main":
			io.WriteString(w, "sha")
		case "/repos/source/infra/git/trees/sha":
			io.WriteString(w, `{"tree":[{"path":"site.yml","type":"blob"}]}`)
		default:
			t.Errorf("unexpected GitHub request %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(gh.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_APP_ID", "1")
	t.Setenv("GITHUB_APP_NAME", "test-app")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	t.Setenv("GITHUB_APP_PRIVATE_KEY_PATH", "")
	app, err := vcs.NewGitHubAppManager()
	if err != nil {
		t.Fatal(err)
	}
	app.SetEndpoints(gh.URL, gh.URL)
	transport := http.DefaultTransport
	http.DefaultTransport = vcsBrowseTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "api.github.com" {
			req = req.Clone(req.Context())
			req.URL.Scheme, req.URL.Host = "http", strings.TrimPrefix(gh.URL, "http://")
		}
		if req.URL.Host != "dev.azure.com" {
			if req.URL.Host != strings.TrimPrefix(gh.URL, "http://") {
				return nil, fmt.Errorf("unexpected host %s", req.URL.Host)
			}
			return transport.RoundTrip(req)
		}
		adoCalls.Add(1)
		body := `{"value":[]}`
		if strings.HasSuffix(req.URL.Path, "/items") {
			body = `{"value":[{"path":"/site.yml"}]}`
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = transport })
	f := setupVCSInstallAuthzWithGitHub(t, app)
	db := f.h.db
	p := models.Project{OrganizationID: f.org.ID, Name: "in"}
	q := models.Project{OrganizationID: f.org.ID, Name: "also-in"}
	r := models.Project{OrganizationID: f.org.ID, Name: "out"}
	var manager, ungranted models.Team
	for name, row := range map[string]*models.Team{"vcs-admins": &manager, "members": &ungranted} {
		if err := db.First(row, "organization_id = ? AND name = ?", f.org.ID, name).Error; err != nil {
			t.Fatal(err)
		}
	}
	var managerMember models.TeamMember
	if err := db.First(&managerMember, "team_id = ?", manager.ID).Error; err != nil {
		t.Fatal(err)
	}
	team := models.Team{OrganizationID: f.org.ID, Name: "project-readers"}
	member := models.User{ZitadelSubject: "vcs-reader-" + uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	seed := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
	}
	seed(&p, &q, &r, &member, &team)
	read := "read"
	seed(&models.TeamMember{UserID: member.ID, TeamID: team.ID}, &models.TeamProjectAccess{TeamID: team.ID, ProjectID: p.ID, Access: &read})
	// Give the visibility cases the route's Ansible read permission independently
	// of their project grants. Project keys cannot hold that organization permission.
	for _, teamID := range []uuid.UUID{team.ID, manager.ID, ungranted.ID} {
		if err := db.Exec(`INSERT INTO team_organization_accesses (team_id, read_ansible_schedules)
			VALUES (?, true) ON CONFLICT (team_id) DO UPDATE SET read_ansible_schedules = true`, teamID).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, project := range []uuid.UUID{p.ID, q.ID, r.ID} {
		seed(&models.TeamProjectAccess{TeamID: manager.ID, ProjectID: project, Access: &read})
	}

	wide := models.VCSConnection{OrganizationID: f.org.ID, AccountName: "wide", Provider: models.VCSProviderGitHub}
	limited := false
	github := models.VCSConnection{OrganizationID: f.org.ID, AccountName: "gh-limited", Provider: models.VCSProviderGitHub, InstallationID: "939", OrganizationScoped: &limited, AllowedProjects: []models.Project{p, q}}
	personal := models.VCSConnection{OrganizationID: f.org.ID, AccountName: "source", AccountType: "user", Provider: models.VCSProviderGitHub, AccessToken: personalToken, OrganizationScoped: &limited, AllowedProjects: []models.Project{p, q}}
	azure := models.VCSConnection{OrganizationID: f.org.ID, AccountName: "ado-limited", Provider: models.VCSProviderAzureDevOps, AccessToken: "fake-token", OrganizationScoped: &limited, AllowedProjects: []models.Project{p, q}}
	empty := models.VCSConnection{OrganizationID: f.org.ID, AccountName: "empty", Provider: models.VCSProviderGitHub, OrganizationScoped: &limited}
	seed(&wide, &github, &personal, &azure, &empty)

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	_, userToken, err := keys.CreateUserToken(member.ID, "vcs-reader", nil)
	if err != nil {
		t.Fatal(err)
	}
	teamToken := func(teamID uuid.UUID) string {
		t.Helper()
		_, token, err := keys.CreateTeamToken(managerMember.UserID, teamID, f.org.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	projectToken := func(projectID uuid.UUID) string {
		t.Helper()
		_, token, err := keys.CreateAPIKey(managerMember.UserID, "vcs-project-key", []string{"project:" + projectID.String() + ":write"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	_, foreign, err := keys.CreateOrganizationToken(managerMember.UserID, f.otherOrg.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	list := "/api/v2/organizations/" + f.org.Name + "/vcs-connections"
	assertList := func(token, filter string, want ...uuid.UUID) {
		t.Helper()
		path := list
		if filter != "" {
			path += "?filter[project]=" + filter
		}
		rec := f.do(t, http.MethodGet, path, token)
		var doc struct{ Data []struct{ ID uuid.UUID } }
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil || len(doc.Data) != len(want) {
			t.Errorf("list %q = %d %s, want %v", filter, rec.Code, rec.Body, want)
			return
		}
		for _, got := range doc.Data {
			if !slices.Contains(want, got.ID) {
				t.Errorf("list %q returned %s, want %v", filter, got.ID, want)
			}
		}
	}
	assertList(f.manager, "", wide.ID, github.ID, personal.ID, azure.ID, empty.ID)
	assertList(f.manager, p.ID.String()+","+q.ID.String(), wide.ID, github.ID, personal.ID, azure.ID)
	assertList(f.manager, r.ID.String(), wide.ID)
	assertList(f.manager, "none", wide.ID)
	assertList(userToken, p.ID.String(), wide.ID, github.ID, personal.ID, azure.ID)
	assertList(userToken, q.ID.String())
	assertList(userToken, p.ID.String()+","+q.ID.String())
	assertList(f.manager, uuid.NewString())
	assertList(f.member, "", wide.ID)

	for _, caller := range []struct {
		name, token      string
		visible, manager bool
		projectKey       bool
	}{
		{"manager", f.manager, true, true, false},
		{"member with access", userToken, true, false, false},
		{"team token with access", teamToken(team.ID), true, false, false},
		{"project key with access", projectToken(p.ID), true, false, true},
		{"member without access", f.member, false, false, false},
		{"team token without access", teamToken(ungranted.ID), false, false, false},
		{"project key without access", projectToken(r.ID), false, false, true},
		{"foreign organization token", foreign, false, false, false},
	} {
		t.Run(caller.name, func(t *testing.T) {
			switch {
			case caller.token == foreign:
				// The collection route is scoped to the organization in the URL.
			case caller.manager:
				assertList(caller.token, "", wide.ID, github.ID, personal.ID, azure.ID, empty.ID)
			case caller.visible:
				assertList(caller.token, "", wide.ID, github.ID, personal.ID, azure.ID)
			default:
				assertList(caller.token, "", wide.ID)
			}
			for _, conn := range []models.VCSConnection{github, personal, azure} {
				calls := &ghCalls
				if conn.Provider == models.VCSProviderAzureDevOps {
					calls = &adoCalls
				}
				paths := []string{
					"", "/health", "/poll-states", "/repositories", "/projects", "/repositories/source/infra/branches",
					"/repositories/source/infra/contents/site.yml?ref=main", "/repositories/source/infra/yaml-files?ref=main", "/repositories/source/infra/inventory-files?ref=main",
				}
				base := "/api/v2/vcs-connections/"
				absent := uuid.NewString()
				for i, path := range paths {
					before := calls.Load()
					rec := f.do(t, http.MethodGet, base+conn.ID.String()+path, caller.token)
					if !caller.visible {
						miss := f.do(t, http.MethodGet, base+absent+path, caller.token)
						if rec.Code != http.StatusNotFound || rec.Body.String() != miss.Body.String() || calls.Load() != before {
							t.Errorf("%s %s = %d %s, absent %d %s, provider called=%t", conn.Provider, path, rec.Code, rec.Body, miss.Code, miss.Body, calls.Load() != before)
						}
						continue
					}
					want := http.StatusOK
					if path == "/projects" && conn.Provider == models.VCSProviderGitHub {
						want = http.StatusNotImplemented
					}
					if rec.Code != want || (i >= 3 && want == http.StatusOK && calls.Load() == before) {
						t.Errorf("%s %s = %d %s, want %d, provider called=%t", conn.Provider, path, rec.Code, rec.Body, want, calls.Load() != before)
					}
					if conn.ID == personal.ID && path == "/repositories" && !strings.Contains(rec.Body.String(), `"private":true`) {
						t.Errorf("personal repository listing omitted the private repository: %s", rec.Body)
					}
					if i == 0 {
						var doc struct {
							Data struct {
								Relationships struct {
									Projects struct {
										Data []struct{ ID uuid.UUID }
										Meta struct{ Total int }
									} `json:"allowed-projects"`
								}
							}
						}
						wantIDs := []uuid.UUID{p.ID}
						if caller.manager {
							wantIDs = append(wantIDs, q.ID)
						}
						if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
							t.Fatal(err)
						}
						got := doc.Data.Relationships.Projects
						if got.Meta.Total != 2 || len(got.Data) != len(wantIDs) {
							t.Errorf("allowed-projects = %+v, want total 2 and %v", got, wantIDs)
						}
						for _, project := range got.Data {
							if !slices.Contains(wantIDs, project.ID) {
								t.Errorf("disclosed project %s", project.ID)
							}
						}
					}
				}
				discovery := "/api/v2/organizations/" + f.org.Name + "/ansible/vcs-playbook-files?repository=source/infra&branch=main&vcs_connection_id="
				before := calls.Load()
				if caller.token != foreign { // The foreign token is refused at the organization route.
					rec := f.do(t, http.MethodGet, discovery+conn.ID.String(), caller.token)
					switch {
					case caller.projectKey:
						if rec.Code != http.StatusForbidden || calls.Load() != before {
							t.Errorf("discovery with a project key = %d %s, provider called=%t", rec.Code, rec.Body, calls.Load() != before)
						}
					case caller.visible:
						if rec.Code != http.StatusOK || calls.Load() == before {
							t.Errorf("discovery = %d %s, provider called=%t", rec.Code, rec.Body, calls.Load() != before)
						}
					default:
						miss := f.do(t, http.MethodGet, discovery+absent, caller.token)
						if rec.Code != http.StatusNotFound || rec.Body.String() != miss.Body.String() || calls.Load() != before {
							t.Errorf("discovery = %d %s, absent %d %s, provider called=%t", rec.Code, rec.Body, miss.Code, miss.Body, calls.Load() != before)
						}
					}
				}
				if caller.visible && !caller.manager && !caller.projectKey {
					allowed := discovery + conn.ID.String() + "&project_id=" + p.ID.String()
					before := calls.Load()
					if rec := f.do(t, http.MethodGet, allowed, caller.token); rec.Code != http.StatusOK || calls.Load() == before {
						t.Errorf("discovery for a readable project = %d, want 200 with a provider call", rec.Code)
					}
					before = calls.Load()
					destination := "&project_id=" + q.ID.String()
					rec := f.do(t, http.MethodGet, discovery+conn.ID.String()+destination, caller.token)
					miss := f.do(t, http.MethodGet, discovery+absent+destination, caller.token)
					if rec.Code != http.StatusNotFound || rec.Code != miss.Code || rec.Body.String() != miss.Body.String() || calls.Load() != before {
						t.Errorf("discovery for an unreadable project = %d, absent = %d, provider called=%t", rec.Code, miss.Code, calls.Load() != before)
					}
				}
				if caller.manager {
					continue
				}
				for _, route := range []struct{ method, suffix string }{
					{http.MethodPatch, ""},
					{http.MethodDelete, ""},
					{http.MethodPost, "/relationships/allowed-projects"},
					{http.MethodDelete, "/relationships/allowed-projects"},
				} {
					rec := f.do(t, route.method, base+conn.ID.String()+route.suffix, caller.token)
					miss := f.do(t, route.method, base+absent+route.suffix, caller.token)
					if caller.visible && rec.Code != http.StatusForbidden ||
						!caller.visible && (rec.Code != http.StatusNotFound || rec.Body.String() != miss.Body.String()) {
						t.Errorf("%s %s = %d %s, absent %d %s", route.method, route.suffix, rec.Code, rec.Body, miss.Code, miss.Body)
					}
				}
			}
		})
	}

	t.Run("refused token", func(t *testing.T) {
		if err := db.Model(&personal).Update("access_token", refusedToken).Error; err != nil {
			t.Fatal(err)
		}
		base := "/api/v2/vcs-connections/" + personal.ID.String() + "/repositories"
		for _, path := range []string{
			base,
			base + "/source/infra/branches",
			base + "/source/infra/contents/site.yml",
			base + "/source/infra/yaml-files",
			base + "/source/infra/inventory-files",
			"/api/v2/organizations/" + f.org.Name + "/ansible/vcs-playbook-files?repository=source/infra&branch=main&vcs_connection_id=" + personal.ID.String(),
			// With a repository ID the browse first confirms the repository, with the same token.
			base + "/source/infra/branches?repository-id=42",
			base + "/source/infra/contents/site.yml?repository-id=42",
			base + "/source/infra/yaml-files?repository-id=42",
			base + "/source/infra/inventory-files?repository-id=42",
			"/api/v2/organizations/" + f.org.Name + "/ansible/vcs-playbook-files?repository=source/infra&repository-id=42&branch=main&vcs_connection_id=" + personal.ID.String(),
		} {
			rec := f.do(t, http.MethodGet, path, f.manager)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "rejected the personal access token") || strings.Contains(rec.Body.String(), refusedToken) {
				t.Errorf("%s = %d %s, want 403 with a safe token refusal message", path, rec.Code, rec.Body)
			}
		}
	})
	t.Run("unsupported file browsing", func(t *testing.T) {
		conn := models.VCSConnection{OrganizationID: f.org.ID, AccountName: "gitlab", Provider: models.VCSProviderGitLab}
		seed(&conn)
		base := "/api/v2/vcs-connections/" + conn.ID.String() + "/repositories/source/infra"
		for _, path := range []string{
			base + "/contents/site.yml",
			base + "/yaml-files",
			base + "/inventory-files",
			"/api/v2/organizations/" + f.org.Name + "/ansible/vcs-playbook-files?repository=source/infra&branch=main&vcs_connection_id=" + conn.ID.String(),
		} {
			rec := f.do(t, http.MethodGet, path, f.manager)
			if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "does not support browsing repository files") {
				t.Errorf("%s = %d %s, want 422 with a file browsing explanation", path, rec.Code, rec.Body)
			}
		}
	})
}
