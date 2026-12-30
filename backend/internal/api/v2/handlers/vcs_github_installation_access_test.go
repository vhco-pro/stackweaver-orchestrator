// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Connecting a GitHub App installation that already exists starts with the start step's
// authorization URL and POST .../github/available-installations, which lists what the person
// administers and issues the install state. From there it is three requests, and a new
// installation enters at the second of them, each holding the next to what the
// previous one issued:
//
//  1. GET  .../github/install                                 issues the install state;
//  2. GET  .../github/installations/:installation_id/authorize takes the install state back from
//     GitHub's Setup URL redirect and issues the authorization state;
//  3. POST .../github/installations/:installation_id           takes the authorization state and
//     the code GitHub returned with it, and connects the installation only when the person who
//     authorized the App administers the account it is on.
//
// GitHub is served by a fake here: its OAuth token endpoint, the user installations listing and
// the App's installation lookup. The handler is the one the server mounts, wired with a GitHub
// App manager pointed at the fake.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the dev DB has no backup).

//go:build integration

package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// fakeGitHub answers as GitHub would for the users in codes: each authorization code belongs to
// one GitHub user, who can access the installations listed for it. An installation is on the
// organization "gh-account-<id>", which the user owns unless its id is in memberOnly or
// unreadable.
type fakeGitHub struct {
	server *httptest.Server
	mux    *http.ServeMux
	codes  map[string][]int64 // authorization code -> installations its user can access
	// memberOnly are installations on organizations the users do not own, and unreadable ones on
	// organizations that do not let the App read memberships.
	memberOnly, unreadable map[int64]bool
	// connected counts the installation lookups, which happen only once ownership is confirmed.
	lookups int
	// lookupStatus, when set, is what the App's lookup of an installation answers instead.
	lookupStatus int
	// rateLimited makes GitHub limit the reads of the person's organization membership.
	rateLimited bool
	// revokeStatus is what the token revocation answers; revoked lists the tokens revoked.
	revokeStatus int
	revoked      []string
}

func newFakeGitHub(t *testing.T, codes map[string][]int64) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{codes: codes, revokeStatus: http.StatusNoContent}
	mux := http.NewServeMux()
	f.mux = mux
	mux.HandleFunc("DELETE /applications/{client_id}/token", func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		var body struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !ok || user != "Iv1.github-access-test" || pass != "github-access-test-secret" {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		f.revoked = append(f.revoked, body.AccessToken)
		w.WriteHeader(f.revokeStatus)
	})
	mux.HandleFunc("POST /login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		code := r.PostForm.Get("code")
		if _, ok := f.codes[code]; !ok || r.PostForm.Get("client_secret") != "github-access-test-secret" {
			_, _ = fmt.Fprint(w, `{"error":"bad_verification_code"}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"access_token":"ghu_for_%s","token_type":"bearer"}`, code)
	})
	mux.HandleFunc("GET /user/installations", func(w http.ResponseWriter, r *http.Request) {
		code, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ghu_for_")
		installations, known := f.codes[code]
		if !ok || !known {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		type account struct {
			ID    int64  `json:"id"`
			Login string `json:"login"`
			Type  string `json:"type"`
		}
		type inst struct {
			ID          int64             `json:"id"`
			Account     account           `json:"account"`
			Permissions map[string]string `json:"permissions"`
		}
		out := struct {
			TotalCount    int    `json:"total_count"`
			Installations []inst `json:"installations"`
		}{TotalCount: len(installations), Installations: []inst{}}
		if r.URL.Query().Get("page") == "1" {
			for _, id := range installations {
				out.Installations = append(out.Installations, inst{
					ID:          id,
					Account:     account{ID: id, Login: fmt.Sprintf("gh-account-%d", id), Type: "Organization"},
					Permissions: map[string]string{"members": "read"},
				})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("GET /user/memberships/orgs/{org}", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(strings.TrimPrefix(r.PathValue("org"), "gh-account-"), 10, 64)
		if f.rateLimited {
			w.Header().Set("X-Ratelimit-Remaining", "0")
			http.Error(w, `{"message":"API rate limit exceeded for user ID 1. trace-1234"}`, http.StatusForbidden)
			return
		}
		if f.unreadable[id] {
			http.Error(w, `{"message":"Resource not accessible by integration"}`, http.StatusForbidden)
			return
		}
		role := "admin"
		if f.memberOnly[id] {
			role = "member"
		}
		_, _ = fmt.Fprintf(w, `{"state":"active","role":%q,"organization":{"id":%d}}`, role, id)
	})
	mux.HandleFunc("GET /app/installations/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.lookups++
		if f.lookupStatus != 0 {
			http.Error(w, `{"message":"provider text trace-1234"}`, f.lookupStatus)
			return
		}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":%d,"account":{"id":%d,"login":"gh-account-%d","type":"Organization"}}`, id, id, id)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

// newGitHubAppManagerForFake is a configured GitHub App, with a throwaway key and OAuth client,
// that reaches GitHub at the fake.
func newGitHubAppManagerForFake(t *testing.T, gh *fakeGitHub) *vcs.GitHubAppManager {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate a throwaway app key: %v", err)
	}
	t.Setenv("GITHUB_APP_ID", "1")
	t.Setenv("GITHUB_APP_NAME", "stackweaver-access-test")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	t.Setenv("GITHUB_APP_PRIVATE_KEY_PATH", "")
	t.Setenv("GITHUB_APP_CLIENT_ID", "Iv1.github-access-test")
	t.Setenv("GITHUB_APP_CLIENT_SECRET", "github-access-test-secret")
	m, err := vcs.NewGitHubAppManager()
	if err != nil || !m.IsEnabled() {
		t.Fatalf("configure the GitHub App: %v", err)
	}
	m.SetEndpoints(gh.server.URL, gh.server.URL)
	return m
}

// githubFlowFixture is an organization, two of its owners, another organization the first owner
// also owns, and the installation handler wired to a fake GitHub.
type githubFlowFixture struct {
	db       *gorm.DB
	gh       *fakeGitHub
	router   *gin.Engine
	org      *models.Organization
	otherOrg *models.Organization
	owner    *models.User
	coOwner  *models.User
	handler  *VCSAppInstallationHandlerV2
}

func setupGitHubFlow(t *testing.T, codes map[string][]int64) *githubFlowFixture {
	t.Helper()
	return setupGitHubFlowWithDB(t, setupAuthzTestDB(t), codes)
}

func setupGitHubFlowWithDB(t *testing.T, db *gorm.DB, codes map[string][]int64) *githubFlowFixture {
	t.Helper()
	SetOAuthStateSecret([]byte("github-install-state-test-secret!"))
	t.Cleanup(func() { SetOAuthStateSecret(nil) })

	sfx := uuid.NewString()[:8]
	f := &githubFlowFixture{
		db:       db,
		gh:       newFakeGitHub(t, codes),
		org:      &models.Organization{ID: uuid.New(), Name: "ghstate-" + sfx},
		otherOrg: &models.Organization{ID: uuid.New(), Name: "ghstate-other-" + sfx},
		owner:    &models.User{ID: uuid.New(), ZitadelSubject: "ghstate-owner-" + sfx, Email: "ghstate-owner-" + sfx + "@test.local"},
		coOwner:  &models.User{ID: uuid.New(), ZitadelSubject: "ghstate-coowner-" + sfx, Email: "ghstate-coowner-" + sfx + "@test.local"},
	}
	owners := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "owners"}
	otherOwners := &models.Team{ID: uuid.New(), OrganizationID: f.otherOrg.ID, Name: "owners"}
	t.Cleanup(func() {
		orgs := []uuid.UUID{f.org.ID, f.otherOrg.ID}
		teams := []uuid.UUID{owners.ID, otherOwners.ID}
		db.Where("organization_id IN ?", orgs).Delete(&models.VCSConnection{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Where("id IN ?", orgs).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{f.owner.ID, f.coOwner.ID}).Delete(&models.User{})
	})
	for _, row := range []any{
		f.org, f.otherOrg, f.owner, f.coOwner, owners, otherOwners,
		// The owner may connect both organizations; the co-owner only the first.
		&models.TeamMember{TeamID: owners.ID, UserID: f.owner.ID},
		&models.TeamMember{TeamID: otherOwners.ID, UserID: f.owner.ID},
		&models.TeamMember{TeamID: owners.ID, UserID: f.coOwner.ID},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	// Azure DevOps is configured only so the tests can obtain a state issued for that flow.
	t.Setenv("AZURE_DEVOPS_CLIENT_ID", "github-state-test")
	t.Setenv("AZURE_DEVOPS_CLIENT_SECRET", "not-a-real-secret")
	t.Setenv("AZURE_DEVOPS_REDIRECT_URI", "http://localhost:5173/vcs/azure-devops/callback")
	ado, err := vcs.NewAzureDevOpsManager()
	if err != nil || !ado.IsEnabled() {
		t.Fatalf("configure Azure DevOps: %v", err)
	}

	orgRepo := repository.NewOrganizationRepository(db)
	manager := newGitHubAppManagerForFake(t, f.gh)
	h := NewVCSAppInstallationHandlerV2(
		repository.NewVCSConnectionRepository(db), orgRepo,
		nil, nil, nil, nil, nil, nil, nil,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db)),
		manager, ado, vcs.NewProviderRegistry(manager, ado, nil, nil), nil, nil, nil,
	)
	h.SetAppURL("https://stackweaver.test")
	f.handler = h

	gin.SetMode(gin.TestMode)
	f.router = gin.New()
	f.router.Use(testUserAuth())
	group := f.router.Group("/organizations/:name/vcs-connections")
	redisServer := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: redisServer.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	h.SetUsedStateStore(rdb)
	group.GET("/github/install", h.InitiateInstallation)
	group.POST("/github/available-installations", h.ListAvailableInstallations)
	group.GET("/github/installations/:installation_id/authorize", h.AuthorizeInstallation)
	group.POST("/github/installations/:installation_id", h.CreateConnectionFromInstallation)
	group.GET("/azure-devops/install", h.InitiateAzureDevOpsInstallation)
	return f
}

// providerState requests path as the user and returns the state the provider URL it answers
// with carries.
func (f *githubFlowFixture) providerState(t *testing.T, path string, user uuid.UUID) string {
	t.Helper()
	rec := authzRequest(t, f.router, http.MethodGet, path, user, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200.\nbody: %s", path, rec.Code, rec.Body.String())
	}
	// A URL computed for this request has no identity of its own, so it travels as meta in a
	// document with no data (#858, D6).
	var doc struct {
		Data *json.RawMessage `json:"data"`
		Meta struct {
			InstallURL string `json:"install-url"`
			AuthURL    string `json:"auth-url"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	if doc.Data != nil {
		t.Fatalf("GET %s answered a data member; a provider URL is meta alone: %s", path, rec.Body.String())
	}
	raw := doc.Meta.InstallURL + doc.Meta.AuthURL
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse provider URL %q: %v", raw, err)
	}
	state := u.Query().Get("state")
	if state == "" {
		t.Fatalf("the provider URL carries no state: %s", raw)
	}
	return state
}

// chooseState is the state a start for orgName sends the user to GitHub's authorization with.
func (f *githubFlowFixture) chooseState(t *testing.T, orgName string, user uuid.UUID) string {
	t.Helper()
	return f.providerState(t, "/organizations/"+orgName+"/vcs-connections/github/install?return=%2Fapp%2F"+orgName+"%2Fworkspaces", user)
}

func (f *githubFlowFixture) list(t *testing.T, orgName string, user uuid.UUID, code, state string) *httptest.ResponseRecorder {
	t.Helper()
	path := "/organizations/" + orgName + "/vcs-connections/github/available-installations?state=" + url.QueryEscape(state)
	body := map[string]any{"data": map[string]any{"type": "vcs-connections", "attributes": map[string]string{"code": code}}}
	return authzRequest(t, f.router, http.MethodPost, path, user, body)
}

type availableDocument struct {
	Data []struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			Name             string `json:"name"`
			InstallationType string `json:"installation-type"`
		} `json:"attributes"`
	} `json:"data"`
	Meta struct {
		State      string `json:"state"`
		InstallURL string `json:"install-url"`
		Unchecked  int    `json:"unchecked-count"`
	} `json:"meta"`
}

func decodeAvailable(t *testing.T, rec *httptest.ResponseRecorder) availableDocument {
	t.Helper()
	var doc availableDocument
	if rec.Code != http.StatusOK {
		t.Fatalf("listing = %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode the listing: %v", err)
	}
	return doc
}

// installState is the state the listing issues to the user after their own start for orgName,
// which the authorize step takes. It goes through both steps with a code of its own.
func (f *githubFlowFixture) installState(t *testing.T, orgName string, user uuid.UUID) string {
	t.Helper()
	revoked := f.gh.revoked
	defer func() { f.gh.revoked = revoked }()
	if f.gh.codes == nil {
		f.gh.codes = map[string][]int64{}
	}
	f.gh.codes["code-start"] = nil
	return decodeAvailable(t, f.list(t, orgName, user, "code-start", f.chooseState(t, orgName, user))).Meta.State
}

func (f *githubFlowFixture) authorizePath(installation, state string) string {
	p := "/organizations/" + f.org.Name + "/vcs-connections/github/installations/" + installation + "/authorize"
	if state != "" {
		p += "?state=" + url.QueryEscape(state)
	}
	return p
}

// authorizationState is the state the authorize step issues to the user for installation, from
// the user's own start.
func (f *githubFlowFixture) authorizationState(t *testing.T, installation string, user uuid.UUID) string {
	t.Helper()
	return f.providerState(t, f.authorizePath(installation, f.installState(t, f.org.Name, user)), user)
}

func (f *githubFlowFixture) complete(t *testing.T, user uuid.UUID, installation, code, state string) *httptest.ResponseRecorder {
	t.Helper()
	path := "/organizations/" + f.org.Name + "/vcs-connections/github/installations/" + installation
	if state != "" {
		path += "?state=" + url.QueryEscape(state)
	}
	// The code travels in a vcs-connections document (#858, D6); an empty code is still sent,
	// in the document, so that GitHub's refusal of it is what answers.
	body := map[string]any{"data": map[string]any{"type": "vcs-connections", "attributes": map[string]string{"code": code}}}
	return authzRequest(t, f.router, http.MethodPost, path, user, body)
}

func (f *githubFlowFixture) connections(t *testing.T) []models.VCSConnection {
	t.Helper()
	var rows []models.VCSConnection
	if err := f.db.Where("organization_id IN ?", []uuid.UUID{f.org.ID, f.otherOrg.ID}).Find(&rows).Error; err != nil {
		t.Fatalf("list connections: %v", err)
	}
	return rows
}

func requireForbiddenShape(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Errors []struct {
			Status string `json:"status"`
			Title  string `json:"title"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Errors) != 1 ||
		doc.Errors[0].Status != "403" || doc.Errors[0].Title != "Forbidden" {
		t.Errorf("the refusal is not shaped like the permission refusal: %s", rec.Body.String())
	}
}

// A GitHub App installation completes only from the state its own start issued: signed by this
// deployment, unexpired, issued for the organization in the path and to the caller. The start's
// state is now taken back by the authorize step, which carries it on in the authorization state
// the completion takes; a state that is wrong in any of these ways is refused at both steps. The
// earlier form of this test had the completion take the start's state directly and expected it
// past the check; that state alone no longer completes anything (see
// TestGitHubInstallation_TakesAPersonWhoCanAccessTheInstallation).
func TestGitHubInstallation_CompletesOnlyWithTheStateItsStartIssued(t *testing.T) {
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {424242}})

	refused := []struct {
		name  string
		state func(t *testing.T) string
	}{
		{"no state", func(*testing.T) string { return "" }},
		{"a state this deployment did not sign", func(*testing.T) string {
			return f.org.Name + "|%2Fapp|" + f.owner.ID.String() + "|" + uuid.NewString()
		}},
		{"a state issued for another organization", func(t *testing.T) string {
			return f.installState(t, f.otherOrg.Name, f.owner.ID)
		}},
		{"a state issued to another caller", func(t *testing.T) string {
			return f.installState(t, f.org.Name, f.coOwner.ID)
		}},
		{"an expired state, otherwise the one its start issued", func(t *testing.T) string {
			// The issued state with its expiry moved into the past and signed again with the
			// deployment's key, so the expiry is the only thing wrong with it.
			issued := f.installState(t, f.org.Name, f.owner.ID)
			b64, _, _ := strings.Cut(issued, ".")
			body := b64 + "." + strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)
			return body + "." + signOAuthState(stateGitHubAppInstall, body)
		}},
		{"a state issued for the Azure DevOps flow", func(t *testing.T) string {
			return f.providerState(t, "/organizations/"+f.org.Name+"/vcs-connections/azure-devops/install?ado_org=acme", f.owner.ID)
		}},
	}
	for _, tc := range refused {
		t.Run("authorize refuses "+tc.name, func(t *testing.T) {
			requireForbiddenShape(t, authzRequest(t, f.router, http.MethodGet, f.authorizePath("424242", tc.state(t)), f.owner.ID, nil))
		})
		t.Run("completion refuses "+tc.name, func(t *testing.T) {
			requireForbiddenShape(t, f.complete(t, f.owner.ID, "424242", "code-owner", tc.state(t)))
		})
	}

	t.Run("the state its own start issued gets past the check", func(t *testing.T) {
		state := f.installState(t, f.org.Name, f.owner.ID)
		rec := authzRequest(t, f.router, http.MethodGet, f.authorizePath("424242", state), f.owner.ID, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("got %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
		}
	})

	if rows := f.connections(t); len(rows) != 0 {
		t.Errorf("the organizations hold %d VCS connection(s) after these requests, want none", len(rows))
	}
}

// An installation id reaches the server through the browser and says nothing about who
// installed it, so the installation is connected only when the person completing the flow,
// having authorized the App at GitHub, administers the account it is on.
func TestGitHubInstallation_TakesAPersonWhoCanAccessTheInstallation(t *testing.T) {
	// The owner's GitHub account can access installations 111, 444 and 555, and not 222.
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111, 444, 555}, "code-elsewhere": {333}})
	f.gh.memberOnly = map[int64]bool{444: true}
	f.gh.unreadable = map[int64]bool{555: true}

	t.Run("the start's state alone does not complete an installation", func(t *testing.T) {
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "222", "", f.installState(t, f.org.Name, f.owner.ID)))
	})

	t.Run("an installation the person cannot access is refused", func(t *testing.T) {
		state := f.authorizationState(t, "222", f.owner.ID)
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "222", "code-owner", state))
	})

	t.Run("an installation on an organization the person does not own is refused", func(t *testing.T) {
		state := f.authorizationState(t, "444", f.owner.ID)
		rec := f.complete(t, f.owner.ID, "444", "code-owner", state)
		requireForbiddenShape(t, rec)
		if !strings.Contains(rec.Body.String(), "takes an owner of the GitHub organization") {
			t.Errorf("the refusal does not say who can connect it: %s", rec.Body.String())
		}
	})

	t.Run("an organization that does not let the app read the person's role is refused", func(t *testing.T) {
		state := f.authorizationState(t, "555", f.owner.ID)
		rec := f.complete(t, f.owner.ID, "555", "code-owner", state)
		requireForbiddenShape(t, rec)
		if !strings.Contains(rec.Body.String(), "Members: Read-only") {
			t.Errorf("the refusal does not name the missing permission: %s", rec.Body.String())
		}
	})

	t.Run("a missing authorization is refused", func(t *testing.T) {
		state := f.authorizationState(t, "111", f.owner.ID)
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "111", "", state))
	})

	t.Run("an authorization GitHub does not accept is refused", func(t *testing.T) {
		state := f.authorizationState(t, "111", f.owner.ID)
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "111", "forged-code", state))
	})

	t.Run("an authorization state for one installation does not complete another", func(t *testing.T) {
		state := f.authorizationState(t, "333", f.owner.ID)
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "222", "code-elsewhere", state))
	})

	t.Run("an authorization state issued to another caller is refused", func(t *testing.T) {
		state := f.authorizationState(t, "111", f.coOwner.ID)
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "111", "code-owner", state))
	})

	if rows := f.connections(t); len(rows) != 0 {
		t.Fatalf("refused requests left %d connection(s): %+v", len(rows), rows)
	}
	if f.gh.lookups != 0 {
		t.Errorf("GitHub was asked about an installation %d time(s) by refused requests", f.gh.lookups)
	}

	t.Run("the user token is revoked after a refusal", func(t *testing.T) {
		f.gh.revoked = nil
		state := f.authorizationState(t, "222", f.owner.ID)
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "222", "code-owner", state))
		if len(f.gh.revoked) != 1 || f.gh.revoked[0] != "ghu_for_code-owner" {
			t.Errorf("revoked %v, want the one user token", f.gh.revoked)
		}
	})

	t.Run("a revocation GitHub refuses keeps the refusal", func(t *testing.T) {
		f.gh.revoked, f.gh.revokeStatus = nil, http.StatusInternalServerError
		t.Cleanup(func() { f.gh.revokeStatus = http.StatusNoContent })
		state := f.authorizationState(t, "222", f.owner.ID)
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "222", "code-owner", state))
	})

	t.Run("an installation on an organization the person owns is connected", func(t *testing.T) {
		state := f.authorizationState(t, "111", f.owner.ID)
		rec := f.complete(t, f.owner.ID, "111", "code-owner", state)
		if rec.Code != http.StatusCreated {
			t.Fatalf("got %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
		rows := f.connections(t)
		if len(rows) != 1 || rows[0].OrganizationID != f.org.ID || rows[0].InstallationID != "111" || rows[0].AccountName != "gh-account-111" {
			t.Fatalf("connections after a completed installation: %+v", rows)
		}
	})
}

// A GitHub that cannot answer is not the person's mistake, and what it says is not passed on.
func TestGitHubInstallation_TellsAnOutageFromARefusal(t *testing.T) {
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111}})
	for _, tc := range []struct {
		name        string
		lookup      int
		rateLimited bool
		want        int
	}{
		{"GitHub limits the membership read", 0, true, http.StatusBadGateway},
		{"GitHub is down for the lookup", http.StatusServiceUnavailable, false, http.StatusBadGateway},
		{"GitHub limits the lookup", http.StatusTooManyRequests, false, http.StatusBadGateway},
		{"the App has no such installation", http.StatusNotFound, false, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.gh.lookupStatus, f.gh.rateLimited = tc.lookup, tc.rateLimited
			rec := f.complete(t, f.owner.ID, "111", "code-owner", f.authorizationState(t, "111", f.owner.ID))
			if rec.Code != tc.want {
				t.Errorf("got %d, want %d.\nbody: %s", rec.Code, tc.want, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "trace-1234") {
				t.Errorf("the answer carries what GitHub said: %s", rec.Body.String())
			}
		})
	}
	if rows := f.connections(t); len(rows) != 0 {
		t.Errorf("failed completions left %d connection(s)", len(rows))
	}
}

// The listing offers what the person administers, whatever Stackweaver already holds, and says
// how many it could not check without naming them.
func TestGitHubAvailableInstallations_ListsWhatThePersonAdministers(t *testing.T) {
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111, 444, 555}, "code-none": {}})
	f.gh.memberOnly = map[int64]bool{444: true}
	f.gh.unreadable = map[int64]bool{555: true}
	// Another organization's connection is no reason to offer or to hide an installation.
	if err := f.db.Create(&models.VCSConnection{OrganizationID: f.otherOrg.ID, Provider: models.VCSProviderGitHub, InstallationID: "999", AccountName: "gh-account-999", AccountType: "organization"}).Error; err != nil {
		t.Fatalf("seed a connection: %v", err)
	}

	rec := f.list(t, f.org.Name, f.owner.ID, "code-owner", f.chooseState(t, f.org.Name, f.owner.ID))
	doc := decodeAvailable(t, rec)
	if len(doc.Data) != 1 || doc.Data[0].ID != "111" || doc.Data[0].Type != "github-app-installations" ||
		doc.Data[0].Attributes.Name != "gh-account-111" || doc.Data[0].Attributes.InstallationType != "organization" {
		t.Errorf("offered %+v, want installation 111 alone", doc.Data)
	}
	if doc.Meta.Unchecked != 1 {
		t.Errorf("unchecked-count = %d, want 1", doc.Meta.Unchecked)
	}
	for _, hidden := range []string{"gh-account-555", "gh-account-444", "gh-account-999", "ghu_"} {
		if strings.Contains(rec.Body.String(), hidden) {
			t.Errorf("the answer names %s: %s", hidden, rec.Body.String())
		}
	}
	if !strings.HasPrefix(doc.Meta.InstallURL, "https://github.com/apps/stackweaver-access-test/installations/new?state="+url.QueryEscape(doc.Meta.State)) {
		t.Errorf("install-url %q does not carry the install state", doc.Meta.InstallURL)
	}

	t.Run("the install state it issues connects the installation", func(t *testing.T) {
		state := f.providerState(t, f.authorizePath("111", doc.Meta.State), f.owner.ID)
		if rec := f.complete(t, f.owner.ID, "111", "code-owner", state); rec.Code != http.StatusCreated {
			t.Fatalf("got %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("without any installation the list is empty, not absent", func(t *testing.T) {
		rec := f.list(t, f.org.Name, f.owner.ID, "code-none", f.chooseState(t, f.org.Name, f.owner.ID))
		if doc := decodeAvailable(t, rec); len(doc.Data) != 0 || !strings.Contains(rec.Body.String(), `"data":[]`) {
			t.Errorf("answered %s, want an empty data array", rec.Body.String())
		}
	})
}

// The listing's state and the states of the connecting steps are not interchangeable, and the
// listing's is good once, for the organization and the person it was issued to.
func TestGitHubAvailableInstallations_TakesItsOwnStateOnce(t *testing.T) {
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111}})

	for name, state := range map[string]string{
		"no state":                            "",
		"a state for another organization":    f.chooseState(t, f.otherOrg.Name, f.owner.ID),
		"a state issued to another caller":    f.chooseState(t, f.org.Name, f.coOwner.ID),
		"an install state":                    f.installState(t, f.org.Name, f.owner.ID),
		"an authorization (completion) state": f.authorizationState(t, "111", f.owner.ID),
	} {
		t.Run("the listing refuses "+name, func(t *testing.T) {
			revoked := len(f.gh.revoked)
			requireForbiddenShape(t, f.list(t, f.org.Name, f.owner.ID, "code-owner", state))
			if len(f.gh.revoked) != revoked {
				t.Error("GitHub was asked for a refused state")
			}
		})
	}

	t.Run("the listing state is refused by the completion and the authorize step", func(t *testing.T) {
		state := f.chooseState(t, f.org.Name, f.owner.ID)
		requireForbiddenShape(t, f.complete(t, f.owner.ID, "111", "code-owner", state))
		requireForbiddenShape(t, authzRequest(t, f.router, http.MethodGet, f.authorizePath("111", state), f.owner.ID, nil))
	})

	t.Run("a listing state is good once", func(t *testing.T) {
		state := f.chooseState(t, f.org.Name, f.owner.ID)
		decodeAvailable(t, f.list(t, f.org.Name, f.owner.ID, "code-owner", state))
		requireForbiddenShape(t, f.list(t, f.org.Name, f.owner.ID, "code-owner", state))
	})

	if rows := f.connections(t); len(rows) != 0 {
		t.Errorf("listing left %d connection(s)", len(rows))
	}
}

// Without OAuth client credentials, or without Redis to take a state once, nothing is listed:
// the start opens the installation page as it did before, and the listing route says why.
func TestGitHubAvailableInstallations_NeedsOAuthCredentialsAndRedis(t *testing.T) {
	for name, remove := range map[string]func(*testing.T, *githubFlowFixture){
		"no Redis": func(_ *testing.T, f *githubFlowFixture) { f.handler.SetUsedStateStore(nil) },
		"no OAuth client credentials": func(t *testing.T, f *githubFlowFixture) {
			t.Setenv("GITHUB_APP_CLIENT_ID", "")
			t.Setenv("GITHUB_APP_CLIENT_SECRET", "")
			m, err := vcs.NewGitHubAppManager()
			if err != nil {
				t.Fatalf("configure the GitHub App: %v", err)
			}
			f.handler.githubAppManager = m
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111}})
			remove(t, f)

			rec := authzRequest(t, f.router, http.MethodGet, "/organizations/"+f.org.Name+"/vcs-connections/github/install", f.owner.ID, nil)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/installations/new?state=") {
				t.Errorf("the start answered %d %s, want the installation page", rec.Code, rec.Body.String())
			}
			rec = f.list(t, f.org.Name, f.owner.ID, "code-owner", mintGitHubChooseState(f.org.Name, "", f.owner.ID))
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("the listing answered %d, want 500.\nbody: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestGitHubAvailableInstallations_SaysWhenItCannotAnswer(t *testing.T) {
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111}})

	f.gh.rateLimited = true
	rec := f.list(t, f.org.Name, f.owner.ID, "code-owner", f.chooseState(t, f.org.Name, f.owner.ID))
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "trace-1234") {
		t.Errorf("with GitHub limiting requests got %d %s, want a 502 without what GitHub said", rec.Code, rec.Body.String())
	}

	state := f.chooseState(t, f.org.Name, f.owner.ID)
	down := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1})
	t.Cleanup(func() { _ = down.Close() })
	f.handler.SetUsedStateStore(down)
	if rec := f.list(t, f.org.Name, f.owner.ID, "code-owner", state); rec.Code != http.StatusInternalServerError {
		t.Errorf("with Redis down got %d, want 500.\nbody: %s", rec.Code, rec.Body.String())
	}
}

// Revoking the user token is cleanup after the check: a revocation GitHub refuses does not stop
// the connection.
func TestGitHubInstallation_ConnectsWhenTheTokenRevocationFails(t *testing.T) {
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111}})
	f.gh.revokeStatus = http.StatusUnprocessableEntity

	state := f.authorizationState(t, "111", f.owner.ID)
	rec := f.complete(t, f.owner.ID, "111", "code-owner", state)
	if rec.Code != http.StatusCreated {
		t.Fatalf("got %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
	}
	if len(f.gh.revoked) != 1 {
		t.Errorf("revocations = %v, want one attempt", f.gh.revoked)
	}
	if rows := f.connections(t); len(rows) != 1 || rows[0].InstallationID != "111" {
		t.Fatalf("connections = %+v, want installation 111", rows)
	}
}

// The installation completion takes a vcs-connections document carrying the code (#858, D6).
// The state check comes first, so these cases hold a valid authorization state.
func TestGitHubInstallation_CompletionTakesAVCSConnectionsDocument(t *testing.T) {
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111}})
	path := func(state string) string {
		return "/organizations/" + f.org.Name + "/vcs-connections/github/installations/111?state=" + url.QueryEscape(state)
	}
	detail := func(t *testing.T, rec *httptest.ResponseRecorder) string {
		t.Helper()
		var doc struct {
			Errors []struct {
				Detail string `json:"detail"`
			} `json:"errors"`
		}
		if rec.Code != http.StatusBadRequest || json.Unmarshal(rec.Body.Bytes(), &doc) != nil || len(doc.Errors) != 1 {
			t.Fatalf("got %d %s, want a 400 errors document", rec.Code, rec.Body.String())
		}
		return doc.Errors[0].Detail
	}

	t.Run("a flat code is refused with the document sentence", func(t *testing.T) {
		rec := authzRequest(t, f.router, http.MethodPost, path(f.authorizationState(t, "111", f.owner.ID)), f.owner.ID, map[string]string{"code": "code-owner"})
		if got, want := detail(t, rec), `request body must be a JSON:API document: {"data": {"type": "vcs-connections", "attributes": {...}}}`; got != want {
			t.Errorf("detail %q, want %q", got, want)
		}
	})

	t.Run("a wrong type is refused", func(t *testing.T) {
		body := map[string]any{"data": map[string]any{"type": "oauth-clients", "attributes": map[string]string{"code": "code-owner"}}}
		rec := authzRequest(t, f.router, http.MethodPost, path(f.authorizationState(t, "111", f.owner.ID)), f.owner.ID, body)
		if got, want := detail(t, rec), `data.type must be "vcs-connections" (got "oauth-clients")`; got != want {
			t.Errorf("detail %q, want %q", got, want)
		}
	})

	if rows := f.connections(t); len(rows) != 0 {
		t.Fatalf("refused requests left %d connection(s)", len(rows))
	}

	t.Run("the document connects the installation", func(t *testing.T) {
		rec := f.complete(t, f.owner.ID, "111", "code-owner", f.authorizationState(t, "111", f.owner.ID))
		if rec.Code != http.StatusCreated {
			t.Fatalf("got %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
		var doc struct {
			Data struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Data.Type != "vcs-connections" || doc.Data.ID == "" {
			t.Errorf("answered %s, want a vcs-connections resource", rec.Body.String())
		}
	})
}

// The Azure DevOps start answers its authorization URL as meta alone, as the GitHub start does.
func TestAzureDevOpsInstallation_StartAnswersMetaAlone(t *testing.T) {
	f := setupGitHubFlow(t, nil)
	f.providerState(t, "/organizations/"+f.org.Name+"/vcs-connections/azure-devops/install?ado_org=acme", f.owner.ID)
}
