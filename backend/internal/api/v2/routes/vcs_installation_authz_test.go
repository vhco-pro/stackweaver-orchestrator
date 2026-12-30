// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Starting and completing a VCS installation for an organization takes the same permission as
// creating or deleting one of its VCS connections: organization-level manage-vcs-settings,
// checked by rbac.Service.CheckOrgManageVCSSettings. Three routes are held to that here:
//
//   - GET  /api/v2/organizations/:name/vcs-connections/github/install
//   - POST /api/v2/organizations/:name/vcs-connections/github/installations/:installation_id
//   - GET  /api/v2/organizations/:name/vcs-connections/azure-devops/install
//
// The first two start and complete a GitHub App installation. The third starts the Azure DevOps
// flow by issuing the signed state its callback accepts as proof of who began it, so the check
// belongs where the state is issued.
//
// The requests go through the router the server mounts, with the middleware each route really
// has. The callers are user-bound tokens, which act as their owner: the org wall admits them to
// any organization the owner belongs to, and what the owner may do there is the handler's to
// decide.

//go:build integration

package routes_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// vcsInstallAuthzFixture is two organizations and two people.
//
// The manager holds manage-vcs-settings in org and is an ordinary member of otherOrg. The member
// belongs to org and holds no organization permission at all.
type vcsInstallAuthzFixture struct {
	h        *goldenHarness
	org      models.Organization
	otherOrg models.Organization
	manager  string // token
	member   string // token
}

func setupVCSInstallAuthz(t *testing.T) *vcsInstallAuthzFixture {
	t.Helper()
	// No GitHub App, so a caller who is let through reaches the handler's "not configured"
	// answer instead of GitHub.
	return setupVCSInstallAuthzWithGitHub(t, nil)
}

// setupVCSInstallAuthzWithGitHub is the fixture with the given GitHub App, or none. Azure DevOps
// is configured, with values that are never used to call it: starting that flow only builds a
// URL.
func setupVCSInstallAuthzWithGitHub(t *testing.T, githubApp *vcs.GitHubAppManager) *vcsInstallAuthzFixture {
	t.Helper()
	t.Setenv("AZURE_DEVOPS_CLIENT_ID", "vcs-install-authz-test")
	t.Setenv("AZURE_DEVOPS_CLIENT_SECRET", "not-a-real-secret")
	t.Setenv("AZURE_DEVOPS_REDIRECT_URI", "http://localhost:5173/vcs/azure-devops/callback")

	h := setupGoldenHarnessWithGitHub(t, githubApp)
	f := &vcsInstallAuthzFixture{h: h}

	// The harness database is a throwaway, dropped when the test ends.
	sfx := uuid.NewString()[:8]
	f.org = models.Organization{ID: uuid.New(), Name: "vcs-install-" + sfx}
	f.otherOrg = models.Organization{ID: uuid.New(), Name: "vcs-install-other-" + sfx}
	manager := models.User{ID: uuid.New(), ZitadelSubject: "vcs-install-manager-" + sfx, Email: "vcs-install-manager-" + sfx + "@test.local"}
	member := models.User{ID: uuid.New(), ZitadelSubject: "vcs-install-member-" + sfx, Email: "vcs-install-member-" + sfx + "@test.local"}
	vcsAdmins := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "vcs-admins"}
	members := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "members"}
	otherMembers := models.Team{ID: uuid.New(), OrganizationID: f.otherOrg.ID, Name: "members"}
	for _, row := range []any{
		&f.org, &f.otherOrg, &manager, &member, &vcsAdmins, &members, &otherMembers,
		&models.TeamOrganizationAccess{TeamID: vcsAdmins.ID, ManageVCSSettings: true},
		&models.TeamMember{TeamID: vcsAdmins.ID, UserID: manager.ID},
		&models.TeamMember{TeamID: members.ID, UserID: member.ID},
		&models.TeamMember{TeamID: otherMembers.ID, UserID: manager.ID},
	} {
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
	var err error
	if _, f.manager, err = keys.CreateUserToken(manager.ID, "vcs-install-manager-"+sfx, nil); err != nil {
		t.Fatalf("mint the manager's token: %v", err)
	}
	if _, f.member, err = keys.CreateUserToken(member.ID, "vcs-install-member-"+sfx, nil); err != nil {
		t.Fatalf("mint the member's token: %v", err)
	}
	return f
}

func (f *vcsInstallAuthzFixture) do(t *testing.T, method, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	return f.doBody(t, method, path, token, "{}")
}

// doBody is do with a request body.
func (f *vcsInstallAuthzFixture) doBody(t *testing.T, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.h.router.ServeHTTP(rec, req)
	return rec
}

// connections counts every VCS connection the two organizations hold.
func (f *vcsInstallAuthzFixture) connections(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.h.db.Model(&models.VCSConnection{}).
		Where("organization_id IN ?", []uuid.UUID{f.org.ID, f.otherOrg.ID}).Count(&n).Error; err != nil {
		t.Fatalf("count connections: %v", err)
	}
	return n
}

// vcsInstallRoute is one gated route, as a path under an organization.
type vcsInstallRoute struct {
	name   string
	method string
	suffix string
	// past is what a caller who holds the permission is answered in this harness. It is not a
	// success for the GitHub routes, and does not need to be: it is the answer that comes after
	// the permission check, which is all these cases are about.
	past int
}

var vcsInstallRoutes = []vcsInstallRoute{
	{"start a GitHub App installation", http.MethodGet, "/vcs-connections/github/install", http.StatusInternalServerError},
	// Past the permission check, completing a GitHub installation takes the state its start
	// issued to the caller. No GitHub App is configured here, so no such state can be issued,
	// and the answer after the permission check is the refusal for the missing state. That
	// refusal is pinned in TestGitHubInstallation_CompletionTakesTheStateItsStartIssued.
	{"complete a GitHub App installation", http.MethodPost, "/vcs-connections/github/installations/424242", http.StatusForbidden},
	{"start an Azure DevOps installation", http.MethodGet, "/vcs-connections/azure-devops/install?ado_org=acme", http.StatusOK},
	// Past the permission check, the listing takes the state its start issued, as completing does.
	{"list the GitHub App installations to connect", http.MethodPost, "/vcs-connections/github/available-installations", http.StatusForbidden},
}

func vcsInstallPath(orgName, suffix string) string {
	return "/api/v2/organizations/" + orgName + suffix
}

func TestVCSInstallation_RequiresTheVCSSettingsPermission(t *testing.T) {
	f := setupVCSInstallAuthz(t)

	// What creating a connection answers the same callers. The gated routes are held to these
	// answers exactly, so a caller learns nothing from one that it does not learn from the other.
	createPath := "/vcs-connections"
	refusedLikeCreate := f.do(t, http.MethodPost, vcsInstallPath(f.org.Name, createPath), f.member)
	if refusedLikeCreate.Code != http.StatusForbidden {
		t.Fatalf("creating a connection without the permission = %d, want 403; the fixture's member is not what this test assumes.\nbody: %s",
			refusedLikeCreate.Code, refusedLikeCreate.Body.String())
	}
	unknownLikeCreate := f.do(t, http.MethodPost, vcsInstallPath("vcs-install-no-such-organization", createPath), f.member)

	for _, route := range vcsInstallRoutes {
		t.Run(route.name, func(t *testing.T) {
			t.Run("a member without the permission is refused", func(t *testing.T) {
				rec := f.do(t, route.method, vcsInstallPath(f.org.Name, route.suffix), f.member)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("got %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
				}
				if rec.Body.String() != refusedLikeCreate.Body.String() {
					t.Errorf("the refusal differs from the one creating a connection gives the same caller.\ngot:  %s\nwant: %s",
						rec.Body.String(), refusedLikeCreate.Body.String())
				}
			})

			t.Run("the permission in one organization does not carry to another", func(t *testing.T) {
				rec := f.do(t, route.method, vcsInstallPath(f.otherOrg.Name, route.suffix), f.manager)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("got %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
				}
			})

			t.Run("an unknown organization is answered as creating a connection answers it", func(t *testing.T) {
				rec := f.do(t, route.method, vcsInstallPath("vcs-install-no-such-organization", route.suffix), f.member)
				if rec.Code != unknownLikeCreate.Code || rec.Body.String() != unknownLikeCreate.Body.String() {
					t.Errorf("got %d %s, want %d %s", rec.Code, rec.Body.String(), unknownLikeCreate.Code, unknownLikeCreate.Body.String())
				}
			})

			t.Run("a caller with the permission gets past the check", func(t *testing.T) {
				rec := f.do(t, route.method, vcsInstallPath(f.org.Name, route.suffix), f.manager)
				if rec.Code != route.past {
					t.Fatalf("got %d, want %d (the answer that follows the permission check here).\nbody: %s",
						rec.Code, route.past, rec.Body.String())
				}
				// A 403 that follows the permission check must not be the permission refusal.
				if rec.Code == http.StatusForbidden && rec.Body.String() == refusedLikeCreate.Body.String() {
					t.Errorf("a caller with the permission was given the permission refusal: %s", rec.Body.String())
				}
			})
		})
	}

	// A refusal that still did the work would be no refusal, and nothing above should have
	// written a connection either way: the GitHub App is not configured and starting the Azure
	// DevOps flow only issues a URL.
	if n := f.connections(t); n != 0 {
		t.Errorf("the two organizations hold %d VCS connection(s) after these requests, want none", n)
	}
}

// An organization-bound key is the org wall's to judge, before any handler: it is held to its
// own organization and to its scope, and the permission its owner holds is not consulted to let
// it past either. The owner here holds manage-vcs-settings in the organization the requests
// name, so a handler that fell back on the owner would let both of these through.
func TestVCSInstallation_OrgBoundKeyIsHeldToItsOrganizationAndScope(t *testing.T) {
	f := setupVCSInstallAuthz(t)

	var manager models.User
	if err := f.h.db.Raw(`
		SELECT u.* FROM users u JOIN team_members tm ON tm.user_id = u.id
		JOIN teams t ON t.id = tm.team_id
		WHERE t.organization_id = ? AND t.name = 'vcs-admins' LIMIT 1`, f.org.ID).Scan(&manager).Error; err != nil || manager.ID == uuid.Nil {
		t.Fatalf("find the manager: %v", err)
	}
	keys := apikey.NewService(
		repository.NewAPIKeyRepository(f.h.db),
		repository.NewOrganizationRepository(f.h.db),
		repository.NewProjectRepository(f.h.db),
		repository.NewTeamRepository(f.h.db),
	)
	_, elsewhere, err := keys.CreateAPIKey(manager.ID, "vcs-install-elsewhere", []string{"org:" + f.otherOrg.ID.String() + ":admin"}, nil)
	if err != nil {
		t.Fatalf("mint a key bound to the other organization: %v", err)
	}
	_, readOnly, err := keys.CreateAPIKey(manager.ID, "vcs-install-read-only", []string{"org:" + f.org.ID.String() + ":read"}, nil)
	if err != nil {
		t.Fatalf("mint a read-only key: %v", err)
	}

	for _, route := range vcsInstallRoutes {
		t.Run("a key bound to another organization/"+route.name, func(t *testing.T) {
			rec := f.do(t, route.method, vcsInstallPath(f.org.Name, route.suffix), elsewhere)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("got %d, want 404.\nbody: %s", rec.Code, rec.Body.String())
			}
		})
	}
	for _, route := range []vcsInstallRoute{vcsInstallRoutes[1], vcsInstallRoutes[3]} {
		t.Run("a read-only key/"+route.name, func(t *testing.T) {
			rec := f.do(t, route.method, vcsInstallPath(f.org.Name, route.suffix), readOnly)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("got %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
			}
		})
	}

	if n := f.connections(t); n != 0 {
		t.Errorf("the two organizations hold %d VCS connection(s) after these requests, want none", n)
	}
}

// The Azure DevOps completion takes the signed state issued when the flow was started, so the
// state is only ever issued to a caller who holds the permission, and a caller who does not
// comes away without one.
func TestAzureDevOpsInstallation_IssuesStateOnlyWithThePermission(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	settings := "/app/" + f.org.Name + "/settings/vcs-connections"
	path := vcsInstallPath(f.org.Name, "/vcs-connections/azure-devops/install?ado_org=acme&return="+url.QueryEscape(settings))

	if got := providerURL(f.do(t, http.MethodGet, path, f.member)); got != "" {
		t.Errorf("a member without the permission was issued an authorization URL carrying a signed state: %s", got)
	}
	state, authURL := stateOf(t, f.do(t, http.MethodGet, path, f.manager))
	if got, want := authURL.Query().Get("redirect_uri"), "http://localhost:5173/vcs/azure-devops/callback"; got != want {
		t.Errorf("authorization URL redirect_uri = %q, want %q", got, want)
	}
	// The frontend callback reads the third field of the state payload to return to Settings.
	encoded, _, _ := strings.Cut(state, ".")
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decoding the authorization state payload: %v", err)
	}
	parts := strings.Split(string(payload), "|")
	if len(parts) != 4 {
		t.Fatalf("authorization state payload has %d fields, want 4", len(parts))
	}
	got, err := url.QueryUnescape(parts[2])
	if err != nil || got != settings {
		t.Errorf("authorization state return path = %q (%v), want %q", got, err, settings)
	}
}

// providerURL is the URL a start answers with, the GitHub install URL or the Azure DevOps
// authorization URL, or "" for a refusal.
func providerURL(rec *httptest.ResponseRecorder) string {
	// The URL is meta alone, a value computed for this request (#858, D6).
	var doc struct {
		Meta struct {
			InstallURL string `json:"install-url"`
			AuthURL    string `json:"auth-url"`
		} `json:"meta"`
	}
	// A refusal has no such member; an unparseable body leaves both empty.
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	return doc.Meta.InstallURL + doc.Meta.AuthURL
}

// Completing a GitHub App installation takes the state the caller's own start issued, on top of
// the permission. GitHub hands the installation id back through the browser, so the state is
// what ties a completion to the start it belongs to.
//
// No GitHub App is configured in this harness, so no GitHub state can be issued here; the state
// that gets past the check is covered in handlers/vcs_installation_authz_test.go. What this pins
// through the real router is that a caller who holds the permission is refused without that
// state, whatever stands in for it, and that nothing is written.
func TestGitHubInstallation_CompletionTakesTheStateItsStartIssued(t *testing.T) {
	f := setupVCSInstallAuthz(t)

	adoState := func(t *testing.T) string {
		t.Helper()
		raw := providerURL(f.do(t, http.MethodGet, vcsInstallPath(f.org.Name, "/vcs-connections/azure-devops/install?ado_org=acme"), f.manager))
		u, err := url.Parse(raw)
		if err != nil || u.Query().Get("state") == "" {
			t.Fatalf("the Azure DevOps start issued no state: %q", raw)
		}
		return u.Query().Get("state")
	}

	for _, tc := range []struct {
		name  string
		state func(t *testing.T) string
	}{
		{"no state", func(*testing.T) string { return "" }},
		{"a state this deployment did not sign", func(*testing.T) string {
			return f.org.Name + "|%2F|" + uuid.NewString()
		}},
		{"a state issued for the Azure DevOps flow", adoState},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := vcsInstallPath(f.org.Name, "/vcs-connections/github/installations/424242")
			if s := tc.state(t); s != "" {
				path += "?state=" + url.QueryEscape(s)
			}
			rec := f.do(t, http.MethodPost, path, f.manager)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("got %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
			}
		})
	}

	if n := f.connections(t); n != 0 {
		t.Errorf("the two organizations hold %d VCS connection(s) after these requests, want none", n)
	}
}

// Starting either installation, and authorizing a GitHub one, issues a state that a later request
// accepts in place of asking again. So each is a change, whatever its method: an organization-bound
// key needs admin scope on the organization to make one, and the permission its owner holds is not
// consulted to make up for a narrower key. The owner of every key here but one holds
// manage-vcs-settings in the organization, so a check that fell back on the owner would let them
// all through.
func TestVCSInstallation_StartingTakesAdminScope(t *testing.T) {
	f, _ := setupGitHubAccessRouter(t)
	acceptAzureDevOpsOAuth(t)

	var member models.TeamMember
	if err := f.h.db.Joins("JOIN teams ON teams.id = team_members.team_id").
		Where("teams.organization_id = ? AND teams.name = ?", f.org.ID, "members").First(&member).Error; err != nil {
		t.Fatalf("find the member: %v", err)
	}
	var vcsAdmins models.Team
	if err := f.h.db.Where("organization_id = ? AND name = ?", f.org.ID, "vcs-admins").First(&vcsAdmins).Error; err != nil {
		t.Fatalf("find the vcs-admins team: %v", err)
	}
	keys := apikey.NewService(
		repository.NewAPIKeyRepository(f.h.db),
		repository.NewOrganizationRepository(f.h.db),
		repository.NewProjectRepository(f.h.db),
		repository.NewTeamRepository(f.h.db),
	)
	type startKey struct {
		name  string
		id    uuid.UUID
		token string
		// forLevel marks a key that only its level keeps from starting an installation.
		forLevel bool
	}
	mint := func(name string, owner uuid.UUID, forLevel bool, scopes ...string) startKey {
		t.Helper()
		key, token, err := keys.CreateAPIKey(owner, "vcs-start-"+uuid.NewString()[:8], scopes, nil)
		if err != nil {
			t.Fatalf("mint a key with %v: %v", scopes, err)
		}
		return startKey{name, key.ID, token, forLevel}
	}
	manager, org := f.managerID(t), "org:"+f.org.ID.String()
	refused := []startKey{
		mint("a read-only key", manager, true, org+":read"),
		mint("a write key", manager, true, org+":write"),
		mint("a key scoped to a team, not the organization", manager, false, "team:"+vcsAdmins.ID.String()+":admin"),
		mint("an admin key whose owner lacks the permission", member.UserID, false, org+":admin"),
		mint("a write key whose owner lacks the permission", member.UserID, false, org+":write"),
	}
	elsewhere := mint("a write key of another organization", manager, false, "org:"+f.otherOrg.ID.String()+":write")
	admin := mint("an admin key", manager, false, org+":admin").token

	const install, authorize = "/vcs-connections/github/install", "/vcs-connections/github/installations/111/authorize"
	const azureDevOps = "/vcs-connections/azure-devops/install?ado_org=acme"
	const listing = "/vcs-connections/github/available-installations"
	const code = `{"data":{"type":"vcs-connections","attributes":{"code":"code-manager"}}}`
	// The person's own token starts the installation that the listing and the authorize step
	// continue.
	chooseState, _ := stateOf(t, f.do(t, http.MethodGet, vcsInstallPath(f.org.Name, install), f.manager))
	started := listedState(t, f, f.manager)
	for _, start := range []struct{ name, method, suffix, route, body string }{
		{"start a GitHub App installation", http.MethodGet, install, install, ""},
		{"list the GitHub App installations to connect", http.MethodPost, listing + "?state=" + url.QueryEscape(chooseState), listing, code},
		{"authorize a GitHub App installation", http.MethodGet, authorize + "?state=" + url.QueryEscape(started), "/vcs-connections/github/installations/:installation_id/authorize", ""},
		{"start an Azure DevOps installation", http.MethodGet, azureDevOps, "/vcs-connections/azure-devops/install", ""},
	} {
		route := start.method + " /api/v2/organizations/:name" + start.route
		refuse := func(t *testing.T, key startKey, status int) {
			t.Helper()
			var rec *httptest.ResponseRecorder
			logged := capturingLog(t, func() {
				rec = f.doBody(t, start.method, vcsInstallPath(f.org.Name, start.suffix), key.token, start.body)
			})
			if rec.Code != status {
				t.Errorf("got %d, want %d.\nbody: %s", rec.Code, status, rec.Body.String())
			}
			if got := providerURL(rec); got != "" {
				t.Errorf("the answer carries a provider URL: %s", got)
			}
			// The org wall refuses a read-only key's POST itself, before the handler's check.
			if !key.forLevel || (start.method == http.MethodPost && key.name == "a read-only key") {
				if len(logged) > 0 {
					t.Errorf("a refusal for another reason was logged as one for the level: %v", logged)
				}
				return
			}
			if len(logged) != 1 || logged[0].Level != "WARN" || logged[0].KeyID != key.id.String() || logged[0].Route != route || logged[0].Check != checkVCS {
				t.Errorf("logged %v, want one warning with key %s, %s and %s", logged, key.id, route, checkVCS)
			}
		}
		for _, key := range refused {
			t.Run(start.name+"/"+key.name+" is refused", func(t *testing.T) { refuse(t, key, http.StatusForbidden) })
		}
		t.Run(start.name+"/"+elsewhere.name+" finds nothing", func(t *testing.T) { refuse(t, elsewhere, http.StatusNotFound) })
	}
	if n := f.connections(t); n != 0 {
		t.Errorf("the two organizations hold %d VCS connection(s) after these requests, want none", n)
	}

	t.Run("an admin key completes a GitHub App installation", func(t *testing.T) {
		state := listedState(t, f, admin)
		state, _ = stateOf(t, f.do(t, http.MethodGet, vcsInstallPath(f.org.Name, authorize+"?state="+url.QueryEscape(state)), admin))
		rec := f.doBody(t, http.MethodPost, vcsInstallPath(f.org.Name, "/vcs-connections/github/installations/111?state="+url.QueryEscape(state)), admin, code)
		if rec.Code != http.StatusCreated {
			t.Errorf("got %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("a write key does not complete the Azure DevOps installation its owner started", func(t *testing.T) {
		if rec := finishAzureDevOps(t, f, "c", startAzureDevOps(t, f, f.org.Name, "acme", f.manager), refused[1].token); rec.Code != http.StatusForbidden {
			t.Errorf("got %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("an admin key completes an Azure DevOps installation", func(t *testing.T) {
		if rec := finishAzureDevOps(t, f, "c", startAzureDevOps(t, f, f.org.Name, "acme", admin), admin); rec.Code != http.StatusCreated {
			t.Errorf("got %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
	if n := f.connections(t); n != 2 {
		t.Errorf("the two organizations hold %d VCS connection(s), want the two the admin key completed", n)
	}
}

// Completing an Azure DevOps installation takes the person who started it, still holding what
// starting it takes. The connection stores the tokens of whoever authorized at Microsoft, so a
// completion by anyone else, or by nobody, is refused before the code is exchanged.
func TestAzureDevOpsInstallation_CompletedByThePersonWhoStartedIt(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	acceptAzureDevOpsOAuth(t)

	keys := apikey.NewService(
		repository.NewAPIKeyRepository(f.h.db),
		repository.NewOrganizationRepository(f.h.db),
		repository.NewProjectRepository(f.h.db),
		repository.NewTeamRepository(f.h.db),
	)
	var vcsAdmins models.Team
	if err := f.h.db.Where("organization_id = ? AND name = ?", f.org.ID, "vcs-admins").First(&vcsAdmins).Error; err != nil {
		t.Fatalf("find the vcs-admins team: %v", err)
	}
	var manager models.TeamMember
	if err := f.h.db.Where("team_id = ?", vcsAdmins.ID).First(&manager).Error; err != nil {
		t.Fatalf("find the manager: %v", err)
	}
	sfx := uuid.NewString()[:8]
	colleague := models.User{ID: uuid.New(), ZitadelSubject: "vcs-install-colleague-" + sfx, Email: "vcs-install-colleague-" + sfx + "@test.local"}
	for _, row := range []any{&colleague, &models.TeamMember{TeamID: vcsAdmins.ID, UserID: colleague.ID}} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, colleagueToken, err := keys.CreateUserToken(colleague.ID, "vcs-install-colleague-"+sfx, nil)
	if err != nil {
		t.Fatalf("mint the colleague's token: %v", err)
	}
	_, readOnly, err := keys.CreateAPIKey(manager.UserID, "vcs-complete-read", []string{"org:" + f.org.ID.String() + ":read"}, nil)
	if err != nil {
		t.Fatalf("mint a read-only key: %v", err)
	}
	_, elsewhere, err := keys.CreateAPIKey(manager.UserID, "vcs-complete-elsewhere", []string{"org:" + f.otherOrg.ID.String() + ":admin"}, nil)
	if err != nil {
		t.Fatalf("mint a key bound to the other organization: %v", err)
	}

	start := func(t *testing.T) string { return startAzureDevOps(t, f, f.org.Name, "acme", f.manager) }

	t.Run("a request with no caller", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			"/api/v2/vcs-connections/azure-devops/callback?state="+url.QueryEscape(start(t)),
			strings.NewReader(`{"data":{"type":"vcs-connections","attributes":{"code":"c"}}}`))
		rec := httptest.NewRecorder()
		f.h.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("got %d, want 401.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"someone else, who does not hold the permission either", f.member, http.StatusForbidden},
		{"someone else who holds the permission", colleagueToken, http.StatusForbidden},
		{"a read-only key of the person who started it", readOnly, http.StatusForbidden},
		// A token outside the organization is answered as if the organization did not exist.
		{"a key of theirs bound to another organization", elsewhere, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := finishAzureDevOps(t, f, "c", start(t), tc.token); rec.Code != tc.want {
				t.Errorf("got %d, want %d.\nbody: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	t.Run("the person who started it, once the permission is gone", func(t *testing.T) {
		state := start(t)
		access := f.h.db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", vcsAdmins.ID)
		if err := access.Update("ManageVCSSettings", false).Error; err != nil {
			t.Fatalf("take the permission: %v", err)
		}
		if rec := finishAzureDevOps(t, f, "c", state, f.manager); rec.Code != http.StatusForbidden {
			t.Errorf("got %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
		}
		if err := f.h.db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", vcsAdmins.ID).
			Update("ManageVCSSettings", true).Error; err != nil {
			t.Fatalf("give the permission back: %v", err)
		}
	})

	if n := f.connections(t); n != 0 {
		t.Fatalf("refused completions left %d connection(s)", n)
	}

	t.Run("the person who started it", func(t *testing.T) {
		if rec := finishAzureDevOps(t, f, "c", start(t), f.manager); rec.Code != http.StatusCreated {
			t.Errorf("got %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
}

// The Azure DevOps organization is the caller's own text, which the state carries among fields the
// server writes and the access check puts in a path, so only a name an organization can have starts.
func TestAzureDevOpsInstallation_StartTakesAnOrganizationName(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	acceptAzureDevOpsOAuth(t)
	for _, name := range []string{"", "acme|x", "acme|%2F|" + uuid.NewString() + "." + uuid.NewString(), "acme/x", "acme?x", "acme#x", ".."} {
		rec := f.do(t, http.MethodGet, vcsInstallPath(f.org.Name, "/vcs-connections/azure-devops/install?ado_org="+url.QueryEscape(name)), f.manager)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%q: got %d, want 400.\nbody: %s", name, rec.Code, rec.Body.String())
		}
	}
}

// A connection created from a token proves it against Azure DevOps too, and an outage there is
// not a refusal of the token.
func TestAzureDevOpsConnection_CreateTellsAnOutageFromARefusal(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	acceptAzureDevOpsOAuth(t)
	accepting := http.DefaultTransport
	for status, want := range map[int]int{
		http.StatusServiceUnavailable: http.StatusBadGateway,
		http.StatusUnauthorized:       http.StatusUnprocessableEntity,
	} {
		http.DefaultTransport = azureDevOpsAnswering{host: "dev.azure.com", status: status, next: accepting}
		body := `{"data":{"type":"vcs-connections","attributes":{"provider":"azure_devops","access_token":"t","account_name":"acme","account_type":"organization"}}}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, vcsInstallPath(f.org.Name, "/vcs-connections"), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("Authorization", "Bearer "+f.manager)
		rec := httptest.NewRecorder()
		f.h.router.ServeHTTP(rec, req)
		http.DefaultTransport = accepting
		if rec.Code != want {
			t.Errorf("Azure DevOps answers %d: got %d, want %d.\nbody: %s", status, rec.Code, want, rec.Body.String())
		}
	}
	if n := f.connections(t); n != 0 {
		t.Errorf("refused creates left %d connection(s)", n)
	}
}

// The code is the code attribute of a vcs-connections document. A code in the query is not read:
// access logs record the query.
func TestAzureDevOpsInstallation_TakesTheCodeFromTheBody(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	acceptAzureDevOpsOAuth(t)

	for _, tc := range []struct {
		name, query, body string
		want              int
		connections       int64
	}{
		{"no code anywhere", "", "{}", http.StatusBadRequest, 0},
		{"an empty code", "", `{"data":{"type":"vcs-connections","attributes":{"code":""}}}`, http.StatusBadRequest, 0},
		{"another document", "", `{"data":{"type":"workspaces","attributes":{"code":"c"}}}`, http.StatusBadRequest, 0},
		{"the code in the query", "&code=c", "{}", http.StatusBadRequest, 0},
		{"the code in the body", "", `{"data":{"type":"vcs-connections","attributes":{"code":"c"}}}`, http.StatusCreated, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := startAzureDevOps(t, f, f.org.Name, "acme", f.manager)
			rec := f.doBody(t, http.MethodPost, "/api/v2/vcs-connections/azure-devops/callback?state="+url.QueryEscape(state)+tc.query, f.manager, tc.body)
			if rec.Code != tc.want {
				t.Errorf("got %d, want %d.\nbody: %s", rec.Code, tc.want, rec.Body.String())
			}
			if n := f.connections(t); n != tc.connections {
				t.Errorf("%d connection(s), want %d", n, tc.connections)
			}
		})
	}
}

// managerID is the fixture's manager.
func (f *vcsInstallAuthzFixture) managerID(t *testing.T) uuid.UUID {
	t.Helper()
	var member models.TeamMember
	if err := f.h.db.Joins("JOIN teams ON teams.id = team_members.team_id").
		Where("teams.organization_id = ? AND teams.name = ?", f.org.ID, "vcs-admins").First(&member).Error; err != nil {
		t.Fatalf("find the manager: %v", err)
	}
	return member.UserID
}

// The browser finishes the flow with its session, whoever asked the API for the start.
func TestAzureDevOpsInstallation_CompletedInTheBrowser(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	acceptAzureDevOpsOAuth(t)
	var manager models.User
	if err := f.h.db.First(&manager, "id = ?", f.managerID(t)).Error; err != nil {
		t.Fatalf("read the manager: %v", err)
	}
	raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(f.h.db), auth.DefaultSessionLimits, time.Now).
		Start(&models.BrowserSession{UserID: manager.ID, ZitadelSubject: manager.ZitadelSubject, ZitadelSID: "sid-" + uuid.NewString(), Email: manager.Email})
	if err != nil {
		t.Fatalf("start a browser session: %v", err)
	}

	state := startAzureDevOps(t, f, f.org.Name, "acme", f.manager)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		"/api/v2/vcs-connections/azure-devops/callback?state="+url.QueryEscape(state),
		strings.NewReader(`{"data":{"type":"vcs-connections","attributes":{"code":"c"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: raw})
	browserHeaders(req)
	rec := httptest.NewRecorder()
	f.h.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("got %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
	}
	if n := f.connections(t); n != 1 {
		t.Errorf("%d connection(s), want 1", n)
	}
}

// The organization is in the state and not in the URL, so its token policy is asked by the handler.
func TestAzureDevOpsInstallation_FollowsTheOrganizationsUserTokenPolicy(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	acceptAzureDevOpsOAuth(t)
	state := startAzureDevOps(t, f, f.org.Name, "acme", f.manager)
	if err := f.h.db.Model(&models.Organization{}).Where("id = ?", f.org.ID).Update("user_tokens_enabled", false).Error; err != nil {
		t.Fatalf("disable user tokens: %v", err)
	}
	if rec := finishAzureDevOps(t, f, "c", state, f.manager); rec.Code != http.StatusForbidden {
		t.Errorf("got %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
	}
	if n := f.connections(t); n != 0 {
		t.Errorf("a refused completion left %d connection(s)", n)
	}
}

// azureDevOpsAnswering answers the hosts it names with a status and a body, and Microsoft's token
// endpoint and Azure DevOps as azureDevOpsOAuthAccepting does otherwise.
type azureDevOpsAnswering struct {
	host   string
	status int
	next   http.RoundTripper
}

const providerDiagnostic = "provider diagnostic trace-1234"

func (a azureDevOpsAnswering) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != a.host {
		return a.next.RoundTrip(req)
	}
	if a.status == 0 {
		return nil, errors.New(providerDiagnostic)
	}
	return &http.Response{
		StatusCode: a.status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"message":"` + providerDiagnostic + `"}`)),
		Request:    req,
	}, nil
}

// A provider that is down is not the person's mistake, and what it says stays in the server log.
func TestAzureDevOpsInstallation_TellsAnOutageFromARefusal(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	acceptAzureDevOpsOAuth(t)
	accepting := http.DefaultTransport
	const signIn, azureDevOps = "login.microsoftonline.com", "dev.azure.com"
	for _, tc := range []struct {
		name, host   string
		status, want int
	}{
		{"Microsoft sign-in is down", signIn, http.StatusServiceUnavailable, http.StatusBadGateway},
		{"Microsoft sign-in limits requests", signIn, http.StatusTooManyRequests, http.StatusBadGateway},
		{"Microsoft sign-in cannot be reached", signIn, 0, http.StatusBadGateway},
		{"Microsoft refuses the code", signIn, http.StatusBadRequest, http.StatusBadRequest},
		{"Azure DevOps is down", azureDevOps, http.StatusServiceUnavailable, http.StatusBadGateway},
		{"Azure DevOps cannot be reached", azureDevOps, 0, http.StatusBadGateway},
		{"Azure DevOps refuses the account", azureDevOps, http.StatusUnauthorized, http.StatusUnprocessableEntity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := startAzureDevOps(t, f, f.org.Name, "acme", f.manager)
			http.DefaultTransport = azureDevOpsAnswering{host: tc.host, status: tc.status, next: accepting}
			defer func() { http.DefaultTransport = accepting }()
			var rec *httptest.ResponseRecorder
			log := captureLog(t, func() { rec = finishAzureDevOps(t, f, "c", state, f.manager) })
			if tc.status != 0 && (!strings.Contains(log, strconv.Itoa(tc.status)) || strings.Contains(log, "trace-1234")) {
				t.Errorf("the log should carry the status %d and not what the provider said: %s", tc.status, log)
			}
			if rec.Code != tc.want {
				t.Errorf("got %d, want %d.\nbody: %s", rec.Code, tc.want, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "trace-1234") {
				t.Errorf("the answer carries what the provider said: %s", rec.Body.String())
			}
		})
	}
	if n := f.connections(t); n != 0 {
		t.Errorf("refused completions left %d connection(s)", n)
	}
}
