// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the level of an organization key allows (#1481), through the router the server mounts.
//
// Administering an organization - its members, teams, tokens, VCS connections, Git credentials, SSH
// keys, cloud identities and agent pools - needs a key at admin. Everything else a key at write did, it still does. The requests
// are the write recorder's: one the server accepts for each mutating route, prepared on a copy of the
// seeded database, so a refusal here can only come from who is asking.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// keyLevelRun is one copy of the seeded database with the identities that try a request on it.
type keyLevelRun struct {
	*writeRun
	keys  *apikey.Service
	owner models.User // the harness user, an owner of the seeded organization
	orgID uuid.UUID
}

// openKeyLevelRun copies the seeded database for one case. env is what the recorded write needs in
// the environment while the router is built.
func openKeyLevelRun(t *testing.T, r *writeRecorder, label string, env map[string]string) *keyLevelRun {
	t.Helper()
	// No case reads object storage. Without this the router looks for storage credentials on a cloud
	// metadata address and waits eight seconds for an answer nobody gives.
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	for name, value := range env {
		t.Setenv(name, value)
	}
	acceptAzureDevOpsTokens(t)       // a VCS connection is created only once Azure DevOps confirms its token
	serveGoldenGitHubRepositories(t) // a playbook is created only once GitHub names its repository
	w, done := r.open(t, label)
	t.Cleanup(done)
	k := &keyLevelRun{writeRun: w, keys: apikey.NewService(
		repository.NewAPIKeyRepository(w.db),
		repository.NewOrganizationRepository(w.db),
		repository.NewProjectRepository(w.db),
		repository.NewTeamRepository(w.db),
	)}
	if err := w.db.Raw(`SELECT u.* FROM users u JOIN api_keys k ON k.user_id = u.id
		WHERE k.name = 'golden-harness' LIMIT 1`).Scan(&k.owner).Error; err != nil || k.owner.ID == uuid.Nil {
		t.Fatalf("find the harness user: %v", err)
	}
	k.orgID = k.organization(t, w.org())
	return k
}

func (k *keyLevelRun) organization(t *testing.T, name string) uuid.UUID {
	t.Helper()
	var org models.Organization
	if err := k.db.First(&org, "name = ?", name).Error; err != nil {
		t.Fatalf("load organization %s: %v", name, err)
	}
	return org.ID
}

func (k *keyLevelRun) create(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := k.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
}

// mint creates an organization key of user with the given scopes.
func (k *keyLevelRun) mint(t *testing.T, user uuid.UUID, scopes ...string) (id uuid.UUID, token string) {
	t.Helper()
	key, token, err := k.keys.CreateAPIKey(user, "level-"+uuid.NewString()[:8], scopes, nil)
	if err != nil {
		t.Fatalf("mint a key with %v: %v", scopes, err)
	}
	return key.ID, token
}

func (k *keyLevelRun) key(t *testing.T, user uuid.UUID, scopes ...string) string {
	t.Helper()
	_, token := k.mint(t, user, scopes...)
	return token
}

// orgKey mints a key of user for org at level.
func (k *keyLevelRun) orgKey(t *testing.T, user, org uuid.UUID, level string) string {
	t.Helper()
	return k.key(t, user, "org:"+org.String()+":"+level)
}

// member creates a user whose only team holds access, which may be nil for a team that holds nothing.
func (k *keyLevelRun) member(t *testing.T, org uuid.UUID, access *models.TeamOrganizationAccess) (models.User, models.Team) {
	t.Helper()
	s := uuid.NewString()[:8]
	user := models.User{ID: uuid.New(), ZitadelSubject: "level-" + s, Email: "level-" + s + "@test.local"}
	team := models.Team{ID: uuid.New(), OrganizationID: org, Name: "level-" + s}
	k.create(
		t, &user, &team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
	)
	if access != nil {
		access.ID, access.TeamID = uuid.New(), team.ID
		k.create(t, access)
	}
	return user, team
}

// preparedRequest is a request that can be sent again with another credential.
type preparedRequest struct {
	req  *http.Request
	body []byte
}

func prepareRequest(t *testing.T, req *http.Request) preparedRequest {
	t.Helper()
	p := preparedRequest{req: req}
	if req.Body != nil {
		var err error
		if p.body, err = io.ReadAll(req.Body); err != nil {
			t.Fatalf("read the prepared request: %v", err)
		}
	}
	return p
}

func (p preparedRequest) with(token string) *http.Request {
	req := p.req.Clone(p.req.Context())
	req.Body = io.NopCloser(bytes.NewReader(p.body))
	req.Header.Set("Authorization", "Bearer "+token)
	return req
}

// inSession is the request as the SPA sends it for a signed-in user.
func (p preparedRequest) inSession(cookie *http.Cookie) *http.Request {
	req := p.with("")
	req.Header.Del("Authorization")
	req.AddCookie(cookie)
	browserHeaders(req)
	return req
}

// organizationOf is the organization the request administers: the one its path names, or the seeded
// one. Deleting an organization is recorded on an organization of the case's own.
func (k *keyLevelRun) organizationOf(t *testing.T, p preparedRequest) uuid.UUID {
	t.Helper()
	rest, ok := strings.CutPrefix(p.req.URL.Path, "/api/v2/organizations/")
	if !ok {
		return k.orgID
	}
	name, _, _ := strings.Cut(rest, "/")
	return k.organization(t, name)
}

// storedRows is the content of every table, by name. Two kinds of row are left out because a request
// that changes nothing may still write them: the audit trail, which records refusals, and the columns
// that say when a key or a person was last seen.
func (k *keyLevelRun) storedRows(t *testing.T) map[string]string {
	t.Helper()
	var tables []string
	if err := k.db.Raw(`SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename NOT LIKE 'audit\_%' ORDER BY tablename`).
		Scan(&tables).Error; err != nil || len(tables) == 0 {
		t.Fatalf("list tables: %v", err)
	}
	rows := make(map[string]string, len(tables))
	for _, table := range tables {
		row := "t::text"
		if table == "api_keys" || table == "users" || table == "browser_sessions" {
			row = "(to_jsonb(t) - 'last_used_at' - 'last_seen_at' - 'last_login_at' - 'updated_at')::text"
		}
		var sum string
		if err := k.db.Raw(`SELECT coalesce(md5(string_agg(r, '' ORDER BY r)), '') FROM (SELECT ` + row + ` AS r FROM "` + table + `" t) rows`).
			Scan(&sum).Error; err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		rows[table] = sum
	}
	return rows
}

func changedTables(before, after map[string]string) []string {
	var changed []string
	for table, sum := range after {
		if before[table] != sum {
			changed = append(changed, table)
		}
	}
	sort.Strings(changed)
	return changed
}

func succeeded(status int) bool { return status >= 200 && status <= 299 }

// recordedWrite is the write recorder's case for a route.
func recordedWrite(t *testing.T, route string) writeCase {
	t.Helper()
	for _, wc := range writeCases {
		if wc.route == route {
			return wc
		}
	}
	t.Fatalf("no recorded write for %s", route)
	return writeCase{}
}

// administrationCase is one change an organization key needs the admin level for.
type administrationCase struct {
	name string
	// check is the permission check that allows the change.
	check string
	// prepare is the request; nil takes the recorder's request for the route in name.
	prepare func(t *testing.T, w *writeRun) *http.Request
	// holder is the organization access of the key's owner; nil is an owner of the organization.
	holder *models.TeamOrganizationAccess
	// noRows marks an accepted request that stores nothing.
	noRows bool
	// refusedBefore marks a route that already asked an organization key for the admin level before
	// it asks the check, so the check logs nothing.
	refusedBefore bool
}

const (
	checkOwner            = "IsOrgOwner"
	checkMembership       = "CheckOrgManageMembership"
	checkTeams            = "CheckOrgManageTeams"
	checkVCS              = "CheckOrgManageVCSSettings"
	checkWorkloadIdentity = "CheckOrgManageWorkloadIdentity"
	checkAgentPools       = "CheckOrgManageAgentPools"
)

// ownersTeamMember is a request that adds a member of the organization to the owners team, or with
// DELETE takes them out again, through either relationship.
func ownersTeamMember(method, relationship string) func(*testing.T, *writeRun) *http.Request {
	return func(t *testing.T, w *writeRun) *http.Request {
		t.Helper()
		var team models.Team
		if err := w.db.Raw(`SELECT t.* FROM teams t JOIN organizations o ON o.id = t.organization_id
			WHERE o.name = ? AND t.name = 'owners'`, w.org()).Scan(&team).Error; err != nil || team.ID == uuid.Nil {
			t.Fatalf("find the owners team: %v", err)
		}
		user := models.User{ID: uuid.New(), ZitadelSubject: "newcomer", Email: "newcomer@test.local"}
		member := models.OrganizationMember{ID: uuid.New(), OrganizationID: team.OrganizationID, UserID: user.ID}
		for _, row := range []any{&user, &member} {
			if err := w.db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
		body := platformRefs("users", user.Email)
		if relationship == "organization-memberships" {
			body = platformRefs(relationship, member.ID.String())
		}
		target := "/api/v2/teams/" + team.ID.String() + "/relationships/" + relationship
		if method == http.MethodDelete {
			w.mustSend(t, w.jsonRequest(t, http.MethodPost, target, body))
		}
		return w.jsonRequest(t, method, target, body)
	}
}

// teamNotification is a request on a notification configuration of a team.
func teamNotification(method string, body any) func(*testing.T, *writeRun) *http.Request {
	return func(t *testing.T, w *writeRun) *http.Request {
		t.Helper()
		created := w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path("/api/v2/teams/:id/notification-configurations"),
			document("notification-configurations", map[string]any{
				"name": "key-level", "destination-type": "email", "email-addresses": []string{"on-call@example.com"},
				"enabled": true, "triggers": []string{"change_request:created"},
			})))
		target := "/api/v2/notification-configurations/" + dataID(t, created)
		if method == http.MethodPost {
			target += "/actions/verify"
		}
		return w.jsonRequest(t, method, target, body)
	}
}

// unassignSSHKey is a request that takes the assigned SSH key off a workspace.
func unassignSSHKey(t *testing.T, w *writeRun) *http.Request {
	t.Helper()
	target := w.path("/api/v2/workspaces/:id/relationships/ssh-key")
	w.mustSend(t, w.jsonRequest(t, http.MethodPatch, target, document("workspaces", map[string]any{"id": w.id("ssh-keys")})))
	return w.jsonRequest(t, http.MethodPatch, target, document("workspaces", map[string]any{"id": nil}))
}

// administrationCases is every change the Design table of #1481 lists, by the check that allows it.
func administrationCases() []administrationCase {
	recorded := func(check string, routes ...string) []administrationCase {
		out := make([]administrationCase, 0, len(routes))
		for _, route := range routes {
			out = append(out, administrationCase{name: route, check: check})
		}
		return out
	}
	addMember, removeMember := "POST /api/v2/teams/:id/relationships/users", "DELETE /api/v2/teams/:id/relationships/users"
	membersBy := func(route, check string, holder models.TeamOrganizationAccess) administrationCase {
		return administrationCase{
			name: route + " by a holder of " + check, check: check, holder: &holder,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				// A secret team does not exist to someone who only manages teams or membership.
				if err := w.db.Exec(`UPDATE teams SET visibility = 'organization' WHERE id = ?`, w.id("teams")).Error; err != nil {
					t.Fatalf("make the team visible: %v", err)
				}
				return recordedWrite(t, route).prepare(t, w)
			},
		}
	}

	cases := recorded(
		checkOwner,
		"POST /api/v2/organizations/:name/authentication-token",
		"DELETE /api/v2/organizations/:name/authentication-token",
		"POST /api/v2/teams/:id/authentication-token",
		"DELETE /api/v2/teams/:id/authentication-token",
	)
	for i := range cases {
		cases[i].refusedBefore = true
	}
	cases = append(cases, recorded(
		checkOwner,
		"PATCH /api/v2/organizations/:name",
		"DELETE /api/v2/organizations/:name",
	)...)
	cases = append(
		cases,
		administrationCase{name: "add an owner by user", check: checkOwner, prepare: ownersTeamMember(http.MethodPost, "users")},
		administrationCase{name: "remove an owner by user", check: checkOwner, prepare: ownersTeamMember(http.MethodDelete, "users")},
		administrationCase{name: "add an owner by membership", check: checkOwner, prepare: ownersTeamMember(http.MethodPost, "organization-memberships")},
		administrationCase{name: "remove an owner by membership", check: checkOwner, prepare: ownersTeamMember(http.MethodDelete, "organization-memberships")},
	)
	cases = append(cases, recorded(
		checkMembership,
		"POST /api/v2/organizations/:name/organization-memberships",
		"DELETE /api/v2/organization-memberships/:id",
	)...)
	cases = append(
		cases,
		administrationCase{name: "PATCH /api/v2/organization-memberships/:id", check: checkMembership, noRows: true},
		membersBy(addMember, checkMembership, models.TeamOrganizationAccess{ManageMembership: true}),
		membersBy(removeMember, checkMembership, models.TeamOrganizationAccess{ManageMembership: true}),
		membersBy(addMember, checkTeams, models.TeamOrganizationAccess{ManageTeams: true}),
		membersBy(removeMember, checkTeams, models.TeamOrganizationAccess{ManageTeams: true}),
	)
	cases = append(cases, recorded(
		checkTeams,
		"POST /api/v2/organizations/:name/teams",
		"PATCH /api/v2/organizations/:name/teams/:teamName", // the team's organization access
		"PATCH /api/v2/teams/:id",
		"DELETE /api/v2/organizations/:name/teams/:teamName",
		"DELETE /api/v2/teams/:id",
		addMember,
		removeMember,
		"POST /api/v2/teams/:id/relationships/organization-memberships",
		"DELETE /api/v2/teams/:id/relationships/organization-memberships",
		"POST /api/v2/team-projects",
		"PATCH /api/v2/team-projects/:id",
		"DELETE /api/v2/team-projects/:id",
		"POST /api/v2/projects/:id/relationships/team-access",
		"PATCH /api/v2/projects/:id/relationships/team-access/:access_id",
		"DELETE /api/v2/projects/:id/relationships/team-access/:access_id",
		"POST /api/v2/team-workspaces",
		"PATCH /api/v2/team-workspaces/:id",
		"DELETE /api/v2/team-workspaces/:id",
		"POST /api/v2/workspaces/:id/relationships/team-access",
		"PATCH /api/v2/workspaces/:id/relationships/team-access/:access_id",
		"DELETE /api/v2/workspaces/:id/relationships/team-access/:access_id",
		"POST /api/v2/teams/:id/notification-configurations",
	)...)
	cases = append(
		cases,
		administrationCase{name: "change a team's notification", check: checkTeams, prepare: teamNotification(http.MethodPatch,
			document("notification-configurations", map[string]any{"name": "key-level-renamed"}))},
		administrationCase{name: "delete a team's notification", check: checkTeams, prepare: teamNotification(http.MethodDelete, nil)},
		administrationCase{name: "verify a team's notification", check: checkTeams, prepare: teamNotification(http.MethodPost, nil), noRows: true},
	)
	cases = append(cases, recorded(
		checkVCS,
		"POST /api/v2/organizations/:name/vcs-connections",
		"DELETE /api/v2/vcs-connections/:id",
		"POST /api/v2/organizations/:name/git-credentials",
		"PATCH /api/v2/git-credentials/:id",
		"DELETE /api/v2/git-credentials/:id",
		"POST /api/v2/git-credentials/:id/relationships/workspaces",
		"DELETE /api/v2/git-credentials/:id/relationships/workspaces",
		"POST /api/v2/git-credentials/:id/relationships/projects",
		"DELETE /api/v2/git-credentials/:id/relationships/projects",
		"POST /api/v2/organizations/:name/ssh-keys",
		"PATCH /api/v2/ssh-keys/:id",
		"DELETE /api/v2/ssh-keys/:id",
		"PATCH /api/v2/workspaces/:id/relationships/ssh-key",
	)...)
	cases = append(cases, recorded(
		checkWorkloadIdentity,
		"POST /api/v2/organizations/:name/oidc-configurations",
		"PATCH /api/v2/oidc-configurations/:id",
		"DELETE /api/v2/oidc-configurations/:id",
	)...)
	cases = append(cases, administrationCase{name: "take the SSH key off a workspace", check: checkVCS, prepare: unassignSSHKey})
	return append(cases, recorded(
		checkAgentPools,
		"POST /api/v2/organizations/:name/agent-pools",
		"PATCH /api/v2/agent-pools/:id",
		"DELETE /api/v2/agent-pools/:id",
		"POST /api/v2/agent-pools/:id/authentication-tokens",
		"DELETE /api/v2/authentication-tokens/:id",
		"POST /api/v2/authentication-tokens/:id/actions/rotate",
		"PATCH /api/v2/runners/:id",
		"DELETE /api/v2/runners/:id",
		"POST /api/v2/runners/:id/actions/drain",
		"POST /api/v2/organizations/:name/run-images",
		"PATCH /api/v2/run-images/:id",
		"DELETE /api/v2/run-images/:id",
		"POST /api/v2/agent-pools/:id/pull-secrets",
		"PATCH /api/v2/pull-secrets/:id",
		"DELETE /api/v2/pull-secrets/:id",
		"POST /api/v2/agent-pools/:id/identity-bindings",
		"PATCH /api/v2/identity-bindings/:id",
		"DELETE /api/v2/identity-bindings/:id",
	)...)
}

// refuses sends req and asserts it is answered with status, 403 when none is given, and leaves every
// stored row as it was.
func (k *keyLevelRun) refuses(t *testing.T, who string, req *http.Request, status ...int) {
	t.Helper()
	if len(status) == 0 {
		status = []int{http.StatusForbidden}
	}
	before := k.storedRows(t)
	rec := k.send(req)
	if !slices.Contains(status, rec.Code) {
		t.Errorf("%s: got %d, want %v.\nbody: %s", who, rec.Code, status, rec.Body.String())
	}
	if changed := changedTables(before, k.storedRows(t)); len(changed) > 0 {
		t.Errorf("%s: a request that must be refused changed %v", who, changed)
	}
}

// accepts sends req and asserts it succeeds and, unless noRows, changes a stored row.
func (k *keyLevelRun) accepts(t *testing.T, who string, req *http.Request, noRows bool) {
	t.Helper()
	before := k.storedRows(t)
	rec := k.send(req)
	if !succeeded(rec.Code) {
		t.Errorf("%s: got %d, want success.\nbody: %s", who, rec.Code, rec.Body.String())
		return
	}
	if changed := changedTables(before, k.storedRows(t)); len(changed) == 0 && !noRows {
		t.Errorf("%s: the request answered %d and stored nothing", who, rec.Code)
	}
}

// levelRefusals are the warnings that a key's level refused a change.
type levelRefusals []struct {
	Level string `json:"level"`
	KeyID string `json:"key_id"`
	Route string `json:"route"`
	Check string `json:"check"`
}

func (l levelRefusals) has(key uuid.UUID, method, check string) bool {
	for _, r := range l {
		if r.Level == "WARN" && r.KeyID == key.String() && r.Check == check && strings.HasPrefix(r.Route, method+" /api/v2/") {
			return true
		}
	}
	return false
}

// capturingLog runs f and returns the refusals for a key's level it logged.
func capturingLog(t *testing.T, f func()) levelRefusals {
	t.Helper()
	var out lockedBuffer
	logger.InitWithOptions(logger.Options{Level: "warn", Output: &out})
	defer logger.Init("")
	f()
	var refusals levelRefusals
	for _, line := range strings.Split(out.String(), "\n") {
		var one levelRefusals
		if err := json.Unmarshal([]byte("["+line+"]"), &one); err == nil && len(one) == 1 && one[0].Check != "" {
			refusals = append(refusals, one[0])
		}
	}
	return refusals
}

// lockedBuffer collects the log, which goroutines a handler left behind may also write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestOrganizationKeyLevel_Administration(t *testing.T) {
	r := newWriteRecorder(t)
	for _, tc := range administrationCases() {
		t.Run(tc.name, func(t *testing.T) {
			k := openKeyLevelRun(t, r, tc.name, nil)
			prepare := tc.prepare
			if prepare == nil {
				prepare = recordedWrite(t, tc.name).prepare
			}
			p := prepareRequest(t, prepare(t, k.writeRun))
			org := k.organizationOf(t, p)
			holder := k.owner
			if tc.holder != nil {
				holder, _ = k.member(t, org, tc.holder)
			}
			ordinary, _ := k.member(t, org, nil)

			writeID, write := k.mint(t, holder.ID, "org:"+org.String()+":write")
			logged := capturingLog(t, func() { k.refuses(t, "a write key", p.with(write)) })
			if !tc.refusedBefore && !logged.has(writeID, p.req.Method, tc.check) {
				t.Errorf("no warning names key %s, a %s route and %s; logged: %v", writeID, p.req.Method, tc.check, logged)
			}
			logged = capturingLog(t, func() {
				k.refuses(t, "an admin key of an ordinary member", p.with(k.orgKey(t, ordinary.ID, org, "admin")),
					http.StatusForbidden, http.StatusNotFound) // a secret team or another person's membership does not exist to them
			})
			if len(logged) > 0 {
				t.Errorf("a refusal because the owner lacks the permission was logged as one for the level: %v", logged)
			}
			if t.Failed() {
				return // the request may have had its effect, so the admin key has nothing left to prove
			}
			k.accepts(t, "an admin key", p.with(k.orgKey(t, holder.ID, org, "admin")), tc.noRows)
		})
	}
}

// session signs user in without the identity provider: the browser session row and its cookie.
func (k *keyLevelRun) session(t *testing.T, user models.User) *http.Cookie {
	t.Helper()
	sessions := auth.NewSessions(repository.NewBrowserSessionRepository(k.db), auth.DefaultSessionLimits, time.Now)
	raw, _, err := sessions.Start(&models.BrowserSession{
		UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "sid-" + uuid.NewString()[:8], Email: user.Email,
	})
	if err != nil {
		t.Fatalf("start a browser session: %v", err)
	}
	return &http.Cookie{Name: auth.SessionCookieName, Value: raw}
}

// identityChange is a change each identity tries: one per check, and a Git credential, whose handler
// asks through GitCredentialAccess.
type identityChange struct {
	check, route string
	prepare      func(t *testing.T, w *writeRun) *http.Request
	// access is what a team needs to make the change; nil when only the owners may.
	access *models.TeamOrganizationAccess
}

func identityChanges() []identityChange {
	return []identityChange{
		{check: checkOwner, route: "PATCH /api/v2/organizations/:name"},
		{
			// Without a team: the recorded invitation names a secret one, which this grant does not show.
			check: checkMembership, route: "POST /api/v2/organizations/:name/organization-memberships",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/organization-memberships"),
					document("organization-memberships", map[string]any{"email": "key-level@example.com"}))
			},
			access: &models.TeamOrganizationAccess{ManageMembership: true},
		},
		{
			// A team that names no organization access of its own, which a team token may create.
			check: checkTeams, route: "POST /api/v2/organizations/:name/teams",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/teams"),
					document("teams", map[string]any{"name": "key-level-team", "visibility": "organization"}))
			},
			access: &models.TeamOrganizationAccess{ManageTeams: true},
		},
		{check: checkWorkloadIdentity, route: "POST /api/v2/organizations/:name/oidc-configurations"},
		{
			check: checkVCS, route: "POST /api/v2/organizations/:name/git-credentials",
			access: &models.TeamOrganizationAccess{ManageVCSSettings: true},
		},
		{
			check: checkAgentPools, route: "POST /api/v2/organizations/:name/run-images",
			access: &models.TeamOrganizationAccess{ManageAgentPools: true},
		},
	}
}

func TestOrganizationKeyLevel_OtherIdentities(t *testing.T) {
	r := newWriteRecorder(t)
	// Each identity gets a copy of its own, because an accepted change can be made only once.
	identities := []struct {
		name string
		// may reports whether the identity may make a change of this kind.
		may func(c identityChange) bool
		// request sends p as the identity.
		request func(t *testing.T, k *keyLevelRun, c identityChange, p preparedRequest) *http.Request
	}{
		{
			"a team-scoped write key of a team that holds the permission",
			func(identityChange) bool { return false },
			func(t *testing.T, k *keyLevelRun, c identityChange, p preparedRequest) *http.Request {
				user, team := k.member(t, k.orgID, holding(c))
				return p.with(k.key(t, user.ID, "team:"+team.ID.String()+":write"))
			},
		},
		{
			"a team-scoped admin key of a team that holds the permission",
			func(c identityChange) bool { return c.access != nil },
			func(t *testing.T, k *keyLevelRun, c identityChange, p preparedRequest) *http.Request {
				user, team := k.member(t, k.orgID, holding(c))
				return p.with(k.key(t, user.ID, "team:"+team.ID.String()+":admin"))
			},
		},
		{
			// The wall once took the level from the project's scope and the checks the team's grants, so
			// neither saw that the team's own scope names no level.
			"a key of a team that holds the permission, with an unknown team scope beside a project's write",
			func(identityChange) bool { return false },
			func(t *testing.T, k *keyLevelRun, c identityChange, p preparedRequest) *http.Request {
				user, team := k.member(t, k.orgID, holding(c))
				return p.with(k.key(t, user.ID, "team:"+team.ID.String()+":maintain", "project:"+k.id("projects")+":write"))
			},
		},
		{
			// No key can be created so; a row from elsewhere could hold it.
			"an owner's key with another organization's write beside a project's write",
			func(identityChange) bool { return false },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				id, token := k.mint(t, k.owner.ID, "project:"+k.id("projects")+":write")
				scopes := models.StringArray{"org:" + uuid.NewString() + ":write", "project:" + k.id("projects") + ":write"}
				if err := k.db.Model(&models.APIKey{}).Where("id = ?", id).Update("scopes", scopes).Error; err != nil {
					t.Fatalf("store the key's scopes: %v", err)
				}
				return p.with(token)
			},
		},
		{
			"a team-scoped admin key of a team without it",
			func(identityChange) bool { return false },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				user, team := k.member(t, k.orgID, nil)
				return p.with(k.key(t, user.ID, "team:"+team.ID.String()+":admin"))
			},
		},
		{
			"the team token of a team that holds the permission",
			func(c identityChange) bool { return c.access != nil },
			func(t *testing.T, k *keyLevelRun, c identityChange, p preparedRequest) *http.Request {
				_, team := k.member(t, k.orgID, holding(c))
				return p.with(k.teamToken(t, team.ID))
			},
		},
		{
			"the team token of a team without it",
			func(identityChange) bool { return false },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				_, team := k.member(t, k.orgID, nil)
				return p.with(k.teamToken(t, team.ID))
			},
		},
		{
			"a project admin key of an owner",
			func(identityChange) bool { return false },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				return p.with(k.key(t, k.owner.ID, "project:"+k.id("projects")+":admin"))
			},
		},
		{
			"an organization read key of an owner",
			func(identityChange) bool { return false },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				return p.with(k.orgKey(t, k.owner.ID, k.orgID, "read"))
			},
		},
		{
			"an owner's personal token",
			func(identityChange) bool { return true },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				return p.with(k.userToken(t, k.owner.ID))
			},
		},
		{
			"an ordinary member's personal token",
			func(identityChange) bool { return false },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				user, _ := k.member(t, k.orgID, nil)
				return p.with(k.userToken(t, user.ID))
			},
		},
		{
			"the organization token",
			func(identityChange) bool { return true },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				_, token, err := k.keys.CreateOrganizationToken(k.owner.ID, k.orgID, nil)
				if err != nil {
					t.Fatalf("mint the organization token: %v", err)
				}
				return p.with(token)
			},
		},
		{
			"an owner's key without scopes",
			func(identityChange) bool { return true },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				// No endpoint mints one any more; keys from before scopes were required are stored so.
				key, token, err := k.keys.CreateAPIKey(k.owner.ID, "level-unscoped", []string{"org:" + k.orgID.String() + ":read"}, nil)
				if err != nil {
					t.Fatalf("mint a key: %v", err)
				}
				if err := k.db.Model(&models.APIKey{}).Where("id = ?", key.ID).Update("scopes", models.StringArray{}).Error; err != nil {
					t.Fatalf("clear the key's scopes: %v", err)
				}
				return p.with(token)
			},
		},
		{
			"an owner's browser session",
			func(identityChange) bool { return true },
			func(t *testing.T, k *keyLevelRun, _ identityChange, p preparedRequest) *http.Request {
				return p.inSession(k.session(t, k.owner))
			},
		},
	}
	for _, who := range identities {
		t.Run(who.name, func(t *testing.T) {
			for _, c := range identityChanges() {
				t.Run(c.check+" "+c.route, func(t *testing.T) {
					k := openKeyLevelRun(t, r, who.name+" "+c.check+" "+c.route, nil)
					prepare := c.prepare
					if prepare == nil {
						prepare = recordedWrite(t, c.route).prepare
					}
					p := prepareRequest(t, prepare(t, k.writeRun))
					req := who.request(t, k, c, p)
					if who.may(c) {
						k.accepts(t, c.route, req, false)
					} else {
						k.refuses(t, c.route, req)
					}
				})
			}
		})
	}
}

// holding gives the team the relevant grant. VCS settings access allows OIDC reads only.
func holding(c identityChange) *models.TeamOrganizationAccess {
	if c.check == checkWorkloadIdentity {
		return &models.TeamOrganizationAccess{ManageVCSSettings: true}
	}
	if c.access == nil {
		return nil
	}
	access := *c.access
	return &access
}

func (k *keyLevelRun) userToken(t *testing.T, user uuid.UUID) string {
	t.Helper()
	_, token, err := k.keys.CreateUserToken(user, "level-"+uuid.NewString()[:8], nil)
	if err != nil {
		t.Fatalf("mint a user token: %v", err)
	}
	return token
}

func (k *keyLevelRun) teamToken(t *testing.T, team uuid.UUID) string {
	t.Helper()
	_, token, err := k.keys.CreateTeamToken(k.owner.ID, team, k.orgID, nil)
	if err != nil {
		t.Fatalf("mint a team token: %v", err)
	}
	return token
}

// ordinaryWork is what a write key keeps doing: the create, change and delete of each resource that
// is not part of administering the organization, and starting runs and jobs.
var ordinaryWork = []string{
	"POST /api/v2/organizations/:name/workspaces",
	"PATCH /api/v2/workspaces/:id",
	"POST /api/v2/organizations/:name/projects",
	"PATCH /api/v2/projects/:id",
	"DELETE /api/v2/projects/:id",
	"POST /api/v2/organizations/:name/varsets",
	"PATCH /api/v2/varsets/:id",
	"DELETE /api/v2/varsets/:id",
	"POST /api/v2/organizations/:name/registry-providers",
	"DELETE /api/v2/registry-providers/:id",
	"POST /api/v2/organizations/:name/registry/modules",
	"DELETE /api/v2/organizations/:name/registry/modules/:module_name/:provider",
	"POST /api/v2/organizations/:name/tasks",
	"PATCH /api/v2/tasks/:id",
	"DELETE /api/v2/tasks/:id",
	"POST /api/v2/workspaces/:id/tasks",
	"PATCH /api/v2/workspaces/:id/tasks/:tid",
	"DELETE /api/v2/workspaces/:id/tasks/:tid",
	"POST /api/v2/organizations/:name/explorer/bulk-actions",
	"POST /api/v2/workspaces/change-requests/:id",
	"DELETE /api/v2/workspaces/change-requests/:id",
}

// queuePlan is a request for a run. The recorder uploads the configuration to object storage first;
// here the workspace gets a version that is already uploaded.
func queuePlan(t *testing.T, w *writeRun) *http.Request {
	t.Helper()
	version := models.ConfigurationVersion{WorkspaceID: w.id("workspaces"), Status: models.ConfigurationVersionStatusUploaded}
	if err := w.db.Create(&version).Error; err != nil {
		t.Fatalf("seed an uploaded configuration: %v", err)
	}
	return w.jsonRequest(t, http.MethodPost, "/api/v2/runs", related(
		document("runs", map[string]any{"message": "key level", "plan-only": true}), "workspace", "workspaces", w.id("workspaces")))
}

// ansibleWork selects the recorded writes on Ansible resources. The provisioning callback is left
// out: a host authenticates it with the template's own key, not with an API key.
var ansibleWork = regexp.MustCompile(`^(POST|PATCH|DELETE|PUT) /api/v2/(organizations/:name/)?ansible/(inventories|hosts|groups|inventory-sources|credentials|playbooks|job-templates|jobs|schedules|workflows)(/:[a-z_]+)?(/launch)?$`)

// deleteEmptyWorkspace deletes a workspace that manages nothing. Force-deleting one that does is
// TestForceDelete_FollowsTheOrganizationSetting.
func deleteEmptyWorkspace(t *testing.T, w *writeRun) *http.Request {
	t.Helper()
	workspace := models.Workspace{ID: "ws-keylevel00000000", ProjectID: uuid.MustParse(w.id("projects")), Name: "key-level-empty"}
	if err := w.db.Create(&workspace).Error; err != nil {
		t.Fatalf("seed a workspace: %v", err)
	}
	return w.jsonRequest(t, http.MethodDelete, "/api/v2/workspaces/"+workspace.ID, nil)
}

// projectVarset is a request on a variable set that belongs to a project: with POST the one that
// creates it, otherwise one on a set that exists.
func projectVarset(method string) func(*testing.T, *writeRun) *http.Request {
	return func(t *testing.T, w *writeRun) *http.Request {
		t.Helper()
		create := w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/varsets"), related(
			document("varsets", map[string]any{"name": "key-level-project-set", "global": false}), "parent", "projects", w.id("projects")))
		if method == http.MethodPost {
			return create
		}
		id := dataID(t, w.mustSend(t, create))
		var owned int64
		if err := w.db.Model(&models.VariableSet{}).Where("id = ? AND project_id = ?", id, w.id("projects")).Count(&owned).Error; err != nil || owned != 1 {
			t.Fatalf("the set %s is not the project's own (%v)", id, err)
		}
		var body any
		if method == http.MethodPatch {
			body = document("varsets", map[string]any{"name": "key-level-project-set-renamed"})
		}
		return w.jsonRequest(t, method, "/api/v2/varsets/"+id, body)
	}
}

func TestOrganizationKeyLevel_OrdinaryWork(t *testing.T) {
	r := newWriteRecorder(t)
	cases := []writeCase{
		{route: "POST /api/v2/runs", prepare: queuePlan},
		{route: "DELETE /api/v2/workspaces/:id", prepare: deleteEmptyWorkspace},
		{route: "create a project's variable set", prepare: projectVarset(http.MethodPost)},
		{route: "change a project's variable set", prepare: projectVarset(http.MethodPatch)},
		{route: "delete a project's variable set", prepare: projectVarset(http.MethodDelete)},
	}
	for _, route := range ordinaryWork {
		cases = append(cases, recordedWrite(t, route))
	}
	for _, wc := range writeCases {
		if ansibleWork.MatchString(wc.route) {
			cases = append(cases, wc)
		}
	}
	for _, wc := range cases {
		t.Run(wc.route, func(t *testing.T) {
			k := openKeyLevelRun(t, r, wc.route, wc.env)
			p := prepareRequest(t, wc.prepare(t, k.writeRun))
			// The owner holds nothing but their place in the owners team.
			for _, table := range []string{"team_project_accesses", "team_workspace_accesses"} {
				if err := k.db.Exec(`DELETE FROM `+table+` WHERE team_id IN (SELECT team_id FROM team_members WHERE user_id = ?)`, k.owner.ID).Error; err != nil {
					t.Fatalf("clear %s: %v", table, err)
				}
			}
			if err := k.db.Exec(`DELETE FROM team_members WHERE user_id = ? AND team_id IN (SELECT id FROM teams WHERE name <> 'owners')`, k.owner.ID).Error; err != nil {
				t.Fatalf("leave the other teams: %v", err)
			}
			write := k.orgKey(t, k.owner.ID, k.orgID, "write")
			if logged := capturingLog(t, func() { k.accepts(t, "a write key", p.with(write), false) }); len(logged) > 0 {
				t.Errorf("a change the key may make was logged as refused for its level: %v", logged)
			}
		})
	}
}

const keyLevelReads = "testdata/organization_key_level_reads.json"

// readsWithTheirOwnRule are the GET routes whose answer follows the key's level on purpose, each
// with the test that holds it.
var readsWithTheirOwnRule = map[string]string{
	"/api/v2/organizations/:name/effective-permissions":                                           "TestEffectivePermissions_FollowTheKeyLevel",
	"/api/v2/organizations/:name/vcs-connections/github/install":                                  "TestVCSInstallation_StartingTakesAdminScope",
	"/api/v2/organizations/:name/vcs-connections/github/installations/:installation_id/authorize": "TestVCSInstallation_StartingTakesAdminScope",
	"/api/v2/organizations/:name/vcs-connections/azure-devops/install":                            "TestVCSInstallation_StartingTakesAdminScope",
}

// readAnswer is what one GET answers a key of each level.
type readAnswer struct {
	Read  int `json:"read"`
	Write int `json:"write"`
	Admin int `json:"admin"`
	// Body is the document a write and an admin key read, with what differs between two runs blanked.
	Body any `json:"body"`
	// ReadBody is the document of a read key where that tells it that it may do less, such as a
	// run's permissions.
	ReadBody any `json:"read_body,omitempty"`
}

// sameForTeamAccess checks each can-manage-team-access of two documents and then sets the admin key's to
// the write key's, so that any other difference between the documents still counts.
func sameForTeamAccess(t *testing.T, write, admin any) {
	t.Helper()
	const flag = "can-manage-team-access"
	switch w := write.(type) {
	case map[string]any:
		a, ok := admin.(map[string]any)
		if !ok {
			return
		}
		for key, value := range w {
			if key != flag {
				sameForTeamAccess(t, value, a[key])
				continue
			}
			if value != false {
				t.Errorf("a write key reads %s %v, want false", flag, value)
			}
			if _, ok := a[key].(bool); ok {
				a[key] = value
			}
		}
	case []any:
		if a, ok := admin.([]any); ok && len(a) == len(w) {
			for i := range w {
				sameForTeamAccess(t, w[i], a[i])
			}
		}
	}
}

// TestOrganizationKeyLevel_Reads sends every GET the API serves with a key of each level and
// compares the answers, documents included, with the ones recorded before the rule existed. A write key and an admin key
// read the same document. Record with -args -update.
func TestOrganizationKeyLevel_Reads(t *testing.T) {
	k := openKeyLevelRun(t, newWriteRecorder(t), "reads", nil)
	tokens := map[string]string{}
	for _, level := range []string{"read", "write", "admin"} {
		tokens[level] = k.orgKey(t, k.owner.ID, k.orgID, level)
	}
	want := map[string]readAnswer{}
	if !*updateGolden {
		raw, err := os.ReadFile(keyLevelReads)
		if err != nil {
			t.Fatalf("read the recorded answers: %v", err)
		}
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatalf("parse %s: %v", keyLevelReads, err)
		}
	}

	got := map[string]readAnswer{}
	for _, rt := range k.router.Routes() {
		if rt.Method != http.MethodGet || !strings.HasPrefix(rt.Path, "/api/v2/") || readsWithTheirOwnRule[rt.Path] != "" {
			continue
		}
		t.Run(rt.Path, func(t *testing.T) {
			ask := func(level string) (int, any) {
				h := *k.resolve
				h.db, h.router, h.token = k.db, k.router, tokens[level]
				answer := h.capture(t, k.router, rt.Method, rt.Path)
				return answer.Status, blankTimeVarying(answer.Body)
			}
			readStatus, readBody := ask("read")
			writeStatus, writeBody := ask("write")
			adminStatus, adminBody := ask("admin")
			answer := readAnswer{Read: readStatus, Write: writeStatus, Admin: adminStatus, Body: writeBody}
			if !reflect.DeepEqual(readBody, writeBody) {
				answer.ReadBody = readBody
			}
			got[rt.Path] = answer
			// Only an admin key may change team access, and the flag says so (team access screens, AC-06).
			sameForTeamAccess(t, writeBody, adminBody)
			if !reflect.DeepEqual(writeBody, adminBody) {
				t.Errorf("a write key reads another document than an admin key\nwrite: %v\nadmin: %v", writeBody, adminBody)
			}
			if !*updateGolden && !reflect.DeepEqual(answer, want[rt.Path]) {
				t.Errorf("another answer than recorded; a new route is recorded with -args -update\ngot:      %+v\nrecorded: %+v", answer, want[rt.Path])
			}
		})
	}
	if *updateGolden {
		raw, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatalf("marshal the answers: %v", err)
		}
		if err := os.WriteFile(keyLevelReads, append(raw, '\n'), 0o644); err != nil { //nolint:gosec // a committed fixture
			t.Fatalf("record the answers: %v", err)
		}
	}
}
