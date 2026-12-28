// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a workspace may name as its VCS connection (#916): a connection of its own organization,
// however the request names it (`vcs-connection-id`, or the TFE `vcs-repo` block's
// `oauth-token-id` and `github-app-installation-id`). A connection that exists in another
// organization is answered exactly like an identifier that names nothing, and a workspace row
// that already names one gets nothing of it: no clone on a run, no detail in a response.
//
// The defect these tests were written against: a create checked that the connection exists and
// nothing else, an update by workspace id did not check even that, and an installation id was
// resolved across every organization. A run of the workspace clones with the connection's token,
// so a member of one organization could point a workspace of their own at another organization's
// connection and at any repository it can read.
//
// Terraform Enterprise documents no answer for a workspace that names an OAuth token it may not
// use, so the answer pinned here is this API's own "VCS connection not found".
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run 'TestWorkspaceVCSConnection'

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// What tells the second organization's connection apart in anything built or rendered from it.
// GitLab is the provider whose clone URL is built from the stored token with no network.
const (
	otherVCSToken        = "token-of-the-other-organization"
	otherVCSAccount      = "account-of-the-other-organization"
	otherVCSInstallation = "9160002"
	ownVCSInstallation   = "9160001"
	// Both organizations are connected through this installation, each with a row of its own.
	sharedVCSInstallation = "9160003"
)

// workspaceConnectionFixture is workspaceBooleansFixture with VCS connections: three in the
// fixture's organization and two in a second organization the caller has no part in.
type workspaceConnectionFixture struct {
	*workspaceBooleansFixture
	own, own2, ownShared, other, otherShared *models.VCSConnection
}

func setupWorkspaceConnections(t *testing.T) *workspaceConnectionFixture {
	t.Helper()
	base := setupWorkspaceBooleans(t)
	if err := testschema.Ensure(base.db); err != nil {
		t.Fatalf("migrating VCS connections: %v", err)
	}
	sfx := uuid.NewString()[:8]
	var project models.Project
	if err := base.db.First(&project, "id = ?", base.projectID).Error; err != nil {
		t.Fatalf("reading the fixture's project: %v", err)
	}
	otherOrg := &models.Organization{ID: uuid.New(), Name: "wsconn-b-" + sfx}
	connection := func(organizationID uuid.UUID, installation, token, account string) *models.VCSConnection {
		return &models.VCSConnection{
			ID: uuid.New(), OrganizationID: organizationID, Provider: models.VCSProviderGitLab,
			InstallationID: installation, AccessToken: token, AccountName: account,
		}
	}
	f := &workspaceConnectionFixture{
		workspaceBooleansFixture: base,
		own:                      connection(project.OrganizationID, ownVCSInstallation, "token-of-its-own-organization", "wsconn-a-"+sfx),
		own2:                     connection(project.OrganizationID, "", "token-of-its-own-organization", "wsconn-a2-"+sfx),
		ownShared:                connection(project.OrganizationID, sharedVCSInstallation, "token-of-its-own-organization", "wsconn-a3-"+sfx),
		other:                    connection(otherOrg.ID, otherVCSInstallation, otherVCSToken, otherVCSAccount),
		otherShared:              connection(otherOrg.ID, sharedVCSInstallation, otherVCSToken, otherVCSAccount),
	}
	connections := []*models.VCSConnection{f.own, f.own2, f.ownShared, f.other, f.otherShared}
	if err := base.db.Create(otherOrg).Error; err != nil {
		t.Fatalf("seeding the second organization: %v", err)
	}
	connectionIDs := make([]uuid.UUID, 0, len(connections))
	for _, row := range connections {
		if err := base.db.Create(row).Error; err != nil {
			t.Fatalf("seeding the VCS connection %s: %v", row.AccountName, err)
		}
		connectionIDs = append(connectionIDs, row.ID)
	}
	// Registered after the shared fixture's cleanup, so it runs before it: the workspaces that
	// name a connection are the fixture project's and go first, then the connections and the
	// second organization, each by its own identifier.
	t.Cleanup(func() {
		base.db.Where("project_id = ? AND vcs_connection_id IN ?", base.projectID, connectionIDs).Delete(&models.Workspace{})
		base.db.Where("id IN ?", connectionIDs).Delete(&models.VCSConnection{})
		base.db.Where("id = ?", otherOrg.ID).Delete(&models.Organization{})
	})
	return f
}

// send posts one workspace document and returns the raw answer.
func (f *workspaceConnectionFixture) send(t *testing.T, method, path string, attrs map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"data": map[string]any{"type": "workspaces", "attributes": attrs}})
	if err != nil {
		t.Fatalf("marshalling the request document: %v", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// connectionOf reads the connection a workspace names, empty when it names none.
func (f *workspaceConnectionFixture) connectionOf(t *testing.T, workspaceID string) string {
	t.Helper()
	var workspace models.Workspace
	if err := f.db.Select("vcs_connection_id").First(&workspace, "id = ?", workspaceID).Error; err != nil {
		t.Fatalf("reading workspace %s: %v", workspaceID, err)
	}
	if workspace.VCSConnectionID == nil {
		return ""
	}
	return workspace.VCSConnectionID.String()
}

// namingOther counts the workspaces that name a connection of the second organization.
func (f *workspaceConnectionFixture) namingOther(t *testing.T) int64 {
	t.Helper()
	var n int64
	err := f.db.Model(&models.Workspace{}).
		Where("vcs_connection_id IN ?", []uuid.UUID{f.other.ID, f.otherShared.ID}).Count(&n).Error
	if err != nil {
		t.Fatalf("counting the workspaces: %v", err)
	}
	return n
}

// workspaceWrite is one way to send a workspace write whose attributes name a connection.
type workspaceWrite struct {
	name string
	send func(t *testing.T, f *workspaceConnectionFixture, attrs map[string]any) *httptest.ResponseRecorder
}

// workspaceWrites are the three handlers that store a workspace's connection. The two updates
// each get a workspace of their own that names no connection yet.
func workspaceWrites() []workspaceWrite {
	return []workspaceWrite{
		{"a create", func(t *testing.T, f *workspaceConnectionFixture, attrs map[string]any) *httptest.ResponseRecorder {
			attrs["name"], attrs["project-id"] = "wsconn-"+uuid.NewString()[:8], f.projectID.String()
			return f.send(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", attrs)
		}},
		{"an update by name", func(t *testing.T, f *workspaceConnectionFixture, attrs map[string]any) *httptest.ResponseRecorder {
			_, name, _ := f.create(t, nil)
			return f.send(t, http.MethodPatch, "/api/v2/organizations/"+f.orgName+"/workspaces/"+name, attrs)
		}},
		{"an update by id", func(t *testing.T, f *workspaceConnectionFixture, attrs map[string]any) *httptest.ResponseRecorder {
			id, _, _ := f.create(t, nil)
			return f.send(t, http.MethodPatch, "/api/v2/workspaces/"+id, attrs)
		}},
	}
}

func TestWorkspaceVCSConnection_AnotherOrganizationReadsAsNotFound(t *testing.T) {
	f := setupWorkspaceConnections(t)
	// The two ways a request names a connection by its identifier.
	namings := map[string]func(connection string) map[string]any{
		"vcs-connection-id": func(connection string) map[string]any {
			return map[string]any{"vcs-connection-id": connection, "vcs-repository": "acme/infra"}
		},
		"vcs-repo.oauth-token-id": func(connection string) map[string]any {
			return map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra", "oauth-token-id": connection}}
		},
	}
	for _, write := range workspaceWrites() {
		for naming, attrs := range namings {
			t.Run(write.name+" naming "+naming, func(t *testing.T) {
				foreign := write.send(t, f, attrs(f.other.ID.String()))
				missing := write.send(t, f, attrs(uuid.NewString()))
				if foreign.Code != http.StatusBadRequest || !strings.Contains(foreign.Body.String(), "VCS connection not found") {
					t.Errorf("another organization's connection: %d %s, want 400 VCS connection not found", foreign.Code, foreign.Body.String())
				}
				if foreign.Code != missing.Code || !bytes.Equal(foreign.Body.Bytes(), missing.Body.Bytes()) {
					t.Errorf("another organization's connection and one that does not exist are answered differently:\n  other organization: %d %s\n  does not exist:     %d %s",
						foreign.Code, foreign.Body.String(), missing.Code, missing.Body.String())
				}
			})
		}
	}
	if got := f.namingOther(t); got != 0 {
		t.Errorf("%d workspace(s) name the other organization's connection", got)
	}
}

// TestWorkspaceVCSConnection_InstallationOfAnotherOrganization is the third way to name a
// connection: by the GitHub App installation it was made through. An installation that resolves
// to no connection in the organization is refused with 400 "VCS connection not found", the same
// answer for an installation only another organization is connected through as for one nobody
// is, and nothing about the workspace is created or changed (#938, owner decision Q7). This test
// used to expect a successful document without a connection: the request was silently ignored,
// which left a TFE client believing it had attached the workspace. An installation both
// organizations are connected through resolves to the organization's own row.
func TestWorkspaceVCSConnection_InstallationOfAnotherOrganization(t *testing.T) {
	f := setupWorkspaceConnections(t)
	marker := "must-not-persist-" + uuid.NewString()[:8]
	naming := func(installation string) map[string]any {
		return map[string]any{
			"description": marker,
			"vcs-repo":    map[string]any{"identifier": "acme/infra", "github-app-installation-id": installation},
		}
	}
	workspaceID := func(t *testing.T, rec *httptest.ResponseRecorder) string {
		t.Helper()
		var doc struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Data.ID == "" {
			t.Fatalf("decoding the workspace: %v (%d %s)", err, rec.Code, rec.Body.String())
		}
		return doc.Data.ID
	}
	persisted := func(t *testing.T) int64 {
		t.Helper()
		var n int64
		if err := f.db.Model(&models.Workspace{}).Where("project_id = ? AND description = ?", f.projectID, marker).Count(&n).Error; err != nil {
			t.Fatalf("counting workspaces: %v", err)
		}
		return n
	}
	for _, write := range workspaceWrites() {
		t.Run(write.name, func(t *testing.T) {
			foreign := write.send(t, f, naming(otherVCSInstallation))
			unknown := write.send(t, f, naming("9169999"))
			for _, rec := range []*httptest.ResponseRecorder{foreign, unknown} {
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "VCS connection not found") {
					t.Errorf("got %d %s, want 400 VCS connection not found", rec.Code, rec.Body.String())
				}
			}
			if foreign.Body.String() != unknown.Body.String() {
				t.Errorf("an installation of another organization and an unknown one are answered differently:\n  %s\n  %s", foreign.Body.String(), unknown.Body.String())
			}
			if strings.Contains(foreign.Body.String(), otherVCSAccount) {
				t.Errorf("the answer carries the other organization's account name")
			}
			if n := persisted(t); n != 0 {
				t.Errorf("%d workspace(s) were created or changed by a refused request", n)
			}

			own := write.send(t, f, naming(ownVCSInstallation))
			if got := f.connectionOf(t, workspaceID(t, own)); got != f.own.ID.String() {
				t.Errorf("naming the organization's own installation stored %q, want %q", got, f.own.ID)
			}
			shared := write.send(t, f, naming(sharedVCSInstallation))
			if got := f.connectionOf(t, workspaceID(t, shared)); got != f.ownShared.ID.String() {
				t.Errorf("naming an installation both organizations use stored %q, want the organization's own row %q", got, f.ownShared.ID)
			}
			f.db.Model(&models.Workspace{}).Where("project_id = ? AND description = ?", f.projectID, marker).Update("description", "")
		})
	}
	if got := f.namingOther(t); got != 0 {
		t.Errorf("%d workspace(s) name the other organization's connection", got)
	}
}

// TestWorkspaceVCSRepo_DefaultConnection: a `vcs-repo` that names neither
// `github-app-installation-id` nor `oauth-token-id` uses the organization's connection only when
// it has exactly one (#938, AC-08). With several, any choice could be the wrong account, so the
// write is refused with 422 naming both fields, and nothing is created or changed.
func TestWorkspaceVCSRepo_DefaultConnection(t *testing.T) {
	t.Run("several connections are ambiguous", func(t *testing.T) {
		f := setupWorkspaceConnections(t)
		marker := "must-not-persist-" + uuid.NewString()[:8]
		for _, write := range workspaceWrites() {
			t.Run(write.name, func(t *testing.T) {
				rec := write.send(t, f, map[string]any{"description": marker, "vcs-repo": map[string]any{"identifier": "acme/infra"}})
				body := rec.Body.String()
				if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(body, "github-app-installation-id") || !strings.Contains(body, "oauth-token-id") {
					t.Errorf("got %d %s, want 422 naming github-app-installation-id and oauth-token-id", rec.Code, body)
				}
				var n int64
				f.db.Model(&models.Workspace{}).Where("project_id = ? AND description = ?", f.projectID, marker).Count(&n)
				if n != 0 {
					t.Errorf("%d workspace(s) were created or changed by a refused request", n)
				}
			})
		}
	})

	t.Run("one connection is the default", func(t *testing.T) {
		base := setupWorkspaceBooleans(t)
		if err := testschema.Ensure(base.db); err != nil {
			t.Fatalf("migrating VCS connections: %v", err)
		}
		var project models.Project
		if err := base.db.First(&project, "id = ?", base.projectID).Error; err != nil {
			t.Fatalf("reading the fixture's project: %v", err)
		}
		only := &models.VCSConnection{ID: uuid.New(), OrganizationID: project.OrganizationID, Provider: models.VCSProviderGitLab, AccountName: "wsconn-only-" + uuid.NewString()[:8]}
		if err := base.db.Create(only).Error; err != nil {
			t.Fatalf("seeding the connection: %v", err)
		}
		t.Cleanup(func() {
			base.db.Where("project_id = ? AND vcs_connection_id = ?", base.projectID, only.ID).Delete(&models.Workspace{})
			base.db.Where("id = ?", only.ID).Delete(&models.VCSConnection{})
		})
		f := &workspaceConnectionFixture{workspaceBooleansFixture: base}
		for _, write := range workspaceWrites() {
			t.Run(write.name, func(t *testing.T) {
				rec := write.send(t, f, map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra"}})
				var doc struct {
					Data struct {
						ID string `json:"id"`
					} `json:"data"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Data.ID == "" {
					t.Fatalf("decoding the workspace: %v (%d %s)", err, rec.Code, rec.Body.String())
				}
				if got := f.connectionOf(t, doc.Data.ID); got != only.ID.String() {
					t.Errorf("the default stored %q, want the organization's only connection %q", got, only.ID)
				}
			})
		}
	})
}

func TestWorkspaceVCSConnection_OwnOrganizationIsAccepted(t *testing.T) {
	f := setupWorkspaceConnections(t)
	naming := func(connection *models.VCSConnection) map[string]any {
		return map[string]any{"vcs-connection-id": connection.ID.String(), "vcs-repository": "acme/infra"}
	}

	id, name, _ := f.create(t, naming(f.own))
	if got := f.connectionOf(t, id); got != f.own.ID.String() {
		t.Fatalf("the created workspace names %q, want %q", got, f.own.ID)
	}
	// Both updates load the workspace with its connection attached, and must still be able to
	// change it.
	if rec := f.send(t, http.MethodPatch, "/api/v2/workspaces/"+id, naming(f.own2)); rec.Code != http.StatusOK {
		t.Fatalf("changing the connection by workspace id: %d %s", rec.Code, rec.Body.String())
	}
	if got := f.connectionOf(t, id); got != f.own2.ID.String() {
		t.Errorf("after the change by id the workspace names %q, want %q", got, f.own2.ID)
	}
	rec := f.send(t, http.MethodPatch, "/api/v2/organizations/"+f.orgName+"/workspaces/"+name, naming(f.own))
	if rec.Code != http.StatusOK {
		t.Fatalf("changing the connection by workspace name: %d %s", rec.Code, rec.Body.String())
	}
	if got := f.connectionOf(t, id); got != f.own.ID.String() {
		t.Errorf("after the change by name the workspace names %q, want %q", got, f.own.ID)
	}
	// The response describes the connection: its installation and its account.
	if body := rec.Body.String(); !strings.Contains(body, ownVCSInstallation) || !strings.Contains(body, f.own.AccountName) {
		t.Errorf("the response does not describe the organization's own connection: %s", body)
	}
}

// TestWorkspaceVCSConnection_StoredRowIsNotTrusted writes a workspace row directly, the way one
// stored before the API checked the connection would be, and uses it: a read, and a run, which
// is where the platform clones for a workspace that is not agent-executed.
func TestWorkspaceVCSConnection_StoredRowIsNotTrusted(t *testing.T) {
	for _, limited := range []bool{false, true} {
		name := "foreign"
		if limited {
			name = "limited"
		}
		t.Run(name, func(t *testing.T) { testWorkspaceVCSConnectionStoredRow(t, limited) })
	}
}

func testWorkspaceVCSConnectionStoredRow(t *testing.T, limited bool) {
	t.Helper()
	f := setupWorkspaceConnections(t)
	// git refuses the transport before it opens a connection, so a clone this test must not
	// see cannot reach the network either.
	t.Setenv("GIT_ALLOW_PROTOCOL", "file")
	if err := testschema.Ensure(f.db); err != nil {
		t.Fatalf("migrating runs and configuration versions: %v", err)
	}
	connection := f.other
	if limited {
		connection = f.own
		if err := f.db.Model(connection).Update("organization_scoped", false).Error; err != nil {
			t.Fatal(err)
		}
	}
	stored := &models.Workspace{
		ID: "ws-" + uuid.NewString()[:8] + "9160000", ProjectID: f.projectID, Name: "wsconn-stored-" + uuid.NewString()[:8],
		VCSConnectionID: &connection.ID, VCSRepository: "acme/infra", VCSBranch: "main", ExecutionMode: "remote",
	}
	if err := f.db.Create(stored).Error; err != nil {
		t.Fatalf("writing the workspace row: %v", err)
	}
	t.Cleanup(func() {
		f.db.Where("workspace_id = ?", stored.ID).Delete(&models.Run{})
		f.db.Where("workspace_id = ?", stored.ID).Delete(&models.ConfigurationVersion{})
		f.db.Where("id = ?", stored.ID).Delete(&models.Workspace{})
	})

	t.Run("a read renders nothing of the connection", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/workspaces/"+stored.ID, nil)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("reading the workspace: %d %s", rec.Code, rec.Body.String())
		}
		for what, value := range map[string]string{"installation": connection.InstallationID, "account name": connection.AccountName, "token": connection.AccessToken} {
			if strings.Contains(rec.Body.String(), value) {
				t.Errorf("the response carries the other organization's %s", what)
			}
		}
	})

	t.Run("a run does not clone with the connection", func(t *testing.T) {
		orgRepo := repository.NewOrganizationRepository(f.db)
		runs := NewRunHandlerV2(
			repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgRepo,
			auth.NewService(repository.NewUserRepository(f.db)), nil, repository.NewConfigurationVersionRepository(f.db),
			repository.NewVCSConnectionRepository(f.db), vcs.NewProviderRegistry(nil, nil, nil, nil), nil, nil,
			rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
			nil, nil, nil, nil, nil, middleware.NewDBOrgResolver(f.db),
		)
		var owner models.OrganizationMember
		if err := f.db.Joins("JOIN organizations ON organizations.id = organization_members.organization_id").
			Where("organizations.name = ?", f.orgName).First(&owner).Error; err != nil {
			t.Fatalf("reading the fixture's owner: %v", err)
		}
		// Creating a run takes run and write permission on the workspace, which the owner's
		// team gets through the project.
		var team models.Team
		if err := f.db.First(&team, "organization_id = ?", owner.OrganizationID).Error; err != nil {
			t.Fatalf("reading the fixture's team: %v", err)
		}
		adminAccess := "admin"
		access := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectID, Access: &adminAccess}
		if err := f.db.Create(access).Error; err != nil {
			t.Fatalf("granting the team access to the project: %v", err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", access.ID).Delete(&models.TeamProjectAccess{}) })
		router := gin.New()
		router.Use(func(c *gin.Context) { c.Set("user_id", owner.UserID); c.Next() })
		router.POST("/api/v2/runs", runs.Create)

		body, err := json.Marshal(map[string]any{"data": map[string]any{
			"type":       "runs",
			"attributes": map[string]any{"message": "stored row", "plan-only": true},
			"relationships": map[string]any{
				"workspace": map[string]any{"data": map[string]any{"type": "workspaces", "id": stored.ID}},
			},
		}})
		if err != nil {
			t.Fatalf("marshalling the request document: %v", err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		// The answer a workspace whose connection no longer exists has always got. Reaching the
		// clone instead answers 500.
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), repository.ErrVCSConnectionUnavailable.Error()) {
			t.Errorf("status = %d %s, want the 400 of a workspace whose connection is not found", rec.Code, rec.Body.String())
		}
		for table, model := range map[string]any{"run": &models.Run{}, "configuration version": &models.ConfigurationVersion{}} {
			var n int64
			if err := f.db.Model(model).Where("workspace_id = ?", stored.ID).Count(&n).Error; err != nil {
				t.Fatalf("counting the %ss: %v", table, err)
			}
			if n != 0 {
				t.Errorf("the refused run left %d %s(s) behind", n, table)
			}
		}
	})
}

func TestWorkspaceVCSConnection_ProjectLimit(t *testing.T) {
	f := setupWorkspaceConnections(t)
	for _, conn := range []*models.VCSConnection{f.own2, f.ownShared} {
		if err := f.db.Model(conn).Update("organization_scoped", false).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", f.ownShared.ID, f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	for _, write := range workspaceWrites() {
		t.Run(write.name, func(t *testing.T) {
			naming := func(id uuid.UUID) *httptest.ResponseRecorder {
				return write.send(t, f, map[string]any{"vcs-connection-id": id, "vcs-repository": "acme/infra"})
			}
			denied, foreign := naming(f.own2.ID), naming(f.other.ID)
			if denied.Code != http.StatusBadRequest || denied.Code != foreign.Code || denied.Body.String() != foreign.Body.String() {
				t.Errorf("unavailable connection got %d %s, want %d %s", denied.Code, denied.Body.String(), foreign.Code, foreign.Body.String())
			}
			allowed := naming(f.ownShared.ID)
			if allowed.Code != http.StatusCreated && allowed.Code != http.StatusOK {
				t.Errorf("allowed connection got %d %s", allowed.Code, allowed.Body.String())
			}
		})
	}
	if err := f.db.Model(f.ownShared).Association("AllowedProjects").Clear(); err != nil {
		t.Fatal(err)
	}
	rec := workspaceWrites()[0].send(t, f, map[string]any{"vcs-repo": map[string]any{"identifier": "acme/infra"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("creating with one available default: %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct{ ID string } `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if got := f.connectionOf(t, doc.Data.ID); got != f.own.ID.String() {
		t.Errorf("default connection = %s, want %s", got, f.own.ID)
	}
}

func TestWorkspaceGenericGitRequiresBranchAndWritesProvider(t *testing.T) {
	f := setupWorkspaceConnections(t)
	path := "/api/v2/organizations/" + f.orgName + "/workspaces"
	providers := []struct {
		provider               models.VCSProvider
		installation, expected string
	}{
		{models.VCSProviderGit, "", "git"},
		{models.VCSProviderGitHub, "", "github"},
		{models.VCSProviderGitHub, "9169991", "github"},
		{models.VCSProviderAzureDevOps, "", "ado_services"},
		{models.VCSProviderGitLab, "", "gitlab_hosted"},
		{models.VCSProviderBitbucket, "", "bitbucket_hosted"},
		{"unrecognized", "", "github"},
	}
	for _, test := range providers {
		conn := models.VCSConnection{
			ID: uuid.New(), OrganizationID: f.own.OrganizationID, AccountName: uuid.NewString(),
			Provider: test.provider, InstallationID: test.installation,
		}
		if err := f.db.Create(&conn).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}).Error; err != nil {
				t.Error(err)
			}
		})
		name := "git-contract-" + uuid.NewString()[:8]
		repo := map[string]any{"identifier": "team/infra/network.git", "oauth-token-id": conn.ID.String()}
		attrs := map[string]any{"name": name, "vcs-repo": repo}
		if test.provider == models.VCSProviderGit {
			if w := f.send(t, http.MethodPost, path, attrs); w.Code != http.StatusUnprocessableEntity {
				t.Errorf("Generic Git create without branch = %d, want 422", w.Code)
			}
			repo["branch"] = "main"
			repo["identifier"] = "team/../network.git"
			if w := f.send(t, http.MethodPost, path, attrs); w.Code != http.StatusUnprocessableEntity {
				t.Errorf("Generic Git create with invalid repository = %d, want 422", w.Code)
			}
			repo["identifier"] = "team/infra/network.git"
		}
		attrs["name"] = name + "-valid"
		w := f.send(t, http.MethodPost, path, attrs)
		if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"service-provider":"`+test.expected+`"`) {
			t.Errorf("%s create = %d, want service-provider %q", test.provider, w.Code, test.expected)
		}
		if test.provider == models.VCSProviderGit && !strings.Contains(w.Body.String(), `"oauth-token-id":"`+conn.ID.String()+`"`) {
			t.Error("Generic Git response did not contain the connection ID as oauth-token-id")
		}
	}
}
