// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

// fakeCipher stores a reversible marker so tests can see that the secret was encrypted.
type fakeCipher struct{}

func (fakeCipher) Encrypt(s string) (string, error) { return "enc:" + s, nil }
func (fakeCipher) Decrypt(s string) (string, error) { return strings.TrimPrefix(s, "enc:"), nil }

type gitCredFixture struct {
	db                                           *gorm.DB
	router                                       *gin.Engine
	orgA, orgB                                   *models.Organization
	projectA, projectB                           *models.Project
	workspaceA, workspaceB                       *models.Workspace
	appConn, patConn, foreignConn                *models.VCSConnection
	owner, vcsManager, wsAdmin, member, outsider *models.User
	wsWriter                                     *models.User // write, not admin, on workspaceA
	foreignCred                                  *models.GitCredential
}

func newTestPrivateKey(t *testing.T, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "test")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func setupGitCredFixture(t *testing.T) *gitCredFixture {
	t.Helper()
	return setupGitCredFixtureWithAudit(t, nil)
}

func setupGitCredFixtureWithAudit(t *testing.T, recorder coreaudit.Recorder) *gitCredFixture {
	t.Helper()
	return setupGitCredFixtureWithCipher(t, recorder, fakeCipher{})
}

func setupGitCredFixtureWithCipher(t *testing.T, recorder coreaudit.Recorder, cipher SecretCipher) *gitCredFixture {
	t.Helper()
	db := setupAuthzTestDB(t)
	sfx := uuid.NewString()[:8]
	f := &gitCredFixture{db: db}
	f.orgA = &models.Organization{ID: uuid.New(), Name: "gitcred-a-" + sfx}
	f.orgB = &models.Organization{ID: uuid.New(), Name: "gitcred-b-" + sfx}
	f.projectA = &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "p-" + sfx}
	f.projectB = &models.Project{ID: uuid.New(), OrganizationID: f.orgB.ID, Name: "p-" + sfx}
	f.workspaceA = &models.Workspace{ID: "ws-gca" + sfx, Name: "w", ProjectID: f.projectA.ID}
	f.workspaceB = &models.Workspace{ID: "ws-gcb" + sfx, Name: "w", ProjectID: f.projectB.ID}
	f.appConn = &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA.ID, Provider: models.VCSProviderGitHub, InstallationID: "123", AccountName: "acme", AccountType: "organization"}
	f.patConn = &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA.ID, Provider: models.VCSProviderGitHub, AccessToken: "pat", AccountName: "acme2", AccountType: "organization"}
	f.foreignConn = &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgB.ID, Provider: models.VCSProviderGitHub, InstallationID: "456", AccountName: "other", AccountType: "organization"}
	user := func(name string) *models.User {
		return &models.User{ID: uuid.New(), ZitadelSubject: "gc-" + name + "-" + sfx, Email: "gc-" + name + "-" + sfx + "@test.local"}
	}
	f.owner, f.vcsManager, f.wsAdmin, f.member, f.outsider = user("owner"), user("vcs"), user("wsadmin"), user("member"), user("out")
	f.wsWriter = user("wswriter")

	owners := &models.Team{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "owners"}
	vcsTeam := &models.Team{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "vcs-" + sfx}
	wsTeam := &models.Team{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "ws-" + sfx}
	devTeam := &models.Team{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "dev-" + sfx}
	writeTeam := &models.Team{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "write-" + sfx}
	outTeam := &models.Team{ID: uuid.New(), OrganizationID: f.orgB.ID, Name: "owners"}
	admin, write := "admin", "write"
	seed := []any{
		f.orgA, f.orgB, f.projectA, f.projectB, f.workspaceA, f.workspaceB, f.appConn, f.patConn, f.foreignConn,
		f.owner, f.vcsManager, f.wsAdmin, f.member, f.outsider, f.wsWriter, owners, vcsTeam, wsTeam, devTeam, outTeam, writeTeam,
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: vcsTeam.ID, ManageVCSSettings: true},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: wsTeam.ID, WorkspaceID: f.workspaceA.ID, Access: &admin},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: writeTeam.ID, WorkspaceID: f.workspaceA.ID, Access: &write},
	}
	for team, u := range map[*models.Team]*models.User{owners: f.owner, vcsTeam: f.vcsManager, wsTeam: f.wsAdmin, devTeam: f.member, outTeam: f.outsider, writeTeam: f.wsWriter} {
		seed = append(seed,
			&models.OrganizationMember{ID: uuid.New(), OrganizationID: team.OrganizationID, UserID: u.ID},
			&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: u.ID})
	}
	for _, obj := range seed {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	repo := repository.NewGitCredentialRepository(db)
	f.foreignCred = &models.GitCredential{OrganizationID: f.orgB.ID, Name: "foreign", Kind: models.GitCredentialKindSSHKey, EncryptedSecret: "enc:x"}
	if err := repo.Create(t.Context(), f.foreignCred); err != nil {
		t.Fatal(err)
	}
	teams := []uuid.UUID{owners.ID, vcsTeam.ID, wsTeam.ID, devTeam.ID, outTeam.ID, writeTeam.ID}
	orgs := []uuid.UUID{f.orgA.ID, f.orgB.ID}
	t.Cleanup(func() {
		db.Exec("DELETE FROM git_credential_workspaces WHERE git_credential_id IN (SELECT id FROM git_credentials WHERE organization_id IN ?)", orgs)
		db.Exec("DELETE FROM git_credential_projects WHERE git_credential_id IN (SELECT id FROM git_credentials WHERE organization_id IN ?)", orgs)
		db.Exec("DELETE FROM git_credentials WHERE organization_id IN ?", orgs)
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamOrganizationAccess{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamWorkspaceAccess{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Where("id IN ?", []string{f.workspaceA.ID, f.workspaceB.ID}).Delete(&models.Workspace{})
		db.Where("id IN ?", []uuid.UUID{f.projectA.ID, f.projectB.ID}).Delete(&models.Project{})
		db.Where("id IN ?", []uuid.UUID{f.appConn.ID, f.patConn.ID, f.foreignConn.ID}).Delete(&models.VCSConnection{})
		db.Where("organization_id IN ?", orgs).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", orgs).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{f.owner.ID, f.vcsManager.ID, f.wsAdmin.ID, f.member.ID, f.outsider.ID, f.wsWriter.ID}).Delete(&models.User{})
	})

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo)
	h := NewGitCredentialHandler(repo, orgRepo, repository.NewVCSConnectionRepository(db), authService, rbacService, cipher, recorder)
	wsHandler := terraform.NewWorkspaceHandlerV2(repository.NewWorkspaceRepository(db), projectRepo, orgRepo,
		repository.NewVCSConnectionRepository(db), repository.NewTeamRepository(db), nil, nil, authService, nil, rbacService, nil, db)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(testUserAuth())
	r.GET("/api/v2/organizations/:name/git-credentials", h.List)
	r.POST("/api/v2/organizations/:name/git-credentials", h.Create)
	r.GET("/api/v2/git-credentials/:id", h.Get)
	r.PATCH("/api/v2/git-credentials/:id", h.Update)
	r.DELETE("/api/v2/git-credentials/:id", h.Delete)
	r.POST("/api/v2/git-credentials/:id/relationships/workspaces", h.GrantWorkspaces)
	r.DELETE("/api/v2/git-credentials/:id/relationships/workspaces", h.RevokeWorkspaces)
	r.POST("/api/v2/git-credentials/:id/relationships/projects", h.GrantProjects)
	r.DELETE("/api/v2/git-credentials/:id/relationships/projects", h.RevokeProjects)
	r.GET("/api/v2/organizations/:name/ssh-keys", h.ListSSHKeys)
	r.POST("/api/v2/organizations/:name/ssh-keys", h.CreateSSHKey)
	r.GET("/api/v2/ssh-keys/:id", h.GetSSHKey)
	r.PATCH("/api/v2/ssh-keys/:id", h.UpdateSSHKey)
	r.DELETE("/api/v2/ssh-keys/:id", h.DeleteSSHKey)
	r.PATCH("/api/v2/workspaces/:id/relationships/ssh-key", wsHandler.AssignSSHKey)
	f.router = r
	return f
}

func httpsBody(name string) map[string]any {
	return map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": map[string]any{
		"name": name, "kind": "https-token", "host": "git.example.com", "token": "s3cret-token-value",
	}}}
}

func (f *gitCredFixture) createAs(t *testing.T, as uuid.UUID, body any) *models.GitCredential {
	t.Helper()
	rec := authzRequest(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/git-credentials", as, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct{ ID string } `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	c, err := repository.NewGitCredentialRepository(f.db).GetByID(t.Context(), doc.Data.ID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// AC-01: every caller class gets the status the permission matrix gives, on native and TFE routes.
func TestGitCredentialPermissionMatrix(t *testing.T) {
	f := setupGitCredFixture(t)
	existing := f.createAs(t, f.owner.ID, httpsBody("existing"))
	key := newTestPrivateKey(t, "")
	sshKey := f.createAs(t, f.owner.ID, map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": map[string]any{
		"name": "key", "kind": "ssh-key", "private-key": key,
	}}})
	type class struct {
		name        string
		user        uuid.UUID
		read, write int
	}
	classes := []class{
		{"owner", f.owner.ID, 200, 200},
		{"manage VCS settings", f.vcsManager.ID, 200, 200},
		{"workspace admin", f.wsAdmin.ID, 200, 403},
		{"plain member", f.member.ID, 403, 403},
		{"outsider", f.outsider.ID, 404, 404},
	}
	for _, cl := range classes {
		t.Run(cl.name, func(t *testing.T) {
			reads := []string{
				"/api/v2/organizations/" + f.orgA.Name + "/git-credentials",
				"/api/v2/git-credentials/" + existing.ID,
				"/api/v2/organizations/" + f.orgA.Name + "/ssh-keys",
				"/api/v2/ssh-keys/" + sshKey.ID,
			}
			for _, p := range reads {
				if rec := authzRequest(t, f.router, http.MethodGet, p, cl.user, nil); rec.Code != cl.read {
					t.Errorf("GET %s = %d, want %d", p, rec.Code, cl.read)
				}
			}
			wantWrite := func(code int) int {
				if cl.write == 200 {
					return code
				}
				return cl.write
			}
			if rec := authzRequest(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/git-credentials", cl.user, httpsBody("new-"+cl.name)); rec.Code != wantWrite(201) {
				t.Errorf("POST git-credentials = %d, want %d: %s", rec.Code, wantWrite(201), rec.Body.String())
			}
			patch := map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": map[string]any{"path-prefix": "acme"}}}
			if rec := authzRequest(t, f.router, http.MethodPatch, "/api/v2/git-credentials/"+existing.ID, cl.user, patch); rec.Code != wantWrite(200) {
				t.Errorf("PATCH git-credentials = %d, want %d", rec.Code, wantWrite(200))
			}
			grant := map[string]any{"data": []map[string]string{{"type": "workspaces", "id": f.workspaceA.ID}}}
			if rec := authzRequest(t, f.router, http.MethodPost, "/api/v2/git-credentials/"+existing.ID+"/relationships/workspaces", cl.user, grant); rec.Code != wantWrite(204) {
				t.Errorf("POST grant = %d, want %d", rec.Code, wantWrite(204))
			}
			tfe := map[string]any{"data": map[string]any{"type": "ssh-keys", "attributes": map[string]any{"name": "tfe-" + cl.name, "value": key}}}
			if rec := authzRequest(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/ssh-keys", cl.user, tfe); rec.Code != wantWrite(201) {
				t.Errorf("POST ssh-keys = %d, want %d: %s", rec.Code, wantWrite(201), rec.Body.String())
			}
		})
	}
	for _, cl := range classes {
		victim := f.createAs(t, f.owner.ID, httpsBody("victim-"+cl.name))
		want := cl.write
		if want == 200 {
			want = 204
		}
		if rec := authzRequest(t, f.router, http.MethodDelete, "/api/v2/git-credentials/"+victim.ID, cl.user, nil); rec.Code != want {
			t.Errorf("%s DELETE = %d, want %d", cl.name, rec.Code, want)
		}
	}
	// Another organization's credential is 404 even to an owner of this one.
	if rec := authzRequest(t, f.router, http.MethodGet, "/api/v2/git-credentials/"+f.foreignCred.ID, f.owner.ID, nil); rec.Code != 404 {
		t.Errorf("GET foreign credential = %d, want 404", rec.Code)
	}
}

// AC-01: a read never returns the token or private key, and the secret is stored encrypted.
func TestGitCredentialSecretsAreWriteOnly(t *testing.T) {
	f := setupGitCredFixture(t)
	key := newTestPrivateKey(t, "")
	created := f.createAs(t, f.owner.ID, httpsBody("wo"))
	keyCred := f.createAs(t, f.owner.ID, map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": map[string]any{
		"name": "wo-key", "kind": "ssh-key", "private-key": key,
	}}})
	if created.EncryptedSecret != "enc:s3cret-token-value" || keyCred.EncryptedSecret != "enc:"+key {
		t.Fatal("secrets were not stored through the cipher")
	}
	for _, p := range []string{
		"/api/v2/organizations/" + f.orgA.Name + "/git-credentials",
		"/api/v2/git-credentials/" + created.ID,
		"/api/v2/git-credentials/" + keyCred.ID,
		"/api/v2/ssh-keys/" + keyCred.ID,
		"/api/v2/organizations/" + f.orgA.Name + "/ssh-keys",
	} {
		body := authzRequest(t, f.router, http.MethodGet, p, f.owner.ID, nil).Body.String()
		if strings.Contains(body, "s3cret-token-value") || strings.Contains(body, "PRIVATE KEY") {
			t.Errorf("GET %s returned a secret: %s", p, body)
		}
	}
}

// AC-01: the 422 validation cases.
func TestGitCredentialValidation(t *testing.T) {
	f := setupGitCredFixture(t)
	attrs := func(extra map[string]any) map[string]any {
		a := map[string]any{"name": "v-" + uuid.NewString()[:6]}
		for k, v := range extra {
			a[k] = v
		}
		return map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": a}}
	}
	cases := map[string]map[string]any{
		"host with scheme":        attrs(map[string]any{"kind": "https-token", "host": "https://git.example.com", "token": "t"}),
		"prefix with dot-dot":     attrs(map[string]any{"kind": "https-token", "host": "git.example.com", "path-prefix": "a/../b", "token": "t"}),
		"https token missing":     attrs(map[string]any{"kind": "https-token", "host": "git.example.com"}),
		"passphrase private key":  attrs(map[string]any{"kind": "ssh-key", "private-key": newTestPrivateKey(t, "pw")}),
		"unparsable private key":  attrs(map[string]any{"kind": "ssh-key", "private-key": "not a key"}),
		"bad known hosts":         attrs(map[string]any{"kind": "ssh-key", "private-key": newTestPrivateKey(t, ""), "host": "git.example.com", "known-hosts": "git.example.com not-a-key"}),
		"unknown kind":            attrs(map[string]any{"kind": "netrc", "host": "git.example.com"}),
		"github app with a token": attrs(map[string]any{"kind": "github-app", "token": "t"}),
	}
	for name, body := range cases {
		if rec := authzRequest(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/git-credentials", f.owner.ID, body); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d, want 422: %s", name, rec.Code, rec.Body.String())
		}
	}
	appBody := func(conn uuid.UUID) map[string]any {
		b := attrs(map[string]any{"kind": "github-app"})
		b["data"].(map[string]any)["relationships"] = map[string]any{"vcs-connection": map[string]any{"data": map[string]string{"type": "vcs-connections", "id": conn.String()}}}
		return b
	}
	if rec := authzRequest(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/git-credentials", f.owner.ID, appBody(f.patConn.ID)); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("github-app on a token connection = %d, want 422", rec.Code)
	}
	if rec := authzRequest(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/git-credentials", f.owner.ID, appBody(f.appConn.ID)); rec.Code != http.StatusCreated {
		t.Errorf("github-app on an App connection = %d, want 201: %s", rec.Code, rec.Body.String())
	}
}

// AC-17: relationship writes naming another organization's resources, or the wrong kind, change nothing.
func TestGitCredentialRelationshipWritesAreOrganizationScoped(t *testing.T) {
	f := setupGitCredFixture(t)
	repo := repository.NewGitCredentialRepository(f.db)
	cred := f.createAs(t, f.owner.ID, httpsBody("scoped"))
	if rec := authzRequest(t, f.router, http.MethodPost, "/api/v2/git-credentials/"+cred.ID+"/relationships/workspaces", f.owner.ID,
		map[string]any{"data": []map[string]string{{"type": "workspaces", "id": f.workspaceA.ID}}}); rec.Code != 204 {
		t.Fatalf("own grant = %d", rec.Code)
	}
	snapshot := func() string {
		ws, _ := repo.WorkspaceGrants(t.Context(), cred.ID)
		ps, _ := repo.ProjectGrants(t.Context(), cred.ID)
		ids := make([]string, len(ps))
		for i, p := range ps {
			ids[i] = p.String()
		}
		current, _ := repo.GetByID(t.Context(), cred.ID)
		conn := "none"
		if current != nil && current.VCSConnectionID != nil {
			conn = current.VCSConnectionID.String()
		}
		var w models.Workspace
		f.db.First(&w, "id = ?", f.workspaceA.ID)
		key := "none"
		if w.SSHKeyID != nil {
			key = *w.SSHKeyID
		}
		return "workspaces=" + strings.Join(ws, ",") + " projects=" + strings.Join(ids, ",") + " connection=" + conn + " ssh-key=" + key
	}
	before := snapshot()
	rejected := []struct {
		name, method, path string
		body               any
		want               int
	}{
		{
			"foreign workspace", "POST", "/api/v2/git-credentials/" + cred.ID + "/relationships/workspaces",
			map[string]any{"data": []map[string]string{{"type": "workspaces", "id": f.workspaceA.ID}, {"type": "workspaces", "id": f.workspaceB.ID}}},
			404,
		},
		{
			"foreign project", "POST", "/api/v2/git-credentials/" + cred.ID + "/relationships/projects",
			map[string]any{"data": []map[string]string{{"type": "projects", "id": f.projectB.ID.String()}}},
			404,
		},
		{
			"foreign VCS connection", "PATCH", "/api/v2/git-credentials/" + cred.ID,
			map[string]any{"data": map[string]any{"type": "git-credentials", "relationships": map[string]any{"vcs-connection": map[string]any{"data": map[string]string{"type": "vcs-connections", "id": f.foreignConn.ID.String()}}}}},
			404,
		},
		{
			"foreign SSH key", "PATCH", "/api/v2/workspaces/" + f.workspaceA.ID + "/relationships/ssh-key",
			map[string]any{"data": map[string]any{"type": "workspaces", "attributes": map[string]any{"id": f.foreignCred.ID}}},
			404,
		},
		{
			"wrong kind", "PATCH", "/api/v2/workspaces/" + f.workspaceA.ID + "/relationships/ssh-key",
			map[string]any{"data": map[string]any{"type": "workspaces", "attributes": map[string]any{"id": cred.ID}}},
			422,
		},
	}
	for _, rc := range rejected {
		if rec := authzRequest(t, f.router, rc.method, rc.path, f.owner.ID, rc.body); rec.Code != rc.want {
			t.Errorf("%s = %d, want %d: %s", rc.name, rec.Code, rc.want, rec.Body.String())
		}
		if after := snapshot(); after != before {
			t.Errorf("%s changed the relationships: %s -> %s", rc.name, before, after)
		}
	}
}

// AC-02: the workspace ssh-key relationship assigns, reports and unassigns, and needs both permissions.
func TestWorkspaceSSHKeyRelationship(t *testing.T) {
	f := setupGitCredFixture(t)
	key := f.createAs(t, f.owner.ID, map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": map[string]any{
		"name": "assign", "kind": "ssh-key", "private-key": newTestPrivateKey(t, ""),
	}}})
	path := "/api/v2/workspaces/" + f.workspaceA.ID + "/relationships/ssh-key"
	assign := map[string]any{"data": map[string]any{"type": "workspaces", "attributes": map[string]any{"id": key.ID}}}
	if rec := authzRequest(t, f.router, http.MethodPatch, path, f.wsAdmin.ID, assign); rec.Code != http.StatusForbidden {
		t.Errorf("workspace admin without manage VCS settings = %d, want 403", rec.Code)
	}
	rec := authzRequest(t, f.router, http.MethodPatch, path, f.owner.ID, assign)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ssh-key":{"data":{"id":"`+key.ID+`","type":"ssh-keys"}`) {
		t.Fatalf("assign = %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct {
			Attributes struct{ Permissions map[string]bool }
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.Data.Attributes.Permissions; !got["can-update"] || !got["can-lock"] {
		t.Errorf("the owner's permissions in the answer = %v, want can-update and can-lock", got)
	}
	unassign := map[string]any{"data": map[string]any{"type": "workspaces", "attributes": map[string]any{"id": nil}}}
	rec = authzRequest(t, f.router, http.MethodPatch, path, f.owner.ID, unassign)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"ssh-key"`) {
		t.Fatalf("unassign = %d %s", rec.Code, rec.Body.String())
	}
}

// Assigning a key needs admin access to the workspace, as every other change of its settings does, and
// the manage VCS settings permission: neither is enough alone, and write access is not admin access.
func TestWorkspaceSSHKeyRelationshipNeedsWorkspaceAdminAndVCSSettings(t *testing.T) {
	f := setupGitCredFixture(t)
	join := func(user, like uuid.UUID) {
		t.Helper()
		var m models.TeamMember
		if err := f.db.First(&m, "user_id = ?", like).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Create(&models.TeamMember{ID: uuid.New(), TeamID: m.TeamID, UserID: user}).Error; err != nil {
			t.Fatal(err)
		}
	}
	assign := func(as uuid.UUID, caller string, want int) {
		t.Helper()
		rec := authzRequest(t, f.router, http.MethodPatch, "/api/v2/workspaces/"+f.workspaceA.ID+"/relationships/ssh-key", as,
			map[string]any{"data": map[string]any{"type": "workspaces", "attributes": map[string]any{"id": nil}}})
		if rec.Code != want {
			t.Errorf("%s = %d, want %d (%s)", caller, rec.Code, want, rec.Body.String())
		}
	}
	assign(f.wsAdmin.ID, "workspace admin", http.StatusForbidden)
	assign(f.vcsManager.ID, "manage VCS settings", http.StatusForbidden)
	join(f.vcsManager.ID, f.wsWriter.ID)
	assign(f.vcsManager.ID, "manage VCS settings and workspace write", http.StatusForbidden)
	join(f.vcsManager.ID, f.wsAdmin.ID)
	assign(f.vcsManager.ID, "manage VCS settings and workspace admin", http.StatusOK)
}

// credentialBody is a create body of the given kind for the fixture's organization.
func (f *gitCredFixture) credentialBody(t *testing.T, kind, name string) map[string]any {
	t.Helper()
	attrs := map[string]any{"name": name, "kind": kind}
	data := map[string]any{"type": "git-credentials", "attributes": attrs}
	switch kind {
	case models.GitCredentialKindHTTPSToken:
		attrs["host"], attrs["token"] = "git.example.com", "s3cret-token-value"
	case models.GitCredentialKindSSHKey:
		attrs["private-key"] = newTestPrivateKey(t, "")
	case models.GitCredentialKindGitHubApp:
		data["relationships"] = map[string]any{"vcs-connection": map[string]any{
			"data": map[string]string{"type": "vcs-connections", "id": f.appConn.ID.String()},
		}}
	}
	return map[string]any{"data": data}
}

// AC-01: every operation of the native routes, for every kind, gives each caller class the matrix's
// status, and the TFE routes answer 404 for a credential that is not an SSH key, to every caller.
func TestGitCredentialMatrixEveryOperationEveryKind(t *testing.T) {
	f := setupGitCredFixture(t)
	classes := []struct {
		name string
		user uuid.UUID
		read int
		ok   bool // may write
		deny int  // status of a refused write
	}{
		{"owner", f.owner.ID, 200, true, 0},
		{"manage VCS settings", f.vcsManager.ID, 200, true, 0},
		{"workspace admin", f.wsAdmin.ID, 200, false, 403},
		{"plain member", f.member.ID, 403, false, 403},
		{"workspace writer", f.wsWriter.ID, 403, false, 403},
		{"outsider", f.outsider.ID, 404, false, 404},
	}
	want := func(okStatus int, cl struct {
		name string
		user uuid.UUID
		read int
		ok   bool
		deny int
	},
	) int {
		if cl.ok {
			return okStatus
		}
		return cl.deny
	}
	for _, kind := range []string{models.GitCredentialKindHTTPSToken, models.GitCredentialKindSSHKey, models.GitCredentialKindGitHubApp} {
		for _, cl := range classes {
			t.Run(kind+"/"+cl.name, func(t *testing.T) {
				base := "/api/v2/organizations/" + f.orgA.Name + "/git-credentials"
				rec := authzRequest(t, f.router, http.MethodPost, base, cl.user, f.credentialBody(t, kind, "m-"+uuid.NewString()[:6]))
				if rec.Code != want(201, cl) {
					t.Fatalf("create = %d, want %d: %s", rec.Code, want(201, cl), rec.Body.String())
				}
				target := f.createAs(t, f.owner.ID, f.credentialBody(t, kind, "t-"+uuid.NewString()[:6]))
				one := "/api/v2/git-credentials/" + target.ID
				for _, p := range []string{base, one} {
					if rec := authzRequest(t, f.router, http.MethodGet, p, cl.user, nil); rec.Code != cl.read {
						t.Errorf("GET %s = %d, want %d", p, rec.Code, cl.read)
					}
				}
				attrs := map[string]any{"path-prefix": "acme"}
				if kind == models.GitCredentialKindSSHKey {
					attrs["host"] = "git.example.com" // an SSH key's path prefix needs a host
				}
				patch := map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": attrs}}
				if rec := authzRequest(t, f.router, http.MethodPatch, one, cl.user, patch); rec.Code != want(200, cl) {
					t.Errorf("PATCH = %d, want %d", rec.Code, want(200, cl))
				}
				grants := map[string]map[string]any{
					"workspaces": {"data": []map[string]string{{"type": "workspaces", "id": f.workspaceA.ID}}},
					"projects":   {"data": []map[string]string{{"type": "projects", "id": f.projectA.ID.String()}}},
				}
				for rel, body := range grants {
					for _, method := range []string{http.MethodPost, http.MethodDelete} {
						if rec := authzRequest(t, f.router, method, one+"/relationships/"+rel, cl.user, body); rec.Code != want(204, cl) {
							t.Errorf("%s %s = %d, want %d", method, rel, rec.Code, want(204, cl))
						}
					}
				}
				if kind != models.GitCredentialKindSSHKey {
					for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
						body := map[string]any{"data": map[string]any{"type": "ssh-keys", "attributes": map[string]any{"name": "x"}}}
						if rec := authzRequest(t, f.router, method, "/api/v2/ssh-keys/"+target.ID, cl.user, body); rec.Code != http.StatusNotFound {
							t.Errorf("%s /ssh-keys/%s of kind %s = %d, want 404", method, target.ID, kind, rec.Code)
						}
					}
				} else {
					rename := map[string]any{"data": map[string]any{"type": "ssh-keys", "attributes": map[string]any{"name": "renamed-" + uuid.NewString()[:6]}}}
					if rec := authzRequest(t, f.router, http.MethodPatch, "/api/v2/ssh-keys/"+target.ID, cl.user, rename); rec.Code != want(200, cl) {
						t.Errorf("PATCH ssh-key = %d, want %d", rec.Code, want(200, cl))
					}
					doomed := f.createAs(t, f.owner.ID, f.credentialBody(t, kind, "d-"+uuid.NewString()[:6]))
					if rec := authzRequest(t, f.router, http.MethodDelete, "/api/v2/ssh-keys/"+doomed.ID, cl.user, nil); rec.Code != want(204, cl) {
						t.Errorf("DELETE ssh-key = %d, want %d", rec.Code, want(204, cl))
					}
				}
				if rec := authzRequest(t, f.router, http.MethodDelete, one, cl.user, nil); rec.Code != want(204, cl) {
					t.Errorf("DELETE = %d, want %d", rec.Code, want(204, cl))
				}
			})
		}
	}
}

// AC-01: an API-token caller reaches every new organization route through the auth middleware and
// the org wall, as routes.go mounts them.
func TestGitCredentialRoutesThroughTheOrgWall(t *testing.T) {
	f := setupGitCredFixture(t)
	orgRepo := repository.NewOrganizationRepository(f.db)
	teamRepo := repository.NewTeamRepository(f.db)
	projectRepo := repository.NewProjectRepository(f.db)
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), orgRepo, projectRepo, teamRepo)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	authService.SetAPIKeyService(keys)
	rbacService := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)
	h := NewGitCredentialHandler(repository.NewGitCredentialRepository(f.db), orgRepo, repository.NewVCSConnectionRepository(f.db), authService, rbacService, fakeCipher{}, nil)
	wsHandler := terraform.NewWorkspaceHandlerV2(repository.NewWorkspaceRepository(f.db), projectRepo, orgRepo,
		repository.NewVCSConnectionRepository(f.db), teamRepo, nil, nil, authService, nil, rbacService, nil, f.db)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	v2 := r.Group("/api/v2")
	v2.Use(middleware.AuthMiddleware(authService), middleware.OrgResolutionWall(middleware.NewDBOrgResolver(f.db)))
	v2.GET("/organizations/:name/git-credentials", h.List)
	v2.POST("/organizations/:name/git-credentials", h.Create)
	v2.GET("/git-credentials/:id", h.Get)
	v2.PATCH("/git-credentials/:id", h.Update)
	v2.POST("/git-credentials/:id/relationships/workspaces", h.GrantWorkspaces)
	v2.DELETE("/git-credentials/:id/relationships/workspaces", h.RevokeWorkspaces)
	v2.POST("/git-credentials/:id/relationships/projects", h.GrantProjects)
	v2.DELETE("/git-credentials/:id/relationships/projects", h.RevokeProjects)
	v2.GET("/organizations/:name/ssh-keys", h.ListSSHKeys)
	v2.POST("/organizations/:name/ssh-keys", h.CreateSSHKey)
	v2.GET("/ssh-keys/:id", h.GetSSHKey)
	v2.PATCH("/ssh-keys/:id", h.UpdateSSHKey)
	v2.DELETE("/ssh-keys/:id", h.DeleteSSHKey)
	v2.DELETE("/git-credentials/:id", h.Delete)
	v2.PATCH("/workspaces/:id/relationships/ssh-key", wsHandler.AssignSSHKey)

	_, token, err := keys.CreateUserToken(f.owner.ID, "gitcred-wall", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("user_id = ?", f.owner.ID).Delete(&models.APIKey{}) })
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	orgBase := "/api/v2/organizations/" + f.orgA.Name
	rec := call(http.MethodPost, orgBase+"/git-credentials", httpsBody("wall"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create through the wall = %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct{ ID string } `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	id := doc.Data.ID
	rec = call(http.MethodPost, orgBase+"/ssh-keys", map[string]any{"data": map[string]any{"type": "ssh-keys", "attributes": map[string]any{"name": "wall-key", "value": newTestPrivateKey(t, "")}}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("ssh-key create through the wall = %d %s", rec.Code, rec.Body.String())
	}
	var keyDoc struct {
		Data struct{ ID string } `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keyDoc)
	grant := map[string]any{"data": []map[string]string{{"type": "workspaces", "id": f.workspaceA.ID}}}
	project := map[string]any{"data": []map[string]string{{"type": "projects", "id": f.projectA.ID.String()}}}
	for _, c := range []struct {
		method, path string
		body         any
		want         int
	}{
		{http.MethodGet, orgBase + "/git-credentials", nil, 200},
		{http.MethodGet, "/api/v2/git-credentials/" + id, nil, 200},
		{http.MethodPatch, "/api/v2/git-credentials/" + id, map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": map[string]any{"path-prefix": "acme"}}}, 200},
		{http.MethodPost, "/api/v2/git-credentials/" + id + "/relationships/workspaces", grant, 204},
		{http.MethodDelete, "/api/v2/git-credentials/" + id + "/relationships/workspaces", grant, 204},
		{http.MethodPost, "/api/v2/git-credentials/" + id + "/relationships/projects", project, 204},
		{http.MethodDelete, "/api/v2/git-credentials/" + id + "/relationships/projects", project, 204},
		{http.MethodGet, orgBase + "/ssh-keys", nil, 200},
		{http.MethodGet, "/api/v2/ssh-keys/" + keyDoc.Data.ID, nil, 200},
		{http.MethodPatch, "/api/v2/ssh-keys/" + keyDoc.Data.ID, map[string]any{"data": map[string]any{"type": "ssh-keys", "attributes": map[string]any{"name": "wall-key-2"}}}, 200},
		{http.MethodPatch, "/api/v2/workspaces/" + f.workspaceA.ID + "/relationships/ssh-key", map[string]any{"data": map[string]any{"type": "workspaces", "attributes": map[string]any{"id": keyDoc.Data.ID}}}, 200},
		{http.MethodDelete, "/api/v2/ssh-keys/" + keyDoc.Data.ID, nil, 204},
		{http.MethodDelete, "/api/v2/git-credentials/" + id, nil, 204},
	} {
		if rec := call(c.method, c.path, c.body); rec.Code != c.want {
			t.Errorf("%s %s through the wall = %d, want %d: %s", c.method, c.path, rec.Code, c.want, rec.Body.String())
		}
	}

	// A project-scoped key, even one with admin on the project that holds the workspace, is refused
	// on every route: the matrix gives it nothing.
	rec = call(http.MethodPost, orgBase+"/git-credentials", httpsBody("wall-project"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	cred := doc.Data.ID
	rec = call(http.MethodPost, orgBase+"/ssh-keys", map[string]any{"data": map[string]any{"type": "ssh-keys", "attributes": map[string]any{"name": "wall-project-key", "value": newTestPrivateKey(t, "")}}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("ssh-key create = %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keyDoc)
	sshKey := keyDoc.Data.ID
	t.Cleanup(func() {
		f.db.Where("id IN ?", []string{cred, sshKey}).Delete(&models.GitCredential{})
	})
	if _, token, err = keys.CreateAPIKey(f.owner.ID, "gitcred-project", []string{"project:" + f.projectA.ID.String() + ":admin"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, orgBase + "/git-credentials", nil},
		{http.MethodPost, orgBase + "/git-credentials", httpsBody("project-key")},
		{http.MethodGet, "/api/v2/git-credentials/" + cred, nil},
		{http.MethodPatch, "/api/v2/git-credentials/" + cred, map[string]any{"data": map[string]any{"type": "git-credentials", "attributes": map[string]any{"path-prefix": "acme"}}}},
		{http.MethodPost, "/api/v2/git-credentials/" + cred + "/relationships/workspaces", grant},
		{http.MethodDelete, "/api/v2/git-credentials/" + cred + "/relationships/workspaces", grant},
		{http.MethodPost, "/api/v2/git-credentials/" + cred + "/relationships/projects", project},
		{http.MethodDelete, "/api/v2/git-credentials/" + cred + "/relationships/projects", project},
		{http.MethodGet, orgBase + "/ssh-keys", nil},
		{http.MethodPost, orgBase + "/ssh-keys", map[string]any{"data": map[string]any{"type": "ssh-keys", "attributes": map[string]any{"name": "project-key", "value": newTestPrivateKey(t, "")}}}},
		{http.MethodGet, "/api/v2/ssh-keys/" + sshKey, nil},
		{http.MethodPatch, "/api/v2/ssh-keys/" + sshKey, map[string]any{"data": map[string]any{"type": "ssh-keys", "attributes": map[string]any{"name": "renamed"}}}},
		{http.MethodPatch, "/api/v2/workspaces/" + f.workspaceA.ID + "/relationships/ssh-key", map[string]any{"data": map[string]any{"type": "workspaces", "attributes": map[string]any{"id": sshKey}}}},
		{http.MethodDelete, "/api/v2/ssh-keys/" + sshKey, nil},
		{http.MethodDelete, "/api/v2/git-credentials/" + cred, nil},
	} {
		if rec := call(c.method, c.path, c.body); rec.Code != http.StatusForbidden {
			t.Errorf("project-scoped key: %s %s = %d, want 403: %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
}
