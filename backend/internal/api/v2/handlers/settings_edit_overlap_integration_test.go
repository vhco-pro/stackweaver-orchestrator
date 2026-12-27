// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An edit writes only what it changes, so it never reverts an edit that commits while it is in
// flight, and two edits of one decision are not mixed (E-02 and E-05 in
// docs/internal/analysis/lost-update-race-audit.md).
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ -run 'TestEditOverlap'

//go:build integration

package handlers

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// editOverlap is a request that reads a row while another edit of it, meanwhile, is not committed
// yet, and writes after it is. want is what the row must hold afterwards.
type editOverlap struct {
	name            string
	table           string
	id              any
	meanwhile       string
	method          string // PATCH when empty
	path, typ, data string // data is the members of the document's data beside its type
	want            string
	// A conflict returns 409 edit_conflict. Retrying succeeds unless the field became read-only.
	conflict bool
	readOnly bool
	// attr of the response holds wantAttr, what is stored.
	attr     string
	wantAttr any
}

func (tc editOverlap) run(t *testing.T, f *orgVersionFixture, router http.Handler) {
	t.Helper()
	method := tc.method
	if method == "" {
		method = http.MethodPatch
	}
	call := func() (int, []byte) {
		return storedAsSentCall(t, router, method, tc.path, f.creator.ID, `{"data":{"type":"`+tc.typ+`",`+tc.data+`}}`)
	}
	var code int
	var body []byte
	dbtest.HoldRow(t, f.db, tc.table, tc.id, tc.meanwhile).CommitBehind(t, f.db, func() { code, body = call() })
	if tc.conflict {
		if code != http.StatusConflict || !strings.Contains(string(body), `"edit_conflict"`) {
			t.Errorf("%s = %d (%s), want 409 edit_conflict", method, code, body)
		}
	} else if code != http.StatusOK {
		t.Fatalf("%s = %d (%s)", method, code, body)
	}
	var n int64
	if err := f.db.Raw("SELECT count(*) FROM "+tc.table+" WHERE id = ? AND ("+tc.want+")", tc.id).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("the stored row is not: %s", tc.want)
	}
	if tc.attr != "" {
		if _, attrs := storedAsSentResource(t, body); fmt.Sprint(attrs[tc.attr]) != fmt.Sprint(tc.wantAttr) {
			t.Errorf("the response has %s %v, want the stored %v", tc.attr, attrs[tc.attr], tc.wantAttr)
		}
	}
	if tc.conflict && !tc.readOnly {
		if code, body := call(); code != http.StatusOK {
			t.Errorf("the repeated %s = %d (%s)", method, code, body)
		}
	}
}

// seedRow creates row and deletes it by id when the test ends.
func (f *orgVersionFixture) seedRow(t *testing.T, row any, id any) {
	t.Helper()
	if err := f.db.Create(row).Error; err != nil {
		t.Fatalf("seed %T: %v", row, err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", id).Delete(row) })
}

func TestEditOverlap_Teams(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "teamoverlap-"+f.sfx)
	ws := f.workspaceIn(t, org, "teamoverlap", "")
	orgRepo, projectRepo, teamRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db)
	authSvc := auth.NewService(repository.NewUserRepository(f.db))
	rbacSvc := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)
	teams := NewTeamHandlerV2(teamRepo, orgRepo, authSvc, rbacSvc)
	projects := NewTeamProjectAccessHandlerV2(teamRepo, projectRepo, orgRepo, authSvc, rbacSvc, nil)
	workspaces := NewTeamWorkspaceAccessHandlerV2(teamRepo, repository.NewWorkspaceRepository(f.db), projectRepo, orgRepo, authSvc, rbacSvc, nil)
	router := storedAsSentRouter()
	router.PATCH("/organizations/:name/teams/:teamName", teams.Update)
	router.PATCH("/teams/:id", teams.UpdateByID)
	router.PATCH("/team-projects/:id", projects.Update)
	router.PATCH("/team-workspaces/:id", workspaces.Update)

	s := func(v string) *string { return &v }
	yes, no := true, false
	newTeam := func(t *testing.T) *models.Team {
		team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "overlap-" + uuid.NewString()[:8], Visibility: "organization", AllowMemberTokenManagement: true}
		f.seedRow(t, team, team.ID)
		return team
	}
	routes := map[string]func(*models.Team) string{
		"by name": func(team *models.Team) string { return "/organizations/" + org.Name + "/teams/" + team.Name },
		"by ID":   func(team *models.Team) string { return "/teams/" + team.ID.String() },
	}
	for route, path := range routes {
		access := func(t *testing.T, team *models.Team) uuid.UUID {
			a := &models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ManageOrganizationAccess: true, ManageProjects: true, ManageWorkspaces: true, ReadAnsible: true, ReadAnsiblePlaybooks: true, ReadAnsibleJobs: true}
			f.seedRow(t, a, a.ID)
			return a.ID
		}
		t.Run("organization access "+route, func(t *testing.T) {
			team := newTeam(t)
			// The whole form is sent, as the web app and the tfe provider do.
			editOverlap{
				table: "team_organization_accesses", id: access(t, team), meanwhile: "manage_workspaces = false",
				path: path(team), typ: "teams", data: `"attributes":{"organization-access":{"manage-workspaces":true,"manage-policies":true,"manage-modules":false}}`,
				want: "NOT manage_workspaces AND manage_policies AND NOT manage_modules",
			}.run(t, f, router)
		})
		for _, tc := range []struct{ name, meanwhile, access, want string }{
			{"organization access revocation", "manage_organization_access = false", `"manage-teams":true`, "NOT manage_organization_access AND NOT manage_teams"},
			{"team management revocation", "manage_membership = true", `"manage-organization-access":false,"manage-teams":false,"manage-membership":false`, "manage_organization_access AND NOT manage_teams AND manage_membership"},
			{"project management revocation", "manage_projects = false", `"read-projects":true`, "NOT manage_projects AND NOT read_projects"},
			{"workspace management revocation", "manage_workspaces = false", `"read-workspaces":true`, "NOT manage_workspaces AND NOT read_workspaces"},
		} {
			t.Run(tc.name+" "+route, func(t *testing.T) {
				team := newTeam(t)
				editOverlap{
					table: "team_organization_accesses", id: access(t, team), meanwhile: tc.meanwhile,
					path: path(team), typ: "teams", data: `"attributes":{"organization-access":{` + tc.access + `}}`,
					want: tc.want, conflict: true,
				}.run(t, f, router)
			})
		}
		t.Run("Ansible access is one decision "+route, func(t *testing.T) {
			team := newTeam(t)
			editOverlap{
				table: "team_organization_accesses", id: access(t, team),
				meanwhile: "read_ansible = false, read_ansible_playbooks = false, read_ansible_jobs = false",
				path:      path(team), typ: "teams", data: `"attributes":{"description":"edited","organization-access":{"manage-ansible-playbooks":true}}`,
				want:     "NOT read_ansible AND NOT manage_ansible_playbooks AND team_id IN (SELECT id FROM teams WHERE description = '')",
				conflict: true,
			}.run(t, f, router)
		})
		t.Run("team "+route, func(t *testing.T) {
			team := newTeam(t)
			editOverlap{
				table: "teams", id: team.ID, meanwhile: "visibility = 'secret', allow_member_token_management = false",
				path: path(team), typ: "teams", data: `"attributes":{"description":"edited","visibility":"organization","allow-member-token-management":true}`,
				want: "visibility = 'secret' AND NOT allow_member_token_management AND description = 'edited'",
				attr: "visibility", wantAttr: "secret",
			}.run(t, f, router)
		})
		t.Run("a team without organization access gets one "+route, func(t *testing.T) {
			team := newTeam(t)
			t.Cleanup(func() { f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{}) })
			code, body := storedAsSentCall(t, router, http.MethodPatch, path(team), f.creator.ID,
				`{"data":{"type":"teams","attributes":{"organization-access":{"manage-policies":true}}}}`)
			if code != http.StatusOK {
				t.Fatalf("PATCH = %d (%s)", code, body)
			}
			stored, err := teamRepo.GetOrganizationAccess(team.ID)
			if err != nil || !stored.ManagePolicies || stored.ManageWorkspaces {
				t.Errorf("stored %+v, %v, want manage-policies alone", stored, err)
			}
		})
	}

	for _, tc := range []struct {
		name, meanwhile, data, want string
	}{
		{
			"a removed permission", "workspace_runs = 'read'",
			`"attributes":{"access":"custom","project-access":{"settings":"read","teams":"none"},"workspace-access":{"runs":"apply","variables":"write","locking":true}}`,
			"access = 'custom' AND workspace_runs = 'read' AND workspace_variables = 'read'",
		},
		{
			"a lowered level", "access = 'read', project_settings = NULL, project_teams = NULL, workspace_runs = NULL, workspace_variables = NULL, workspace_locking = NULL",
			`"attributes":{"access":"custom","project-access":{"settings":"read","teams":"none"},"workspace-access":{"runs":"apply","variables":"write","locking":true}}`,
			"access = 'read' AND workspace_runs IS NULL AND workspace_variables IS NULL",
		},
	} {
		t.Run("project access: "+tc.name, func(t *testing.T) {
			team := newTeam(t)
			a := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: ws.ProjectID, Access: s("custom"), ProjectSettings: s("read"), ProjectTeams: s("none"), WorkspaceRuns: s("apply"), WorkspaceVariables: s("read"), WorkspaceLocking: &yes}
			f.seedRow(t, a, a.ID)
			editOverlap{
				table: "team_project_accesses", id: a.ID, meanwhile: tc.meanwhile, path: "/team-projects/" + a.ID.String(), typ: "team-projects",
				data: tc.data, want: tc.want, conflict: true,
			}.run(t, f, router)
		})
	}
	t.Run("project access: the same edit twice", func(t *testing.T) {
		team := newTeam(t)
		a := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: ws.ProjectID, Access: s("write")}
		f.seedRow(t, a, a.ID)
		editOverlap{
			table: "team_project_accesses", id: a.ID, meanwhile: "access = 'read'", path: "/team-projects/" + a.ID.String(), typ: "team-projects",
			data: `"attributes":{"access":"read"}`, want: "access = 'read'", attr: "access", wantAttr: "read",
		}.run(t, f, router)
	})
	t.Run("project access: a form that changes nothing", func(t *testing.T) {
		team := newTeam(t)
		a := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: ws.ProjectID, Access: s("write")}
		f.seedRow(t, a, a.ID)
		// It has nothing to write, so it does not wait for the other edit and cannot be held behind it.
		code, body := storedAsSentCall(t, router, http.MethodPatch, "/team-projects/"+a.ID.String(), f.creator.ID, `{"data":{"type":"team-projects","attributes":{"access":"write"}}}`)
		if _, attrs := storedAsSentResource(t, body); code != http.StatusOK || attrs["access"] != "write" {
			t.Errorf("PATCH = %d (%s)", code, body)
		}
	})

	for _, tc := range []struct{ name, meanwhile, want string }{
		{"a removed permission", "runs = 'read'", "access IS NULL AND runs = 'read' AND variables = 'read'"},
		{"a lowered level", "access = 'read', runs = NULL, variables = NULL, workspace_locking = NULL", "access = 'read' AND runs IS NULL AND variables IS NULL"},
	} {
		t.Run("workspace access: "+tc.name, func(t *testing.T) {
			team := newTeam(t)
			a := &models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: ws.ID, Runs: s("apply"), Variables: s("read"), WorkspaceLocking: &no}
			f.seedRow(t, a, a.ID)
			editOverlap{
				table: "team_workspace_accesses", id: a.ID, meanwhile: tc.meanwhile, path: "/team-workspaces/" + a.ID.String(), typ: "team-workspaces",
				data: `"attributes":{"access":"custom","runs":"apply","variables":"write"}`, want: tc.want, conflict: true,
			}.run(t, f, router)
		})
	}
}

func TestEditOverlap_PoolsImagesAndCredentials(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "pooloverlap-"+f.sfx)
	var project models.Project
	if err := f.db.First(&project, "organization_id = ?", org.ID).Error; err != nil {
		t.Fatal(err)
	}
	orgRepo, projectRepo, teamRepo, poolRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db), repository.NewAgentPoolRepository(f.db)
	userRepo := repository.NewUserRepository(f.db)
	authSvc := auth.NewService(userRepo)
	rbacSvc := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)
	if _, err := userRepo.SetPlatformAdmin(f.creator.ID, true, false); err != nil {
		t.Fatal(err)
	}
	cipher, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	gitCredentials := NewGitCredentialHandler(repository.NewGitCredentialRepository(f.db), orgRepo, repository.NewVCSConnectionRepository(f.db), authSvc, rbacSvc, cipher, nil)
	configs := NewAnsibleConfigHandler(repository.NewAnsibleConfigRepository(f.db), orgRepo, projectRepo, rbacSvc, f.db)
	router := storedAsSentRouter()
	router.PATCH("/identity-bindings/:id", NewIdentityBindingHandler(poolRepo, repository.NewIdentityBindingRepository(f.db), authSvc, rbacSvc).Update)
	router.PATCH("/pull-secrets/:id", NewPullSecretHandler(poolRepo, repository.NewPullSecretRepository(f.db), f.db, authSvc, rbacSvc).Update)
	router.PATCH("/run-images/:id", NewRunImageHandler(f.db, orgRepo, authSvc, rbacSvc).Update)
	router.PATCH("/admin/terraform-versions/:id", NewAdminTofuVersionsHandler(f.db, platformadmin.NewService(userRepo, authSvc, nil, platformadmin.Config{})).Update)
	router.PATCH("/git-credentials/:id", gitCredentials.Update)
	router.PATCH("/ssh-keys/:id", gitCredentials.UpdateSSHKey)
	router.PUT("/organizations/:name/ansible-config", configs.UpsertByOrganization)
	router.PUT("/projects/:id/ansible-config", configs.UpsertByProject)

	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "overlap-" + f.sfx}
	f.seedRow(t, pool, pool.ID)
	binding := &models.IdentityBinding{ID: uuid.New(), OrganizationID: org.ID, AgentPoolID: pool.ID, Name: "overlap", Mechanism: models.IdentityMechanismGCPWorkloadIdentity, ServiceAccount: "sa", Annotations: models.JSONB{"a": "1"}}
	f.seedRow(t, binding, binding.ID)
	azureBinding := &models.IdentityBinding{
		ID: uuid.New(), OrganizationID: org.ID, AgentPoolID: pool.ID, Name: "azure-overlap",
		Mechanism: models.IdentityMechanismAzureWorkloadIdentity, ServiceAccount: "azure-sa", Reference: true,
	}
	f.seedRow(t, azureBinding, azureBinding.ID)
	subscription := uuid.NewString()
	secret := &models.PullSecret{ID: uuid.New(), OrganizationID: org.ID, AgentPoolID: pool.ID, Name: "overlap", SecretName: "pull", Registry: "registry.example.test", Reference: true}
	f.seedRow(t, secret, secret.ID)
	image := &models.RunImage{ID: uuid.New(), OrganizationID: org.ID, Name: "overlap", Kind: models.RunImageKindTofu, Image: "registry.example.test/tofu:1"}
	f.seedRow(t, image, image.ID)
	version := &models.TofuVersion{Version: fmt.Sprintf("0.1.%d", 100000+rand.IntN(800000)), URL: "https://example.test/tofu.zip", Sha: "aa", Enabled: true}
	if err := f.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", version.ID).Delete(&models.TofuVersion{}) })
	encrypt := func(plain string) string {
		t.Helper()
		sealed, err := cipher.Encrypt(plain)
		if err != nil {
			t.Fatal("encrypting test credential")
		}
		return sealed
	}
	initialSecret, rotatedSecret := encrypt("initial-test-token"), encrypt("rotated-test-token")
	credential := func(name, kind, host string, global bool) string {
		c := &models.GitCredential{OrganizationID: org.ID, Name: name, Kind: kind, Host: host, EncryptedSecret: initialSecret, Global: global}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Create(c).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", c.ID).Delete(&models.GitCredential{}) })
		return c.ID
	}
	token := credential("token", models.GitCredentialKindHTTPSToken, "git.example.test", true)
	key := credential("key", models.GitCredentialKindSSHKey, "", true)
	scoped := credential("scoped", models.GitCredentialKindHTTPSToken, "git.example.test", false)
	rotation := credential("rotation", models.GitCredentialKindHTTPSToken, "git.example.test", false)
	orgConfig := &models.AnsibleConfig{ID: uuid.New(), OrganizationID: &org.ID, ConfigContent: "[defaults]\n", CreatedByID: f.creator.ID, UpdatedByID: f.creator.ID}
	f.seedRow(t, orgConfig, orgConfig.ID)
	projectConfig := &models.AnsibleConfig{ID: uuid.New(), ProjectID: &project.ID, ConfigContent: "[defaults]\n", CreatedByID: f.creator.ID, UpdatedByID: f.creator.ID}
	f.seedRow(t, projectConfig, projectConfig.ID)

	bindingPath, secretPath, imagePath, versionPath := "/identity-bindings/"+binding.ID.String(), "/pull-secrets/"+secret.ID.String(), "/run-images/"+image.ID.String(), "/admin/terraform-versions/"+version.ID
	for _, tc := range []editOverlap{
		{
			name: "identity binding", table: "identity_bindings", id: binding.ID, meanwhile: "service_account = 'other', per_job_sa = true",
			path: bindingPath, typ: "identity-bindings", data: `"attributes":{"name":"renamed"}`,
			want: "service_account = 'other' AND per_job_sa AND name = 'renamed'", attr: "service-account", wantAttr: "other",
		},
		{
			name: "identity binding account and annotations", table: "identity_bindings", id: binding.ID, meanwhile: "service_account = 'third'",
			path: bindingPath, typ: "identity-bindings", data: `"attributes":{"name":"again","annotations":{"a":"2"}}`,
			want: "service_account = 'third' AND annotations->>'a' = '1' AND name = 'renamed'", conflict: true,
		},
		{
			name: "pull secret", table: "pull_secrets", id: secret.ID, meanwhile: "secret_name = 'other', registry = 'other.example.test'",
			path: secretPath, typ: "pull-secrets", data: `"attributes":{"name":"renamed"}`,
			want: "secret_name = 'other' AND registry = 'other.example.test' AND name = 'renamed'", attr: "registry", wantAttr: "other.example.test",
		},
		{
			name: "pull secret name and registry", table: "pull_secrets", id: secret.ID, meanwhile: "secret_name = 'third'",
			path: secretPath, typ: "pull-secrets", data: `"attributes":{"name":"again","registry":"third.example.test"}`,
			want: "secret_name = 'third' AND registry = 'other.example.test' AND name = 'renamed'", conflict: true,
		},
		{
			name: "run image", table: "run_images", id: image.ID, meanwhile: "image = 'registry.example.test/tofu:2'",
			path: imagePath, typ: "run-images", data: `"attributes":{"description":"edited"}`,
			want: "image = 'registry.example.test/tofu:2' AND description = 'edited'", attr: "image", wantAttr: "registry.example.test/tofu:2",
		},
		{
			name: "run image and its digest", table: "run_images", id: image.ID, meanwhile: "image = 'registry.example.test/tofu:3'",
			path: imagePath, typ: "run-images", data: `"attributes":{"description":"again","digest":"sha256:` + strings.Repeat("a", 64) + `"}`,
			want: "image = 'registry.example.test/tofu:3' AND digest = '' AND description = 'edited'", conflict: true,
		},
		{
			name: "tofu version", table: "tofu_versions", id: version.ID, meanwhile: "enabled = false, usage = 7",
			path: versionPath, typ: "terraform-versions", data: `"attributes":{"beta":true,"enabled":true}`,
			want: "NOT enabled AND usage = 7 AND beta", attr: "enabled", wantAttr: false,
		},
		{
			name: "tofu version URL and checksum", table: "tofu_versions", id: version.ID, meanwhile: "url = 'https://example.test/other.zip'",
			path: versionPath, typ: "terraform-versions", data: `"attributes":{"sha":"bb","official":true}`,
			want: "url = 'https://example.test/other.zip' AND sha = 'aa' AND NOT official", conflict: true,
		},
		{
			name: "git credential", table: "git_credentials", id: token, meanwhile: "global = false",
			path: "/git-credentials/" + token, typ: GitCredentialTypeNative, data: `"attributes":{"name":"renamed","global":true}`,
			want: "NOT global AND name = 'renamed'", attr: "global", wantAttr: false,
		},
		{
			name: "git credential host and token", table: "git_credentials", id: token, meanwhile: "host = 'other.example.test'",
			path: "/git-credentials/" + token, typ: GitCredentialTypeNative, data: `"attributes":{"name":"again","token":"new"}`,
			want: "host = 'other.example.test' AND encrypted_secret = '" + initialSecret + "' AND name = 'renamed'", conflict: true,
		},
		{
			name: "Git credential scope and token", table: "git_credentials", id: scoped, meanwhile: "global = true",
			path: "/git-credentials/" + scoped, typ: GitCredentialTypeNative, data: `"attributes":{"token":"replacement-test-token","global":false}`,
			want: "global AND encrypted_secret = '" + initialSecret + "'", conflict: true,
		},
		{
			name: "Git credential same rotation", table: "git_credentials", id: rotation, meanwhile: "encrypted_secret = '" + rotatedSecret + "'",
			path: "/git-credentials/" + rotation, typ: GitCredentialTypeNative, data: `"attributes":{"token":"rotated-test-token"}`,
			want: "encrypted_secret = '" + rotatedSecret + "'",
		},
		{
			name: "Git credential token echo", table: "git_credentials", id: rotation, meanwhile: "global = true",
			path: "/git-credentials/" + rotation, typ: GitCredentialTypeNative, data: `"attributes":{"token":"rotated-test-token","global":false,"name":"echoed"}`,
			want: "global AND encrypted_secret = '" + rotatedSecret + "' AND name = 'echoed'",
		},
		{
			name: "SSH key", table: "git_credentials", id: key, meanwhile: "global = false, encrypted_secret = 'enc:rotated'",
			path: "/ssh-keys/" + key, typ: SSHKeyTypeTFE, data: `"attributes":{"name":"renamed-key"}`,
			want: "NOT global AND encrypted_secret = 'enc:rotated' AND name = 'renamed-key'",
		},
		{
			name: "identity binding becomes externally managed", table: "identity_bindings", id: binding.ID, meanwhile: "declared_externally = true",
			path: bindingPath, typ: "identity-bindings", data: `"attributes":{"name":"stale","annotations":{"a":"3"}}`,
			want: "declared_externally AND annotations->>'a' = '2' AND name = 'again'", conflict: true, readOnly: true,
		},
		{
			name: "pull secret becomes externally managed", table: "pull_secrets", id: secret.ID, meanwhile: "declared_externally = true",
			path: secretPath, typ: "pull-secrets", data: `"attributes":{"name":"stale","registry":"stale.example.test"}`,
			want: "declared_externally AND registry = 'third.example.test' AND name = 'again'", conflict: true, readOnly: true,
		},
		{
			name: "identity binding metadata stays editable", table: "identity_bindings", id: azureBinding.ID,
			meanwhile: "declared_externally = true, external_manager = 'operator'",
			path:      "/identity-bindings/" + azureBinding.ID.String(), typ: "identity-bindings",
			data: `"attributes":{"name":"metadata","annotations":{},"azure-subscription-id":"` + subscription + `"}`,
			want: "declared_externally AND external_manager = 'operator' AND name = 'metadata' AND azure_subscription_id = '" + subscription + "'",
		},
		{
			name: "pull secret metadata stays editable", table: "pull_secrets", id: secret.ID, meanwhile: "external_manager = 'operator'",
			path: secretPath, typ: "pull-secrets", data: `"attributes":{"name":"metadata"}`,
			want: "declared_externally AND external_manager = 'operator' AND name = 'metadata'",
		},
		// A PUT replaces the one document it carries: the later one is stored whole.
		{
			name: "organization Ansible configuration", table: "ansible_configs", id: orgConfig.ID, meanwhile: "config_content = 'other'",
			method: http.MethodPut, path: "/organizations/" + org.Name + "/ansible-config", typ: "ansible-configs",
			data: `"attributes":{"config-content":"[defaults]\nforks = 7\n"}`, want: "config_content = E'[defaults]\\nforks = 7\\n'",
		},
		{
			name: "project Ansible configuration", table: "ansible_configs", id: projectConfig.ID, meanwhile: "config_content = 'other'",
			method: http.MethodPut, path: "/projects/" + project.ID.String() + "/ansible-config", typ: "ansible-configs",
			data: `"attributes":{"config-content":"[defaults]\nforks = 7\n"}`, want: "config_content = E'[defaults]\\nforks = 7\\n'",
		},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, f, router) })
	}
}

// Completing a GitHub App installation again writes the account it names and nothing else.
func TestEditOverlap_GitHubReconnect(t *testing.T) {
	f := setupGitHubFlow(t, map[string][]int64{"code-owner": {111}, "code-again": {111}})
	if rec := f.complete(t, f.owner.ID, "111", "code-owner", f.authorizationState(t, "111", f.owner.ID)); rec.Code != http.StatusCreated {
		t.Fatalf("connecting = %d (%s)", rec.Code, rec.Body)
	}
	conn := f.connections(t)[0]
	state := f.authorizationState(t, "111", f.owner.ID)
	var code int
	dbtest.HoldRow(t, f.db, "vcs_connections", conn.ID, "account_name = 'stale', webhook_url = 'https://example.test/hook'").CommitBehind(t, f.db, func() {
		code = f.complete(t, f.owner.ID, "111", "code-again", state).Code
	})
	if code != http.StatusOK {
		t.Fatalf("reconnecting = %d", code)
	}
	if after := f.connections(t)[0]; after.WebhookURL != "https://example.test/hook" || after.AccountName != conn.AccountName {
		t.Errorf("stored webhook URL %q and account %q, want the other write's URL and %q", after.WebhookURL, after.AccountName, conn.AccountName)
	}
}
