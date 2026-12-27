// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The cloud credential of a VCS inventory (#1320), through the authentication, the org wall and the
// handlers the server mounts, with real API keys:
//
//   - attaching one, and changing the source of an inventory that keeps one, takes the right to use
//     credentials in the inventory's project;
//   - every subject is judged by its own rights, never by a key owner's;
//   - the artifacts of the inventory's next file sync carry the credential it has, or none.
//
// Gated behind `integration`, and fails without $TEST_DATABASE_URL. Cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestInventoryCredential'

//go:build integration

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// wantSourceUseRefusal is the sentence of D2, written out.
const wantSourceUseRefusal = "Changing where this inventory's credential is used needs the right to use credentials. Remove the credential in the same request to change the source without it."

// inventoryCredentialFixture is directLaunchFixture's organization with the inventory and credential
// routes, two connections that hold a stored token, and a credential of each cloud in project P.
type inventoryCredentialFixture struct {
	*directLaunchFixture
	api             *gin.Engine
	credentials     *ansiblesvc.CredentialService
	conn, otherConn uuid.UUID
	repositories    *repositoryHost
	// started is what a claim runs for a work item it hands out.
	started func(*models.WorkItem) error
	// byType holds P's credentials, and env the variables a sync gets of each.
	byType map[models.CredentialType]uuid.UUID
	env    map[models.CredentialType][]string
}

// repositoryHost is a VCS provider with a repository under every name. Each has the identifier "id of "
// and its name, unless ids names another. It answers no lookup while down is set.
type repositoryHost struct {
	vcs.ProviderService
	ids   map[string]string
	asked int
	down  bool
}

func (h *repositoryHost) GetProvider(conn *models.VCSConnection) (vcs.ProviderService, error) {
	if conn.Provider == models.VCSProviderGit {
		return &vcs.GitProvider{}, nil
	}
	return h, nil
}

func (h *repositoryHost) RepositoryID(_ context.Context, _ *models.VCSConnection, owner, repo string) (string, error) {
	h.asked++
	if h.down {
		return "", errors.New("dial tcp: connection refused")
	}
	if id, ok := h.ids[owner+"/"+repo]; ok {
		return id, nil
	}
	return "id of " + owner + "/" + repo, nil
}

func (h *repositoryHost) BranchHeadByID(context.Context, *models.VCSConnection, string, string) (string, error) {
	return "", errors.New("a write asks for no branch")
}

// repositoryLookup is the host as the runner API asks it.
type repositoryLookup struct{ *repositoryHost }

func (l repositoryLookup) RepositoryID(ctx context.Context, conn *models.VCSConnection, path string) (string, error) {
	return vcs.RepositoryID(ctx, l.repositoryHost, conn, path)
}

func (repositoryLookup) BranchHead(context.Context, *models.VCSConnection, string, string) (string, error) {
	return "0123456789abcdef0123456789abcdef01234567", nil
}

const gcpTestKey = `{"type":"service_account","private_key_id":"marker-key-id","private_key":"marker-private-key"}`

func setupInventoryCredential(t *testing.T) *inventoryCredentialFixture {
	t.Helper()
	f := &inventoryCredentialFixture{
		directLaunchFixture: setupDirectLaunch(t), conn: uuid.New(), otherConn: uuid.New(),
		repositories: &repositoryHost{ids: map[string]string{}},
		byType:       map[models.CredentialType]uuid.UUID{},
		env: map[models.CredentialType][]string{
			models.CredentialTypeAWSAccessKey: {"AWS_ACCESS_KEY_ID=marker-key", "AWS_SECRET_ACCESS_KEY=marker-secret"},
			models.CredentialTypeAzure:        {"AZURE_CLIENT_ID=marker-client", "AZURE_CLIENT_SECRET=marker-secret", "AZURE_SECRET=marker-secret", "AZURE_SUBSCRIPTION_ID=marker-subscription", "AZURE_TENANT=marker-tenant"},
			models.CredentialTypeGCP:          {"GCP_AUTH_KIND=application", "GOOGLE_APPLICATION_CREDENTIALS=" + runnercontract.SecretDirPlaceholder + "/gcp-service-account.json"},
			models.CredentialTypeVMware:       {"VMWARE_PASSWORD=marker-password", "VMWARE_USER=marker-user"},
		},
	}
	db := f.db
	for _, id := range []uuid.UUID{f.conn, f.otherConn} {
		conn := &models.VCSConnection{ID: id, OrganizationID: f.org.ID, Provider: models.VCSProviderGitLab, AccessToken: "glpat-marker", AccountName: "invcred-" + id.String()[:8]}
		if err := db.Create(conn).Error; err != nil {
			t.Fatal(err)
		}
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	cryptoService, err := crypto.NewCryptoService(key)
	if err != nil {
		t.Fatal(err)
	}
	credentialRepo := repository.NewAnsibleCredentialRepository(db)
	f.credentials = ansiblesvc.NewCredentialService(credentialRepo, key)
	for _, typ := range []models.CredentialType{models.CredentialTypeAWSAccessKey, models.CredentialTypeAzure, models.CredentialTypeGCP, models.CredentialTypeVMware} {
		f.byType[typ] = f.credential(t, f.org.ID, &f.p.ID, typ)
	}

	orgRepo, projectRepo, teamRepo := repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db)
	inventoryRepo := repository.NewAnsibleInventoryRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(f.keys)
	rbacService := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)
	registry := vcs.NewProviderRegistry(nil, nil, nil, nil)
	workItems := ansiblesvc.NewWorkItemService(db, nil)
	inventoryService := ansiblesvc.NewInventoryService(inventoryRepo, orgRepo)
	inventoryService.SetWorkItems(workItems)
	inventories := NewInventoryHandler(inventoryService, inventoryRepo, orgRepo, projectRepo, authService, rbacService, workItems, registry, repository.NewVCSConnectionRepository(db))
	inventories.SetLevelRefs(levelrefs.New(db))
	inventories.providers = f.repositories
	credentials := NewCredentialHandler(f.credentials, orgRepo, projectRepo, authService, rbacService)

	// A session user arrives as the session middleware leaves them; a key goes through the real one.
	authenticate := middleware.AuthMiddleware(authService)
	f.api = gin.New()
	v2 := f.api.Group("/api/v2")
	v2.Use(func(c *gin.Context) {
		if user, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", user)
			c.Next()
			return
		}
		authenticate(c)
	})
	v2.Use(middleware.RBACLookupMemo())
	v2.Use(middleware.OrgResolutionWall(middleware.NewDBOrgResolver(db)))
	v2.GET("/organizations/:name/ansible/inventories", inventories.List)
	v2.POST("/organizations/:name/ansible/inventories", inventories.Create)
	v2.GET("/ansible/inventories/:id", inventories.Get)
	v2.PATCH("/ansible/inventories/:id", inventories.Update)
	v2.PATCH("/ansible/credentials/:id", credentials.Update)
	v2.DELETE("/ansible/credentials/:id", credentials.Delete)

	// The runner's side: the executor of the claim that f.artifacts makes.
	sources := ansiblesvc.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(db), inventoryRepo, credentialRepo, cryptoService)
	runner := handlers.NewRunnerAgentHandlerWithRepos(
		repository.NewRunnerRepository(db), repository.NewRunnerJobExecutionRepository(db), repository.NewAgentPoolRepository(db), f.keys,
		repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db), inventoryRepo, credentialRepo,
		repository.NewAnsibleConfigRepository(db), inventoryService, registry, cryptoService, nil, nil, db,
	)
	runner.SetWorkItems(ansiblesvc.NewWorkItemRuntime(db, inventoryService, sources))
	runner.SetRepositoryIdentifier(repositoryLookup{f.repositories})
	f.api.GET("/runner/jobs/:id/artifacts", func(c *gin.Context) {
		var launcher models.Runner
		if err := db.First(&launcher, "id = ?", c.GetHeader("X-Test-Runner")).Error; err != nil {
			t.Error(err)
		}
		c.Set(middleware.CallingRunnerKey, &launcher)
		runner.GetJobArtifacts(c)
	})
	f.api.POST("/runner/jobs/:id/complete", func(c *gin.Context) {
		var launcher models.Runner
		if err := db.First(&launcher, "id = ?", c.GetHeader("X-Test-Runner")).Error; err != nil {
			t.Error(err)
		}
		c.Set(middleware.CallingRunnerKey, &launcher)
		c.Set(middleware.JobPrincipalKey, apikey.JobPrincipal{Kind: models.JobTypeWorkItem, JobID: c.Param("id"), RunnerID: launcher.ID, Attempt: 1})
		runner.JobComplete(c)
	})
	f.started = ansiblesvc.NewWorkItemRuntime(db, inventoryService, sources).Started
	return f
}

// credential stores a credential of the type, encrypted as the API stores it.
func (f *inventoryCredentialFixture) credential(t *testing.T, org uuid.UUID, project *uuid.UUID, typ models.CredentialType) uuid.UUID {
	t.Helper()
	cred, err := f.credentials.CreateCredential(ansiblesvc.CreateCredentialInput{
		OrganizationID: org, ProjectID: project, Name: "invcred-" + string(typ) + "-" + uuid.NewString()[:8], Type: typ,
		Username: map[bool]string{true: "marker-user"}[typ == models.CredentialTypeVMware], Password: map[bool]string{true: "marker-password"}[typ == models.CredentialTypeVMware],
		AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret",
		AzureTenantID: "marker-tenant", AzureClientID: "marker-client", AzureClientSecret: "marker-secret", AzureSubscriptionID: "marker-subscription",
		GCPServiceAccount: gcpTestKey,
	})
	if err != nil {
		t.Fatalf("storing a %s credential: %v", typ, err)
	}
	return cred.ID
}

// vcsInventory stores a VCS inventory of the project with the credential, as an approved edit leaves it.
func (f *inventoryCredentialFixture) vcsInventory(t *testing.T, project, credential *uuid.UUID) *models.AnsibleInventory {
	t.Helper()
	inv := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: project, Name: "invcred-" + uuid.NewString()[:8], Type: models.InventoryTypeVCS,
		VCSConnectionID: &f.conn, VCSRepository: "acme/inventories", VCSBranch: "main", InventoryPath: "aws_ec2.yml", CredentialID: credential,
	}
	if credential != nil {
		inv.CredentialRepositoryID = "id of acme/inventories"
	}
	if err := f.db.Create(inv).Error; err != nil {
		t.Fatal(err)
	}
	return inv
}

func (f *inventoryCredentialFixture) stored(t *testing.T, id uuid.UUID) models.AnsibleInventory {
	t.Helper()
	var inv models.AnsibleInventory
	if err := f.db.First(&inv, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return inv
}

// as sends a request as a session user, when who is a user's id, or with an API key.
func (f *inventoryCredentialFixture) as(t *testing.T, who, method, path string, document any) (int, []byte) {
	t.Helper()
	body := ""
	if document != nil {
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		body = string(raw)
	}
	r := httptest.NewRequestWithContext(t.Context(), method, "/api/v2"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/vnd.api+json")
	if _, err := uuid.Parse(who); err == nil {
		r.Header.Set("X-Test-User", who)
	} else {
		r.Header.Set("Authorization", "Bearer "+who)
	}
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, r)
	return rec.Code, rec.Body.Bytes()
}

// inventoryDocument is a write of an inventory. A relationship of uuid.Nil is sent as null, and one
// that is absent is not sent.
func inventoryDocument(attrs map[string]any, relationships map[string]uuid.UUID) map[string]any {
	types := map[string]string{"credential": "ansible-credentials", "vcs-connection": "vcs-connections", "project": "projects"}
	rel := map[string]any{}
	for name, id := range relationships {
		if id == uuid.Nil {
			rel[name] = map[string]any{"data": nil}
			continue
		}
		rel[name] = map[string]any{"data": map[string]any{"type": types[name], "id": id.String()}}
	}
	return map[string]any{"data": map[string]any{"type": "ansible-inventories", "attributes": attrs, "relationships": rel}}
}

func (f *inventoryCredentialFixture) patch(t *testing.T, who string, id uuid.UUID, attrs map[string]any, relationships map[string]uuid.UUID) (int, []byte) {
	t.Helper()
	return f.as(t, who, http.MethodPatch, "/ansible/inventories/"+id.String(), inventoryDocument(attrs, relationships))
}

func (f *inventoryCredentialFixture) create(t *testing.T, who string, attrs map[string]any, relationships map[string]uuid.UUID) (int, []byte) {
	t.Helper()
	all := map[string]any{
		"name": "invcred-" + uuid.NewString()[:8], "inventory-type": "vcs",
		"vcs-repository": "acme/inventories", "vcs-branch": "main", "inventory-path": "aws_ec2.yml",
	}
	for k, v := range attrs {
		all[k] = v
	}
	rel := map[string]uuid.UUID{"vcs-connection": f.conn, "project": f.p.ID}
	for k, v := range relationships {
		rel[k] = v
	}
	return f.as(t, who, http.MethodPost, "/organizations/"+f.org.Name+"/ansible/inventories", inventoryDocument(all, rel))
}

// credentialOf is what an inventory document says of the credential: the id, empty for null, and its
// name. It fails when the document leaves the relationship out.
func credentialOf(t *testing.T, body []byte) (id, name string) {
	t.Helper()
	var doc struct {
		Data struct {
			Attributes    map[string]any `json:"attributes"`
			Relationships map[string]struct {
				Data *struct{ ID, Type string } `json:"data"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	rel, ok := doc.Data.Relationships["credential"]
	if !ok {
		t.Fatalf("the inventory has no credential relationship: %s", body)
	}
	name, ok = doc.Data.Attributes["credential-name"].(string)
	if !ok {
		t.Fatalf("the inventory has no credential-name: %s", body)
	}
	if rel.Data == nil {
		return "", name
	}
	if rel.Data.Type != "ansible-credentials" {
		t.Errorf("the credential's type is %q", rel.Data.Type)
	}
	return rel.Data.ID, name
}

func (f *inventoryCredentialFixture) assertCredential(t *testing.T, id uuid.UUID, want uuid.UUID) {
	t.Helper()
	code, body := f.as(t, f.owner.ID.String(), http.MethodGet, "/ansible/inventories/"+id.String(), nil)
	if code != http.StatusOK {
		t.Fatalf("GET = %d (%s)", code, body)
	}
	wantID, wantName := "", ""
	if want != uuid.Nil {
		var cred models.AnsibleCredential
		if err := f.db.First(&cred, "id = ?", want).Error; err != nil {
			t.Fatal(err)
		}
		wantID, wantName = want.String(), cred.Name
	}
	if gotID, gotName := credentialOf(t, body); gotID != wantID || gotName != wantName {
		t.Errorf("the inventory has credential %q named %q, want %q named %q", gotID, gotName, wantID, wantName)
	}
	for _, secret := range []string{"marker-secret", "marker-password", "marker-private-key"} {
		if strings.Contains(string(body), secret) {
			t.Errorf("the inventory shows the secret %q", secret)
		}
	}
}

// artifacts reads the artifacts of the inventory's waiting file sync and settles the sync.
func (f *inventoryCredentialFixture) artifacts(t *testing.T, inventory uuid.UUID) runnercontract.WorkItemArtifacts {
	t.Helper()
	item, art := f.claimedSync(t, inventory)
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", item.ID).Update("status", models.WorkItemStatusCompleted).Error; err != nil {
		t.Fatal(err)
	}
	return art
}

// completes reports the listing as the result of the claimed sync and wants the sync completed with
// those hosts and no others.
func (f *inventoryCredentialFixture) completes(t *testing.T, item models.WorkItem, listing string, hosts ...string) {
	t.Helper()
	body, err := json.Marshal(handlers.JobCompleteRequest{
		RunnerID: item.RunnerID.String(), Attempt: 1, Status: "completed",
		WorkResult: &runnercontract.WorkResult{Commit: "abc123", Inventory: json.RawMessage(listing)},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/runner/jobs/"+item.ID+"/complete", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Test-Runner", item.RunnerID.String())
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("complete = %d (%s)", rec.Code, rec.Body)
	}
	var now models.WorkItem
	if err := f.db.First(&now, "id = ?", item.ID).Error; err != nil {
		t.Fatal(err)
	}
	if now.Status != models.WorkItemStatusCompleted || now.ErrorMessage != "" {
		t.Errorf("the sync is %q with %q, want it completed", now.Status, now.ErrorMessage)
	}
	var got []string
	if err := f.db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ?", *item.InventoryID).Order("name").Pluck("name", &got).Error; err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, hosts) {
		t.Errorf("the inventory has the hosts %q, want %q", got, hosts)
	}
}

// claimedSync claims the inventory's waiting file sync for a hosted launcher and reads its artifacts.
func (f *inventoryCredentialFixture) claimedSync(t *testing.T, inventory uuid.UUID) (models.WorkItem, runnercontract.WorkItemArtifacts) {
	t.Helper()
	var item models.WorkItem
	if err := f.db.Where("inventory_id = ? AND kind = ? AND status = ?", inventory, models.WorkItemInventoryFileSync, models.WorkItemStatusPending).Take(&item).Error; err != nil {
		t.Fatalf("reading the inventory's waiting sync: %v", err)
	}
	heartbeat := time.Now().Add(24 * time.Hour)
	launcher := &models.Runner{ID: uuid.New(), OrganizationID: &item.OrganizationID, AgentPoolID: item.AgentPoolID, Name: "invcred-" + uuid.NewString()[:8], Status: models.RunnerStatusOnline, MaxConcurrentJobs: 1, LastHeartbeatAt: &heartbeat, Driver: "container"}
	if err := f.db.Create(launcher).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.WorkItem{}).Where("runner_id = ?", launcher.ID).Update("runner_id", nil)
		if err := f.db.Delete(&models.Runner{}, "id = ?", launcher.ID).Error; err != nil {
			t.Errorf("removing the launcher: %v", err)
		}
	})
	inv := f.stored(t, inventory)
	item.Status, item.RunnerID, item.Attempt = models.WorkItemStatusRunning, &launcher.ID, 1
	item.Placement.IdentityAttempt = 1
	item.Placement.Identity = &models.PlacementIdentity{Mechanism: "none", Scope: &models.PlacementScope{ProjectID: inv.ProjectID}}
	if err := f.db.Save(&item).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.started(&item); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/runner/jobs/"+item.ID+"/artifacts", nil)
	r.Header.Set("X-Test-Runner", launcher.ID.String())
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, r)
	var art runnercontract.WorkItemArtifacts
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &art) != nil {
		t.Fatalf("artifacts = %d (%s)", rec.Code, rec.Body)
	}
	return item, art
}

// AC-01: the relationship is written and read on both routes, and the first sync carries it.
func TestInventoryCredential_AttachReplaceRemove(t *testing.T) {
	f := setupInventoryCredential(t)
	owner := f.owner.ID.String()
	for typ, credential := range f.byType {
		t.Run(string(typ), func(t *testing.T) {
			code, body := f.create(t, owner, nil, map[string]uuid.UUID{"credential": credential})
			if code != http.StatusCreated {
				t.Fatalf("POST = %d (%s)", code, body)
			}
			if id, _ := credentialOf(t, body); id != credential.String() {
				t.Errorf("POST answers credential %q, want %s", id, credential)
			}
			inventory := uuid.MustParse(createdResource(t, code, body).ID)
			f.assertCredential(t, inventory, credential)

			art := f.artifacts(t, inventory)
			if art.Inventory == nil {
				t.Fatal("the first sync carries no credential")
			}
			slices.Sort(art.Inventory.Env)
			if art.Inventory.CredentialType != string(typ) || !slices.Equal(art.Inventory.Env, f.env[typ]) {
				t.Errorf("the first sync carries a %q credential %q, want %q", art.Inventory.CredentialType, art.Inventory.Env, f.env[typ])
			}

			another := f.credential(t, f.org.ID, nil, typ)
			code, body = f.patch(t, owner, inventory, nil, map[string]uuid.UUID{"credential": another})
			assertStatus(t, "replacing the credential", code, body, http.StatusOK)
			f.assertCredential(t, inventory, another)
			code, body = f.patch(t, owner, inventory, map[string]any{"description": "unrelated"}, nil)
			assertStatus(t, "an edit without the relationship", code, body, http.StatusOK)
			f.assertCredential(t, inventory, another)
			code, body = f.patch(t, owner, inventory, nil, map[string]uuid.UUID{"credential": uuid.Nil})
			assertStatus(t, "removing the credential", code, body, http.StatusOK)
			if id, name := credentialOf(t, body); id != "" || name != "" {
				t.Errorf("PATCH answers credential %q named %q, want none", id, name)
			}
			f.assertCredential(t, inventory, uuid.Nil)
			code, body = f.patch(t, owner, inventory, nil, map[string]uuid.UUID{"credential": credential})
			assertStatus(t, "attaching a credential", code, body, http.StatusOK)
			f.assertCredential(t, inventory, credential)
		})
	}
	t.Run("in the list", func(t *testing.T) {
		code, body := f.as(t, owner, http.MethodGet, "/organizations/"+f.org.Name+"/ansible/inventories?page[size]=100", nil)
		if code != http.StatusOK || strings.Count(string(body), `"credential-name":"invcred-`) != len(f.byType) {
			t.Errorf("the list = %d, want %d inventories with their credential's name (%s)", code, len(f.byType), body)
		}
	})
}

// sourceEdits are the four parts of the execution source, each changed alone.
func (f *inventoryCredentialFixture) sourceEdits() map[string]map[string]any {
	return map[string]map[string]any{
		"connection": nil,
		"repository": {"vcs-repository": "acme/elsewhere", "vcs-branch": "main"},
		"branch":     {"vcs-branch": "elsewhere"},
		"path":       {"inventory-path": "elsewhere.yml"},
	}
}

func (f *inventoryCredentialFixture) editSource(t *testing.T, who string, inventory uuid.UUID, part string) (int, []byte) {
	t.Helper()
	var rel map[string]uuid.UUID
	if part == "connection" {
		rel = map[string]uuid.UUID{"vcs-connection": f.otherConn}
	}
	return f.patch(t, who, inventory, f.sourceEdits()[part], rel)
}

func (f *inventoryCredentialFixture) assertUnchanged(t *testing.T, before models.AnsibleInventory) {
	t.Helper()
	now, _ := json.Marshal(f.stored(t, before.ID))
	was, _ := json.Marshal(before)
	if string(now) != string(was) {
		t.Errorf("the refused request changed the inventory\nfrom %s\nto   %s", was, now)
	}
}

// AC-02: the approval is for one source.
func TestInventoryCredential_SourceEditsNeedCredentialUse(t *testing.T) {
	f := setupInventoryCredential(t)
	aws := f.byType[models.CredentialTypeAWSAccessKey]
	editor := f.memberWith(t, &models.TeamOrganizationAccess{ManageAnsibleInventories: true}).String()
	approver := f.memberWith(t, &models.TeamOrganizationAccess{ManageAnsibleInventories: true, ReadAnsibleCredentials: true}).String()
	refused := func(t *testing.T, what string, code int, body []byte, before models.AnsibleInventory) {
		t.Helper()
		assertStatus(t, what, code, body, http.StatusForbidden)
		if !strings.Contains(string(body), wantSourceUseRefusal) {
			t.Errorf("%s answers %s", what, body)
		}
		f.assertUnchanged(t, before)
	}

	t.Run("attach", func(t *testing.T) {
		inv := f.vcsInventory(t, &f.p.ID, nil)
		before := f.stored(t, inv.ID)
		code, body := f.patch(t, editor, inv.ID, nil, map[string]uuid.UUID{"credential": aws})
		refused(t, "attaching", code, body, before)
		code, body = f.patch(t, approver, inv.ID, nil, map[string]uuid.UUID{"credential": aws})
		assertStatus(t, "attaching with credential use", code, body, http.StatusOK)
	})
	for part := range f.sourceEdits() {
		t.Run(part, func(t *testing.T) {
			inv := f.vcsInventory(t, &f.p.ID, &aws)
			before := f.stored(t, inv.ID)
			code, body := f.editSource(t, editor, inv.ID, part)
			refused(t, "another "+part, code, body, before)
			// Naming the credential it already has approves nothing.
			rel := map[string]uuid.UUID{"credential": aws}
			if part == "connection" {
				rel["vcs-connection"] = f.otherConn
			}
			code, body = f.patch(t, editor, inv.ID, f.sourceEdits()[part], rel)
			refused(t, "another "+part+" with the credential named", code, body, before)
			code, body = f.editSource(t, approver, inv.ID, part)
			assertStatus(t, "another "+part+" with credential use", code, body, http.StatusOK)
			f.assertCredential(t, inv.ID, aws)
		})
	}
	t.Run("other attributes", func(t *testing.T) {
		inv := f.vcsInventory(t, &f.p.ID, &aws)
		code, body := f.patch(t, editor, inv.ID, map[string]any{
			"description": "edited", "vcs-branch": inv.VCSBranch, "inventory-path": inv.InventoryPath,
		}, map[string]uuid.UUID{"credential": aws, "vcs-connection": f.conn})
		assertStatus(t, "a description and the source and credential it has", code, body, http.StatusOK)
		if got := f.stored(t, inv.ID); got.Description != "edited" || got.CredentialID == nil {
			t.Errorf("the inventory has description %q and credential %v", got.Description, got.CredentialID)
		}
	})
	t.Run("without the credential", func(t *testing.T) {
		inv := f.vcsInventory(t, &f.p.ID, &aws)
		code, body := f.patch(t, editor, inv.ID, map[string]any{"vcs-branch": "elsewhere"}, map[string]uuid.UUID{"credential": uuid.Nil})
		assertStatus(t, "another branch without the credential", code, body, http.StatusOK)
		if got := f.stored(t, inv.ID); got.VCSBranch != "elsewhere" || got.CredentialID != nil {
			t.Errorf("the inventory has branch %q and credential %v", got.VCSBranch, got.CredentialID)
		}
	})
	t.Run("a credential attached meanwhile", func(t *testing.T) {
		inv := f.vcsInventory(t, &f.p.ID, nil)
		var code int
		var body []byte
		holder := holdRow(t, f.db, "ansible_inventories", inv.ID, "credential_id = ?", aws)
		done := inBackground(func() { code, body = f.editSource(t, editor, inv.ID, "branch") })
		holder.commitBehind(t, f.db, done)
		assertStatus(t, "another branch for an inventory that got a credential meanwhile", code, body, http.StatusForbidden)
	})
}

// memberWith is a user of the organization whose one team has the organization access given.
func (f *inventoryCredentialFixture) memberWith(t *testing.T, access *models.TeamOrganizationAccess) uuid.UUID {
	t.Helper()
	user := f.member(t, nil)
	var membership models.TeamMember
	if err := f.db.First(&membership, "user_id = ?", user).Error; err != nil {
		t.Fatal(err)
	}
	access.ID, access.TeamID = uuid.New(), membership.TeamID
	if err := f.db.Create(access).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

// AC-03: each subject is judged by its own rights.
func TestInventoryCredential_ScopedCallers(t *testing.T) {
	f := setupInventoryCredential(t)
	aws := f.byType[models.CredentialTypeAWSAccessKey]
	withRead := func() *models.TeamOrganizationAccess {
		return &models.TeamOrganizationAccess{ManageAnsibleInventories: true, ReadAnsibleCredentials: true}
	}
	withoutRead := func() *models.TeamOrganizationAccess {
		return &models.TeamOrganizationAccess{ManageAnsibleInventories: true}
	}
	for _, tt := range []struct {
		name, who string
		allowed   bool
	}{
		{"a session user", f.memberWith(t, withRead()).String(), true},
		{"a key of the project whose owner may use credentials", f.projectKey(t, f.memberWith(t, withRead()), f.p, "write"), true},
		{"a key of the project whose owner may not", f.projectKey(t, f.memberWith(t, withoutRead()), f.p, "write"), false},
		{"a key of another project whose owner manages the organization", f.projectKey(t, f.owner.ID, f.q, "write"), false},
		{"a team key with credential read", f.teamKey(t, withRead(), nil), true},
		{"a team key without it, minted by an owner of the organization", f.teamKey(t, withoutRead(), nil), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want := http.StatusForbidden
			if tt.allowed {
				want = http.StatusOK
			}
			inv := f.vcsInventory(t, &f.p.ID, nil)
			code, body := f.patch(t, tt.who, inv.ID, nil, map[string]uuid.UUID{"credential": aws})
			assertStatus(t, "attaching", code, body, want)
			if got := f.stored(t, inv.ID).CredentialID != nil; got != tt.allowed {
				t.Errorf("the credential is attached = %t, want %t", got, tt.allowed)
			}
			holds := f.vcsInventory(t, &f.p.ID, &aws)
			code, body = f.editSource(t, tt.who, holds.ID, "branch")
			assertStatus(t, "another branch", code, body, want)
			if got := f.stored(t, holds.ID).VCSBranch == "elsewhere"; got != tt.allowed {
				t.Errorf("the branch changed = %t, want %t", got, tt.allowed)
			}
		})
	}
}

// AC-04: what an inventory may not have, and which credential it may not name.
func TestInventoryCredential_Refusals(t *testing.T) {
	f := setupInventoryCredential(t)
	owner := f.owner.ID.String()
	aws, ssh := f.byType[models.CredentialTypeAWSAccessKey], uuid.MustParse(f.credentialP)
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "invcred-" + f.sfx, OrganizationScoped: true}
	binding := &models.IdentityBinding{ID: uuid.New(), OrganizationID: f.org.ID, AgentPoolID: pool.ID, Name: "invcred-" + f.sfx, Mechanism: "aws", ServiceAccount: "jobs"}
	for _, row := range []any{pool, binding} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventory{}).Where("identity_binding_id = ?", binding.ID).Update("identity_binding_id", nil)
		if err := f.db.Delete(&models.IdentityBinding{}, "id = ?", binding.ID).Error; err != nil {
			t.Errorf("removing the binding: %v", err)
		}
	})
	inventory := func(change func(*models.AnsibleInventory)) *models.AnsibleInventory {
		inv := f.vcsInventory(t, &f.p.ID, nil)
		change(inv)
		if err := f.db.Omit("Organization", "Project").Save(inv).Error; err != nil {
			t.Fatal(err)
		}
		return inv
	}
	none := func(*models.AnsibleInventory) {}
	ofType := func(typ models.InventoryType) func(*models.AnsibleInventory) {
		return func(inv *models.AnsibleInventory) { inv.Type = typ }
	}
	for _, tt := range []struct {
		name       string
		inventory  *models.AnsibleInventory
		attrs      map[string]any
		credential *uuid.UUID
	}{
		{"a static inventory", inventory(ofType(models.InventoryTypeStatic)), nil, &aws},
		{"a constructed inventory", inventory(ofType(models.InventoryTypeConstructed)), nil, &aws},
		{"an SSH credential", inventory(none), nil, &ssh},
		{"an inventory with its own identity binding", inventory(func(inv *models.AnsibleInventory) { inv.IdentityBindingID = &binding.ID }), nil, &aws},
		{"both in one request", inventory(none), map[string]any{"identity-binding-id": binding.ID.String()}, &aws},
		{"a binding for an inventory with a credential", inventory(func(inv *models.AnsibleInventory) { inv.CredentialID = &aws }), map[string]any{"identity-binding-id": binding.ID.String()}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := f.stored(t, tt.inventory.ID)
			rel := map[string]uuid.UUID{}
			if tt.credential != nil {
				rel["credential"] = *tt.credential
			}
			code, body := f.patch(t, owner, tt.inventory.ID, tt.attrs, rel)
			assertStatus(t, "PATCH", code, body, http.StatusUnprocessableEntity)
			f.assertUnchanged(t, before)
		})
	}
	t.Run("on create", func(t *testing.T) {
		for name, tt := range map[string]struct {
			attrs      map[string]any
			credential uuid.UUID
		}{
			"a static inventory": {map[string]any{"inventory-type": "static"}, aws},
			"an SSH credential":  {nil, ssh},
			"both":               {map[string]any{"identity-binding-id": binding.ID.String()}, aws},
		} {
			code, body := f.create(t, owner, tt.attrs, map[string]uuid.UUID{"credential": tt.credential})
			assertStatus(t, name, code, body, http.StatusUnprocessableEntity)
		}
	})
	t.Run("the binding in exchange for the credential", func(t *testing.T) {
		inv := inventory(func(inv *models.AnsibleInventory) { inv.CredentialID = &aws })
		code, body := f.patch(t, owner, inv.ID, map[string]any{"identity-binding-id": binding.ID.String()}, map[string]uuid.UUID{"credential": uuid.Nil})
		assertStatus(t, "a binding without the credential", code, body, http.StatusOK)
		code, body = f.patch(t, owner, inv.ID, map[string]any{"identity-binding-id": ""}, map[string]uuid.UUID{"credential": aws})
		assertStatus(t, "the credential without a binding", code, body, http.StatusOK)
	})
	t.Run("one answer for a credential the inventory may not name", func(t *testing.T) {
		var foreign models.AnsibleInventory
		if err := f.db.First(&foreign, "id = ?", f.foreignInventory).Error; err != nil {
			t.Fatal(err)
		}
		ofProject, ofOrganization := f.vcsInventory(t, &f.p.ID, nil), f.vcsInventory(t, nil, nil)
		var answers []string
		for name, tt := range map[string]struct {
			inventory  *models.AnsibleInventory
			credential uuid.UUID
		}{
			"of another organization":                          {ofProject, f.credential(t, foreign.OrganizationID, nil, models.CredentialTypeAWSAccessKey)},
			"of another project":                               {ofProject, f.credential(t, f.org.ID, &f.q.ID, models.CredentialTypeAWSAccessKey)},
			"a project's, on an organization-scoped inventory": {ofOrganization, aws},
			"that does not exist":                              {ofProject, uuid.New()},
			"of another project and another type":              {ofProject, f.credential(t, f.org.ID, &f.q.ID, models.CredentialTypeGCP)},
		} {
			before := f.stored(t, tt.inventory.ID)
			code, body := f.patch(t, owner, tt.inventory.ID, nil, map[string]uuid.UUID{"credential": tt.credential})
			assertStatus(t, "a credential "+name, code, body, http.StatusBadRequest)
			f.assertUnchanged(t, before)
			answers = append(answers, string(body))
		}
		if slices.Sort(answers); answers[0] != answers[len(answers)-1] || !strings.Contains(answers[0], "credential not found") {
			t.Errorf("the answers differ: %q", answers)
		}
		code, body := f.patch(t, owner, ofOrganization.ID, nil, map[string]uuid.UUID{"credential": f.credential(t, f.org.ID, nil, models.CredentialTypeAWSAccessKey)})
		assertStatus(t, "the organization's credential on its inventory", code, body, http.StatusOK)
	})
}

// AC-12: without the credential the next sync runs and carries nothing of it.
func TestInventoryCredential_AfterDeleteOrDetach(t *testing.T) {
	f := setupInventoryCredential(t)
	owner := f.owner.ID.String()
	items := ansiblesvc.NewWorkItemService(f.db, nil)
	for _, typ := range []models.CredentialType{models.CredentialTypeAWSAccessKey, models.CredentialTypeGCP} {
		for how, remove := range map[string]func(t *testing.T, inventory, credential uuid.UUID) (int, []byte){
			"detached": func(t *testing.T, inventory, _ uuid.UUID) (int, []byte) {
				return f.patch(t, owner, inventory, nil, map[string]uuid.UUID{"credential": uuid.Nil})
			},
			"deleted": func(t *testing.T, _, credential uuid.UUID) (int, []byte) {
				return f.as(t, owner, http.MethodDelete, "/ansible/credentials/"+credential.String(), nil)
			},
		} {
			t.Run(string(typ)+" "+how, func(t *testing.T) {
				credential := f.credential(t, f.org.ID, &f.p.ID, typ)
				inv := f.vcsInventory(t, &f.p.ID, &credential)
				if code, body := remove(t, inv.ID, credential); code != http.StatusOK && code != http.StatusNoContent {
					t.Fatalf("removing the credential = %d (%s)", code, body)
				}
				f.assertCredential(t, inv.ID, uuid.Nil)
				now := f.stored(t, inv.ID)
				if _, err := items.RequestInventorySync(t.Context(), &now, "manual"); err != nil {
					t.Fatal(err)
				}
				item, art := f.claimedSync(t, inv.ID)
				if art.Inventory != nil || art.Clone == nil {
					t.Errorf("the next sync carries %+v, want its clone and no credential", art.Inventory)
				}
				// The value that was the credential's secret is an ordinary value now.
				f.completes(t, item, `{"_meta":{"hostvars":{"web1":{"was":"marker-secret"}}},"all":{"children":["web"]},"web":{"hosts":["web1"]}}`, "web1")
			})
		}
	}
}

// A relationship that neither is left out, nor clears, nor names a credential in full is refused at the
// member that is wrong, on both routes, and changes nothing (#1320, D2).
func TestInventoryCredential_MalformedRelationship(t *testing.T) {
	f := setupInventoryCredential(t)
	owner := f.owner.ID.String()
	aws := f.byType[models.CredentialTypeAWSAccessKey]
	const at = "/data/relationships/credential"
	for name, tt := range map[string]struct {
		relationship any
		pointer      string
	}{
		"null":             {nil, at},
		"no data":          {map[string]any{}, at},
		"empty data":       {map[string]any{"data": map[string]any{}}, at + "/data/type"},
		"no id":            {map[string]any{"data": map[string]any{"type": "ansible-credentials"}}, at + "/data/id"},
		"an empty id":      {map[string]any{"data": map[string]any{"type": "ansible-credentials", "id": ""}}, at + "/data/id"},
		"an id of no UUID": {map[string]any{"data": map[string]any{"type": "ansible-credentials", "id": "aws"}}, at + "/data/id"},
		"the nil UUID":     {map[string]any{"data": map[string]any{"type": "ansible-credentials", "id": uuid.Nil.String()}}, at + "/data/id"},
		"no type":          {map[string]any{"data": map[string]any{"id": aws.String()}}, at + "/data/type"},
		"another type":     {map[string]any{"data": map[string]any{"type": "credentials", "id": aws.String()}}, at + "/data/type"},
	} {
		t.Run(name, func(t *testing.T) {
			refused := func(what string, code int, body []byte) {
				t.Helper()
				var doc struct {
					Errors []struct{ Source struct{ Pointer string } }
				}
				if err := json.Unmarshal(body, &doc); err != nil || code != http.StatusBadRequest || len(doc.Errors) != 1 || doc.Errors[0].Source.Pointer != tt.pointer {
					t.Errorf("%s = %d (%s), want 400 at %s", what, code, body, tt.pointer)
				}
			}
			send := func(attrs map[string]any, relationships map[string]uuid.UUID, method, path string) (int, []byte) {
				document := inventoryDocument(attrs, relationships)
				document["data"].(map[string]any)["relationships"].(map[string]any)["credential"] = tt.relationship
				return f.as(t, owner, method, path, document)
			}
			inv := f.vcsInventory(t, &f.p.ID, &aws)
			before := f.stored(t, inv.ID)
			code, body := send(map[string]any{"description": "edited"}, nil, http.MethodPatch, "/ansible/inventories/"+inv.ID.String())
			refused("PATCH", code, body)
			f.assertUnchanged(t, before)
			created := "invcred-" + uuid.NewString()[:8]
			code, body = send(map[string]any{"name": created, "inventory-type": "vcs", "vcs-repository": "acme/inventories", "vcs-branch": "main", "inventory-path": "aws_ec2.yml"},
				map[string]uuid.UUID{"vcs-connection": f.conn, "project": f.p.ID}, http.MethodPost, "/organizations/"+f.org.Name+"/ansible/inventories")
			refused("POST", code, body)
			var n int64
			if err := f.db.Model(&models.AnsibleInventory{}).Where("organization_id = ? AND name = ?", f.org.ID, created).Count(&n).Error; err != nil || n != 0 {
				t.Errorf("the refused create stored %d inventories, %v", n, err)
			}
		})
	}
}

// A credential is approved for the repository its inventory names at that moment, by the identifier the
// VCS provider gave the repository. Every write that puts the credential to another use looks it up
// again, and no other write does.
func TestInventoryCredential_ApprovedRepository(t *testing.T) {
	f := setupInventoryCredential(t)
	owner, aws := f.owner.ID.String(), f.byType[models.CredentialTypeAWSAccessKey]
	attach := map[string]uuid.UUID{"credential": aws}
	approved := func(t *testing.T, id uuid.UUID, want string) {
		t.Helper()
		if got := f.stored(t, id).CredentialRepositoryID; got != want {
			t.Errorf("the credential is approved for the repository %q, want %q", got, want)
		}
	}
	code, body := f.create(t, owner, nil, attach)
	var created struct{ Data struct{ ID uuid.UUID } }
	if code != http.StatusCreated || json.Unmarshal(body, &created) != nil {
		t.Fatalf("create = %d (%s)", code, body)
	}
	approved(t, created.Data.ID, "id of acme/inventories")

	inv := f.vcsInventory(t, &f.p.ID, nil).ID
	for _, step := range []struct {
		name          string
		attrs         map[string]any
		relationships map[string]uuid.UUID
		asked         int
		want          string
	}{
		{"attach", nil, attach, 1, "id of acme/inventories"},
		{"an edit of something else", map[string]any{"description": "edited"}, nil, 0, "id of acme/inventories"},
		{"the same credential and source again", map[string]any{"vcs-repository": "acme/inventories"}, attach, 0, "id of acme/inventories"},
		{"another repository", map[string]any{"vcs-repository": "acme/others", "vcs-branch": "main"}, nil, 1, "id of acme/others"},
		{"detach", nil, map[string]uuid.UUID{"credential": uuid.Nil}, 0, ""},
	} {
		before := f.repositories.asked
		if code, body := f.patch(t, owner, inv, step.attrs, step.relationships); code != http.StatusOK {
			t.Fatalf("%s = %d (%s)", step.name, code, body)
		}
		if asked := f.repositories.asked - before; asked != step.asked {
			t.Errorf("%s asked the provider %d times, want %d", step.name, asked, step.asked)
		}
		approved(t, inv, step.want)
	}

	f.repositories.down = true
	if code, body := f.patch(t, owner, inv, nil, attach); code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "The repository acme/others could not be read from its VCS provider") {
		t.Errorf("attaching while the provider is down = %d (%s)", code, body)
	}
	f.assertCredential(t, inv, uuid.Nil)
	if code, body := f.create(t, owner, nil, attach); code != http.StatusUnprocessableEntity {
		t.Errorf("creating while the provider is down = %d (%s)", code, body)
	}
}

func TestInventoryCredential_GenericGit(t *testing.T) {
	f := setupInventoryCredential(t)
	f.conn = uuid.New()
	conn := &models.VCSConnection{ID: f.conn, OrganizationID: f.org.ID, Provider: models.VCSProviderGit, AccountName: "invcred-" + f.conn.String()[:8]}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatalf("storing a Generic Git connection: %v", err)
	}
	inv := f.vcsInventory(t, &f.p.ID, nil).ID
	attach := map[string]uuid.UUID{"credential": f.byType[models.CredentialTypeAWSAccessKey]}
	code, body := f.patch(t, f.owner.ID.String(), inv, nil, attach)
	const detail = "A Generic Git connection can't approve a repository for a credential. Use an identity binding or connect through the GitHub or Azure DevOps integration."
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), detail) {
		t.Errorf("attaching a credential on Generic Git = %d (%s), want 422 with %q", code, body, detail)
	}
	stored := f.stored(t, inv)
	if stored.CredentialID != nil || stored.CredentialRepositoryID != "" {
		t.Errorf("the refused write stored credential %v with repository approval %q", stored.CredentialID, stored.CredentialRepositoryID)
	}
}
