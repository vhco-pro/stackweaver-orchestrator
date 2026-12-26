// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A vault credential's vault ID: set when the credential is created, returned by every read of it, and
// never changed afterwards (#1284).
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCredentialVaultID

//go:build integration

package ansible

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

const vaultIDUnchangeable = "A credential's vault ID cannot be changed. Create a new credential with the vault ID you need."

// showsVaultID checks that an answer's attributes carry the member vault-id with the value want. An
// absent member and an empty one are different answers.
func showsVaultID(t *testing.T, where string, attributes map[string]json.RawMessage, want string) {
	t.Helper()
	raw, present := attributes["vault-id"]
	if !present {
		t.Errorf("%s has no member vault-id", where)
		return
	}
	var got *string
	if err := json.Unmarshal(raw, &got); err != nil || got == nil || *got != want {
		t.Errorf("%s: vault-id = %s, want %q", where, raw, want)
	}
}

// listed is the credential's attributes in the organization's credential list.
func (f *connectionSettingsFixture) listed(t *testing.T, id string) map[string]json.RawMessage {
	t.Helper()
	answer := f.send(t, false, http.MethodGet, f.collection, nil)
	var doc struct {
		Data []struct {
			ID         string                     `json:"id"`
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(answer.body), &doc); err != nil || answer.code != http.StatusOK {
		t.Fatalf("listing credentials = %d %s (%v)", answer.code, answer.body, err)
	}
	for _, credential := range doc.Data {
		if credential.ID == id {
			return credential.Attributes
		}
	}
	t.Fatalf("the list has no credential %s: %s", id, answer.body)
	return nil
}

func TestCredentialVaultID_CreateAndRead(t *testing.T) {
	f := setupConnectionSettings(t)
	tests := []struct {
		name           string
		credentialType string
		attributes     map[string]any
		want           string
	}{
		{"labelled vault", "vault", map[string]any{"vault-password": "p", "vault-id": "prod"}, "prod"},
		{"vault without the member", "vault", map[string]any{"vault-password": "p"}, ""},
		{"vault with null", "vault", map[string]any{"vault-password": "p", "vault-id": nil}, ""},
		{"vault with an empty string", "vault", map[string]any{"vault-password": "p", "vault-id": ""}, ""},
		{"ssh without the member", "ssh", map[string]any{"username": "deploy"}, ""},
		{"ssh with null", "ssh", map[string]any{"vault-id": nil}, ""},
		{"ssh with an empty string", "ssh", map[string]any{"vault-id": ""}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			created := f.create(t, tt.credentialType, tt.attributes)
			showsVaultID(t, "the create response", created.attributes, tt.want)
			read := f.send(t, false, http.MethodGet, "/ansible/credentials/"+created.id, nil)
			showsVaultID(t, "the single read", read.attributes, tt.want)
			showsVaultID(t, "the list", f.listed(t, created.id), tt.want)
			if got := f.row(t, created.id).VaultID; got != tt.want {
				t.Errorf("stored vault ID = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCredentialVaultID_RefusesAnInvalidValue(t *testing.T) {
	f := setupConnectionSettings(t)
	refused := []struct {
		name           string
		credentialType string
		vaultID        any
		detail         string
	}{
		{"at sign", "vault", "a@b", "vault-id must not contain @"},
		{"control character", "vault", "a\tb", "vault-id must not contain a control character"},
		{"leading white space", "vault", " prod", "vault-id must not start or end with white space"},
		{"trailing white space", "vault", "prod ", "vault-id must not start or end with white space"},
		{"101 characters", "vault", strings.Repeat("a", 101), "vault-id must be at most 100 characters"},
		{"number", "vault", 7, "vault-id must be a string or null"},
		{"object", "vault", map[string]any{"id": "prod"}, "vault-id must be a string or null"},
		{"ssh credential", "ssh", "prod", "vault-id applies only to vault credentials"},
		{"registry credential", "registry", "prod", "vault-id applies only to vault credentials"},
		{"number on an ssh credential", "ssh", 7, "vault-id must be a string or null"},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			attributes := f.named(tt.credentialType, map[string]any{"vault-id": tt.vaultID})
			f.refuses(t, http.MethodPost, f.collection, attributes, "vault-id", tt.detail)
			var n int64
			if err := f.db.Model(&models.AnsibleCredential{}).
				Where("organization_id = ? AND name = ?", f.org, attributes["name"]).Count(&n).Error; err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Errorf("the refused create left %d credentials of its name", n)
			}
		})
	}

	for _, vaultID := range []string{strings.Repeat("a", 100), "-a,b/c"} {
		created := f.create(t, "vault", map[string]any{"vault-password": "p", "vault-id": vaultID})
		read := f.send(t, false, http.MethodGet, "/ansible/credentials/"+created.id, nil)
		showsVaultID(t, "the read of an accepted boundary value", read.attributes, vaultID)
	}
}

func TestCredentialVaultID_CannotBeChanged(t *testing.T) {
	f := setupConnectionSettings(t)
	for _, tt := range []struct {
		name, stored string
		refused      []any
	}{
		{"labelled", "prod", []any{"dev", "", "PROD"}},
		{"unlabelled", "", []any{"dev"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			created := f.create(t, "vault", map[string]any{
				"vault-password": "p", "vault-id": tt.stored, "description": "before",
			})
			path := "/ansible/credentials/" + created.id
			for _, vaultID := range tt.refused {
				f.refuses(t, http.MethodPatch, path,
					map[string]any{"vault-id": vaultID, "description": "after", "vault-password": "other"},
					"vault-id", vaultIDUnchangeable)
			}
			f.refuses(t, http.MethodPatch, path, map[string]any{"vault-id": 7, "description": "after"},
				"vault-id", "vault-id must be a string or null")

			for _, accepted := range []map[string]any{
				{"vault-id": tt.stored, "description": "repeats the stored value"},
				{"vault-id": nil, "description": "sends null"},
				{"description": "omits the member"},
			} {
				answer := f.send(t, false, http.MethodPatch, path, accepted)
				if answer.code != http.StatusOK {
					t.Errorf("an update that %s = %d %s, want 200", accepted["description"], answer.code, answer.body)
					continue
				}
				showsVaultID(t, "the update response", answer.attributes, tt.stored)
				if row := f.row(t, created.id); row.VaultID != tt.stored || row.Description != accepted["description"] {
					t.Errorf("an update that %s stored vault ID %q and description %q", accepted["description"], row.VaultID, row.Description)
				}
			}
		})
	}

	t.Run("another type", func(t *testing.T) {
		created := f.create(t, "ssh", map[string]any{"username": "deploy"})
		path := "/ansible/credentials/" + created.id
		before := f.row(t, created.id)
		f.refuses(t, http.MethodPatch, path, map[string]any{"vault-id": "prod"}, "vault-id", vaultIDUnchangeable)
		if after := f.row(t, created.id); !reflect.DeepEqual(after, before) {
			t.Errorf("the refused update changed the row from %+v to %+v", before, after)
		}
		if answer := f.send(t, false, http.MethodPatch, path, map[string]any{"vault-id": ""}); answer.code != http.StatusOK {
			t.Errorf("an update that repeats the empty vault ID = %d %s, want 200", answer.code, answer.body)
		}
	})
}

// post sends a document to the fixture's router and decodes the answer into out.
func (f *connectionSettingsFixture) post(t *testing.T, path string, document map[string]any, want int, out any) string {
	t.Helper()
	body, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("POST %s = %d %s, want %d", path, rec.Code, rec.Body, want)
	}
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("POST %s answered %s: %v", path, rec.Body, err)
		}
	}
	return rec.Body.String()
}

// resourceID reads the identity of a created resource.
type resourceID struct {
	Data struct {
		ID string `json:"id"`
	} `json:"data"`
}

// serveTemplates adds the template routes the test drives to the fixture's router.
func (f *connectionSettingsFixture) serveTemplates() {
	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	playbookRepo, templateRepo := repository.NewAnsiblePlaybookRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db)
	jobRepo := repository.NewAnsibleJobRepository(f.db)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo)
	// No queue: a launch stores the job and dispatches nothing.
	jobService := ansiblesvc.NewJobService(jobRepo, playbookRepo, repository.NewAnsibleInventoryRepository(f.db), templateRepo, projectRepo, nil)
	jobService.SetOrganizationRepo(orgRepo)
	templates := NewPlaybookHandler(
		playbookRepo, templateRepo, jobRepo, repository.NewAnsibleScheduleRepository(f.db), projectRepo, orgRepo,
		authService, rbacService, nil, nil, repository.NewVCSConnectionRepository(f.db), jobService,
	)
	templates.SetCredentialRepo(repository.NewAnsibleCredentialRepository(f.db))
	f.router.POST("/ansible/job-templates/:id/credentials", templates.AttachTemplateCredential)
	jobs := NewJobHandler(jobService, projectRepo, orgRepo, templateRepo, authService, rbacService)
	f.router.POST("/ansible/job-templates/:id/launch", jobs.LaunchFromTemplate)
}

// servedVaults claims the job for a launcher of the organization, mints the job's token as that
// launcher and returns the vaults its artifacts hold, read with the token.
func (f *connectionSettingsFixture) servedVaults(t *testing.T, jobID string) []runnercontract.Vault {
	t.Helper()
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org, Name: "vaultid-pool-" + f.sfx, OrganizationScoped: true}
	heartbeat := time.Now().Add(24 * time.Hour) // no monitor of a neighbouring test takes it for lost
	runner := &models.Runner{
		ID: uuid.New(), OrganizationID: &f.org, AgentPoolID: &pool.ID, Name: "vaultid-runner-" + f.sfx,
		Status: models.RunnerStatusOnline, AnsibleVersion: "2.16.0", MaxConcurrentJobs: 1, LastHeartbeatAt: &heartbeat,
	}
	if err := f.db.Create(pool).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AgentPool{}, "id = ?", pool.ID) })
	if err := f.db.Create(runner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.Runner{}, "id = ?", runner.ID) })
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", jobID).Updates(map[string]any{
		"status": models.AnsibleJobStatusRunning, "runner_id": runner.ID, "agent_pool_id": pool.ID,
	}).Error; err != nil {
		t.Fatal(err)
	}

	secrets, err := crypto.NewCryptoService([]byte(connectionSettingsKey))
	if err != nil {
		t.Fatal(err)
	}
	tokens := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	runnerRepo := repository.NewRunnerRepository(f.db)
	h := handlers.NewRunnerAgentHandlerWithRepos(
		runnerRepo, repository.NewRunnerJobExecutionRepository(f.db), repository.NewAgentPoolRepository(f.db), tokens,
		repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db), nil,
		repository.NewAnsibleCredentialRepository(f.db), nil, nil, nil, secrets, nil, storagetest.NewMemory(), f.db,
	)
	key := &models.APIKey{
		Scopes:         models.StringArray{"runner:" + runner.ID.String() + ":heartbeat", "runner:" + runner.ID.String() + ":jobs"},
		OrganizationID: &f.org, AgentPoolID: &pool.ID,
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("auth_method", "api_key")
		c.Set("api_key", key)
		c.Next()
	})
	authed := router.Group("/api/v2/runner", middleware.RunnerAuth(runnerRepo, nil))
	authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
	authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
	call := func(method, path string, out any) {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, "/api/v2/runner/jobs/"+jobID+path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s = %d %s, want 200", method, path, rec.Code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}

	var token runnercontract.JobToken
	call(http.MethodPost, "/token", &token)
	if key, err = tokens.VerifyAPIKey(token.Token); err != nil {
		t.Fatalf("the job token does not verify: %v", err)
	}
	t.Cleanup(func() { f.db.Delete(&models.APIKey{}, "id = ?", key.ID) })
	var artifacts runnercontract.AnsibleArtifacts
	call(http.MethodGet, "/artifacts", &artifacts)
	return artifacts.Vaults
}

func TestCredentialVaultID_TwoVaultsOnOneTemplate(t *testing.T) {
	f := setupConnectionSettings(t)
	f.serveTemplates()

	// Organization-wide credentials, so that a template of any project may use them.
	vault := func(vaultID, password string) string {
		var created resourceID
		f.post(t, f.collection, map[string]any{"data": map[string]any{
			"type":          "ansible-credentials",
			"attributes":    f.named("vault", map[string]any{"vault-id": vaultID, "vault-password": password}),
			"relationships": map[string]any{"project": map[string]any{"data": nil}},
		}}, http.StatusCreated, &created)
		return created.Data.ID
	}
	identifier := func(id string) map[string]any {
		return map[string]any{"data": map[string]any{"type": "ansible-credentials", "id": id}}
	}
	template := "/ansible/job-templates/" + f.template(t).String()
	f.post(t, template+"/credentials", identifier(vault("prod", "first-password")), http.StatusCreated, nil)
	f.post(t, template+"/credentials", identifier(vault("dev", "second-password")), http.StatusCreated, nil)
	conflict := f.post(t, template+"/credentials", identifier(vault("prod", "third-password")), http.StatusConflict, nil)
	if want := `a vault credential with vault ID \"prod\" is already attached`; !strings.Contains(conflict, want) {
		t.Errorf("the third attach answered %s, want %s", conflict, want)
	}

	// Ansible knows an unlabelled password as the vault "default".
	other := "/ansible/job-templates/" + f.template(t).String()
	f.post(t, other+"/credentials", identifier(vault("", "unlabelled")), http.StatusCreated, nil)
	f.post(t, other+"/credentials", identifier(vault("default", "labelled")), http.StatusConflict, nil)

	t.Cleanup(func() { f.db.Delete(&models.AnsibleJob{}, "project_id = ?", f.project) })
	var job resourceID
	f.post(t, template+"/launch", map[string]any{}, http.StatusCreated, &job)

	got := map[string]string{}
	vaults := f.servedVaults(t, job.Data.ID)
	for _, vault := range vaults {
		got[vault.VaultID] = vault.Password
	}
	if want := map[string]string{"prod": "first-password", "dev": "second-password"}; len(vaults) != 2 || !maps.Equal(got, want) {
		t.Errorf("the job is served %d vaults, %v, want %v", len(vaults), got, want)
	}
}
