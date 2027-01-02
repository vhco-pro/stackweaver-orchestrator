// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What GET /api/v2/runner/jobs/:id/artifacts sends for a job with an Azure credential (#928).
// azure.azcollection discards an environment credential without a subscription for a module that
// needs one, so the credential's subscription ID travels with it when one is set, and no empty
// value is sent when it is not: an empty variable would hide the launcher's own.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is created under
// a unique name and removed by primary key. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestRunnerJobArtifacts_AzureCredential

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/oidc"
)

func TestRunnerJobArtifacts_AzureCredential(t *testing.T) {
	f := setupAgentPrepFixture(t)
	cryptoService, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("creating the crypto service: %v", err)
	}
	inventoryRepo := repository.NewAnsibleInventoryRepository(f.db)
	h := &RunnerAgentHandler{
		db:               f.db,
		ansibleJobRepo:   repository.NewAnsibleJobRepository(f.db),
		inventoryRepo:    inventoryRepo,
		credentialRepo:   repository.NewAnsibleCredentialRepository(f.db),
		cryptoService:    cryptoService,
		inventoryService: ansible.NewInventoryService(inventoryRepo, repository.NewOrganizationRepository(f.db)),
	}
	router := f.router(func(authed *gin.RouterGroup) {
		authed.GET("/jobs/:id/artifacts", h.GetJobArtifacts)
	})

	// attach stores a credential and links it to the job. The link goes first when the test ends,
	// then the credential, then the job.
	attach := func(t *testing.T, job *models.AnsibleJob, credential *models.AnsibleCredential) {
		t.Helper()
		if err := f.db.Create(credential).Error; err != nil {
			t.Fatalf("seeding a credential: %v", err)
		}
		t.Cleanup(func() {
			if err := f.db.Where("id = ?", credential.ID).Delete(&models.AnsibleCredential{}).Error; err != nil {
				t.Errorf("deleting credential %s: %v", credential.ID, err)
			}
		})
		if err := f.db.Exec("INSERT INTO ansible_job_credentials (ansible_job_id, ansible_credential_id) VALUES (?, ?)", job.ID, credential.ID).Error; err != nil {
			t.Fatalf("writing the job credential row: %v", err)
		}
		t.Cleanup(func() {
			if err := f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_job_id = ? AND ansible_credential_id = ?", job.ID, credential.ID).Error; err != nil {
				t.Errorf("deleting the link of credential %s: %v", credential.ID, err)
			}
		})
	}

	for subscription, cloud := range map[string]string{"33333333-3333-3333-3333-333333333333": "AzureChinaCloud", "": ""} {
		t.Run("subscription "+subscription, func(t *testing.T) {
			credential := &models.AnsibleCredential{
				ID: uuid.New(), OrganizationID: f.orgA, Name: "artazure-" + uuid.NewString()[:8],
				Type: models.CredentialTypeAzure, AzureClientID: "11111111-1111-1111-1111-111111111111",
				AzureSubscriptionID: subscription, AzureCloudEnvironment: cloud,
			}
			job := f.seedJob(t, nil, nil)
			attach(t, job, credential)

			env, _ := getArtifactsAnnouncing(t, router, job.ID, "")["environment_vars"].(map[string]any)
			if env["AZURE_CLIENT_ID"] != credential.AzureClientID {
				t.Fatalf("AZURE_CLIENT_ID = %v, want the credential's", env["AZURE_CLIENT_ID"])
			}
			for _, name := range []string{"AZURE_SUBSCRIPTION_ID", "ARM_SUBSCRIPTION_ID"} {
				got, set := env[name]
				if set != (subscription != "") || (set && got != subscription) {
					t.Errorf("%s = %v (set %v), want %q", name, got, set, subscription)
				}
			}
			if got, set := env["AZURE_CLOUD_ENVIRONMENT"]; set != (cloud != "") || (set && got != cloud) {
				t.Errorf("AZURE_CLOUD_ENVIRONMENT = %v (set %v), want %q", got, set, cloud)
			}
		})
	}

	// A direct launch accepts two Azure credentials. The job gets the last one whole: a value of the
	// first must not travel with the second's service principal, or a task runs in the wrong subscription.
	t.Run("two credentials", func(t *testing.T) {
		full := &models.AnsibleCredential{
			ID: uuid.MustParse("00000000-0000-4000-8000-" + uuid.NewString()[24:]), OrganizationID: f.orgA, Name: "artazure-" + uuid.NewString()[:8],
			Type: models.CredentialTypeAzure, AzureTenantID: "22222222-2222-2222-2222-222222222222",
			AzureClientID: "11111111-1111-1111-1111-111111111111", AzureSubscriptionID: "33333333-3333-3333-3333-333333333333",
			AzureCloudEnvironment: "AzureUSGovernment",
		}
		if full.AzureClientSecret, err = cryptoService.Encrypt("first"); err != nil {
			t.Fatal(err)
		}
		last := &models.AnsibleCredential{
			ID: uuid.MustParse("ffffffff-ffff-4fff-bfff-" + uuid.NewString()[24:]), OrganizationID: f.orgA, Name: "artazure-" + uuid.NewString()[:8],
			Type: models.CredentialTypeAzure, AzureClientID: "55555555-5555-5555-5555-555555555555",
		}
		job := f.seedJob(t, nil, nil)
		attach(t, job, full)
		attach(t, job, last)

		env, _ := getArtifactsAnnouncing(t, router, job.ID, "")["environment_vars"].(map[string]any)
		if env["AZURE_CLIENT_ID"] != last.AzureClientID {
			t.Fatalf("AZURE_CLIENT_ID = %v, want the last credential's", env["AZURE_CLIENT_ID"])
		}
		for _, name := range []string{"AZURE_TENANT_ID", "AZURE_TENANT", "AZURE_CLIENT_SECRET", "AZURE_SECRET", "AZURE_SUBSCRIPTION_ID", "ARM_SUBSCRIPTION_ID", "AZURE_CLOUD_ENVIRONMENT"} {
			if _, set := env[name]; set {
				t.Errorf("%s comes from the first credential", name)
			}
		}
	})

	// With several credentials attached, one without a client ID must not fall back to the
	// organization's Azure identity: the job would run in a subscription nobody chose for it.
	t.Run("two credentials, the last without a client ID", func(t *testing.T) {
		t.Setenv("DEV_INSECURE_KEY", "1")
		signingKey, err := oidc.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		identity := &models.AzureOIDCConfiguration{
			ClientID: "az-" + uuid.NewString()[:8], SubscriptionID: "organization-subscription", TenantID: "tenant", OrganizationID: f.orgA,
		}
		if err := f.db.Create(identity).Error; err != nil {
			t.Fatalf("seeding the organization's Azure identity: %v", err)
		}
		t.Cleanup(func() {
			if err := f.db.Where("id = ?", identity.ID).Delete(&models.AzureOIDCConfiguration{}).Error; err != nil {
				t.Errorf("deleting the organization's Azure identity: %v", err)
			}
		})
		h.SetOIDCServices(repository.NewAzureOIDCConfigurationRepository(f.db), nil, nil, nil,
			oidc.NewTokenService(signingKey, "https://stackweaver.example.com"))

		job := f.seedJob(t, nil, nil)
		attach(t, job, &models.AnsibleCredential{
			ID: uuid.MustParse("00000000-0000-4000-8000-" + uuid.NewString()[24:]), OrganizationID: f.orgA, Name: "artazure-" + uuid.NewString()[:8],
			Type: models.CredentialTypeAzure, AzureClientID: "11111111-1111-1111-1111-111111111111", AzureSubscriptionID: "33333333-3333-3333-3333-333333333333",
		})
		attach(t, job, &models.AnsibleCredential{
			ID: uuid.MustParse("ffffffff-ffff-4fff-bfff-" + uuid.NewString()[24:]), OrganizationID: f.orgA, Name: "artazure-" + uuid.NewString()[:8],
			Type: models.CredentialTypeAzure, AzureTenantID: "22222222-2222-2222-2222-222222222222",
		})

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
		req.Header.Set("X-Test-Key", "a1")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "attach only the Azure credential you intend to use, and make sure it has a client ID") {
			t.Errorf("the refusal does not say how to fix the job: %s", rec.Body.String())
		}
	})
}
