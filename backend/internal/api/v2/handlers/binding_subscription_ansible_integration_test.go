// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The subscription an Ansible job gets (#1600, D3, AC-08): an identity and its subscription always
// come from the same place. A job that runs as an Azure binding gets the binding's; one with an Azure
// credential, or with the organization's per-run identity, gets that identity's or none.

//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/oidc"
)

const (
	bindingSubscription      = "aaaaaaaa-0000-4000-8000-00000000000b"
	credentialSubscription   = "aaaaaaaa-0000-4000-8000-00000000000c"
	organizationSubscription = "aaaaaaaa-0000-4000-8000-00000000000f"
	workloadClient           = "bbbbbbbb-0000-4000-8000-000000000001"
)

// withIdentities gives the handler the services a job's identity and credentials are read with.
func (f *workItemRunnerFixture) withIdentities(t *testing.T) {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	key, err := oidc.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	f.h.SetOIDCServices(repository.NewAzureOIDCConfigurationRepository(f.db), repository.NewAWSOIDCConfigurationRepository(f.db),
		repository.NewGCPOIDCConfigurationRepository(f.db), repository.NewVaultOIDCConfigurationRepository(f.db),
		oidc.NewTokenService(key, "https://stackweaver.example.com"))
	if f.h.cryptoService, err = crypto.NewCryptoService(secretVarsTestKey); err != nil {
		t.Fatal(err)
	}
	f.h.credentialRepo = repository.NewAnsibleCredentialRepository(f.db)
}

// organizationAzure gives organization A an Azure configuration for the length of a test.
func (f *workItemRunnerFixture) organizationAzure(t *testing.T) {
	t.Helper()
	cfg := &models.AzureOIDCConfiguration{ClientID: "org-" + uuid.NewString()[:8], SubscriptionID: organizationSubscription, TenantID: "tenant", OrganizationID: f.orgA}
	if err := f.db.Create(cfg).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", cfg.ID).Delete(&models.AzureOIDCConfiguration{}) })
}

// subscriptionBinding is an Azure binding on pool A with a subscription, or none when it is empty.
func (f *workItemRunnerFixture) subscriptionBinding(t *testing.T, subscription string) *models.IdentityBinding {
	t.Helper()
	b := f.binding(t, f.poolA, "sub")
	f.setBindingSubscription(t, b, subscription)
	return b
}

func (f *workItemRunnerFixture) setBindingSubscription(t *testing.T, b *models.IdentityBinding, subscription string) {
	t.Helper()
	if err := f.db.Model(&models.IdentityBinding{}).Where("id = ?", b.ID).Update("azure_subscription_id", subscription).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *workItemRunnerFixture) attachAzureCredential(t *testing.T, job *models.AnsibleJob, cred models.AnsibleCredential) {
	t.Helper()
	cred.ID, cred.OrganizationID, cred.Name, cred.Type = uuid.New(), f.orgA, "sub-cred-"+uuid.NewString()[:8], models.CredentialTypeAzure
	if err := f.db.Create(&cred).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("INSERT INTO ansible_job_credentials (ansible_job_id, ansible_credential_id) VALUES (?, ?)", job.ID, cred.ID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_credential_id = ?", cred.ID)
		f.db.Where("id = ?", cred.ID).Delete(&models.AnsibleCredential{})
	})
}

// wantVariable checks one variable of a job; an empty want is an unset variable.
func wantVariable(t *testing.T, env map[string]string, name, want string) {
	t.Helper()
	if got, set := env[name]; got != want || set != (want != "") {
		t.Errorf("%s = %q (set %v), want %q", name, got, set, want)
	}
}

func TestBindingSubscription_AnsibleJob(t *testing.T) {
	credential := func(client, subscription string) *models.AnsibleCredential {
		return &models.AnsibleCredential{AzureTenantID: "tenant-of-the-credential", AzureClientID: client, AzureSubscriptionID: subscription}
	}
	for _, tt := range []struct {
		name         string
		bound        bool
		subscription string
		organization bool
		credential   *models.AnsibleCredential
		want         string
		// client reports whether the job's variables name an Azure client; as the binding they do not,
		// because its pod does.
		client bool
	}{
		{name: "the binding alone", bound: true, subscription: bindingSubscription, want: bindingSubscription},
		{name: "the binding in an organization with an Azure configuration", bound: true, subscription: bindingSubscription, organization: true, want: bindingSubscription},
		{name: "a binding without a subscription", bound: true, organization: true},
		{name: "a credential with a subscription", bound: true, subscription: bindingSubscription, credential: credential(workloadClient, credentialSubscription), want: credentialSubscription, client: true},
		{name: "a credential without a subscription", bound: true, subscription: bindingSubscription, credential: credential(workloadClient, ""), client: true},
		{name: "a credential without a client or a subscription", bound: true, subscription: bindingSubscription, credential: credential("", "")},
		{name: "the organization's identity", organization: true, want: organizationSubscription, client: true},
		{name: "no identity"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.withIdentities(t)
			if tt.organization {
				f.organizationAzure(t)
			}
			// The binding exists in every case; only a bound job selects it.
			b := f.subscriptionBinding(t, tt.subscription)
			if tt.bound {
				f.selectOnProject(t, b.ID)
			}
			job := f.runningJob(t, f.poolA, f.runnerA1)
			if tt.credential != nil {
				f.attachAzureCredential(t, job, *tt.credential)
			}
			if code, _ := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
				t.Fatalf("minting the job token = %d", code)
			}
			arts, _ := ansibleArtifacts(t, f.r, job.ID)
			wantVariable(t, arts.EnvironmentVars, "AZURE_SUBSCRIPTION_ID", tt.want)
			if got := arts.EnvironmentVars["AZURE_CLIENT_ID"] != ""; got != tt.client {
				t.Errorf("the job's variables name an Azure client: %v, want %v", got, tt.client)
			}
		})
	}
}

// An attempt keeps the subscription it was admitted with, across a later token of the same attempt;
// a new attempt takes the binding as it stands then.
func TestBindingSubscription_FixedForTheAttempt(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.withIdentities(t)
	b := f.subscriptionBinding(t, bindingSubscription)
	f.selectOnProject(t, b.ID)
	job := f.runningJob(t, f.poolA, f.runnerA1)
	step := func(when, want string) {
		t.Helper()
		if code, _ := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
			t.Fatalf("%s: minting the job token = %d", when, code)
		}
		arts, _ := ansibleArtifacts(t, f.r, job.ID)
		if got := arts.EnvironmentVars["AZURE_SUBSCRIPTION_ID"]; got != want {
			t.Errorf("%s: AZURE_SUBSCRIPTION_ID = %q, want %q", when, got, want)
		}
	}
	step("first token", bindingSubscription)
	f.setBindingSubscription(t, b, subscriptionTwo)
	step("a second token after the change", bindingSubscription)
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("attempt", 2).Error; err != nil {
		t.Fatal(err)
	}
	step("a new attempt", subscriptionTwo)
	f.setBindingSubscription(t, b, "")
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("attempt", 3).Error; err != nil {
		t.Fatal(err)
	}
	step("a new attempt after it was cleared", "")
}
