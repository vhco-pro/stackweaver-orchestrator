// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The subscription of an Azure binding on the other paths that run as it (#1600, D3, AC-09): an
// OpenTofu run, a VCS inventory file sync and a cloud-source sync, each read from the artifacts its
// executor fetches.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/variable"
)

// attemptArtifacts mints the token of an attempt runner a1 holds and reads its artifacts into out.
func (f *workItemRunnerFixture) attemptArtifacts(t *testing.T, id string, out any) {
	t.Helper()
	if code, _ := f.mintJobToken(t, f.r, f.svc, "a1", id, "job"); code != http.StatusOK {
		t.Fatalf("minting the token of %s = %d", id, code)
	}
	rec := runnerDo(t, f.r, "job", http.MethodGet, "/api/v2/runner/jobs/"+id+"/artifacts", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts of %s = %d %s", id, rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
		t.Fatal(err)
	}
}

func TestBindingSubscription_OpenTofuRun(t *testing.T) {
	const own = "aaaaaaaa-0000-4000-8000-00000000000a"
	for _, tt := range []struct {
		name         string
		unbound      bool
		organization bool
		variables    map[string]string
		want         string
	}{
		{name: "no workspace variable", want: bindingSubscription},
		{name: "an organization with an Azure configuration", organization: true, want: bindingSubscription},
		{name: "an unrelated workspace variable", variables: map[string]string{"TF_LOG": "INFO"}, want: bindingSubscription},
		{name: "the workspace's subscription", variables: map[string]string{"ARM_SUBSCRIPTION_ID": own}, want: own},
		{name: "the workspace's subscription and an organization with a configuration", organization: true, variables: map[string]string{"ARM_SUBSCRIPTION_ID": own}, want: own},
		{name: "the workspace's client", variables: map[string]string{"ARM_CLIENT_ID": workloadClient}},
		{name: "the workspace's client from a file", variables: map[string]string{"ARM_CLIENT_ID_FILE_PATH": "/run/client"}},
		{name: "the workspace's client secret", variables: map[string]string{"ARM_CLIENT_SECRET": "s"}},
		{name: "the workspace's certificate", variables: map[string]string{"ARM_CLIENT_CERTIFICATE_PATH": "/run/client.pfx"}},
		{name: "the workspace's token", variables: map[string]string{"ARM_OIDC_TOKEN": "t"}},
		{name: "a managed identity", variables: map[string]string{"ARM_USE_MSI": "true"}},
		{name: "a managed identity turned off", variables: map[string]string{"ARM_USE_MSI": "false"}, want: bindingSubscription},
		{name: "OIDC turned off", variables: map[string]string{"ARM_USE_OIDC": "false"}},
		// The provider's switch for the identity of an AKS pod, which is the binding's.
		{name: "the pod's identity", variables: map[string]string{"ARM_USE_AKS_WORKLOAD_IDENTITY": "true"}, want: bindingSubscription},
		{name: "the pod's identity, which comes before a managed one", variables: map[string]string{"ARM_USE_AKS_WORKLOAD_IDENTITY": "true", "ARM_USE_MSI": "true", "ARM_USE_OIDC": "false"}, want: bindingSubscription},
		{name: "a client secret, which comes before the pod's identity", variables: map[string]string{"ARM_USE_AKS_WORKLOAD_IDENTITY": "true", "ARM_CLIENT_SECRET": "s"}},
		{name: "no binding, with the organization's identity", unbound: true, organization: true, want: organizationSubscription},
		{name: "no binding", unbound: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.withIdentities(t)
			f.h.variableService = variable.NewServiceWithVariableSetsAndWorkspace(repository.NewVariableRepository(f.db), repository.NewVariableSetRepository(f.db), repository.NewWorkspaceRepository(f.db), secretVarsTestKey)
			if tt.organization {
				f.organizationAzure(t)
			}
			b := f.subscriptionBinding(t, bindingSubscription)
			run := f.hostedRun(t, f.poolA, b.ID, f.runnerA1)
			if tt.unbound {
				if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("identity_binding_id", nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			for key, value := range tt.variables {
				if err := f.db.Create(&models.Variable{WorkspaceID: run.WorkspaceID, Category: "env", Key: key, Value: value}).Error; err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.Variable{}) })
			var arts struct {
				EnvironmentVars map[string]string `json:"environment_vars"`
			}
			f.attemptArtifacts(t, run.ID, &arts)
			wantVariable(t, arts.EnvironmentVars, "ARM_SUBSCRIPTION_ID", tt.want)
		})
	}
}

// A file sync gets its binding's subscription and the organization's apart: the executor reads the
// file and chooses between them (TestExecute_FileSyncSubscription).
func TestBindingSubscription_FileSync(t *testing.T) {
	for _, tt := range []struct {
		name, subscription string
		organization       bool
		binding, fallback  string
	}{
		{"the binding's", bindingSubscription, false, bindingSubscription, ""},
		{"the binding's and the organization's", bindingSubscription, true, bindingSubscription, organizationSubscription},
		{"the organization's when the binding has none", "", true, "", organizationSubscription},
		{"none", "", false, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.withIdentities(t)
			if tt.organization {
				f.organizationAzure(t)
			}
			f.selectOnProject(t, f.subscriptionBinding(t, tt.subscription).ID)
			_, item := f.fileSyncClaimed(t)
			var arts runnercontract.WorkItemArtifacts
			f.attemptArtifacts(t, item.ID, &arts)
			if arts.AzureBindingSubscriptionID != tt.binding || arts.AzureSubscriptionID != tt.fallback {
				t.Errorf("the sync gets the binding's subscription %q and the organization's %q, want %q and %q",
					arts.AzureBindingSubscriptionID, arts.AzureSubscriptionID, tt.binding, tt.fallback)
			}
		})
	}
}

func TestBindingSubscription_CloudSourceSync(t *testing.T) {
	const own = "aaaaaaaa-0000-4000-8000-00000000000a"
	type source struct {
		name, subscription string
		method             models.AzureInventoryAuthMethod
		// credential is the subscription of an attached credential, or nil for no credential.
		credential *string
		want       string
		// organizationOnly marks a method that needs the organization's configuration.
		organizationOnly bool
	}
	none, named := "", credentialSubscription
	for _, tt := range []source{
		{name: "no method", want: bindingSubscription},
		{name: "workload identity", method: models.AzureAuthWorkloadID, want: bindingSubscription},
		{name: "no method, its own subscription", subscription: own, want: own},
		{name: "workload identity, its own subscription", method: models.AzureAuthWorkloadID, subscription: own, want: own},
		{name: "no method, a credential with a subscription", credential: &named, want: credentialSubscription},
		{name: "no method, a credential without one", credential: &none},
		{name: "credential with a subscription", method: models.AzureAuthCredential, credential: &named, want: credentialSubscription},
		{name: "credential without one", method: models.AzureAuthCredential, credential: &none},
		{name: "managed identity", method: models.AzureAuthManagedIdentity},
		{name: "the organization's configuration", method: models.AzureAuthOIDC, want: organizationSubscription, organizationOnly: true},
	} {
		for _, organization := range []bool{false, true} {
			if tt.organizationOnly && !organization {
				continue
			}
			name := tt.name
			if organization {
				name += ", organization configured"
			}
			t.Run(name, func(t *testing.T) {
				f := setupWorkItemRunner(t)
				f.withIdentities(t)
				if organization {
					f.organizationAzure(t)
				}
				inventories := repository.NewAnsibleInventoryRepository(f.db)
				sources := ansible.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(f.db), inventories, repository.NewAnsibleCredentialRepository(f.db), f.h.cryptoService)
				sources.SetOIDCServices(f.h.azureOIDCRepo, f.h.oidcTokenService)
				f.h.SetWorkItems(ansible.NewWorkItemRuntime(f.db, ansible.NewInventoryService(inventories, repository.NewOrganizationRepository(f.db)), sources))
				f.selectOnProject(t, f.subscriptionBinding(t, bindingSubscription).ID)

				item := f.azureSourceSync(t, tt.method, tt.subscription, tt.credential)
				var arts runnercontract.WorkItemArtifacts
				f.attemptArtifacts(t, item.ID, &arts)
				if arts.Inventory == nil {
					t.Fatal("the sync has no inventory command")
				}
				got := slices.DeleteFunc(slices.Clone(arts.Inventory.Env), func(kv string) bool { return !strings.HasPrefix(kv, "AZURE_SUBSCRIPTION_ID=") })
				var want []string
				if tt.want != "" {
					want = []string{"AZURE_SUBSCRIPTION_ID=" + tt.want}
				}
				if !slices.Equal(got, want) {
					t.Errorf("the sync gets %v, want %v", got, want)
				}
			})
		}
	}
}

// azureSourceSync is a claimed sync of a fresh Azure source of project A, on the pool of the binding
// the project selects.
func (f *workItemRunnerFixture) azureSourceSync(t *testing.T, method models.AzureInventoryAuthMethod, subscription string, credential *string) *models.WorkItem {
	t.Helper()
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA, ProjectID: &f.projectA, Name: "sub-dyn-" + uuid.NewString()[:8], Type: models.InventoryTypeDynamic}
	if err := f.db.Create(inv).Error; err != nil {
		t.Fatal(err)
	}
	src := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: inv.ID, Name: "sub-src-" + uuid.NewString()[:8], Type: models.InventorySourceTypeAzure, Enabled: true, Config: models.InventorySourceConfig{}}
	if method != "" {
		src.Config["auth_method"] = method
	}
	if subscription != "" {
		src.Config["subscription_id"] = subscription
	}
	if credential != nil {
		cred := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.orgA, Name: "sub-cred-" + uuid.NewString()[:8], Type: models.CredentialTypeAzure, AzureClientID: workloadClient, AzureSubscriptionID: *credential}
		if err := f.db.Create(cred).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", cred.ID).Delete(&models.AnsibleCredential{}) })
		src.CredentialID = &cred.ID
	}
	if err := f.db.Create(src).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.WorkItem{})
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.AnsibleInventorySync{})
		f.db.Where("id = ?", src.ID).Delete(&models.AnsibleInventorySource{})
		f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
	})
	item, err := f.items.RequestSourceSync(t.Context(), src, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a1")}); rec.Code != http.StatusOK {
		t.Fatalf("claiming %s: %d %s", item.ID, rec.Code, rec.Body.String())
	}
	return item
}
