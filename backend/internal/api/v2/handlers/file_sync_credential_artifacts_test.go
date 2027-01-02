// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

const fileSyncGCPKey = `{"type":"service_account","private_key_id":"marker-key-id","private_key":"marker-private-key"}`

// fileSyncCredentialFixture is a runner fixture whose artifacts can hold a credential.
type fileSyncCredentialFixture struct {
	*workItemRunnerFixture
	credentials *ansible.CredentialService
	repository  *namedRepository
}

// namedRepository is the repository that every name stands for at the VCS provider, with one branch head.
type namedRepository struct {
	id           string
	err, headErr error
	// branch is the branch that was asked for.
	branch string
}

func (r *namedRepository) BranchHead(_ context.Context, _ *models.VCSConnection, id, branch string) (string, error) {
	r.branch = branch
	if r.headErr != nil {
		return "", r.headErr
	}
	return "head of " + id, r.err
}

func (r *namedRepository) RepositoryID(context.Context, *models.VCSConnection, string) (string, error) {
	return r.id, r.err
}

const approvedRepositoryID = "1001"

func setupFileSyncCredential(t *testing.T) *fileSyncCredentialFixture {
	t.Helper()
	f := setupWorkItemRunner(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	cryptoService, err := crypto.NewCryptoService(key)
	if err != nil {
		t.Fatal(err)
	}
	credentials := repository.NewAnsibleCredentialRepository(f.db)
	inventories := repository.NewAnsibleInventoryRepository(f.db)
	sources := ansible.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(f.db), inventories, credentials, cryptoService)
	f.h.SetWorkItems(ansible.NewWorkItemRuntime(f.db, ansible.NewInventoryService(inventories, repository.NewOrganizationRepository(f.db)), sources))
	named := &namedRepository{id: approvedRepositoryID}
	f.h.SetRepositoryIdentifier(named)
	return &fileSyncCredentialFixture{workItemRunnerFixture: f, credentials: ansible.NewCredentialService(credentials, key), repository: named}
}

func (f *fileSyncCredentialFixture) credential(t *testing.T, input ansible.CreateCredentialInput) uuid.UUID {
	t.Helper()
	input.OrganizationID, input.ProjectID, input.Name = f.orgA, &f.projectA, "wi-cred-"+uuid.NewString()[:8]
	cred, err := f.credentials.CreateCredential(input)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&models.AnsibleCredential{}, "id = ?", cred.ID).Error; err != nil {
			t.Errorf("removing the credential: %v", err)
		}
	})
	return cred.ID
}

// claimedSync is a claimed file sync of an inventory with the credential, on the hosted pool or the
// organization's own.
func (f *fileSyncCredentialFixture) claimedSync(t *testing.T, credential *uuid.UUID, hosted bool) models.WorkItem {
	t.Helper()
	inv, item := f.claimedFileSync(t)
	if err := f.db.Model(inv).Updates(map[string]any{"credential_id": credential, "credential_repository_id": approvedRepositoryID}).Error; err != nil {
		t.Fatal(err)
	}
	if hosted {
		f.onHostedPool(t, item.ID)
	}
	return f.reload(t, item.ID)
}

// onHostedPool moves a claimed work item, and the launcher that claimed it, to the hosted pool.
func (f *fileSyncCredentialFixture) onHostedPool(t *testing.T, id string) {
	t.Helper()
	pool, _, err := repository.HostedPoolOf(f.db, f.orgA)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", id).Update("agent_pool_id", pool).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("agent_pool_id", pool).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("agent_pool_id", f.poolA) })
}

// AC-05: a file sync gets the environment and the files of its inventory's credential, and no other
// work item has the member.
func TestWorkItemArtifacts_FileSyncCredential(t *testing.T) {
	for _, tt := range []struct {
		input ansible.CreateCredentialInput
		env   []string
		files map[string]string
	}{
		{
			ansible.CreateCredentialInput{Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret", AWSSessionToken: "marker-token"},
			[]string{"AWS_ACCESS_KEY_ID=marker-key", "AWS_SECRET_ACCESS_KEY=marker-secret", "AWS_SECURITY_TOKEN=marker-token", "AWS_SESSION_TOKEN=marker-token"},
			nil,
		},
		{
			ansible.CreateCredentialInput{Type: models.CredentialTypeAzure, AzureClientID: "marker-client", AzureClientSecret: "marker-secret", AzureTenantID: "marker-tenant", AzureSubscriptionID: "marker-subscription", AzureCloudEnvironment: "AzureUSGovernment"},
			[]string{"AZURE_CLIENT_ID=marker-client", "AZURE_CLIENT_SECRET=marker-secret", "AZURE_CLOUD_ENVIRONMENT=AzureUSGovernment", "AZURE_SECRET=marker-secret", "AZURE_SUBSCRIPTION_ID=marker-subscription", "AZURE_TENANT=marker-tenant"},
			nil,
		},
		{
			ansible.CreateCredentialInput{Type: models.CredentialTypeGCP, GCPServiceAccount: fileSyncGCPKey},
			[]string{"GCP_AUTH_KIND=application", "GOOGLE_APPLICATION_CREDENTIALS=" + runnercontract.SecretDirPlaceholder + "/gcp-service-account.json"},
			map[string]string{"gcp-service-account.json": fileSyncGCPKey},
		},
		{
			ansible.CreateCredentialInput{Type: models.CredentialTypeVMware, Username: "marker-user", Password: "marker-password"},
			[]string{"VMWARE_PASSWORD=marker-password", "VMWARE_USER=marker-user"},
			nil,
		},
	} {
		t.Run(string(tt.input.Type), func(t *testing.T) {
			f := setupFileSyncCredential(t)
			credential := f.credential(t, tt.input)
			item := f.claimedSync(t, &credential, true)
			art := f.artifacts(t, item.ID)
			if art.Inventory == nil || art.Clone == nil {
				t.Fatalf("artifacts = %+v, want a clone and a credential", art)
			}
			if art.Clone.Commit != "head of "+approvedRepositoryID || art.Clone.FetchRef != "refs/heads/"+art.Clone.Branch || f.repository.branch != art.Clone.Branch {
				t.Errorf("the clone is at %q of %q for the branch %q, and %q was looked up", art.Clone.Commit, art.Clone.FetchRef, art.Clone.Branch, f.repository.branch)
			}
			slices.Sort(art.Inventory.Env)
			if !slices.Equal(art.Inventory.Env, tt.env) || art.Inventory.CredentialType != string(tt.input.Type) || len(art.Inventory.Args) != 0 {
				t.Errorf("the credential is %q %q with arguments %q, want %q", art.Inventory.CredentialType, art.Inventory.Env, art.Inventory.Args, tt.env)
			}
			if len(art.Inventory.Files) != len(tt.files) {
				t.Errorf("the credential has %d files, want %d", len(art.Inventory.Files), len(tt.files))
			}
			for name, content := range tt.files {
				if art.Inventory.Files[name] != content {
					t.Errorf("file %s = %q", name, art.Inventory.Files[name])
				}
			}
		})
	}
	t.Run("without a credential", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		item := f.claimedSync(t, nil, true)
		rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
		var members map[string]any
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &members) != nil {
			t.Fatalf("artifacts = %d %s", rec.Code, rec.Body)
		}
		if clone, _ := members["clone"].(map[string]any); clone["commit"] != nil || f.repository.branch != "" {
			t.Errorf("a sync without a credential is held to a commit: %s", rec.Body)
		}
		if _, ok := members["inventory"]; ok {
			t.Errorf("the artifacts have an inventory member: %s", rec.Body)
		}
	})
	// The sync was claimed as the project's Azure binding; with a credential neither that binding's
	// subscription nor the organization's is sent (#1600).
	t.Run("no subscription of a binding", func(t *testing.T) {
		for _, with := range []bool{false, true} {
			f := setupFileSyncCredential(t)
			f.withIdentities(t)
			f.organizationAzure(t)
			f.selectOnProject(t, f.subscriptionBinding(t, bindingSubscription).ID)
			var id *uuid.UUID
			wantBinding, wantOrganization := bindingSubscription, organizationSubscription
			if with {
				credential := f.credential(t, ansible.CreateCredentialInput{Type: models.CredentialTypeAzure, AzureClientID: "marker-client", AzureClientSecret: "marker-secret", AzureTenantID: "marker-tenant"})
				id, wantBinding, wantOrganization = &credential, "", ""
			}
			art := f.artifacts(t, f.claimedSync(t, id, true).ID)
			if (art.Inventory != nil) != with {
				t.Fatalf("with a credential = %t the artifacts are %+v", with, art)
			}
			if art.AzureBindingSubscriptionID != wantBinding || art.AzureSubscriptionID != wantOrganization {
				t.Errorf("with a credential = %t the sync gets the binding's subscription %q and the organization's %q", with, art.AzureBindingSubscriptionID, art.AzureSubscriptionID)
			}
			if with && slices.ContainsFunc(art.Inventory.Env, func(kv string) bool { return strings.HasPrefix(kv, "AZURE_SUBSCRIPTION_ID=") }) {
				t.Errorf("the credential names no subscription and the sync gets one: %q", art.Inventory.Env)
			}
		}
	})
	t.Run("a constructed rebuild and a playbook snapshot", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		// The rebuild reads an inventory that has a credential, one that comes with a file.
		credential := f.credential(t, ansible.CreateCredentialInput{Type: models.CredentialTypeGCP, GCPServiceAccount: fileSyncGCPKey})
		if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.inventory).Update("credential_id", credential).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.inventory).Update("credential_id", nil)
		})
		constructed := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA, ProjectID: &f.projectA, Name: "wi-con-" + uuid.NewString()[:8], Type: models.InventoryTypeConstructed, SourceVars: "plugin: constructed\n"}
		playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.projectA, Name: "wi-pb-" + uuid.NewString()[:8], PlaybookPath: "site.yml", SourceMode: "cached", VCSConnectionID: &f.vcsConn, VCSRepository: "acme/playbooks", VCSBranch: "main"}
		for _, row := range []any{constructed, playbook, &models.AnsibleConstructedInput{ConstructedID: constructed.ID, InputID: f.inventory}} {
			if err := f.db.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() {
			f.db.Where("inventory_id = ? OR playbook_id = ?", constructed.ID, playbook.ID).Delete(&models.WorkItem{})
			f.db.Where("inventory_id = ?", constructed.ID).Delete(&models.AnsibleInventorySync{})
			f.db.Where("constructed_id = ?", constructed.ID).Delete(&models.AnsibleConstructedInput{})
			f.db.Delete(&models.AnsibleInventory{}, "id = ?", constructed.ID)
			f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", playbook.ID)
		})
		rebuild, err := f.items.RequestInventorySync(t.Context(), constructed, "manual")
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := f.items.RequestPlaybookSnapshot(t.Context(), playbook, "manual")
		if err != nil {
			t.Fatal(err)
		}
		// A rebuild has the member for its own command, which holds no environment.
		for _, item := range []*models.WorkItem{rebuild, snapshot} {
			if err := f.db.Model(&models.WorkItem{}).Where("organization_id = ?", f.orgA).Update("status", models.WorkItemStatusCompleted).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(item).Update("status", models.WorkItemStatusPending).Error; err != nil {
				t.Fatal(err)
			}
			f.onPool(t, item)
			f.offered(t, "a1")
			f.claim(t, "a1", item.ID, "wi")
			rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
			var art runnercontract.WorkItemArtifacts
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &art) != nil {
				t.Fatalf("artifacts of a %s = %d %s", item.Kind, rec.Code, rec.Body)
			}
			if (art.Inventory != nil) != (item == rebuild) {
				t.Errorf("a %s has the member %+v", item.Kind, art.Inventory)
			}
			if cmd := art.Inventory; cmd != nil && (cmd.CredentialType != "" || len(cmd.Env) != 0) {
				t.Errorf("a %s carries the credential %q %q", item.Kind, cmd.CredentialType, cmd.Env)
			}
			for _, part := range []string{"marker", "gcp-service-account"} {
				if strings.Contains(rec.Body.String(), part) {
					t.Errorf("the artifacts of a %s hold %q of the input's credential: %s", item.Kind, part, rec.Body)
				}
			}
		}
	})
	t.Run("a credential moved out of reach", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		credential := f.credential(t, ansible.CreateCredentialInput{Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret"})
		item := f.claimedSync(t, &credential, true)
		other := &models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: "wi-other-" + uuid.NewString()[:8]}
		if err := f.db.Create(other).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			f.db.Model(&models.AnsibleCredential{}).Where("project_id = ?", other.ID).Update("project_id", nil)
			f.db.Delete(&models.Project{}, "id = ?", other.ID)
		})
		if err := f.db.Model(&models.AnsibleCredential{}).Where("id = ?", credential).Update("project_id", other.ID).Error; err != nil {
			t.Fatal(err)
		}
		f.assertRefused(t, item.ID, "the inventory's credential is not one it may use")
	})
	t.Run("a credential that cannot be decrypted", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		credential := f.credential(t, ansible.CreateCredentialInput{Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret"})
		item := f.claimedSync(t, &credential, true)
		if err := f.db.Model(&models.AnsibleCredential{}).Where("id = ?", credential).Update("aws_secret_access_key", "marker-secret-that-is-no-ciphertext").Error; err != nil {
			t.Fatal(err)
		}
		f.assertRefused(t, item.ID, "its secret access key could not be decrypted")
	})
}

// AC-06: neither an agent pool nor a launcher that does not isolate its jobs gets the credential.
func TestWorkItemArtifacts_NoCredentialOnACustomerPool(t *testing.T) {
	aws := ansible.CreateCredentialInput{Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret"}
	t.Run("a customer pool", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		credential := f.credential(t, aws)
		item := f.claimedSync(t, &credential, false)
		f.assertRefused(t, item.ID, "a VCS inventory with a credential syncs on hosted capacity only")
	})
	t.Run("the in-process driver", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		credential := f.credential(t, aws)
		item := f.claimedSync(t, &credential, true)
		if err := f.db.Model(&models.WorkItem{}).Where("id = ?", item.ID).Update("placement_driver", runnercontract.DriverInProcess).Error; err != nil {
			t.Fatal(err)
		}
		f.assertRefused(t, item.ID, runnercontract.IsolationRefusal)
	})
	t.Run("the token asks for isolation", func(t *testing.T) {
		for _, with := range []bool{true, false} {
			f := setupFileSyncCredential(t)
			var id *uuid.UUID
			if with {
				credential := f.credential(t, aws)
				id = &credential
			}
			inv, item := f.claimedFileSync(t)
			if err := f.db.Model(inv).Update("credential_id", id).Error; err != nil {
				t.Fatal(err)
			}
			code, tok := f.mintJobToken(t, f.r, f.svc, "a1", item.ID, "wi-again")
			if code != http.StatusOK || tok.RequiresIsolation != (id != nil) {
				t.Errorf("with credential %v the token = %d, requires isolation = %t", id, code, tok.RequiresIsolation)
			}
		}
	})
}

func (f *fileSyncCredentialFixture) artifacts(t *testing.T, id string) runnercontract.WorkItemArtifacts {
	t.Helper()
	rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+id+"/artifacts", nil)
	var art runnercontract.WorkItemArtifacts
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &art) != nil {
		t.Fatalf("artifacts = %d %s", rec.Code, rec.Body)
	}
	return art
}

// assertRefused asks for the artifacts and wants the sync failed with reason and no secret returned.
func (f *fileSyncCredentialFixture) assertRefused(t *testing.T, id, reason string) {
	t.Helper()
	rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+id+"/artifacts", nil)
	if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "marker") || strings.Contains(rec.Body.String(), "glpat-") {
		t.Errorf("artifacts = %d %s, want a refusal without a secret", rec.Code, rec.Body)
	}
	if item := f.reload(t, id); item.Status != models.WorkItemStatusFailed || !strings.Contains(item.ErrorMessage, reason) || strings.Contains(item.ErrorMessage, "marker") {
		t.Errorf("the sync is %q with %q, want it failed with %q", item.Status, item.ErrorMessage, reason)
	}
}

// AC-07 and AC-10 on the route a launcher reports to: a listing that holds none of the credential's
// secrets becomes the inventory's hosts, and one that holds a secret fails the sync and changes nothing.
func TestJobComplete_FileSyncWithACredential(t *testing.T) {
	const (
		valid   = `{"_meta":{"hostvars":{"web1":{"role":"web"}}},"all":{"children":["web"]},"web":{"hosts":["web1"]}}`
		leaking = `{"_meta":{"hostvars":{"web2":{"x":"marker-secret"}}},"all":{"children":["web"]},"web":{"hosts":["web2"]}}`
		refusal = "The sync's result contains the inventory's credential. Nothing was applied. Check the plugin file for an expression that reads the credential."
	)
	for _, tt := range []struct {
		name, listing, status, message string
		hosts                          []string
	}{
		{"a valid listing", valid, models.WorkItemStatusCompleted, "", []string{"web1"}},
		{"a listing that holds the secret", leaking, models.WorkItemStatusFailed, refusal, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setupFileSyncCredential(t)
			credential := f.credential(t, ansible.CreateCredentialInput{Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret"})
			item := f.claimedSync(t, &credential, true)
			if f.artifacts(t, item.ID).Inventory == nil {
				t.Fatal("the sync got no credential")
			}
			f.completeItem(t, item.ID, "wi", &runnercontract.WorkResult{Commit: "abc123", Inventory: json.RawMessage(tt.listing)})
			if got := f.reload(t, item.ID); got.Status != tt.status || got.ErrorMessage != tt.message {
				t.Errorf("the sync is %q with %q, want %q with %q", got.Status, got.ErrorMessage, tt.status, tt.message)
			}
			var hosts []string
			if err := f.db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ?", *item.InventoryID).Pluck("name", &hosts).Error; err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(hosts, tt.hosts) {
				t.Errorf("the inventory has the hosts %q, want %q", hosts, tt.hosts)
			}
		})
	}
}

const providerWords = "dial tcp: connection refused"

// wrapped is the error as a lookup returns it, nil for nil.
func wrapped(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", providerWords, err)
}

// A sync gets the credential only for the repository the credential was approved for, whatever its name
// stands for by then. A provider that does not answer leaves the sync for a retry.
func TestWorkItemArtifacts_CredentialOfAnotherRepository(t *testing.T) {
	aws := ansible.CreateCredentialInput{Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret"}
	const reason = "the inventory's credential was not approved for the repository that acme/inventories names now"
	t.Run("the name stands for another repository", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		credential := f.credential(t, aws)
		item := f.claimedSync(t, &credential, true)
		f.repository.id = "2002"
		f.assertRefused(t, item.ID, reason)
	})
	t.Run("no repository was approved", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		credential := f.credential(t, aws)
		item := f.claimedSync(t, &credential, true)
		if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", *item.InventoryID).Update("credential_repository_id", "").Error; err != nil {
			t.Fatal(err)
		}
		f.assertRefused(t, item.ID, reason)
	})
	// A definitive answer ends the sync at once, and the reason says what to change.
	for name, tt := range map[string]struct {
		id, head error
		reason   string
	}{
		"the repository is gone":      {id: vcs.ErrRepositoryUnreadable, head: vcs.ErrRepositoryUnreadable, reason: "cannot read the repository acme/inventories"},
		"the branch is gone":          {head: vcs.ErrRepositoryUnreadable, reason: "finds no branch main in acme/inventories; a credential is used only with a branch"},
		"a provider without a lookup": {id: vcs.ErrNoRepositoryLookup, head: vcs.ErrNoRepositoryLookup, reason: "cannot read the repository acme/inventories"},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupFileSyncCredential(t)
			credential := f.credential(t, aws)
			item := f.claimedSync(t, &credential, true)
			f.repository.err, f.repository.headErr = wrapped(tt.id), wrapped(tt.head)
			f.assertRefused(t, item.ID, tt.reason)
			if got := f.reload(t, item.ID).ErrorMessage; strings.Contains(got, providerWords) {
				t.Errorf("the reason holds the lookup's own words: %q", got)
			}
		})
	}
	// Any other failure leaves the sync for a retry, with an answer that says what is being waited for.
	for name, set := range map[string]func(*namedRepository, error){
		"the provider does not answer":            func(r *namedRepository, err error) { r.err = err },
		"the provider does not answer the branch": func(r *namedRepository, err error) { r.headErr = err },
	} {
		t.Run(name, func(t *testing.T) {
			f := setupFileSyncCredential(t)
			credential := f.credential(t, aws)
			item := f.claimedSync(t, &credential, true)
			set(f.repository, errors.New(providerWords))
			rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
			body := rec.Body.String()
			if rec.Code != http.StatusServiceUnavailable || strings.Contains(body, "marker") || strings.Contains(body, providerWords) || !strings.Contains(body, "The VCS provider did not answer") {
				t.Errorf("artifacts = %d %s, want a 503 that names the provider and no secret", rec.Code, body)
			}
			if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusRunning {
				t.Errorf("the sync is %q, want it still running", got.Status)
			}
			set(f.repository, nil)
			if f.artifacts(t, item.ID).Inventory == nil {
				t.Error("the retry got no credential")
			}
		})
	}
	// A GitHub App connection asks for a token of the repository before anything else.
	for name, tt := range map[string]struct {
		answer, want int
		status, says string
	}{
		"GitHub refuses the App a token": {http.StatusNotFound, http.StatusForbidden, models.WorkItemStatusFailed, "cannot read the repository acme/inventories"},
		"GitHub gives the App no answer": {http.StatusBadGateway, http.StatusServiceUnavailable, models.WorkItemStatusRunning, "The VCS provider did not answer"},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupFileSyncCredential(t)
			g, conn := f.githubApp(t)
			g.status = tt.answer
			credential := f.credential(t, aws)
			item := f.claimedSync(t, &credential, true)
			if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", *item.InventoryID).Update("vcs_connection_id", conn.ID).Error; err != nil {
				t.Fatal(err)
			}
			rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
			if rec.Code != tt.want || !strings.Contains(rec.Body.String(), tt.says) {
				t.Errorf("artifacts = %d %s, want %d that says %q", rec.Code, rec.Body, tt.want, tt.says)
			}
			if got := f.reload(t, item.ID); got.Status != tt.status {
				t.Errorf("the sync is %q, want %q", got.Status, tt.status)
			}
		})
	}
	t.Run("a sync without a credential", func(t *testing.T) {
		f := setupFileSyncCredential(t)
		item := f.claimedSync(t, nil, true)
		f.repository.id = "2002"
		if f.artifacts(t, item.ID).Clone == nil {
			t.Error("the sync got no clone")
		}
	})
}
