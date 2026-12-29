// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job or a cloud source sync with an Azure credential of its own does not run as the Azure identity
// binding of its project. azure.azcollection takes a workload identity token before a client secret, so
// beside the binding's token the secret was never used, and Entra refused the token for its client ID.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

const azureTestSecret = "marker-azure-client-secret"

// jobPod is the pod the launcher's Kubernetes driver renders for a job token's identity.
func jobPod(id *runnercontract.Identity) kubernetes.Pod {
	req := kubernetes.PodRequest{Namespace: "jobs", JobID: "job", Attempt: 1, Kind: "ansible", PlatformImage: "image", ExecutorPath: "/launcher"}
	if id != nil {
		req.Identity = &kubernetes.Identity{Mechanism: kubernetes.Mechanism(id.Mechanism), ServiceAccount: id.ServiceAccount, Annotations: id.Annotations, PerJob: id.PerJob}
	}
	return kubernetes.RenderPod(req, kubernetes.Template{})
}

// wantAzurePod checks whether the AKS webhook would give the pod the binding's token.
func wantAzurePod(t *testing.T, id *runnercontract.Identity, bound bool, account string) {
	t.Helper()
	if (id != nil) != bound {
		t.Fatalf("the job token's identity = %+v, want a binding: %v", id, bound)
	}
	pod := jobPod(id)
	if got := pod.Labels["azure.workload.identity/use"] == "true"; got != bound {
		t.Errorf("the pod's workload identity label is set: %v, want %v", got, bound)
	}
	if got := pod.Spec.ServiceAccountName == account; got != bound {
		t.Errorf("the pod's ServiceAccount = %q, want the binding's: %v", pod.Spec.ServiceAccountName, bound)
	}
	for _, v := range pod.Spec.Volumes {
		if v.Projected != nil && !bound {
			t.Errorf("the pod projects a token in volume %s", v.Name)
		}
	}
}

func TestAzureCredentialOverBinding_Job(t *testing.T) {
	for _, tt := range []struct {
		name               string
		credential, secret bool
		organization       bool
		bound              bool
	}{
		{name: "a credential with a client secret", credential: true, secret: true},
		{name: "a credential with a client secret in an organization with an Azure configuration", credential: true, secret: true, organization: true},
		{name: "a credential without a secret", credential: true, bound: true},
		{name: "no credential", bound: true},
		{name: "no credential in an organization with an Azure configuration", organization: true, bound: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.withIdentities(t)
			if tt.organization {
				f.organizationAzure(t)
			}
			b := f.subscriptionBinding(t, bindingSubscription)
			f.selectOnProject(t, b.ID)
			job := f.runningJob(t, f.poolA, f.runnerA1)
			credential := models.AnsibleCredential{AzureTenantID: "tenant", AzureClientID: workloadClient, AzureSubscriptionID: credentialSubscription}
			if tt.secret {
				sealed, err := f.h.cryptoService.Encrypt(azureTestSecret)
				if err != nil {
					t.Fatal(err)
				}
				credential.AzureClientSecret = sealed
			}
			name := ""
			if tt.credential {
				f.attachAzureCredential(t, job, credential)
				credentials, err := repository.NewAnsibleJobRepository(f.db).ListUsableCredentials(job.ID)
				if err != nil || len(credentials) != 1 {
					t.Fatalf("the job's credentials = %v, %v", credentials, err)
				}
				name = credentials[0].Name
			}

			code, tok := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job")
			if code != http.StatusOK {
				t.Fatalf("minting the job token = %d", code)
			}
			wantAzurePod(t, tok.Identity, tt.bound, b.ServiceAccount)
			// A launcher that recovers its claim is told the same.
			code, again := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job")
			if code != http.StatusOK {
				t.Fatalf("minting a second token = %d", code)
			}
			wantAzurePod(t, again.Identity, tt.bound, b.ServiceAccount)

			arts, _ := ansibleArtifacts(t, f.r, job.ID)
			env := arts.EnvironmentVars
			wantVariable(t, env, "AZURE_FEDERATED_TOKEN", "")
			wantVariable(t, env, "AZURE_FEDERATED_TOKEN_FILE", "")
			wantVariable(t, env, "AZURE_AUTHORITY_HOST", "")
			wantClient, wantSecret, wantSubscription := "", "", bindingSubscription
			if tt.credential {
				wantClient, wantSubscription = workloadClient, credentialSubscription
			}
			if tt.secret {
				wantSecret = azureTestSecret
			}
			wantVariable(t, env, "AZURE_CLIENT_ID", wantClient)
			wantVariable(t, env, "AZURE_SECRET", wantSecret)
			wantVariable(t, env, "AZURE_SUBSCRIPTION_ID", wantSubscription)

			want := `identity binding "` + b.Name + `"`
			switch {
			case tt.secret:
				want = `credential "` + name + `"`
			case tt.credential:
				want = `the client of credential "` + name + `" with the token of ` + want
			}
			if arts.AzureIdentity != want {
				t.Errorf("the job is said to sign in as %q, want %q", arts.AzureIdentity, want)
			}
		})
	}
}

// azureJob is a running job of a project with an Azure binding that carries a credential with a secret.
func (f *workItemRunnerFixture) azureJob(t *testing.T) (*models.AnsibleJob, *models.AnsibleCredential) {
	t.Helper()
	f.withIdentities(t)
	f.selectOnProject(t, f.binding(t, f.poolA, "own").ID)
	job := f.runningJob(t, f.poolA, f.runnerA1)
	sealed, err := f.h.cryptoService.Encrypt(azureTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	f.attachAzureCredential(t, job, models.AnsibleCredential{AzureTenantID: "tenant", AzureClientID: workloadClient, AzureClientSecret: sealed})
	credentials, err := repository.NewAnsibleJobRepository(f.db).ListUsableCredentials(job.ID)
	if err != nil || len(credentials) != 1 {
		t.Fatalf("the job's credentials = %v, %v", credentials, err)
	}
	return job, &credentials[0]
}

func (f *workItemRunnerFixture) refusedArtifacts(t *testing.T, job *models.AnsibleJob, want string) {
	t.Helper()
	rec := runnerDo(t, f.r, "job", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), want) {
		t.Errorf("artifacts = %d %s, want a refusal that says %q", rec.Code, rec.Body.String(), want)
	}
}

// A credential that loses its secret after the job was placed does not hand the job another identity,
// and the attempt keeps the decision it was placed with.
func TestAzureCredentialOverBinding_CredentialChangedWhileStarting(t *testing.T) {
	for _, column := range []string{"azure_client_id", "azure_client_secret"} {
		t.Run(column, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			job, credential := f.azureJob(t)
			f.organizationAzure(t)
			if code, tok := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job"); code != http.StatusOK || tok.Identity != nil {
				t.Fatalf("first token = %d, identity %+v", code, tok.Identity)
			}
			if err := f.db.Model(&models.AnsibleCredential{}).Where("id = ?", credential.ID).Update(column, "").Error; err != nil {
				t.Fatal(err)
			}
			if code, tok := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job"); code != http.StatusOK || tok.Identity != nil {
				t.Errorf("a later token = %d, identity %+v; want the first decision", code, tok.Identity)
			}
			f.refusedArtifacts(t, job, "was changed while the job started")
		})
	}
}

// A job that brings its own Azure credential needs no launcher that can apply the binding.
func TestAzureCredentialOverBinding_AnyDriver(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.withIdentities(t)
	f.selectOnProject(t, f.binding(t, f.poolA, "driver").ID)
	if err := f.db.Model(f.runnerA1).Update("driver", "container").Error; err != nil {
		t.Fatal(err)
	}
	job := f.runningJob(t, f.poolA, f.runnerA1)
	if code, _ := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job"); code != http.StatusConflict {
		t.Fatalf("a job of the binding on the container driver = %d, want 409", code)
	}
	sealed, err := f.h.cryptoService.Encrypt(azureTestSecret)
	if err != nil {
		t.Fatal(err)
	}
	f.attachAzureCredential(t, job, models.AnsibleCredential{AzureTenantID: "tenant", AzureClientID: workloadClient, AzureClientSecret: sealed})
	if code, tok := f.mintJobToken(t, f.r, f.svc, "a1", job.ID.String(), "job"); code != http.StatusOK || tok.Identity != nil {
		t.Errorf("a job with its own credential = %d, identity %+v; want a token without a binding", code, tok.Identity)
	}
}

func TestAzureCredentialOverBinding_SourceSync(t *testing.T) {
	for _, tt := range []struct {
		name       string
		method     models.AzureInventoryAuthMethod
		credential bool
		bound      bool
	}{
		{name: "a credential and no method", credential: true},
		{name: "a credential by its method", method: models.AzureAuthCredential, credential: true},
		{name: "a credential the method does not use", method: models.AzureAuthWorkloadID, credential: true, bound: true},
		{name: "no credential", bound: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.withIdentities(t)
			// Its identity must not take the credential's place once the binding is left out.
			f.organizationAzure(t)
			sources := ansible.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(f.db), repository.NewAnsibleInventoryRepository(f.db),
				repository.NewAnsibleCredentialRepository(f.db), f.h.cryptoService)
			sources.SetOIDCServices(repository.NewAzureOIDCConfigurationRepository(f.db), f.h.oidcTokenService)
			f.h.SetWorkItems(ansible.NewWorkItemRuntime(f.db, ansible.NewInventoryService(repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db)), sources))

			b := f.binding(t, f.poolA, "source")
			inv := f.fileSyncInventory(t, models.InventoryTypeDynamic)
			source := &models.AnsibleInventorySource{
				ID: uuid.New(), InventoryID: inv.ID, Name: "azure-" + uuid.NewString()[:8], Type: models.InventorySourceTypeAzure, Enabled: true,
				IdentityBindingID: &b.ID, Config: models.InventorySourceConfig{"auth_method": string(tt.method)},
			}
			if tt.credential {
				sealed, err := f.h.cryptoService.Encrypt(azureTestSecret)
				if err != nil {
					t.Fatal(err)
				}
				credential := &models.AnsibleCredential{
					ID: uuid.New(), OrganizationID: f.orgA, Name: "source-cred-" + uuid.NewString()[:8], Type: models.CredentialTypeAzure,
					AzureTenantID: "tenant", AzureClientID: workloadClient, AzureClientSecret: sealed,
				}
				if err := f.db.Create(credential).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.db.Where("id = ?", credential.ID).Delete(&models.AnsibleCredential{}) })
				source.CredentialID = &credential.ID
			}
			if err := f.db.Create(source).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", source.ID).Delete(&models.AnsibleInventorySource{}) })
			queued := time.Now()
			item := &models.WorkItem{
				OrganizationID: f.orgA, Kind: models.WorkItemDynamicSourceSync, InventoryID: &inv.ID, InventorySourceID: &source.ID,
				TimeoutSeconds: 3600, Status: models.WorkItemStatusPending, QueuedAt: &queued,
			}
			if err := f.db.Create(item).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", item.ID).Delete(&models.WorkItem{}) })
			f.onPool(t, item)
			if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a1")}); rec.Code != http.StatusOK {
				t.Fatalf("claiming the sync = %d %s", rec.Code, rec.Body.String())
			}
			code, tok := f.token(t, item.ID)
			if code != http.StatusOK {
				t.Fatalf("minting the token = %d", code)
			}
			wantAzurePod(t, tok.Identity, tt.bound, b.ServiceAccount)

			stored := f.reload(t, item.ID)
			if own := stored.Placement.Identity.AzureCredential; (own == "") != tt.bound {
				t.Errorf("the decision names credential %q, want one: %v", own, !tt.bound)
			}
			cmd, err := f.h.workItems.Command(&stored)
			if err != nil {
				t.Fatal(err)
			}
			has := func(name string) bool {
				return slices.ContainsFunc(cmd.Env, func(kv string) bool { return strings.HasPrefix(kv, name+"=") })
			}
			if has("AZURE_FEDERATED_TOKEN_FILE") {
				t.Error("the sync carries a workload identity token")
			}
			if has("AZURE_SECRET") == tt.bound {
				t.Errorf("the sync carries the credential's secret: %v, want %v", has("AZURE_SECRET"), !tt.bound)
			}
			want := `identity binding "` + b.Name + `"`
			if !tt.bound {
				want = `credential "` + stored.Placement.Identity.AzureCredential + `"`
			}
			if cmd.AzureIdentity != want {
				t.Errorf("the sync is said to sign in as %q, want %q", cmd.AzureIdentity, want)
			}
			if tt.bound {
				return
			}
			if err := f.db.Model(&models.AnsibleCredential{}).Where("id = ?", source.CredentialID).Update("azure_client_secret", "").Error; err != nil {
				t.Fatal(err)
			}
			if _, err := f.h.workItems.Command(&stored); err == nil || !strings.Contains(err.Error(), "was changed while the sync started") {
				t.Errorf("a credential that lost its secret = %v, want a refusal", err)
			}
		})
	}
}
