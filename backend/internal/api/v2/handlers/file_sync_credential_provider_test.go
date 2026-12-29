// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/syncexec"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// intercept answers this process's requests to hosts and lets every other one through.
func intercept(t *testing.T, answer http.HandlerFunc, hosts ...string) {
	t.Helper()
	next := http.DefaultTransport
	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		for _, host := range hosts {
			if r.URL.Host == host {
				rec := httptest.NewRecorder()
				rec.Header().Set("Content-Type", "application/json")
				answer(rec, r)
				res := rec.Result()
				res.Request = r
				return res, nil
			}
		}
		return next.RoundTrip(r)
	})
	t.Cleanup(func() { http.DefaultTransport = next })
}

// syncThrough is a claimed file sync with a credential whose repository is looked up at the provider of
// conn, through the registry a deployment uses, tokens encrypted.
func (f *fileSyncCredentialFixture) syncThrough(t *testing.T, conn *models.VCSConnection) models.WorkItem {
	t.Helper()
	for name, value := range map[string]string{"CLIENT_ID": "client", "CLIENT_SECRET": "secret", "REDIRECT_URI": "https://stackweaver.example.test/callback", "TENANT_ID": "common"} {
		t.Setenv("AZURE_DEVOPS_"+name, value)
	}
	azure, err := vcs.NewAzureDevOpsManager()
	if err != nil {
		t.Fatal(err)
	}
	cryptoService, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f.h.vcsRegistry = vcs.NewProviderRegistry(nil, azure, func(ctx context.Context, conn *models.VCSConnection) error {
		return repository.NewVCSConnectionRepository(f.db).WithContext(ctx).UpdateTokens(conn)
	}, cryptoService)
	f.h.SetRepositoryIdentifier(nil)

	conn.ID, conn.OrganizationID, conn.AccountName = uuid.New(), f.orgA, "acme-"+uuid.NewString()[:8]
	if err := f.h.vcsRegistry.EncryptTokens(conn); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	credential := f.credential(t, ansible.CreateCredentialInput{Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "marker-key", AWSSecretAccessKey: "marker-secret"})
	item := f.claimedSync(t, &credential, true)
	inventory := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", *item.InventoryID)
	if err := inventory.Update("vcs_connection_id", conn.ID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", *item.InventoryID).Update("vcs_connection_id", nil)
		f.db.Delete(&models.VCSConnection{}, "id = ?", conn.ID)
	})
	return item
}

// expiredAzure is an Azure DevOps connection whose access token has to be refreshed.
func expiredAzure() *models.VCSConnection {
	past := time.Now().Add(-time.Hour)
	return &models.VCSConnection{Provider: models.VCSProviderAzureDevOps, AccessToken: "expired-token", RefreshToken: "refresh-token", TokenExpiresAt: &past}
}

// The repository's name changes hands between two lookups: asked for the repository it leads to the
// approved one, and asked for a branch to its replacement. The commit is the approved repository's.
func TestWorkItemArtifacts_TheNameChangesHandsBetweenTheLookups(t *testing.T) {
	answers := func(paths map[string]string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			for suffix, body := range paths {
				if strings.HasSuffix(r.URL.Path, suffix) {
					_, _ = io.WriteString(w, body)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{}`)
		}
	}
	for name, tt := range map[string]struct {
		conn   *models.VCSConnection
		host   string
		answer http.HandlerFunc
	}{
		"GitHub": {&models.VCSConnection{Provider: models.VCSProviderGitHub, AccessToken: "pat-token"}, "api.github.com", answers(map[string]string{
			"/repos/acme/inventories":               `{"id":1001,"full_name":"acme/inventories"}`,
			"/repos/acme/inventories/branches/main": `{"commit":{"sha":"commit-of-the-replacement"}}`,
			"/repositories/1001/branches/main":      `{"commit":{"sha":"commit-of-the-approved"}}`,
		})},
		"Azure DevOps": {&models.VCSConnection{Provider: models.VCSProviderAzureDevOps, AccessToken: "pat-token"}, "dev.azure.com", answers(map[string]string{
			"/acme/_apis/git/repositories/inventories":      `{"id":"1001","project":{"id":"project-guid"}}`,
			"/acme/_apis/git/repositories/inventories/refs": `{"value":[{"name":"refs/heads/main","objectId":"commit-of-the-replacement"}]}`,
			"/_apis/git/repositories/1001/refs":             `{"value":[{"name":"refs/heads/main","objectId":"commit-of-the-approved"}]}`,
		})},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupFileSyncCredential(t)
			intercept(t, tt.answer, tt.host)
			art := f.artifacts(t, f.syncThrough(t, tt.conn).ID)
			if art.Clone.Commit != "commit-of-the-approved" || art.Clone.Token != "pat-token" {
				t.Errorf("the credential is held to %q with the token %q", art.Clone.Commit, art.Clone.Token)
			}
		})
	}
}

// azureSignIn answers Microsoft's token requests with token, and Azure DevOps' repository requests only
// when they carry the refreshed token.
func azureSignIn(t *testing.T, token http.HandlerFunc) {
	t.Helper()
	intercept(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Host == "login.microsoftonline.com":
			token(w, r)
		case r.Header.Get("Authorization") != "Bearer refreshed-token":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{}`)
		case strings.HasSuffix(r.URL.Path, "/refs"):
			_, _ = io.WriteString(w, `{"value":[{"name":"refs/heads/main","objectId":"abc"}]}`)
		default:
			_, _ = io.WriteString(w, `{"id":"1001","project":{"id":"project-guid"}}`)
		}
	}, "login.microsoftonline.com", "dev.azure.com")
}

// The first refresh fails and the one of a lookup succeeds: the clone gets the token that worked.
func TestWorkItemArtifacts_TheCloneGetsTheTokenOfTheLookups(t *testing.T) {
	f := setupFileSyncCredential(t)
	refreshes := 0
	azureSignIn(t, func(w http.ResponseWriter, _ *http.Request) {
		if refreshes++; refreshes == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"access_token":"refreshed-token","refresh_token":"next-refresh","expires_in":3600}`)
	})
	art := f.artifacts(t, f.syncThrough(t, expiredAzure()).ID)
	if art.Clone.Token != "refreshed-token" || art.Clone.Commit != "abc" || refreshes != 2 {
		t.Errorf("the clone gets the token %q for %q after %d refreshes, want the refreshed one", art.Clone.Token, art.Clone.Commit, refreshes)
	}
}

// Microsoft refuses the refresh for good: the sync ends at once and says to reconnect.
func TestWorkItemArtifacts_TheConnectionHasToBeReconnected(t *testing.T) {
	f := setupFileSyncCredential(t)
	azureSignIn(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"marker: the refresh token was revoked"}`)
	})
	conn := expiredAzure()
	item := f.syncThrough(t, conn)
	f.assertRefused(t, item.ID, `no longer renews the access of the VCS connection "`+conn.AccountName+`"; reconnect it`)
}

// A provider that stays away: the executor asks until its retries run out, and the reason that is then
// saved on the sync is the API's sentence. The clock of the executor is a fake one, and its completion
// is sent to the API afterwards, because a database connection does not work with that clock.
func TestFileSync_TheSavedReasonAfterTheRetries(t *testing.T) {
	f := setupFileSyncCredential(t)
	azureSignIn(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	item := f.syncThrough(t, expiredAzure())
	refusal := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
	if refusal.Code != http.StatusServiceUnavailable {
		t.Fatalf("artifacts = %d %s, want 503", refusal.Code, refusal.Body)
	}

	var completions []runnercontract.JobCompleteRequest
	asked := 0
	intercept(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/artifacts") {
			asked++
			w.WriteHeader(refusal.Code)
			_, _ = w.Write(refusal.Body.Bytes())
			return
		}
		var done runnercontract.JobCompleteRequest
		if err := json.NewDecoder(r.Body).Decode(&done); err != nil || !strings.HasSuffix(r.URL.Path, "/complete") {
			t.Errorf("the executor sent %s: %v", r.URL.Path, err)
		}
		completions = append(completions, done)
		_, _ = io.WriteString(w, `{}`)
	}, "api.example.test")
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		syncexec.Execute(t.Context(), executor.NewClient("http://api.example.test", "job-token", f.keyRunner("a1")), item.ID, syncexec.Options{})
		if took := time.Since(start); took < time.Minute || asked < 2 {
			t.Errorf("the executor gave up after %s and %d requests", took, asked)
		}
	})
	if len(completions) != 1 {
		t.Fatalf("the executor reported %d outcomes, want 1", len(completions))
	}
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", completions[0]); rec.Code != http.StatusOK {
		t.Fatalf("complete = %d %s", rec.Code, rec.Body)
	}
	got := f.reload(t, item.ID)
	if got.Status != models.WorkItemStatusFailed || !strings.Contains(got.ErrorMessage, providerUnanswered) {
		t.Errorf("the sync is %q with %q, want it failed with %q", got.Status, got.ErrorMessage, providerUnanswered)
	}
}
