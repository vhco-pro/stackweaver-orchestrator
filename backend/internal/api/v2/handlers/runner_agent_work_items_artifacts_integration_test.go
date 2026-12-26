// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A file sync's clone inputs (#1113, D2; AC-23, AC-25, AC-26): the artifacts route reads the
// inventory once and builds the clone from that row; an attempt whose inventory's project was
// changed outside the API (the API keeps an inventory's project fixed), or that holds no recorded
// decision, gets 409 and no clone inputs; a stored credential bound for an
// agent pool the organization no longer allows it on gets 409 before any token is fetched; and a
// GitHub App connection's clone token is narrowed to the inventory's repository, read-only, with
// GitHub's refusal failing the work item and an outage left for a retry.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// fakeTokenGitHub answers installation token requests with status, recording each request body.
type fakeTokenGitHub struct {
	mu     sync.Mutex
	status int
	// repositories is the JSON value of a 201 answer's list; empty lists the requested repository of
	// the account acme, and "absent" leaves the list out.
	repositories string
	bodies       []map[string]any
	// beforeAnswer, when set, runs while a token request waits for its answer.
	beforeAnswer func()
}

func (g *fakeTokenGitHub) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	g.mu.Lock()
	g.bodies = append(g.bodies, body)
	status, list, minted, hook := g.status, g.repositories, len(g.bodies), g.beforeAnswer
	g.mu.Unlock()
	if hook != nil {
		hook()
	}
	if status == 0 {
		status = http.StatusCreated
	}
	w.WriteHeader(status)
	if status == http.StatusCreated {
		if list == "" {
			names, _ := body["repositories"].([]any)
			if len(names) == 1 {
				name, _ := names[0].(string)
				list = `[{"id":1,"full_name":"acme/` + name + `"}]`
			}
		}
		field := `,"repositories":` + list
		if list == "absent" || list == "" {
			field = ""
		}
		_, _ = fmt.Fprintf(w, `{"token":"ghs_narrowed_%d","expires_at":"%s"%s}`, minted, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), field)
		return
	}
	_, _ = io.WriteString(w, `{"message":"no access to that repository"}`)
}

func (g *fakeTokenGitHub) requests() []map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]any(nil), g.bodies...)
}

// githubApp gives the handler a GitHub App registry pointed at a fake GitHub, and returns a GitHub
// App connection of organization A.
func (f *workItemRunnerFixture) githubApp(t *testing.T) (*fakeTokenGitHub, *models.VCSConnection) {
	t.Helper()
	g := &fakeTokenGitHub{}
	api := httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(api.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_APP_ID", "1")
	t.Setenv("GITHUB_APP_NAME", "stackweaver-artifacts-test")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	t.Setenv("GITHUB_APP_PRIVATE_KEY_PATH", "")
	manager, err := vcs.NewGitHubAppManager()
	if err != nil || !manager.IsEnabled() {
		t.Fatalf("configuring the GitHub App: %v", err)
	}
	manager.SetEndpoints(api.URL, api.URL)
	f.h.vcsRegistry = vcs.NewProviderRegistry(manager, nil, nil, nil)
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, InstallationID: uniqueInstallationID(), AccountName: "acme-" + uuid.NewString()[:6]}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}) })
	return g, conn
}

// uniqueInstallationID returns a GitHub App installation ID no other test or dev data uses, so a
// test that deletes by installation removes only the connections it created.
func uniqueInstallationID() string {
	return strconv.FormatUint(uint64(uuid.New().ID())+9_000_000_000, 10)
}

// syncOnPoolA queues and claims, as a1 with token key name, a file sync of a fresh project
// inventory on conn selecting a binding on pool A.
func (f *workItemRunnerFixture) syncOnPoolA(t *testing.T, conn uuid.UUID, name string) (*models.AnsibleInventory, *models.WorkItem) {
	t.Helper()
	f.kubernetesRunners(t)
	b := f.binding(t, f.poolA, "files")
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	if err := f.db.Model(inv).Updates(map[string]any{"vcs_connection_id": conn, "identity_binding_id": b.ID}).Error; err != nil {
		t.Fatal(err)
	}
	inv.VCSConnectionID = &conn
	item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.claim(t, "a1", item.ID, name)
	return inv, item
}

func (f *workItemRunnerFixture) artifacts(t *testing.T, key, id string) (*httptest.ResponseRecorder, runnercontract.WorkItemArtifacts) {
	t.Helper()
	rec := runnerDo(t, f.r, key, http.MethodGet, "/api/v2/runner/jobs/"+id+"/artifacts", nil)
	var art runnercontract.WorkItemArtifacts
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &art); err != nil {
			t.Fatal(err)
		}
	}
	return rec, art
}

func TestFileSyncArtifacts_NarrowedGitHubAppToken(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	_, item := f.syncOnPoolA(t, conn.ID, "fs-customer")
	rec, art := f.artifacts(t, "fs-customer", item.ID)
	if rec.Code != http.StatusOK || art.Clone == nil || art.Clone.Token != "ghs_narrowed_1" {
		t.Fatalf("customer-pool artifacts = %d %s, want the narrowed token", rec.Code, rec.Body.String())
	}
	reqs := g.requests()
	if len(reqs) != 1 {
		t.Fatalf("GitHub received %d token requests, want 1", len(reqs))
	}
	repos, _ := reqs[0]["repositories"].([]any)
	perms, _ := reqs[0]["permissions"].(map[string]any)
	if len(repos) != 1 || repos[0] != "inventories" || len(perms) != 1 || perms["contents"] != "read" {
		t.Errorf("token request = %v, want the inventory's repository, contents read", reqs[0])
	}

	// On hosted capacity too.
	hostedPool, _, err := repository.HostedPoolOf(f.db, f.orgA)
	if err != nil {
		t.Fatal(err)
	}
	runner := f.hostedKubernetesRunner(t, hostedPool)
	hostedInv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	if err := f.db.Model(hostedInv).Update("vcs_connection_id", conn.ID).Error; err != nil {
		t.Fatal(err)
	}
	hostedInv.VCSConnectionID = &conn.ID
	hosted, err := f.items.RequestInventorySync(t.Context(), hostedInv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.startAs(t, runner, hosted.ID)
	code, tok := f.mintJobToken(t, f.r, f.svc, "hosted", hosted.ID, "fs-hosted")
	if code != http.StatusOK || tok.Token == "" {
		t.Fatalf("hosted token = %d", code)
	}
	// A second artifacts request of the same work item mints its own token.
	for minted := 2; minted <= 3; minted++ {
		if rec, art := f.artifacts(t, "fs-hosted", hosted.ID); rec.Code != http.StatusOK || art.Clone == nil || art.Clone.Token != fmt.Sprintf("ghs_narrowed_%d", minted) {
			t.Errorf("hosted artifacts = %d %s, want narrowed token %d", rec.Code, rec.Body.String(), minted)
		}
	}
	for _, body := range g.requests() {
		if body["repositories"] == nil {
			t.Errorf("an installation-wide token was requested: %v", body)
		}
	}
}

func TestFileSyncArtifacts_GitHubRefusalFailsTheWorkItem(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	g.status = http.StatusNotFound
	inv, item := f.syncOnPoolA(t, conn.ID, "fs-refused")
	rec, _ := f.artifacts(t, "fs-refused", item.ID)
	wantNoHandout(t, rec.Code, rec.Body.String())
	got := f.reload(t, item.ID)
	if got.Status != models.WorkItemStatusFailed {
		t.Errorf("work item = %s, want failed", got.Status)
	}
	var synced models.AnsibleInventory
	if err := f.db.First(&synced, "id = ?", inv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if synced.LastSyncStatus != "failed" {
		t.Errorf("the inventory's last sync = %q, want failed", synced.LastSyncStatus)
	}
	_, detail := runnercontract.DecodeError(rec.Body.Bytes())
	// The runner, the work item and the inventory a user reads get the refusal with its status, not GitHub's text.
	for where, text := range map[string]string{"the runner's answer": detail, "the work item": got.ErrorMessage, "the inventory": synced.LastSyncError} {
		if !strings.Contains(text, "GitHub refused a token for the repository") || !strings.Contains(text, "status 404") {
			t.Errorf("%s does not say that GitHub refused with 404: %s", where, text)
		}
		if strings.Contains(text, "no access to that repository") {
			t.Errorf("%s holds GitHub's own text: %s", where, text)
		}
	}
	if strings.Contains(rec.Body.String(), "no access to that repository") {
		t.Errorf("the runner's answer holds GitHub's own text: %s", rec.Body.String())
	}
	for _, body := range g.requests() {
		if body["repositories"] == nil {
			t.Errorf("a wider token was requested after the refusal: %v", body)
		}
	}
}

func TestFileSyncArtifacts_UnconfirmedRepositoryFailsTheWorkItem(t *testing.T) {
	for name, list := range map[string]string{"another repository": `[{"id":1,"full_name":"renamed/inventories"}]`, "no list": "absent"} {
		for _, onHosted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, hosted %t", name, onHosted), func(t *testing.T) {
				f := setupWorkItemRunner(t)
				g, conn := f.githubApp(t)
				g.repositories = list
				key := "fs-unconfirmed"
				var item *models.WorkItem
				if onHosted {
					hostedPool, _, err := repository.HostedPoolOf(f.db, f.orgA)
					if err != nil {
						t.Fatal(err)
					}
					runner := f.hostedKubernetesRunner(t, hostedPool)
					inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
					if err := f.db.Model(inv).Update("vcs_connection_id", conn.ID).Error; err != nil {
						t.Fatal(err)
					}
					inv.VCSConnectionID = &conn.ID
					if item, err = f.items.RequestInventorySync(t.Context(), inv, "manual"); err != nil {
						t.Fatal(err)
					}
					f.startAs(t, runner, item.ID)
					if code, _ := f.mintJobToken(t, f.r, f.svc, "hosted", item.ID, key); code != http.StatusOK {
						t.Fatalf("hosted token = %d", code)
					}
				} else {
					_, item = f.syncOnPoolA(t, conn.ID, key)
				}
				rec, art := f.artifacts(t, key, item.ID)
				if rec.Code != http.StatusForbidden || art.Clone != nil || strings.Contains(rec.Body.String(), "ghs_narrowed") {
					t.Errorf("artifacts = %d %s, want the coded terminal 403 with no clone inputs and no credential", rec.Code, rec.Body.String())
				}
				if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusFailed {
					t.Errorf("work item = %s, want failed", got.Status)
				}
				for _, body := range g.requests() {
					if body["repositories"] == nil {
						t.Errorf("a wider token was requested: %v", body)
					}
				}
			})
		}
	}
}

func TestFileSyncArtifacts_GitHubOutageIsLeftForARetry(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	g.status = http.StatusBadGateway
	_, item := f.syncOnPoolA(t, conn.ID, "fs-outage")
	if rec, _ := f.artifacts(t, "fs-outage", item.ID); rec.Code != http.StatusInternalServerError {
		t.Fatalf("GitHub outage = %d %s, want 500", rec.Code, rec.Body.String())
	}
	if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusRunning {
		t.Errorf("work item = %s, want it left running for the executor's retry", got.Status)
	}
}

// An attempt whose inventory's project was written outside the API, which keeps it fixed, is refused
// by the recorded scope, as is an attempt with no recorded decision (AC-23).
func TestFileSyncArtifacts_ProjectChangedOutsideTheAPIOrNoDecisionGetsNoCloneInputs(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv, item := f.syncOnPoolA(t, f.vcsConn, "fs-moved")
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: "artifacts-moved-" + uuid.NewString()[:8]}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("project_id", f.projectA)
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("project_id", other.ID).Error; err != nil {
		t.Fatal(err)
	}
	if rec, art := f.artifacts(t, "fs-moved", item.ID); rec.Code != http.StatusForbidden || art.Clone != nil {
		t.Errorf("artifacts after the project changed = %d %s, want the coded terminal 403 and no clone inputs", rec.Code, rec.Body.String())
	}

	// An attempt that holds an executor token from before decisions were recorded.
	pre := f.fileSyncInventory(t, models.InventoryTypeVCS)
	preItem, err := f.items.RequestInventorySync(t.Context(), pre, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, preItem)
	if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+preItem.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a1")}); rec.Code != http.StatusOK {
		t.Fatalf("claiming: %d %s", rec.Code, rec.Body.String())
	}
	claimed := f.reload(t, preItem.ID)
	key, _, err := f.svc.CreateJobToken(f.orgA, f.runnerA1.AgentPoolID, apikey.JobPrincipal{Kind: models.JobTypeWorkItem, JobID: preItem.ID, RunnerID: f.runnerA1.ID, Attempt: claimed.Attempt}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", key.ID).Delete(&models.APIKey{}) })
	f.keys["fs-pre"] = key
	rec, art := f.artifacts(t, "fs-pre", preItem.ID)
	if rec.Code != http.StatusForbidden || art.Clone != nil || !strings.Contains(rec.Body.String(), "no validated inventory scope") {
		t.Errorf("artifacts for an attempt with no decision = %d %s, want the coded terminal 403 naming the missing scope", rec.Code, rec.Body.String())
	}
}

func TestFileSyncArtifacts_StoredCredentialAfterTheSettingIsTurnedOff(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, item := f.syncOnPoolA(t, f.vcsConn, "fs-stored")
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("allow_stored_vcs_credentials_on_agent_pools", false).Error; err != nil {
		t.Fatal(err)
	}
	rec, art := f.artifacts(t, "fs-stored", item.ID)
	if rec.Code != http.StatusForbidden || art.Clone != nil {
		t.Fatalf("artifacts with the setting off = %d %s, want the coded terminal 403 and no clone inputs", rec.Code, rec.Body.String())
	}
	for _, term := range []string{"stored credential", "Allow stored VCS credentials on agent pools"} {
		if !strings.Contains(rec.Body.String(), term) {
			t.Errorf("refusal %s does not say %q", rec.Body.String(), term)
		}
	}
}

// holdingTransport stops every request to host until released, then fails it; any other request
// goes through next.
type holdingTransport struct {
	host          string
	next          http.RoundTripper
	held, release chan struct{}
	once          sync.Once
}

func (h *holdingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != h.host {
		return h.next.RoundTrip(r)
	}
	h.once.Do(func() { close(h.held) })
	<-h.release
	return nil, io.ErrUnexpectedEOF
}

// The artifacts route holds no database lock while it fetches the provider token: a write to the
// inventory row commits while GetFreshToken waits on the provider, and the response carries the
// clone inputs of the inventory (#1113, D2; AC-23).
func TestFileSyncArtifacts_NoLockWhileFetchingTheToken(t *testing.T) {
	f := setupWorkItemRunner(t)
	t.Setenv("AZURE_DEVOPS_CLIENT_ID", "artifacts-test")
	t.Setenv("AZURE_DEVOPS_CLIENT_SECRET", "artifacts-test")
	t.Setenv("AZURE_DEVOPS_TENANT_ID", "artifacts-test")
	ado, err := vcs.NewAzureDevOpsManager()
	if err != nil || !ado.IsEnabled() {
		t.Fatalf("configuring Azure DevOps: %v", err)
	}
	f.h.vcsRegistry = vcs.NewProviderRegistry(nil, ado, nil, nil)
	// An Azure DevOps connection whose token has expired: GetFreshToken asks Microsoft for a new one.
	expired := time.Now().Add(-time.Hour)
	conn := &models.VCSConnection{
		ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderAzureDevOps, AccountName: "acme-" + uuid.NewString()[:6],
		AccessToken: "stored-token", RefreshToken: "refresh-token", TokenExpiresAt: &expired,
	}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}) })
	inv, item := f.syncOnPoolA(t, conn.ID, "fs-no-lock")
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("vcs_repository", "proj/inventories").Error; err != nil {
		t.Fatal(err)
	}

	hold := &holdingTransport{host: "login.microsoftonline.com", next: http.DefaultTransport, held: make(chan struct{}), release: make(chan struct{})}
	prev := http.DefaultTransport
	http.DefaultTransport = hold
	t.Cleanup(func() { http.DefaultTransport = prev })
	release := sync.OnceFunc(func() { close(hold.release) })
	t.Cleanup(release)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- runnerDo(t, f.r, "fs-no-lock", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
	}()
	select {
	case <-hold.held:
	case <-time.After(20 * time.Second):
		t.Fatal("the route never asked the provider for a token")
	}

	// While the provider holds the token request, a direct write changes the row's description; this
	// commits only if the route holds no lock on it. (A change of the source is refused by the last
	// check, TestFileSyncHandout_SourceGoneWithoutACancellation.)
	written := make(chan error, 1)
	go func() {
		written <- f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).
			Update("description", "written while the token was fetched").Error
	}()
	select {
	case err := <-written:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		release()
		t.Fatal("the write waited on a lock the artifacts route held while it fetched the token")
	}
	release()

	rec := <-done
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts = %d %s, want 200 for the inventory as read", rec.Code, rec.Body.String())
	}
	var art runnercontract.WorkItemArtifacts
	if err := json.Unmarshal(rec.Body.Bytes(), &art); err != nil {
		t.Fatal(err)
	}
	if art.Clone == nil || !strings.Contains(art.Clone.URL, "proj/_git/inventories") {
		t.Errorf("clone inputs = %+v, want the inventory's repository (proj/inventories)", art.Clone)
	}
}

// A VCS file sync attempt that holds an executor token from before the upgrade, whose inventory keeps
// its VCS configuration, gets 409 naming the missing scope from its first artifacts request, without
// a recovered token and with one issued after the selection changed, whichever token asks first. The
// work item read back from the database is then failed with that reason, and the next request gets
// no clone inputs (#1113, D2, D3; AC-23).
func TestFileSyncArtifacts_PreUpgradeAttemptAfterARecoveredToken(t *testing.T) {
	cases := []struct {
		name      string
		recovered bool
		first     string
	}{
		{"no recovered token", false, "pre-upgrade"},
		{"selection changed, pre-upgrade token first", true, "pre-upgrade"},
		{"selection changed, recovered token first", true, "recovered"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.kubernetesRunners(t)
			b := f.binding(t, f.poolA, "pre")
			inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
			if err := f.db.Model(inv).Update("identity_binding_id", b.ID).Error; err != nil {
				t.Fatal(err)
			}
			inv.IdentityBindingID = &b.ID
			item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
			if err != nil {
				t.Fatal(err)
			}
			if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a1")}); rec.Code != http.StatusOK {
				t.Fatalf("claiming: %d %s", rec.Code, rec.Body.String())
			}
			// The executor's token, minted before the upgrade: no decision is recorded.
			claimed := f.reload(t, item.ID)
			key, _, err := f.svc.CreateJobToken(f.orgA, f.runnerA1.AgentPoolID, apikey.JobPrincipal{Kind: models.JobTypeWorkItem, JobID: item.ID, RunnerID: f.runnerA1.ID, Attempt: claimed.Attempt}, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", key.ID).Delete(&models.APIKey{}) })
			f.keys["pre-upgrade"] = key

			second := "pre-upgrade"
			if c.recovered {
				other := f.binding(t, f.poolA, "pre-new")
				if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("identity_binding_id", other.ID).Error; err != nil {
					t.Fatal(err)
				}
				// The launcher recovers its claim and asks for a token again.
				code, tok := f.mintJobToken(t, f.r, f.svc, "a1", item.ID, "recovered")
				if code != http.StatusOK || tok.Identity != nil {
					t.Fatalf("recovered token = %d, identity %+v; want 200 with no identity", code, tok.Identity)
				}
				if got := f.reload(t, item.ID).Placement; got.IdentityAttempt != 0 || got.Identity != nil {
					t.Fatalf("the recovered token recorded a decision: attempt %d, %+v", got.IdentityAttempt, got.Identity)
				}
				second = map[string]string{"pre-upgrade": "recovered", "recovered": "pre-upgrade"}[c.first]
			}

			rec, art := f.artifacts(t, c.first, item.ID)
			if rec.Code != http.StatusForbidden || art.Clone != nil || !strings.Contains(rec.Body.String(), "no validated inventory scope") {
				t.Fatalf("artifacts with the %s token = %d %s, want the coded terminal 403 naming the missing scope and no clone inputs", c.first, rec.Code, rec.Body.String())
			}
			if failed := f.reload(t, item.ID); failed.Status != models.WorkItemStatusFailed || !strings.Contains(failed.ErrorMessage, "no validated inventory scope") {
				t.Errorf("the work item after the first refusal = %s %q, want failed with the missing-scope reason", failed.Status, failed.ErrorMessage)
			}
			if rec, art := f.artifacts(t, second, item.ID); rec.Code == http.StatusOK || art.Clone != nil {
				t.Errorf("artifacts with the %s token after = %d %s, want no clone inputs", second, rec.Code, rec.Body.String())
			}
		})
	}
}

// countingTransport counts and fails every request to host; any other request goes through next.
type countingTransport struct {
	host string
	next http.RoundTripper
	n    atomic.Int32
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != c.host {
		return c.next.RoundTrip(r)
	}
	c.n.Add(1)
	return nil, io.ErrUnexpectedEOF
}

// The artifacts request of a stored-credential sync claimed after the organization turned the
// setting off answers 409 with no clone inputs and never asks the provider for a token (#1113, D2;
// AC-26). The connection is an Azure DevOps one whose token has expired, so any token fetch is a
// request to Microsoft; with the setting on, the same route does make that request.
// storedAzureDevOpsConnection gives the handler an Azure DevOps provider and returns a stored-credential
// connection of organization A whose access token has expired, so the artifacts route asks Microsoft
// to refresh it and falls back to the stored token when that fails.
func (f *workItemRunnerFixture) storedAzureDevOpsConnection(t *testing.T) *models.VCSConnection {
	t.Helper()
	t.Setenv("AZURE_DEVOPS_CLIENT_ID", "artifacts-test")
	t.Setenv("AZURE_DEVOPS_CLIENT_SECRET", "artifacts-test")
	t.Setenv("AZURE_DEVOPS_TENANT_ID", "artifacts-test")
	ado, err := vcs.NewAzureDevOpsManager()
	if err != nil || !ado.IsEnabled() {
		t.Fatalf("configuring Azure DevOps: %v", err)
	}
	f.h.vcsRegistry = vcs.NewProviderRegistry(nil, ado, nil, nil)
	expired := time.Now().Add(-time.Hour)
	conn := &models.VCSConnection{
		ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderAzureDevOps, AccountName: "acme-" + uuid.NewString()[:6],
		AccessToken: "stored-token", RefreshToken: "refresh-token", TokenExpiresAt: &expired,
	}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}) })
	return conn
}

func TestFileSyncArtifacts_StoredCredentialRefusalMakesNoTokenRequest(t *testing.T) {
	f := setupWorkItemRunner(t)
	conn := f.storedAzureDevOpsConnection(t)
	counter := &countingTransport{host: "login.microsoftonline.com", next: http.DefaultTransport}
	prev := http.DefaultTransport
	http.DefaultTransport = counter
	t.Cleanup(func() { http.DefaultTransport = prev })

	// Queued and claimed while the setting is on, then the setting is turned off.
	inv, item := f.syncOnPoolA(t, conn.ID, "fs-stored-off")
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("vcs_repository", "proj/inventories").Error; err != nil {
		t.Fatal(err)
	}
	f.allowStoredOnOrgA(t, false)
	rec, art := f.artifacts(t, "fs-stored-off", item.ID)
	if rec.Code != http.StatusForbidden || art.Clone != nil {
		t.Fatalf("artifacts with the setting off = %d %s, want the coded terminal 403 and no clone inputs", rec.Code, rec.Body.String())
	}
	for _, term := range []string{"stored credential", "Allow stored VCS credentials on agent pools", conn.AccountName} {
		if !strings.Contains(rec.Body.String(), term) {
			t.Errorf("refusal %s does not say %q", rec.Body.String(), term)
		}
	}
	if n := counter.n.Load(); n != 0 {
		t.Errorf("the provider was asked for a token %d times, want none", n)
	}

	// The control: with the setting on, the same route asks Microsoft for the token (the failed
	// refresh then falls back to the stored token, which the response does not need here).
	f.allowStoredOnOrgA(t, true)
	_, onItem := f.syncOnPoolA(t, conn.ID, "fs-stored-on")
	f.artifacts(t, "fs-stored-on", onItem.ID)
	if counter.n.Load() == 0 {
		t.Error("with the setting on the route made no token request, so the probe proves nothing")
	}
}

// A stored-credential file sync on a customer pool is refused when the setting is off at the final
// authorization, which reads it under the organization row's lock (#1262, D3): a disable that commits
// before the request's setting read, and one that commits while the request waits on the provider,
// both refuse that request with the coded terminal answer and no clone inputs (#1113, D2; AC-26).
func TestFileSyncArtifacts_SettingDisabledDuringTheRequest(t *testing.T) {
	t.Run("before the setting is read", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		conn := f.storedAzureDevOpsConnection(t)
		f.allowStoredOnOrgA(t, true)
		inv, item := f.syncOnPoolA(t, conn.ID, "fs-off-before")
		if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("vcs_repository", "proj/inventories").Error; err != nil {
			t.Fatal(err)
		}
		counter := &countingTransport{host: "login.microsoftonline.com", next: http.DefaultTransport}
		prev := http.DefaultTransport
		http.DefaultTransport = counter
		t.Cleanup(func() { http.DefaultTransport = prev })
		var fired atomic.Bool
		cb := "test:disable-before-setting-read-" + uuid.NewString()[:8]
		if err := f.db.Callback().Query().Before("gorm:query").Register(cb, func(tx *gorm.DB) {
			if tx.Statement.Table != "organizations" || !slices.Contains(tx.Statement.Selects, "allow_stored_vcs_credentials_on_agent_pools") {
				return
			}
			if fired.CompareAndSwap(false, true) {
				if err := f.db.Session(&gorm.Session{NewDB: true}).Model(&models.Organization{}).Where("id = ?", f.orgA).Update("allow_stored_vcs_credentials_on_agent_pools", false).Error; err != nil {
					t.Error(err)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.db.Callback().Query().Remove(cb) })
		rec, art := f.artifacts(t, "fs-off-before", item.ID)
		if !fired.Load() {
			t.Fatal("the artifacts request never read the setting")
		}
		if rec.Code != http.StatusForbidden || art.Clone != nil {
			t.Errorf("artifacts = %d %s, want the coded terminal 403 and no clone inputs", rec.Code, rec.Body.String())
		}
		if n := counter.n.Load(); n != 0 {
			t.Errorf("the provider was asked for a token %d times, want none", n)
		}
	})

	t.Run("while the provider holds the token", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		conn := f.storedAzureDevOpsConnection(t)
		f.allowStoredOnOrgA(t, true)
		inv, item := f.syncOnPoolA(t, conn.ID, "fs-off-during")
		if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("vcs_repository", "proj/inventories").Error; err != nil {
			t.Fatal(err)
		}
		holder := &holdingTransport{host: "login.microsoftonline.com", next: http.DefaultTransport, held: make(chan struct{}), release: make(chan struct{})}
		prev := http.DefaultTransport
		http.DefaultTransport = holder
		t.Cleanup(func() { http.DefaultTransport = prev })
		go func() {
			<-holder.held
			if err := f.db.Session(&gorm.Session{NewDB: true}).Model(&models.Organization{}).Where("id = ?", f.orgA).Update("allow_stored_vcs_credentials_on_agent_pools", false).Error; err != nil {
				t.Error(err)
			}
			close(holder.release)
		}()
		rec, art := f.artifacts(t, "fs-off-during", item.ID)
		if rec.Code != http.StatusForbidden || art.Clone != nil {
			t.Errorf("artifacts = %d %s, want the coded terminal 403: the final authorization reads the setting after the disable", rec.Code, rec.Body.String())
		}
		if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusFailed || !strings.Contains(got.ErrorMessage, "stored credential") {
			t.Errorf("work item = %s %q, want failed with the stored-credential reason", got.Status, got.ErrorMessage)
		}
	})
}

// A sync a launch requested clones with the inventory's own connection, on the inventory's own pool
// (#1321, AC-07).
func TestFileSyncArtifacts_SyncRequestedByALaunch(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	f.kubernetesRunners(t)
	b := f.binding(t, f.poolA, "files")
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	if err := f.db.Model(inv).Updates(map[string]any{"vcs_connection_id": conn.ID, "identity_binding_id": b.ID, "update_on_launch": true}).Error; err != nil {
		t.Fatal(err)
	}
	jobs := ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db), repository.NewProjectRepository(f.db), nil)
	jobs.SetWorkItems(f.items)
	job, err := jobs.LaunchAdHoc(t.Context(), ansible.LaunchAdHocInput{ProjectID: *inv.ProjectID, InventoryID: inv.ID, Module: "ping"})
	if err != nil {
		t.Fatalf("launching: %v", err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", job.ID).Delete(&models.AnsibleJob{}) })
	var item models.WorkItem
	if err := f.db.First(&item, "inventory_id = ? AND triggered_by = ?", inv.ID, "launch").Error; err != nil {
		t.Fatalf("the launch requested no sync: %v", err)
	}
	f.claim(t, "a1", item.ID, "fs-launch")
	rec, art := f.artifacts(t, "fs-launch", item.ID)
	if rec.Code != http.StatusOK || art.Clone == nil || art.Clone.Token != "ghs_narrowed_1" {
		t.Fatalf("artifacts = %d %s, want a clone with the inventory's connection", rec.Code, rec.Body.String())
	}
	if n := len(g.requests()); n != 1 {
		t.Errorf("GitHub received %d token requests, want the one for the inventory's connection", n)
	}
}
