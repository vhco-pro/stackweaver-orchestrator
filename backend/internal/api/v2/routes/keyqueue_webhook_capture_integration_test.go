// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

const (
	captureInstallation = 4711
	captureSecret       = "keyqueue-webhook-secret"
)

// captureRoutesFixture is a workspace connected through each VCS provider, and one more of each
// provider's repositories.
type captureRoutesFixture struct {
	*keyQueueFixture
	adoOrg  string
	project uuid.UUID
	conns   map[string]*models.VCSConnection // by provider
	answers *sync.Map                        // what GitHub answers to the requests of a path, as JSON
}

func newCaptureRoutesFixture(t *testing.T, queues v2routes.KeyQueues, opts ...v2routes.Option) *captureRoutesFixture {
	t.Helper()
	// GitHub answers every question about a repository with one changed file, unless answers has the path.
	answers := &sync.Map{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/access_tokens") {
			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token":"t","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
			return
		}
		if body, ok := answers.Load(r.URL.Path); ok {
			_, _ = fmt.Fprint(w, body)
			return
		}
		_, _ = fmt.Fprint(w, `{"files":[{"filename":"main.tf"}]}`)
	}))
	t.Cleanup(api.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"GITHUB_APP_ID": "1", "GITHUB_APP_NAME": "stackweaver-keyqueue-test", "GITHUB_APP_PRIVATE_KEY_PATH": "",
		"GITHUB_APP_PRIVATE_KEY": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
		"GITHUB_WEBHOOK_SECRET":  captureSecret, "AZURE_DEVOPS_WEBHOOK_SECRET": captureSecret, "AZURE_DEVOPS_CLIENT_ID": "",
	} {
		t.Setenv(name, value)
	}
	github, err := vcs.NewGitHubAppManager()
	if err != nil {
		t.Fatal(err)
	}
	github.SetEndpoints(api.URL, api.URL)

	sfx := uuid.NewString()[:8]
	f := &captureRoutesFixture{keyQueueFixture: newKeyQueueFixture(t, queues, github, opts...), adoOrg: "ado-" + sfx, project: uuid.New(), answers: answers}
	verified := time.Now()
	f.conns = map[string]*models.VCSConnection{
		"github":       {ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, InstallationID: fmt.Sprint(captureInstallation), AccountName: "acme"},
		"azure-devops": {ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: f.adoOrg, AccessToken: "t", AccountVerifiedAt: &verified},
	}
	f.create(t, models.NewHostedPool(f.org.ID), f.conns["github"], f.conns["azure-devops"],
		&models.Project{ID: f.project, OrganizationID: f.org.ID, Name: "captures-" + sfx})
	return f
}

// workspace seeds a workspace of the provider's repository infra/<repo>.
func (f *captureRoutesFixture) workspace(t *testing.T, provider, name, repo string) *models.Workspace {
	t.Helper()
	ws := &models.Workspace{
		ProjectID: f.project, Name: name, VCSConnectionID: &f.conns[provider].ID, VCSRepository: "infra/" + repo, VCSBranch: "main",
		SpeculativeEnabled: true, AutoQueueRuns: true, ExecutionMode: "remote",
	}
	f.create(t, ws)
	return ws
}

// commitID is a commit id made of n.
func commitID(n int) string { return fmt.Sprintf("%040x", 0xabc000+n) }

// push is a signed push of a commit to a repository.
func (f *captureRoutesFixture) push(provider, repo, commit string) *http.Request {
	author := map[string]any{"name": "a", "email": "a@example.test"}
	if provider == "github" {
		return f.delivery(provider, "push", map[string]any{
			"ref": "refs/heads/main", "after": commit, "installation": map[string]any{"id": captureInstallation},
			"repository": map[string]any{"full_name": "infra/" + repo, "id": 1},
			"commits":    []map[string]any{{"id": commit, "modified": []string{"main.tf"}, "author": author}},
		})
	}
	return f.delivery(provider, "", map[string]any{"eventType": "git.push", "resource": map[string]any{
		"refUpdates": []map[string]any{{"name": "refs/heads/main", "newObjectId": commit}},
		"commits":    []map[string]any{{"commitId": commit, "author": author}},
		"repository": f.adoRepository(repo),
	}})
}

// pullRequest is a signed delivery of the head of a pull request of a repository.
func (f *captureRoutesFixture) pullRequest(provider, repo, commit string, number int) *http.Request {
	if provider == "github" {
		return f.delivery(provider, "pull_request", map[string]any{
			"action": "synchronize", "number": number,
			"pull_request": map[string]any{
				"head": map[string]any{"ref": "feature", "sha": commit, "repo": map[string]any{"full_name": "infra/" + repo}},
				"base": map[string]any{"ref": "main", "sha": commitID(0)},
				"user": map[string]any{"login": "author"},
			},
			"repository": map[string]any{"full_name": "infra/" + repo, "id": 1}, "installation": map[string]any{"id": captureInstallation},
		})
	}
	return f.delivery(provider, "", map[string]any{"eventType": "git.pullrequest.updated", "resource": map[string]any{
		"pullRequestId": number, "status": "active", "sourceRefName": "refs/heads/feature", "targetRefName": "refs/heads/main",
		"lastMergeSourceCommit": map[string]any{"commitId": commit},
		"createdBy":             map[string]any{"displayName": "a", "uniqueName": "a@example.test"},
		"repository":            f.adoRepository(repo),
	}})
}

func (f *captureRoutesFixture) adoRepository(repo string) map[string]any {
	return map[string]any{
		"name": repo, "project": map[string]any{"name": "infra"},
		"remoteUrl": fmt.Sprintf("https://%s@dev.azure.com/%s/infra/_git/%s", f.adoOrg, f.adoOrg, repo),
		"url":       fmt.Sprintf("https://dev.azure.com/%s/_apis/git/repositories/%s", f.adoOrg, repo),
	}
}

func (f *captureRoutesFixture) delivery(provider, event string, body map[string]any) *http.Request {
	payload, err := json.Marshal(body)
	if err != nil {
		panic(err) // the body is a literal of this file
	}
	req := f.request(http.MethodPost, "/api/v2/vcs-connections/"+provider+"/webhook", "", string(payload))
	if provider == "github" {
		mac := hmac.New(sha256.New, []byte(captureSecret))
		_, _ = mac.Write(payload)
		req.Header.Set("X-GitHub-Event", event)
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	} else {
		req.SetBasicAuth("stackweaver", captureSecret)
	}
	return req
}

// deliveries returns n deliveries of different commits, pushes and pull requests in turn, by commit.
func (f *captureRoutesFixture) deliveries(provider, repo string, n int) map[string]*http.Request {
	requests := map[string]*http.Request{}
	for i := range n {
		commit := commitID(i + 1)
		if i%2 == 0 {
			requests[commit] = f.push(provider, repo, commit)
		} else {
			requests[commit] = f.pullRequest(provider, repo, commit, i)
		}
	}
	return requests
}

// runs returns the commits a workspace has runs of, sorted, each as often as it has one.
func (f *captureRoutesFixture) runs(t *testing.T, ws *models.Workspace) []string {
	t.Helper()
	var commits []string
	if err := f.db.Raw("SELECT cv.commit_hash FROM runs JOIN configuration_versions cv ON cv.id = runs.configuration_version_id WHERE runs.workspace_id = ? ORDER BY 1", ws.ID).Scan(&commits).Error; err != nil {
		t.Fatal(err)
	}
	return commits
}

func (f *captureRoutesFixture) holdCapture(t *testing.T, ws *models.Workspace) (release func()) {
	t.Helper()
	return f.hold(t, "hashtextextended(?, 0)", "capture:"+ws.ID)
}

// allAnswered waits for the deliveries and asserts that each was answered 200.
func allAnswered(t *testing.T, wait func() []answer) {
	t.Helper()
	for _, a := range wait() {
		if a.Code != http.StatusOK {
			t.Errorf("the delivery of %s answered %d: %s", a.marker, a.Code, a.Body)
		}
	}
}

// TestKeyQueue_WebhookCapture proves AC-02: while a workspace's capture lock is held, its deliveries
// hold one connection of the API, other workspaces get their runs, and none that waited is lost. A push that
// waited while a newer commit took its branch over gets no run: the newer one's covers it.
//
// A workspace has one VCS connection, so one provider at a time delivers to it; every case runs for both.
func TestKeyQueue_WebhookCapture(t *testing.T) {
	for _, provider := range []string{"github", "azure-devops"} {
		t.Run(provider, func(t *testing.T) {
			queues := v2routes.NewKeyQueues()
			f := newCaptureRoutesFixture(t, queues)
			waiting := func(t *testing.T, ws *models.Workspace, n int) {
				t.Helper()
				eventually(t, fmt.Sprintf("%d captures wait in the queue", n), func() bool { return queues.WebhookCaptures.WaitingFor(ws.ID) == n })
			}

			t.Run("the captures of a workspace wait in memory", func(t *testing.T) {
				a, b := f.workspace(t, provider, "a", "a"), f.workspace(t, provider, "b", "b")
				release := f.holdCapture(t, a)
				deliveries := f.deliveries(provider, "a", 30)
				wait := f.serveAll(t, deliveries)
				waiting(t, a, 29)
				f.oneConnectionBut(t, 200*time.Millisecond) // each waiting push renews its hold on the branch
				if w := f.serve(f.push(provider, "b", commitID(900))); w.Code != http.StatusOK {
					t.Errorf("the other workspace's delivery answered %d: %s", w.Code, w.Body)
				}
				if got := f.runs(t, b); !slices.Equal(got, []string{commitID(900)}) {
					t.Errorf("the other workspace has runs of %v, want one of its delivery", got)
				}
				waiting(t, a, 29)
				release()
				allAnswered(t, wait)
				f.wantRunsOrSuperseded(t, a, "a", deliveries)
			})

			t.Run("a hundred captures all get their run", func(t *testing.T) {
				ws := f.workspace(t, provider, "hundred", "hundred")
				release := f.holdCapture(t, ws)
				deliveries := f.deliveries(provider, "hundred", 101)
				wait := f.serveAll(t, deliveries)
				waiting(t, ws, 100)
				time.Sleep(2 * time.Second)
				release()
				allAnswered(t, wait)
				f.wantRunsOrSuperseded(t, ws, "hundred", deliveries)
			})

			t.Run("a delivery outlives its sender", func(t *testing.T) {
				ws := f.workspace(t, provider, "gone", "gone")
				release := f.holdCapture(t, ws)
				ctx, hangUp := context.WithCancel(t.Context())
				deliveries := map[string]*http.Request{
					commitID(1): f.push(provider, "gone", commitID(1)).WithContext(ctx),
					commitID(2): f.push(provider, "gone", commitID(2)).WithContext(ctx),
				}
				wait := f.serveAll(t, deliveries)
				waiting(t, ws, 1)
				hangUp()
				time.Sleep(100 * time.Millisecond)
				release()
				wait()
				f.wantRunsOrSuperseded(t, ws, "gone", deliveries)
			})

			t.Run("a delivery repeated on another replica creates one run", func(t *testing.T) {
				ws := f.workspace(t, provider, "twice", "twice")
				other := &captureRoutesFixture{keyQueueFixture: f.anotherReplica(v2routes.NewKeyQueues()), adoOrg: f.adoOrg}
				release := f.holdCapture(t, ws)
				first := f.serveAll(t, map[string]*http.Request{"first": f.push(provider, "twice", commitID(1))})
				second := other.serveAll(t, map[string]*http.Request{"second": f.push(provider, "twice", commitID(1))})
				eventually(t, "both replicas wait for the lock", func() bool { return f.advisoryWaits(t) == 2 })
				release()
				allAnswered(t, first)
				allAnswered(t, second)
				if got := f.runs(t, ws); !slices.Equal(got, []string{commitID(1)}) {
					t.Errorf("the workspace has runs of %v, want one", got)
				}
			})

			t.Run("a workspace that stays held delays the next for one timeout", func(t *testing.T) {
				a, b := f.workspace(t, provider, "held", "shared"), f.workspace(t, provider, "free", "shared")
				f.holdCapture(t, a)
				if w := f.serve(f.push(provider, "shared", commitID(1))); w.Code != http.StatusOK {
					t.Errorf("the delivery answered %d: %s", w.Code, w.Body)
				}
				if held, free := f.runs(t, a), f.runs(t, b); len(held) != 0 || len(free) != 1 {
					t.Errorf("the held workspace has runs of %v and the other of %v, want none and one", held, free)
				}
				var event models.WebhookEvent
				if err := f.db.Take(&event, "repository = ?", "infra/shared").Error; err != nil {
					t.Fatal(err)
				}
				if event.Status != "failed" || !strings.Contains(event.Message, "1 workspace(s) failed to queue: "+a.Name) || !strings.Contains(event.Message, "1 workspace(s) triggered: "+b.Name) {
					t.Errorf("the delivery's record is %s %q, want failed, naming both workspaces", event.Status, event.Message)
				}
			})
		})
	}

	t.Run("without the queue they take the pool", func(t *testing.T) {
		f := newCaptureRoutesFixture(t, v2routes.KeyQueues{})
		ws := f.workspace(t, "github", "a", "a")
		release := f.holdCapture(t, ws)
		wait := f.serveAll(t, f.deliveries("github", "a", 30))
		f.fillsThePool(t)
		release()
		wait()
	})
}

// wantRuns asserts that the workspace has one run of each delivery's commit and no other.
func (f *captureRoutesFixture) wantRuns(t *testing.T, ws *models.Workspace, deliveries map[string]*http.Request) {
	t.Helper()
	want := make([]string, 0, len(deliveries))
	for commit := range deliveries {
		want = append(want, commit)
	}
	slices.Sort(want)
	if got := f.runs(t, ws); !slices.Equal(got, want) {
		t.Errorf("the workspace has %d runs of %v, want one of each of the %d deliveries", len(got), got, len(want))
	}
}

// wantRunsOrSuperseded asserts that the workspace has one run of each delivery's commit and no other, except
// for the pushes that are recorded as superseded by a newer commit of the branch.
func (f *captureRoutesFixture) wantRunsOrSuperseded(t *testing.T, ws *models.Workspace, repo string, deliveries map[string]*http.Request) {
	t.Helper()
	var superseded []string
	if err := f.db.Model(&models.WebhookEvent{}).Where("repository = ? AND event_type = 'push' AND status = 'ignored' AND message LIKE '%Superseded:%'", "infra/"+repo).
		Pluck("commit", &superseded).Error; err != nil {
		t.Fatal(err)
	}
	var branch string
	if err := f.db.Raw("SELECT cp.commit FROM vcs_ref_checkpoints cp JOIN vcs_poll_targets t ON t.id = cp.target_id WHERE t.repository = ? AND cp.branch = 'main'", "infra/"+repo).
		Scan(&branch).Error; err != nil {
		t.Fatal(err)
	}
	if slices.Contains(superseded, branch) {
		t.Errorf("the push of the branch's latest commit %s is recorded as superseded", branch)
	}
	rest := maps.Clone(deliveries)
	for _, commit := range superseded {
		delete(rest, commit)
	}
	f.wantRuns(t, ws, rest)
}
