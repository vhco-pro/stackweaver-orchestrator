// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The token route of a capture's submodules and the flag that asks for them (#1628, AC-02, AC-07).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestSubmoduleTokens|TestWorkItemArtifacts_Submodules'

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// submoduleToken asks for the token of a repository on GitHub as the executor holding the job token
// name does.
func (f *workItemRunnerFixture) submoduleToken(t *testing.T, name, id, repository string) *httptest.ResponseRecorder {
	t.Helper()
	return f.submoduleTokenOn(t, name, id, "github.com", repository)
}

func (f *workItemRunnerFixture) submoduleTokenOn(t *testing.T, name, id, host, repository string) *httptest.ResponseRecorder {
	t.Helper()
	return runnerDo(t, f.r, name, http.MethodPost, "/api/v2/runner/work-items/"+id+"/submodule-tokens",
		runnercontract.SubmoduleTokenRequest{Host: host, Repository: repository})
}

// handout gives the executor holding the job token name what the work item clones.
func (f *workItemRunnerFixture) handout(t *testing.T, name, id string) {
	t.Helper()
	if rec, _ := f.artifacts(t, name, id); rec.Code != http.StatusOK {
		t.Fatalf("the artifacts of %s = %d %s", id, rec.Code, rec.Body.String())
	}
}

// refusedSubmodule fails the test unless rec is the route's one refusal, which says nothing about the
// repository.
func refusedSubmodule(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	const want = `{"errors":[{"status":"403","title":"Forbidden","detail":"the capture may not read this repository","code":"submodule-refused"}]}`
	var got, expected any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	_ = json.Unmarshal([]byte(want), &expected)
	g, _ := json.Marshal(got)
	e, _ := json.Marshal(expected)
	if rec.Code != http.StatusForbidden || string(g) != string(e) {
		t.Errorf("%s: %d %s, want the refusal %s", what, rec.Code, rec.Body.String(), want)
	}
}

func TestSubmoduleTokens_Authorization(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	runner := f.hostedRunner(t)
	captures := f.captures(t, conn.ID)
	workspace, playbook := captures["workspace"].item, captures["playbook"].item
	f.claimHosted(t, runner, workspace, "sub-ws")
	f.claimHosted(t, runner, playbook, "sub-pb")
	refusedSubmodule(t, "before the capture was given its repository", f.submoduleToken(t, "sub-pb", playbook.ID, "acme/shared"))
	f.handout(t, "sub-pb", playbook.ID)
	f.handout(t, "sub-ws", workspace.ID)

	t.Run("a token for the one repository", func(t *testing.T) {
		before := len(g.requests())
		rec := f.submoduleToken(t, "sub-pb", playbook.ID, "acme/shared.git")
		var got runnercontract.SubmoduleToken
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("the token request answered %d %s", rec.Code, rec.Body.String())
		}
		if got.Username != "x-access-token" || !strings.HasPrefix(got.Token, "ghs_narrowed_") {
			t.Errorf("the token is %+v, want one of the App for the repository", got)
		}
		reqs := g.requests()[before:]
		if len(reqs) != 1 {
			t.Fatalf("GitHub received %d token requests, want 1", len(reqs))
		}
		repos, _ := reqs[0]["repositories"].([]any)
		perms, _ := reqs[0]["permissions"].(map[string]any)
		if len(repos) != 1 || repos[0] != "shared" || len(perms) != 1 || perms["contents"] != "read" {
			t.Errorf("GitHub was asked for %v, want read access to the contents of shared alone", reqs[0])
		}
	})

	t.Run("a repository GitHub refuses", func(t *testing.T) {
		g.set(http.StatusNotFound, "")
		defer g.set(0, "")
		refusedSubmodule(t, "not in the installation", f.submoduleToken(t, "sub-pb", playbook.ID, "acme/other"))
	})
	t.Run("a repository of the same name in another account", func(t *testing.T) {
		// GitHub looks the bare name up in the installation, whose account is acme.
		refusedSubmodule(t, "another account's", f.submoduleToken(t, "sub-pb", playbook.ID, "evil/shared.git"))
	})
	t.Run("an outage is no refusal", func(t *testing.T) {
		g.set(http.StatusBadGateway, "")
		defer g.set(0, "")
		if rec := f.submoduleToken(t, "sub-pb", playbook.ID, "acme/shared"); rec.Code < 500 {
			t.Errorf("the request answered %d while GitHub was down, want an error the executor retries", rec.Code)
		}
	})
	t.Run("what names no repository of the host", func(t *testing.T) {
		before := len(g.requests())
		for _, path := range []string{"", "shared", "acme/", "acme/../shared", "acme/shared/tree", "acme//shared", "acme/sha red", "acme/shared\n", "acme/%2e%2e"} {
			refusedSubmodule(t, "the path "+path, f.submoduleToken(t, "sub-pb", playbook.ID, path))
		}
		for _, host := range []string{"", "gitlab.com", "github.com:8443", "dev.azure.com"} {
			refusedSubmodule(t, "the host "+host, f.submoduleTokenOn(t, "sub-pb", playbook.ID, host, "acme/shared"))
		}
		if got := len(g.requests()) - before; got != 0 {
			t.Errorf("GitHub received %d token requests, want none", got)
		}
	})

	t.Run("a workspace that does not ask for submodules", func(t *testing.T) {
		refusedSubmodule(t, "with the setting off", f.submoduleToken(t, "sub-ws", workspace.ID, "acme/shared"))
		f.ingressSubmodules(t, workspace, true)
		refusedSubmodule(t, "with the setting turned on after the capture was given its repository", f.submoduleToken(t, "sub-ws", workspace.ID, "acme/shared"))
		f.nextAttempt(t, "hosted", workspace.ID, "sub-ws")
		f.handout(t, "sub-ws", workspace.ID)
		if rec := f.submoduleToken(t, "sub-ws", workspace.ID, "acme/shared"); rec.Code != http.StatusOK {
			t.Errorf("with the setting on: %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("a module capture", func(t *testing.T) {
		module := captures["module tag"].item
		f.claimHosted(t, runner, module, "sub-mod")
		f.handout(t, "sub-mod", module.ID)
		refusedSubmodule(t, "a module", f.submoduleToken(t, "sub-mod", module.ID, "acme/shared"))
	})
	t.Run("a connection of another organization", func(t *testing.T) {
		if err := f.db.Model(&models.VCSConnection{}).Where("id = ?", conn.ID).Update("organization_id", f.runnerB1.OrganizationID).Error; err != nil {
			t.Fatal(err)
		}
		defer f.db.Model(&models.VCSConnection{}).Where("id = ?", conn.ID).Update("organization_id", f.orgA)
		refusedSubmodule(t, "another organization's connection", f.submoduleToken(t, "sub-pb", playbook.ID, "acme/shared"))
	})
	t.Run("a source that changed", func(t *testing.T) {
		if err := f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", *playbook.PlaybookID).Update("vcs_repository", "acme/elsewhere").Error; err != nil {
			t.Fatal(err)
		}
		defer f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", *playbook.PlaybookID).Update("vcs_repository", "acme/playbooks")
		refusedSubmodule(t, "after a change of the source", f.submoduleToken(t, "sub-pb", playbook.ID, "acme/shared"))
	})

	t.Run("another work item's token", func(t *testing.T) {
		if rec := f.submoduleToken(t, "sub-ws", playbook.ID, "acme/shared"); rec.Code != http.StatusForbidden {
			t.Errorf("another work item's token got %d %s, want 403", rec.Code, rec.Body.String())
		}
	})
	t.Run("a launcher's own token", func(t *testing.T) {
		if rec := f.submoduleToken(t, "a1", playbook.ID, "acme/shared"); rec.Code != http.StatusForbidden {
			t.Errorf("a launcher's token got %d %s, want 403", rec.Code, rec.Body.String())
		}
	})

	t.Run("one more than a capture may ask", func(t *testing.T) {
		if err := f.db.Model(&models.WorkItem{}).Where("id = ?", playbook.ID).Update("submodule_tokens", 0).Error; err != nil {
			t.Fatal(err)
		}
		for i := range runnercontract.MaxSubmodules {
			if rec := f.submoduleToken(t, "sub-pb", playbook.ID, "acme/shared"); rec.Code != http.StatusOK {
				t.Fatalf("request %d answered %d %s", i+1, rec.Code, rec.Body.String())
			}
		}
		rec := f.submoduleToken(t, "sub-pb", playbook.ID, "acme/shared")
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), runnercontract.ErrorCodeSubmoduleLimit) || strings.Contains(rec.Body.String(), "ghs_") {
			t.Errorf("request %d answered %d %s, want the limit's refusal", runnercontract.MaxSubmodules+1, rec.Code, rec.Body.String())
		}
	})
	t.Run("a superseded attempt", func(t *testing.T) {
		if err := f.db.Model(&models.WorkItem{}).Where("id = ?", workspace.ID).UpdateColumn("attempt", gorm.Expr("attempt + 1")).Error; err != nil {
			t.Fatal(err)
		}
		if rec := f.submoduleToken(t, "sub-ws", workspace.ID, "acme/shared"); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "ghs_") {
			t.Errorf("an attempt's token got %d %s during the next, want 403", rec.Code, rec.Body.String())
		}
	})
}

// A capture reads submodules through the connection its repository was handed out with, and only while
// that is still the source of what it captures for: a change before the request and one while the
// provider is asked are both refused.
func TestSubmoduleTokens_SourceOfTheHandout(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	other := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, InstallationID: uniqueInstallationID(), AccountName: "other-" + uuid.NewString()[:6]}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.VCSConnection{}) })
	runner := f.hostedRunner(t)
	captures := f.captures(t, conn.ID)
	workspace, playbook := captures["workspace"].item, captures["playbook"].item
	f.ingressSubmodules(t, workspace, true)
	f.claimHosted(t, runner, workspace, "src-ws")
	f.claimHosted(t, runner, playbook, "src-pb")
	inventory, sync := f.syncOnPoolA(t, conn.ID, "src-inv")
	var run models.Run
	if err := f.db.First(&run, "id = ?", *workspace.RunID).Error; err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		what, name, item string
		model, id        any
		changes          map[string]map[string]any
	}{
		{"a workspace", "src-ws", workspace.ID, &models.Workspace{}, run.WorkspaceID, map[string]map[string]any{
			"another connection": {"vcs_connection_id": other.ID}, "another repository": {"vcs_repository": "acme/elsewhere"},
			"no connection": {"vcs_connection_id": nil}, "submodules turned off": {"vcs_ingress_submodules": false},
		}},
		{"a playbook", "src-pb", playbook.ID, &models.AnsiblePlaybook{}, *playbook.PlaybookID, map[string]map[string]any{
			"another connection": {"vcs_connection_id": other.ID}, "another repository": {"vcs_repository": "acme/elsewhere"},
		}},
		{"an inventory", "src-inv", sync.ID, &models.AnsibleInventory{}, inventory.ID, map[string]map[string]any{
			"another connection": {"vcs_connection_id": other.ID}, "another repository": {"vcs_repository": "acme/elsewhere"},
		}},
	} {
		f.handout(t, tc.name, tc.item)
		original := map[string]any{}
		if err := f.db.Model(tc.model).Select("vcs_connection_id", "vcs_repository").Where("id = ?", tc.id).Take(&original).Error; err != nil {
			t.Fatal(err)
		}
		if tc.what == "a workspace" {
			original["vcs_ingress_submodules"] = true
		}
		update := func(columns map[string]any) {
			if err := f.db.Model(tc.model).Where("id = ?", tc.id).UpdateColumns(columns).Error; err != nil {
				t.Error(err)
			}
		}
		for name, change := range tc.changes {
			t.Run(tc.what+", "+name, func(t *testing.T) {
				if rec := f.submoduleToken(t, tc.name, tc.item, "acme/shared"); rec.Code != http.StatusOK {
					t.Fatalf("before the change: %d %s", rec.Code, rec.Body.String())
				}
				issued := f.reload(t, tc.item).SubmoduleTokens

				update(change)
				before := len(g.requests())
				refusedSubmodule(t, "after the change", f.submoduleToken(t, tc.name, tc.item, "acme/shared"))
				if got := len(g.requests()) - before; got != 0 {
					t.Errorf("GitHub received %d token requests after the change, want none", got)
				}
				update(original)

				g.onRequest(func() { update(change) })
				refusedSubmodule(t, "with the change while GitHub is asked", f.submoduleToken(t, tc.name, tc.item, "acme/shared"))
				g.onRequest(nil)
				update(original)
				if got := f.reload(t, tc.item).SubmoduleTokens; got != issued {
					t.Errorf("%d tokens are counted after two refusals, want %d", got, issued)
				}
			})
		}
	}

	t.Run("a new attempt with a new source", func(t *testing.T) {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).UpdateColumn("vcs_connection_id", other.ID).Error; err != nil {
			t.Fatal(err)
		}
		f.nextAttempt(t, "hosted", workspace.ID, "src-ws")
		refusedSubmodule(t, "before the new attempt was given its repository", f.submoduleToken(t, "src-ws", workspace.ID, "acme/shared"))
		f.handout(t, "src-ws", workspace.ID)
		if rec := f.submoduleToken(t, "src-ws", workspace.ID, "acme/shared"); rec.Code != http.StatusOK {
			t.Errorf("the request answered %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("the handout of another attempt", func(t *testing.T) {
		if err := f.db.Model(&models.WorkItem{}).Where("id = ?", sync.ID).UpdateColumn("submodule_source", f.reload(t, workspace.ID).SubmoduleSource).Error; err != nil {
			t.Fatal(err)
		}
		refusedSubmodule(t, "with another handout's source", f.submoduleToken(t, "src-inv", sync.ID, "acme/shared"))
	})
}

// An attempt is handed one source, and submodules with it or not. The same handout may be repeated, as
// after an answer that was lost. A changed one ends the capture, whose first handout may be in use.
func TestWorkItemArtifacts_OneSourcePerAttempt(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, conn := f.githubApp(t)
	other := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, InstallationID: uniqueInstallationID(), AccountName: "other-" + uuid.NewString()[:6]}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.VCSConnection{}) })
	runner := f.hostedRunner(t)

	type target struct {
		item      *models.WorkItem
		model, id any
	}
	capture := func(t *testing.T, kind string, submodules bool, name string) target {
		t.Helper()
		if kind == "inventory" {
			inventory, sync := f.syncOnPoolA(t, conn.ID, name)
			return target{sync, &models.AnsibleInventory{}, inventory.ID}
		}
		item := f.captures(t, conn.ID)[kind].item
		f.claimHosted(t, runner, item, name)
		if kind == "playbook" {
			return target{item, &models.AnsiblePlaybook{}, *item.PlaybookID}
		}
		f.ingressSubmodules(t, item, submodules)
		var run models.Run
		if err := f.db.First(&run, "id = ?", *item.RunID).Error; err != nil {
			t.Fatal(err)
		}
		return target{item, &models.Workspace{}, run.WorkspaceID}
	}
	for i, tc := range []struct {
		what, kind string
		submodules bool
		change     map[string]any
	}{
		{"a workspace, another connection", "workspace", true, map[string]any{"vcs_connection_id": other.ID}},
		{"a workspace, another repository", "workspace", true, map[string]any{"vcs_repository": "acme/elsewhere"}},
		{"a workspace, another branch", "workspace", true, map[string]any{"vcs_branch": "elsewhere"}},
		{"a workspace, submodules turned off", "workspace", true, map[string]any{"vcs_ingress_submodules": false}},
		{"a workspace, submodules turned on", "workspace", false, map[string]any{"vcs_ingress_submodules": true}},
		{"a workspace without submodules, another connection", "workspace", false, map[string]any{"vcs_connection_id": other.ID}},
		{"a playbook, another connection", "playbook", true, map[string]any{"vcs_connection_id": other.ID}},
		{"an inventory, another connection", "inventory", true, map[string]any{"vcs_connection_id": other.ID}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			name := fmt.Sprintf("once-%d", i)
			c := capture(t, tc.kind, tc.submodules, name)
			f.handout(t, name, c.item.ID)
			first := f.reload(t, c.item.ID)
			f.handout(t, name, c.item.ID)
			if again := f.reload(t, c.item.ID); first.SubmoduleSource == "" || again.SubmoduleSource != first.SubmoduleSource || again.Finished() {
				t.Errorf("the same handout twice records %q and then %q, and the capture is %s", first.SubmoduleSource, again.SubmoduleSource, again.Status)
			}

			if err := f.db.Model(c.model).Where("id = ?", c.id).UpdateColumns(tc.change).Error; err != nil {
				t.Fatal(err)
			}
			rec, _ := f.artifacts(t, name, c.item.ID)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), runnercontract.ErrorCodeJobTerminal) || strings.Contains(rec.Body.String(), "ghs_") {
				t.Errorf("a handout after the change = %d %s, want the terminal refusal", rec.Code, rec.Body.String())
			}
			got := f.reload(t, c.item.ID)
			if got.Status != models.WorkItemStatusFailed || got.SubmoduleSource != first.SubmoduleSource {
				t.Errorf("the capture is %s and records %q, want it failed with %q", got.Status, got.SubmoduleSource, first.SubmoduleSource)
			}
			if rec := f.submoduleToken(t, name, c.item.ID, "acme/shared"); rec.Code == http.StatusOK {
				t.Errorf("a submodule's token after the refusal = %d", rec.Code)
			}
		})
	}
}

// The limit is per attempt: a second attempt of a capture may ask for as many again.
func TestSubmoduleTokens_LimitPerAttempt(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, conn := f.githubApp(t)
	_, item := f.syncOnPoolA(t, conn.ID, "sub-attempt")
	f.handout(t, "sub-attempt", item.ID)
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", item.ID).
		Updates(map[string]any{"submodule_tokens": runnercontract.MaxSubmodules, "submodule_tokens_attempt": 0}).Error; err != nil {
		t.Fatal(err)
	}
	if rec := f.submoduleToken(t, "sub-attempt", item.ID, "acme/shared"); rec.Code != http.StatusOK {
		t.Errorf("a new attempt's first request answered %d %s", rec.Code, rec.Body.String())
	}
	if got := f.reload(t, item.ID); got.SubmoduleTokens != 1 || got.SubmoduleTokensAttempt != max(got.Attempt, 1) {
		t.Errorf("the work item counts %d tokens of attempt %d, want 1 of attempt %d", got.SubmoduleTokens, got.SubmoduleTokensAttempt, got.Attempt)
	}
}

// A connection that holds a stored credential hands it to a customer's pool only while the organization
// allows that, for a submodule as for the repository itself, and only for a repository it can read.
func TestSubmoduleTokens_StoredCredential(t *testing.T) {
	f := setupWorkItemRunner(t)
	conn := f.storedAzureDevOpsConnection(t)
	if err := f.db.Model(conn).Update("token_expires_at", nil).Error; err != nil {
		t.Fatal(err)
	}
	prev := http.DefaultTransport
	http.DefaultTransport = azureDevOps(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusNotFound, `{"typeKey":"GitRepositoryNotFoundException"}`
		if r.URL.Path == "/"+conn.AccountName+"/My Project/_apis/git/repositories/shared" {
			status, body = http.StatusOK, `{"id":"1","defaultBranch":"refs/heads/main","project":{"id":"2"}}`
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = prev })
	_, item := f.syncOnPoolA(t, conn.ID, "sub-stored")
	f.handout(t, "sub-stored", item.ID)
	ask := func(path string) *httptest.ResponseRecorder {
		return f.submoduleTokenOn(t, "sub-stored", item.ID, "dev.azure.com", path)
	}
	shared := conn.AccountName + "/My Project/_git/shared"

	rec := ask(shared)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "stored-token") {
		t.Errorf("a repository the connection reads: %d %s, want its credential", rec.Code, rec.Body.String())
	}
	refusedSubmodule(t, "a repository the provider does not find", ask(conn.AccountName+"/My Project/_git/secret"))
	refusedSubmodule(t, "a repository of another Azure DevOps organization", ask("other/My Project/_git/shared"))

	f.allowStoredOnOrgA(t, false)
	refusedSubmodule(t, "with stored credentials not allowed on agent pools", ask(shared))
}

func TestWorkItemArtifacts_SubmodulesFlag(t *testing.T) {
	t.Setenv(settings.EnvSubmodulePublicHosts, "Git.Example.test, code.example.test:8443")
	hosts := []string{"git.example.test", "code.example.test:8443"}
	f := setupWorkItemRunner(t)
	_, conn := f.githubApp(t)
	runner := f.hostedRunner(t)
	captures := f.captures(t, conn.ID)
	check := func(what, name string, item *models.WorkItem, want bool) {
		t.Helper()
		rec, art := f.artifacts(t, name, item.ID)
		if rec.Code != http.StatusOK || art.Clone == nil {
			t.Fatalf("%s: artifacts = %d %s", what, rec.Code, rec.Body.String())
		}
		if art.Clone.Submodules != want {
			t.Errorf("%s: the capture is asked for submodules: %v, want %v", what, art.Clone.Submodules, want)
		}
		if want && !slices.Equal(art.Clone.SubmodulePublicHosts, hosts) || !want && art.Clone.SubmodulePublicHosts != nil {
			t.Errorf("%s: the capture is given the hosts %v", what, art.Clone.SubmodulePublicHosts)
		}
	}
	for kind, c := range captures {
		f.claimHosted(t, runner, c.item, "flag-"+strings.ReplaceAll(kind, " ", "-"))
	}
	check("a playbook", "flag-playbook", captures["playbook"].item, true)
	check("a module", "flag-module-tag", captures["module tag"].item, false)
	check("a workspace with the setting off", "flag-workspace", captures["workspace"].item, false)
	f.ingressSubmodules(t, captures["workspace"].item, true)
	f.nextAttempt(t, "hosted", captures["workspace"].item.ID, "flag-workspace")
	check("a workspace with the setting on", "flag-workspace", captures["workspace"].item, true)

	_, sync := f.syncOnPoolA(t, conn.ID, "flag-inventory")
	check("an inventory", "flag-inventory", sync, true)
}

// azureDevOps answers every request in place of the network.
type azureDevOps func(r *http.Request) (*http.Response, error)

func (a azureDevOps) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

// nextAttempt starts another attempt of a claimed work item, whose job token takes over name. key is its
// launcher's.
func (f *workItemRunnerFixture) nextAttempt(t *testing.T, key, id, name string) {
	t.Helper()
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", id).UpdateColumn("attempt", max(f.reload(t, id).Attempt, 1)+1).Error; err != nil {
		t.Fatal(err)
	}
	if code, tok := f.mintJobToken(t, f.r, f.svc, key, id, name); code != http.StatusOK || tok.Token == "" {
		t.Fatalf("minting the job token of the next attempt of %s: %d", id, code)
	}
}

// ingressSubmodules sets the setting on the workspace of a configuration capture.
func (f *workItemRunnerFixture) ingressSubmodules(t *testing.T, item *models.WorkItem, on bool) {
	t.Helper()
	var run models.Run
	if err := f.db.First(&run, "id = ?", *item.RunID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("vcs_ingress_submodules", on).Error; err != nil {
		t.Fatal(err)
	}
}

// onRequest makes hook run while a token request waits for its answer.
func (g *fakeTokenGitHub) onRequest(hook func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.beforeAnswer = hook
}

// set changes how the fake GitHub answers.
func (g *fakeTokenGitHub) set(status int, repositories string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status, g.repositories = status, repositories
}
