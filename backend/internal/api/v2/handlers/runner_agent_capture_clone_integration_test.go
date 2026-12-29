// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The clone inputs of a capture (a workspace's configuration, a playbook, a registry module's tag)
// carry the credential the product hands out for one repository: for a GitHub App connection a
// token for that repository alone, read-only, and for a connection that holds a stored credential
// that credential, which an agent pool receives only when the organization allows it. File syncs
// follow the same rule through the same function (cloneSource).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestCaptureArtifacts

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// capture requests one capture of each kind on conn and returns its work item, the repository
// name GitHub is asked for, and the repository's full name.
func (f *workItemRunnerFixture) captures(t *testing.T, conn uuid.UUID) map[string]struct {
	item       *models.WorkItem
	repository string
} {
	t.Helper()
	out := map[string]struct {
		item       *models.WorkItem
		repository string
	}{}

	_, run := f.storedWorkspaceNaming(t, conn)
	t.Cleanup(func() {
		if err := f.db.Where("run_id = ?", run.ID).Delete(&models.WorkItem{}).Error; err != nil {
			t.Errorf("removing the run's work items: %v", err)
		}
	})
	if err := f.db.WithContext(t.Context()).Transaction(func(tx *gorm.DB) error {
		return repository.AttachFetchingVersion(tx, run)
	}); err != nil {
		t.Fatal(err)
	}
	workspace, err := f.items.RequestConfigurationSnapshot(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	out["workspace"] = struct {
		item       *models.WorkItem
		repository string
	}{workspace, "acme/infra"}

	pb := f.seedPlaybook(t, playbookSpec{})
	if err := f.db.Model(pb).Update("vcs_connection_id", conn).Error; err != nil {
		t.Fatal(err)
	}
	pb.VCSConnectionID = &conn
	playbook, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	out["playbook"] = struct {
		item       *models.WorkItem
		repository string
	}{playbook, "acme/playbooks"}

	module := &models.Module{
		ID: uuid.New(), OrganizationID: f.orgA, Name: "capture-" + uuid.NewString()[:8], Provider: "aws",
		VCSConnectionID: &conn, VCSRepository: "acme/terraform-aws-capture",
	}
	if err := f.db.Create(module).Error; err != nil {
		t.Fatalf("seed module: %v", err)
	}
	t.Cleanup(func() {
		if err := f.db.Where("module_id = ?", module.ID).Delete(&models.WorkItem{}).Error; err != nil {
			t.Errorf("removing the module's work items: %v", err)
		}
		if err := f.db.Where("id = ?", module.ID).Delete(&models.Module{}).Error; err != nil {
			t.Errorf("removing the module: %v", err)
		}
	})
	tag, _, err := f.items.RequestModuleTagSnapshot(t.Context(), module, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	out["module tag"] = struct {
		item       *models.WorkItem
		repository string
	}{tag, "acme/terraform-aws-capture"}
	return out
}

// claimHosted claims item, which a capture is placed on the organization's hosted pool for, as a
// hosted runner, under the job token name.
func (f *workItemRunnerFixture) claimHosted(t *testing.T, runner *models.Runner, item *models.WorkItem, name string) {
	t.Helper()
	f.startAs(t, runner, item.ID)
	if code, tok := f.mintJobToken(t, f.r, f.svc, "hosted", item.ID, name); code != http.StatusOK || tok.Token == "" {
		t.Fatalf("minting the job token of %s: %d", item.ID, code)
	}
}

func (f *workItemRunnerFixture) hostedRunner(t *testing.T) *models.Runner {
	t.Helper()
	pool, _, err := repository.HostedPoolOf(f.db, f.orgA)
	if err != nil {
		t.Fatal(err)
	}
	return f.hostedKubernetesRunner(t, pool)
}

// Every capture kind hands a GitHub App connection's repository out with a token GitHub issued for
// that repository alone, with read access to its contents. No token for the whole installation is
// asked for.
func TestCaptureArtifacts_TokenForTheCapturedRepositoryOnly(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	runner := f.hostedRunner(t)
	for kind, c := range f.captures(t, conn.ID) {
		before := len(g.requests())
		name := "cap-" + strings.ReplaceAll(kind, " ", "-")
		f.claimHosted(t, runner, c.item, name)
		rec, art := f.artifacts(t, name, c.item.ID)
		if rec.Code != http.StatusOK || art.Clone == nil || !strings.HasPrefix(art.Clone.Token, "ghs_narrowed_") {
			t.Errorf("%s capture: artifacts = %d %s, want the clone with a token for its repository", kind, rec.Code, rec.Body.String())
			continue
		}
		if !strings.HasSuffix(strings.TrimSuffix(art.Clone.URL, ".git"), c.repository) {
			t.Errorf("%s capture: clone URL %s, want %s", kind, art.Clone.URL, c.repository)
		}
		reqs := g.requests()[before:]
		if len(reqs) != 1 {
			t.Errorf("%s capture: GitHub received %d token requests, want 1", kind, len(reqs))
			continue
		}
		repos, _ := reqs[0]["repositories"].([]any)
		perms, _ := reqs[0]["permissions"].(map[string]any)
		want := c.repository[strings.LastIndex(c.repository, "/")+1:]
		if len(repos) != 1 || repos[0] != want || len(perms) != 1 || perms["contents"] != "read" {
			t.Errorf("%s capture: token request = %v, want repository %s with contents read", kind, reqs[0], want)
		}
	}
	for _, body := range g.requests() {
		if body["repositories"] == nil {
			t.Errorf("a token for the whole installation was requested: %v", body)
		}
	}
}

// A repository the App's installation cannot read ends the capture with a reason that names the
// connection and says what to change, in the runner's answer and on the work item a user reads. A
// capture's failure is read by people who may not read the repository's name, so the reason does
// not hold it, nor GitHub's own text, and no wider token is asked for afterwards.
func TestCaptureArtifacts_RepositoryOutsideTheInstallation(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	g.status = http.StatusUnprocessableEntity
	runner := f.hostedRunner(t)
	for kind, c := range f.captures(t, conn.ID) {
		name := "capno-" + strings.ReplaceAll(kind, " ", "-")
		f.claimHosted(t, runner, c.item, name)
		rec, _ := f.artifacts(t, name, c.item.ID)
		wantNoHandout(t, rec.Code, rec.Body.String())
		got := f.reload(t, c.item.ID)
		if got.Status != models.WorkItemStatusFailed {
			t.Errorf("%s capture: work item = %s, want failed", kind, got.Status)
		}
		_, detail := runnercontract.DecodeError(rec.Body.Bytes())
		for where, text := range map[string]string{"the runner's answer": detail, "the work item": got.ErrorMessage} {
			for _, term := range []string{conn.AccountName, "cannot read", "installation", "repository access"} {
				if !strings.Contains(text, term) {
					t.Errorf("%s capture: %s does not say %q: %s", kind, where, term, text)
				}
			}
			for what, held := range map[string]string{"GitHub's own text": "no access to that repository", "the repository's name": c.repository, "GitHub's status": "status 4"} {
				if strings.Contains(text, held) {
					t.Errorf("%s capture: %s holds %s: %s", kind, where, what, text)
				}
			}
		}
	}
	for _, body := range g.requests() {
		if body["repositories"] == nil {
			t.Errorf("a wider token was requested after the refusal: %v", body)
		}
	}
}

// A capture runs on the organization's hosted capacity, where a stored credential may go. Should a
// capture ever be placed on an agent pool, the organization's setting for stored credentials on
// agent pools decides, as it does for a file sync, before the provider is asked for anything.
func TestCaptureArtifacts_StoredCredentialFollowsTheOrganizationsSetting(t *testing.T) {
	f := setupWorkItemRunner(t)
	conn := f.storedAzureDevOpsConnection(t)
	counter := &countingTransport{host: "login.microsoftonline.com", next: http.DefaultTransport}
	prev := http.DefaultTransport
	http.DefaultTransport = counter
	t.Cleanup(func() { http.DefaultTransport = prev })

	t.Run("on hosted capacity, whatever the setting", func(t *testing.T) {
		f.allowStoredOnOrgA(t, false)
		runner := f.hostedRunner(t)
		for kind, c := range f.captures(t, conn.ID) {
			name := "caph-" + strings.ReplaceAll(kind, " ", "-")
			f.claimHosted(t, runner, c.item, name)
			if rec, art := f.artifacts(t, name, c.item.ID); rec.Code != http.StatusOK || art.Clone == nil || art.Clone.Token == "" {
				t.Errorf("%s capture on hosted capacity = %d %s, want its clone", kind, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("on an agent pool with the setting off", func(t *testing.T) {
		f.allowStoredOnOrgA(t, false)
		asked := counter.n.Load()
		for kind, c := range f.captures(t, conn.ID) {
			if kind == "module tag" {
				continue // a1 and a2 serve the project's pool; the route is the same function
			}
			name := "capp-" + strings.ReplaceAll(kind, " ", "-")
			f.onPool(t, c.item)
			f.claim(t, "a2", c.item.ID, name)
			rec, _ := f.artifacts(t, name, c.item.ID)
			wantNoHandout(t, rec.Code, rec.Body.String())
			for _, term := range []string{"stored credential", "Allow stored VCS credentials on agent pools", conn.AccountName} {
				if !strings.Contains(rec.Body.String(), term) {
					t.Errorf("%s capture: refusal %s does not say %q", kind, rec.Body.String(), term)
				}
			}
			if got := f.reload(t, c.item.ID); got.Status != models.WorkItemStatusFailed {
				t.Errorf("%s capture: work item = %s, want failed", kind, got.Status)
			}
		}
		if n := counter.n.Load(); n != asked {
			t.Errorf("the provider was asked for a token %d times for refused captures, want none", n-asked)
		}
	})

	t.Run("on an agent pool with the setting on", func(t *testing.T) {
		f.allowStoredOnOrgA(t, true)
		for kind, c := range f.captures(t, conn.ID) {
			if kind == "module tag" {
				continue
			}
			name := "capon-" + strings.ReplaceAll(kind, " ", "-")
			f.onPool(t, c.item)
			f.claim(t, "a2", c.item.ID, name)
			if rec, art := f.artifacts(t, name, c.item.ID); rec.Code != http.StatusOK || art.Clone == nil || art.Clone.Token == "" {
				t.Errorf("%s capture with the setting on = %d %s, want its clone", kind, rec.Code, rec.Body.String())
			}
		}
	})
}

// A GitHub App connection's repository is asked for by its name. A stored value that is no
// owner/name, such as a clone URL someone pasted with a credential in it, is not sent to GitHub and
// not repeated in the reason.
func TestCaptureArtifacts_RepositoryThatIsNoName(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	runner := f.hostedRunner(t)
	const pasted = "https://someone:ghp_pastedsecret@github.com/acme/infra.git"
	for kind, c := range f.captures(t, conn.ID) {
		switch kind {
		case "workspace":
			if err := f.db.Model(&models.Workspace{}).Where("id = (SELECT workspace_id FROM runs WHERE id = ?)", *c.item.RunID).Update("vcs_repository", pasted).Error; err != nil {
				t.Fatal(err)
			}
			// This fixture represents a capture admitted with the malformed value already stored.
			if err := f.db.Model(&models.ConfigurationVersion{}).Where("id = (SELECT configuration_version_id FROM runs WHERE id = ?)", *c.item.RunID).Update("vcs_repository", pasted).Error; err != nil {
				t.Fatal(err)
			}
		case "playbook":
			if err := f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", *c.item.PlaybookID).Update("vcs_repository", pasted).Error; err != nil {
				t.Fatal(err)
			}
			// The capture was requested for the source the playbook then had.
			if err := f.db.Model(&models.WorkItem{}).Where("id = ?", c.item.ID).Update("playbook_snapshot_source", (&models.AnsiblePlaybook{VCSConnectionID: &conn.ID, VCSRepository: pasted, VCSBranch: "release", PlaybookPath: "site.yml"}).SnapshotSource()).Error; err != nil {
				t.Fatal(err)
			}
		case "module tag":
			if err := f.db.Model(&models.Module{}).Where("id = ?", *c.item.ModuleID).Update("vcs_repository", pasted).Error; err != nil {
				t.Fatal(err)
			}
			// The capture was requested with the malformed module link already stored.
			if err := f.db.Model(&models.WorkItem{}).Where("id = ?", c.item.ID).
				Update("vcs_repository_id", models.ModuleCaptureRepositoryName(conn.ID, pasted)).Error; err != nil {
				t.Fatal(err)
			}
		}
		name := "capbad-" + strings.ReplaceAll(kind, " ", "-")
		f.claimHosted(t, runner, c.item, name)
		rec, _ := f.artifacts(t, name, c.item.ID)
		wantNoHandout(t, rec.Code, rec.Body.String())
		got := f.reload(t, c.item.ID)
		for where, text := range map[string]string{"the runner's answer": rec.Body.String(), "the work item": got.ErrorMessage} {
			if strings.Contains(text, "ghp_pastedsecret") || strings.Contains(text, "someone") {
				t.Errorf("%s capture: %s repeats the stored value: %s", kind, where, text)
			}
			if !strings.Contains(text, "owner/name") {
				t.Errorf("%s capture: %s does not say what form the name has: %s", kind, where, text)
			}
		}
	}
	if n := len(g.requests()); n != 0 {
		t.Errorf("GitHub was asked for %d tokens for values that are no repository name, want none", n)
	}
}

// The setting is read again when the handout is authorized, under the organization's lock: a
// capture on an agent pool whose stored credential was prepared while the setting was on is
// refused when the setting is turned off while the provider holds the token.
func TestCaptureArtifacts_SettingTurnedOffWhileTheProviderAnswers(t *testing.T) {
	f := setupWorkItemRunner(t)
	conn := f.storedAzureDevOpsConnection(t)
	f.allowStoredOnOrgA(t, true)
	c := f.captures(t, conn.ID)["workspace"]
	f.onPool(t, c.item)
	f.claim(t, "a2", c.item.ID, "cap-off-during")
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
	rec, art := f.artifacts(t, "cap-off-during", c.item.ID)
	if rec.Code != http.StatusForbidden || art.Clone != nil {
		t.Errorf("artifacts = %d %s, want the coded terminal 403: the final authorization reads the setting after it was turned off", rec.Code, rec.Body.String())
	}
	if got := f.reload(t, c.item.ID); got.Status != models.WorkItemStatusFailed || !strings.Contains(got.ErrorMessage, "stored credential") {
		t.Errorf("work item = %s %q, want failed with the stored-credential reason", got.Status, got.ErrorMessage)
	}
}

func TestCaptureArtifacts_EmptyBranchDependsOnCaptureKind(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, conn := f.githubApp(t)
	runner := f.hostedRunner(t)
	_, run := f.storedWorkspaceNaming(t, conn.ID)
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("vcs_branch", "").Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		return repository.AttachFetchingVersion(tx, run)
	}); err != nil {
		t.Fatal(err)
	}
	workspace, err := f.items.RequestConfigurationSnapshot(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", workspace.ID).Delete(&models.WorkItem{}) })
	f.claimHosted(t, runner, workspace, "branch-workspace")

	pb := f.seedPlaybook(t, playbookSpec{})
	if err := f.db.Model(pb).Updates(map[string]any{"vcs_connection_id": conn.ID, "vcs_branch": ""}).Error; err != nil {
		t.Fatal(err)
	}
	pb.VCSConnectionID, pb.VCSBranch = &conn.ID, ""
	playbook, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", playbook.ID).Delete(&models.WorkItem{}) })
	f.claimHosted(t, runner, playbook, "branch-playbook")

	inv, inventory := f.syncOnPoolA(t, conn.ID, "branch-inventory")
	if err := f.db.Model(inv).Update("vcs_branch", "").Error; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key, want string
		item      *models.WorkItem
	}{
		{"branch-workspace", "", workspace},
		{"branch-playbook", "main", playbook},
		{"branch-inventory", "main", inventory},
	} {
		t.Run(tc.key, func(t *testing.T) {
			rec, art := f.artifacts(t, tc.key, tc.item.ID)
			if rec.Code != http.StatusOK || art.Clone == nil {
				t.Fatalf("capture artifacts = %d: %s", rec.Code, rec.Body.String())
			}
			if art.Clone.Branch != tc.want {
				t.Errorf("clone branch = %q, want %q", art.Clone.Branch, tc.want)
			}
		})
	}
}
