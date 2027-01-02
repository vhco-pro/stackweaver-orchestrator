// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A push syncs the Ansible playbooks and inventories that track the pushed repository and branch,
// whether or not any workspace tracks it too.
//
// Both push handlers used to look for workspaces first and return when none matched, before they
// reached the playbook and inventory sync. A repository that held only Ansible content never synced
// on a push, and its webhook-launched job templates never ran, although a playbook or inventory is
// linked to its repository and has nothing to do with a Terraform workspace.
//
// These cases send a push for a repository that only a playbook and an inventory track, through
// the real webhook handler, and assert a sync is requested for both and the delivery is recorded as a
// success, whatever files the push changed. A push nothing tracks syncs nothing and is recorded as
// ignored.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// syncRecorder reads the sync work items a push requested for the repositories this test seeded.
// A sync is a work item (#933, D2); these tests read jobs on the ansible_sync queue before.
type syncRecorder struct {
	db    *gorm.DB
	repos []string
}

// waitFor reports whether a work item naming id in column (playbook_id or inventory_id) exists.
func (q *syncRecorder) waitFor(column, id string) bool {
	var n int64
	q.db.Model(&models.WorkItem{}).Where(column+" = ?", id).Count(&n)
	return n > 0
}

// count is how many sync work items name a playbook or an inventory of the seeded repositories.
func (q *syncRecorder) count() int {
	var n int64
	q.db.Model(&models.WorkItem{}).
		Where("playbook_id IN (SELECT id FROM ansible_playbooks WHERE vcs_repository IN ?) OR inventory_id IN (SELECT id FROM ansible_inventories WHERE vcs_repository IN ?)", q.repos, q.repos).
		Count(&n)
	return int(n)
}

// ansibleOnlyRepo seeds a project, the given connection, and a VCS playbook and inventory that
// track repo on main through it. No workspace tracks repo.
func ansibleOnlyRepo(t *testing.T, f *installationWebhookFixture, q *syncRecorder, org *models.Organization, conn *models.VCSConnection, repo string) (*models.AnsiblePlaybook, *models.AnsibleInventory) {
	t.Helper()
	q.repos = append(q.repos, repo)
	hosted := models.NewHostedPool(org.ID)
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "push-sync-" + uuid.NewString()[:8]}
	playbook := &models.AnsiblePlaybook{
		ID: uuid.New(), ProjectID: project.ID, Name: "site", VCSConnectionID: &conn.ID,
		VCSRepository: repo, VCSBranch: "main", PlaybookPath: "playbooks/site.yml",
	}
	inventory := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: org.ID, Name: "prod-" + uuid.NewString()[:8], Type: models.InventoryTypeVCS,
		VCSConnectionID: &conn.ID, VCSRepository: repo, VCSBranch: "main", InventoryPath: "inventories/prod.yml",
	}
	for _, row := range []any{hosted, conn, project, playbook, inventory} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Delete(&models.WorkItem{}, "organization_id = ?", org.ID)
		f.db.Delete(&models.AgentPool{}, "id = ?", hosted.ID)
		f.db.Delete(&models.WebhookEvent{}, "repository = ?", repo)
		f.db.Delete(&models.AnsibleInventory{}, "id = ?", inventory.ID)
		f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", playbook.ID)
		f.db.Delete(&models.Project{}, "id = ?", project.ID)
		f.db.Delete(&models.VCSConnection{}, "id = ?", conn.ID)
	})
	return playbook, inventory
}

// pushHandler wires the fixture's handler for push deliveries, requesting its syncs as work items.
func pushHandler(f *installationWebhookFixture) *syncRecorder {
	q := &syncRecorder{db: f.db}
	f.handler.workspaceRepo = repository.NewWorkspaceRepository(f.db)
	f.handler.inventoryRepo = repository.NewAnsibleInventoryRepository(f.db)
	f.handler.playbookRepo = repository.NewAnsiblePlaybookRepository(f.db)
	f.handler.webhookEventRepo = repository.NewWebhookEventRepository(f.db)
	f.handler.workItems = coreansible.NewWorkItemService(f.db, nil)
	// A workspace the delivery reaches gets its run and fetching configuration version at once.
	f.handler.runRepo = repository.NewRunRepository(f.db)
	f.handler.configVersionRepo = repository.NewConfigurationVersionRepository(f.db)
	return q
}

func lastEvent(t *testing.T, f *installationWebhookFixture, repo string) models.WebhookEvent {
	t.Helper()
	var ev models.WebhookEvent
	if err := f.db.Where("repository = ?", repo).Order("delivered_at DESC").First(&ev).Error; err != nil {
		t.Fatalf("load webhook event for %s: %v", repo, err)
	}
	return ev
}

// pushedCommit is the commit the test pushes leave main at, and deletedBranch the one a provider reports
// for a branch that was deleted.
const (
	pushedCommit  = "0123456789abcdef0123456789abcdef01234567"
	deletedBranch = "0000000000000000000000000000000000000000"
)

// githubPush delivers a push to main of repo that changed the given paths.
func githubPush(t *testing.T, f *installationWebhookFixture, repo string, installation int64, changed ...string) *httptest.ResponseRecorder {
	t.Helper()
	return githubPushOf(t, f, repo, installation, pushedCommit, []map[string]any{{
		"id": pushedCommit, "modified": changed,
		"author": map[string]any{"name": "acceptance", "email": "acceptance@example.test"},
	}})
}

// githubPushOf delivers a push that leaves main of repo at after and lists the given commits.
func githubPushOf(t *testing.T, f *installationWebhookFixture, repo string, installation int64, after string, commits []map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"ref": "refs/heads/main", "after": after,
		"repository":   map[string]any{"full_name": repo, "id": 1, "default_branch": "main"},
		"installation": map[string]any{"id": installation},
		"commits":      commits,
	})
	if err != nil {
		t.Fatalf("marshal push: %v", err)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		"/api/v2/vcs-connections/github/webhook", bytes.NewReader(payload))
	c.Request.Header.Set("X-GitHub-Event", "push")
	c.Request.Header.Set("X-Hub-Signature-256", githubSign(payload, f.secret))
	f.handler.HandleInstallationWebhook(c)
	c.Writer.WriteHeaderNow()
	return w
}

const adoPushSecret = "ado-push-sync-test-secret" //nolint:gosec // G101: a test value

// acceptAzureDevOpsPushes gives the fixture's handler the webhook secret azureDevOpsPush signs with.
func acceptAzureDevOpsPushes(t *testing.T, f *installationWebhookFixture) {
	t.Helper()
	t.Setenv("AZURE_DEVOPS_CLIENT_ID", "") // a disabled manager still carries the webhook secret
	t.Setenv("AZURE_DEVOPS_WEBHOOK_SECRET", adoPushSecret)
	manager, err := vcs.NewAzureDevOpsManager()
	if err != nil {
		t.Fatalf("NewAzureDevOpsManager: %v", err)
	}
	f.handler.azureDevOpsManager = manager
}

// azureDevOpsPush delivers a push that leaves main of repo (project/repository) in adoOrg at after and
// changed the given paths.
func azureDevOpsPush(t *testing.T, f *installationWebhookFixture, repo, adoOrg, after string, changed ...string) *httptest.ResponseRecorder {
	t.Helper()
	return azureDevOpsPushOf(t, f, repo, adoOrg, []map[string]any{{"name": "refs/heads/main", "newObjectId": after}}, changed...)
}

// azureDevOpsPushOf delivers a push with the given ref updates.
func azureDevOpsPushOf(t *testing.T, f *installationWebhookFixture, repo, adoOrg string, refUpdates []map[string]any, changed ...string) *httptest.ResponseRecorder {
	t.Helper()
	changes := []map[string]any{}
	for _, path := range changed {
		changes = append(changes, map[string]any{"item": map[string]any{"path": path}})
	}
	project, repoName, _ := strings.Cut(repo, "/")
	payload, err := json.Marshal(map[string]any{
		"eventType": "git.push",
		"resource": map[string]any{
			"refUpdates": refUpdates,
			"commits": []map[string]any{{
				"commitId": pushedCommit,
				"author":   map[string]any{"name": "acceptance", "email": "acceptance@example.test"},
				"changes":  changes,
			}},
			"repository": map[string]any{
				"defaultBranch": "refs/heads/main",
				"name":          repoName, "project": map[string]any{"name": project},
				"remoteUrl": fmt.Sprintf("https://%s@dev.azure.com/%s/%s/_git/%s", adoOrg, adoOrg, project, repoName),
				"url":       fmt.Sprintf("https://dev.azure.com/%s/_apis/git/repositories/%s", adoOrg, repoName),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal push: %v", err)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		"/api/v2/vcs-connections/azure-devops/webhook", bytes.NewReader(payload))
	c.Request.SetBasicAuth("stackweaver", adoPushSecret)
	f.handler.HandleAzureDevOpsWebhook(c)
	c.Writer.WriteHeaderNow()
	return w
}

// branchFixture is what tracks one repository's main branch through one connection, and what does not:
// a playbook and an inventory on another branch, in another repository and through another connection.
type branchFixture struct {
	repo                   string
	conn                   *models.VCSConnection
	playbooks, inventories []uuid.UUID // of the pushed repository and branch
	db                     *gorm.DB
	org                    uuid.UUID
}

// seedBranch seeds a branchFixture whose playbooks are playbooks/x/site.yml and playbooks/y/site.yml
// and whose inventories are inventories/prod/hosts.yml and inventories/dev/hosts.yml.
func seedBranch(t *testing.T, f *installationWebhookFixture, org *models.Organization, conn, otherConn *models.VCSConnection, repo string) *branchFixture {
	t.Helper()
	b := &branchFixture{repo: repo, conn: conn, db: f.db, org: org.ID}
	hosted := models.NewHostedPool(org.ID)
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "push-branch-" + uuid.NewString()[:8]}
	t.Cleanup(func() {
		f.db.Delete(&models.WorkItem{}, "organization_id = ?", org.ID)
		f.db.Delete(&models.AgentPool{}, "id = ?", hosted.ID)
		f.db.Delete(&models.WebhookEvent{}, "repository = ?", repo)
		f.db.Delete(&models.AnsibleInventory{}, "organization_id = ?", org.ID)
		f.db.Delete(&models.AnsiblePlaybook{}, "project_id = ?", project.ID)
		f.db.Delete(&models.Project{}, "id = ?", project.ID)
		f.db.Delete(&models.VCSConnection{}, "id IN ?", []uuid.UUID{conn.ID, otherConn.ID})
	})
	for _, row := range []any{hosted, conn, otherConn, project} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	for _, r := range []struct {
		playbook, inventory string
		conn                *models.VCSConnection
		repo, branch        string
	}{
		{"playbooks/x/site.yml", "inventories/prod/hosts.yml", conn, repo, "main"},
		{"playbooks/y/site.yml", "inventories/dev/hosts.yml", conn, repo, "main"},
		{"playbooks/x/site.yml", "inventories/prod/hosts.yml", conn, repo, "release"},
		{"playbooks/x/site.yml", "inventories/prod/hosts.yml", conn, repo + "-other", "main"},
		{"playbooks/x/site.yml", "inventories/prod/hosts.yml", otherConn, repo, "main"},
	} {
		playbook := &models.AnsiblePlaybook{
			ID: uuid.New(), ProjectID: project.ID, Name: "pb-" + uuid.NewString()[:8], VCSConnectionID: &r.conn.ID,
			VCSRepository: r.repo, VCSBranch: r.branch, PlaybookPath: r.playbook,
		}
		inventory := &models.AnsibleInventory{
			ID: uuid.New(), OrganizationID: org.ID, Name: "inv-" + uuid.NewString()[:8], Type: models.InventoryTypeVCS,
			VCSConnectionID: &r.conn.ID, VCSRepository: r.repo, VCSBranch: r.branch, InventoryPath: r.inventory,
		}
		for _, row := range []any{playbook, inventory} {
			if err := f.db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
		if r.conn == conn && r.repo == repo && r.branch == "main" {
			b.playbooks, b.inventories = append(b.playbooks, playbook.ID), append(b.inventories, inventory.ID)
		}
	}
	return b
}

// wantSynced asserts that the pending work items of kind a push requested name exactly want, one each.
func (b *branchFixture) wantSynced(t *testing.T, kind, column string, want []uuid.UUID) {
	t.Helper()
	var got []uuid.UUID
	if err := b.db.Model(&models.WorkItem{}).
		Where("organization_id = ? AND kind = ? AND status = ? AND triggered_by = ?", b.org, kind, models.WorkItemStatusPending, "webhook").
		Pluck(column, &got).Error; err != nil {
		t.Fatal(err)
	}
	byID := func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) }
	if got, want = slices.SortedFunc(slices.Values(got), byID), slices.SortedFunc(slices.Values(want), byID); !slices.Equal(got, want) {
		t.Errorf("the push requested a %s for %v, want exactly %v", kind, got, want)
	}
}

func (b *branchFixture) wantPlaybooksSynced(t *testing.T) {
	t.Helper()
	b.wantSynced(t, models.WorkItemPlaybookSnapshot, "playbook_id", b.playbooks)
}

func (b *branchFixture) wantInventoriesSynced(t *testing.T) {
	t.Helper()
	b.wantSynced(t, models.WorkItemInventoryFileSync, "inventory_id", b.inventories)
}

func wantDelivered(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("delivery = %d, want 200.\nbody: %s", w.Code, w.Body.String())
	}
}

// githubBranch seeds a branch reached through a GitHub installation, and returns its push.
func githubBranch(t *testing.T) (*installationWebhookFixture, *branchFixture, func(after string, commits []map[string]any) *httptest.ResponseRecorder) {
	t.Helper()
	f := setupInstallationWebhook(t)
	pushHandler(f)
	org, installation, other := f.organization(t), f.installation(t), f.installation(t)
	connection := func(id int64) *models.VCSConnection {
		return &models.VCSConnection{
			ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub,
			InstallationID: strconv.FormatInt(id, 10), AccountName: "acme-" + strconv.FormatInt(id, 10),
		}
	}
	b := seedBranch(t, f, org, connection(installation), connection(other), "acme/branch-"+uuid.NewString()[:8])
	return f, b, func(after string, commits []map[string]any) *httptest.ResponseRecorder {
		return githubPushOf(t, f, b.repo, installation, after, commits)
	}
}

// azureDevOpsBranch seeds a branch reached through an Azure DevOps organization, and returns its push.
func azureDevOpsBranch(t *testing.T) (*installationWebhookFixture, *branchFixture, func(after string, changed ...string) *httptest.ResponseRecorder) {
	t.Helper()
	f := setupInstallationWebhook(t)
	pushHandler(f)
	acceptAzureDevOpsPushes(t, f)
	org, verified := f.organization(t), time.Now()
	connection := func(account string) *models.VCSConnection {
		return &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: account, AccountVerifiedAt: &verified}
	}
	adoOrg := "ado-branch-" + uuid.NewString()[:8]
	b := seedBranch(t, f, org, connection(adoOrg), connection(adoOrg+"-other"), "infra/branch-"+uuid.NewString()[:8])
	return f, b, func(after string, changed ...string) *httptest.ResponseRecorder {
		return azureDevOpsPush(t, f, b.repo, adoOrg, after, changed...)
	}
}

// docsCommit is a commit that changes no path of a playbook or inventory.
var docsCommit = []map[string]any{{
	"id": pushedCommit, "modified": []string{"docs/readme.md"},
	"author": map[string]any{"name": "acceptance", "email": "acceptance@example.test"},
}}

// A push refreshes every playbook of its repository and branch, whatever files it changed: a play can
// read any file of the repository (#1466).
func TestGitHubPush_SyncsExactlyThePlaybooksOfTheBranch(t *testing.T) {
	_, b, push := githubBranch(t)
	wantDelivered(t, push(pushedCommit, docsCommit))
	b.wantPlaybooksSynced(t)
}

func TestAzureDevOpsPush_SyncsExactlyThePlaybooksOfTheBranch(t *testing.T) {
	_, b, push := azureDevOpsBranch(t)
	wantDelivered(t, push(pushedCommit, "/docs/readme.md"))
	b.wantPlaybooksSynced(t)
}

// An inventory sync also reads the group_vars and host_vars beside its file, so a push refreshes every
// VCS inventory of its repository and branch.
func TestPush_SyncsExactlyTheInventoriesOfTheBranch(t *testing.T) {
	t.Run("GitHub", func(t *testing.T) {
		_, b, push := githubBranch(t)
		wantDelivered(t, push(pushedCommit, docsCommit))
		b.wantInventoriesSynced(t)
	})
	t.Run("Azure DevOps", func(t *testing.T) {
		_, b, push := azureDevOpsBranch(t)
		wantDelivered(t, push(pushedCommit, "/docs/readme.md"))
		b.wantInventoriesSynced(t)
	})
}

// GitHub lists no commit in some deliveries, such as a branch pointed at an existing commit.
func TestGitHubPush_WithoutCommitsSyncsTheBranch(t *testing.T) {
	_, b, push := githubBranch(t)
	wantDelivered(t, push(pushedCommit, []map[string]any{}))
	b.wantPlaybooksSynced(t)
	b.wantInventoriesSynced(t)
}

// The providers report a deleted branch as a push without commits. There is nothing to refresh from, so
// no sync and no launch is requested that could only fail.
func TestPush_OfADeletedBranchSyncsNothing(t *testing.T) {
	t.Run("GitHub", func(t *testing.T) {
		_, b, push := githubBranch(t)
		wantDelivered(t, push(deletedBranch, []map[string]any{}))
		b.wantSynced(t, models.WorkItemPlaybookSnapshot, "playbook_id", nil)
		b.wantSynced(t, models.WorkItemInventoryFileSync, "inventory_id", nil)
	})
	t.Run("Azure DevOps", func(t *testing.T) {
		_, b, push := azureDevOpsBranch(t)
		wantDelivered(t, push(deletedBranch))
		b.wantSynced(t, models.WorkItemPlaybookSnapshot, "playbook_id", nil)
		b.wantSynced(t, models.WorkItemInventoryFileSync, "inventory_id", nil)
	})
}

// One Azure DevOps push can update several branches. Each live one is refreshed, also behind a deleted one.
func TestAzureDevOpsPush_SyncsEveryUpdatedBranch(t *testing.T) {
	f, b, _ := azureDevOpsBranch(t)
	var release models.AnsiblePlaybook
	if err := f.db.First(&release, "vcs_connection_id = ? AND vcs_repository = ? AND vcs_branch = ?", b.conn.ID, b.repo, "release").Error; err != nil {
		t.Fatal(err)
	}
	wantDelivered(t, azureDevOpsPushOf(t, f, b.repo, b.conn.AccountName, []map[string]any{
		{"name": "refs/heads/old", "newObjectId": deletedBranch},
		{"name": "refs/heads/main", "newObjectId": pushedCommit},
		{"name": "refs/heads/release", "newObjectId": pushedCommit},
	}, "/docs/readme.md"))
	b.wantSynced(t, models.WorkItemPlaybookSnapshot, "playbook_id", append(slices.Clone(b.playbooks), release.ID))
	if ev, want := lastEvent(t, f, b.repo), "3 playbook(s) and 3 inventory(ies) synced"; ev.Status != "success" || !strings.Contains(ev.Message, want) {
		t.Errorf("event = %q (%q), want success with %q", ev.Status, ev.Message, want)
	}
}

// seedPushLaunch gives a playbook a published snapshot of an earlier commit and two job templates, one
// with Launch on push and one without, and wires the handler's launcher.
func seedPushLaunch(t *testing.T, f *installationWebhookFixture, org *models.Organization, playbook *models.AnsiblePlaybook, mode string) (on, off *models.AnsibleJobTemplate) {
	t.Helper()
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, Name: "hosts-" + uuid.NewString()[:8], Type: models.InventoryTypeStatic}
	template := func(launch bool) *models.AnsibleJobTemplate {
		return &models.AnsibleJobTemplate{
			ID: uuid.New(), ProjectID: playbook.ProjectID, PlaybookID: playbook.ID, InventoryID: inventory.ID,
			Name: "deploy-" + uuid.NewString()[:8], LaunchOnWebhook: launch, Forks: 5,
		}
	}
	on, off = template(true), template(false)
	previous := &models.PlaybookSnapshotUpload{
		ID: uuid.New(), PlaybookID: playbook.ID, WorkItemID: "wi-" + uuid.NewString()[:8], Attempt: 1, Sequence: 0,
		Commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SizeBytes: 1, SHA256: "0",
	}
	t.Cleanup(func() {
		ids := []uuid.UUID{on.ID, off.ID}
		f.db.Delete(&models.AnsibleJob{}, "template_id IN ?", ids)
		f.db.Delete(&models.AnsibleJobTemplate{}, "id IN ?", ids)
		f.db.Delete(&models.AnsibleInventory{}, "id = ?", inventory.ID)
		f.db.Model(playbook).Update("published_snapshot_id", nil)
		f.db.Delete(&models.PlaybookSnapshotUpload{}, "id = ?", previous.ID)
	})
	for _, row := range []any{inventory, on, off, previous} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	if err := f.db.Model(playbook).Updates(map[string]any{
		"source_mode": mode, "published_snapshot_id": previous.ID, "published_snapshot_source": playbook.SnapshotSource(),
	}).Error; err != nil {
		t.Fatal(err)
	}
	templates := repository.NewAnsibleJobTemplateRepository(f.db)
	jobs := coreansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), templates, repository.NewProjectRepository(f.db), nil)
	jobs.SetWorkItems(f.handler.workItems)
	f.handler.SetTemplateLauncher(templates, jobs)
	return on, off
}

// wantLaunched asserts that a push launched on's one job, held for the capture the push requested, and
// none of off.
func wantLaunched(t *testing.T, f *installationWebhookFixture, playbook *models.AnsiblePlaybook, on, off *models.AnsibleJobTemplate) {
	t.Helper()
	var capture models.WorkItem
	if err := f.db.First(&capture, "playbook_id = ?", playbook.ID).Error; err != nil {
		t.Fatalf("loading the push's capture: %v", err)
	}
	var jobs []models.AnsibleJob
	if err := f.db.Find(&jobs, "template_id IN ?", []uuid.UUID{on.ID, off.ID}).Error; err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].TemplateID == nil || *jobs[0].TemplateID != on.ID {
		t.Fatalf("the push launched %d job(s), want the one of the template with Launch on push", len(jobs))
	}
	job := jobs[0]
	if capture.TriggeredBy != "webhook" || job.PlaybookCaptureWorkItemID != capture.ID {
		t.Errorf("the job waits for capture %q, want %q, the push's own", job.PlaybookCaptureWorkItemID, capture.ID)
	}
	if job.PlaybookSnapshotUploadID != nil || job.QueuedAt != nil {
		t.Errorf("the job is fixed on snapshot %v and queued at %v, want it held until the capture ends", job.PlaybookSnapshotUploadID, job.QueuedAt)
	}
}

// wantPushedCommit completes the push's capture and then another one that publishes, and fails unless the
// release gives the held job the push's snapshot (#1616, AC-05).
func wantPushedCommit(t *testing.T, f *installationWebhookFixture, playbook *models.AnsiblePlaybook, on *models.AnsibleJobTemplate) {
	t.Helper()
	var capture models.WorkItem
	if err := f.db.First(&capture, "playbook_id = ?", playbook.ID).Error; err != nil {
		t.Fatal(err)
	}
	var job models.AnsibleJob
	if err := f.db.First(&job, "template_id = ?", on.ID).Error; err != nil {
		t.Fatal(err)
	}
	runtime := coreansible.NewWorkItemRuntime(f.db, nil, nil)
	complete := func(item models.WorkItem, commit string) uuid.UUID {
		t.Helper()
		now := time.Now()
		upload := models.PlaybookSnapshotUpload{
			ID: uuid.New(), PlaybookID: playbook.ID, WorkItemID: item.ID, Attempt: 1, Sequence: item.PlaybookSnapshotSequence,
			Commit: commit, SizeBytes: 1, SHA256: "0", StoredAt: &now,
		}
		if err := f.db.Create(&upload).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(&models.PlaybookSnapshotUpload{}, "id = ?", upload.ID) })
		item.Status, item.PlaybookSnapshotUploadID = models.WorkItemStatusRunning, &upload.ID
		if err := f.db.Model(&item).Select("status", "playbook_snapshot_upload_id").Updates(&item).Error; err != nil {
			t.Fatal(err)
		}
		if applied, err := runtime.Finished(&item, "completed", "", &runnercontract.WorkResult{Commit: commit}); err != nil || !applied {
			t.Fatalf("completing the capture of %s: %t %v", commit, applied, err)
		}
		return upload.ID
	}
	pushed := complete(capture, "pushed")
	later, err := f.handler.workItems.RequestPlaybookSnapshot(t.Context(), playbook, "manual")
	if err != nil {
		t.Fatal(err)
	}
	published := complete(*later, "later")
	var current models.AnsiblePlaybook
	if err := f.db.First(&current, "id = ?", playbook.ID).Error; err != nil {
		t.Fatal(err)
	}
	if current.PublishedSnapshotID == nil || *current.PublishedSnapshotID != published {
		t.Fatalf("the playbook publishes %v, want the later capture's", current.PublishedSnapshotID)
	}
	f.handler.webhookJobService.ReleaseHeldJobs(t.Context())
	var released models.AnsibleJob
	if err := f.db.First(&released, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if released.QueuedAt == nil || released.PlaybookSnapshotUploadID == nil || *released.PlaybookSnapshotUploadID != pushed || released.SourceCommit != "pushed" {
		t.Errorf("the job is %s, queued %v, on snapshot %v at %q, want it queued on the push's own", released.Status, released.QueuedAt,
			released.PlaybookSnapshotUploadID, released.SourceCommit)
	}
}

// at moves a seeded playbook to another path of its repository.
func at(t *testing.T, f *installationWebhookFixture, playbook *models.AnsiblePlaybook, path string) {
	t.Helper()
	playbook.PlaybookPath = path
	if err := f.db.Model(playbook).Update("playbook_path", path).Error; err != nil {
		t.Fatal(err)
	}
}

// A push launches the templates that opted in on the commit it pushed: the job waits for the capture
// the push requested, although the playbook has a published snapshot of the commit before it (P-03).
// The push may change any file of the repository, such as a role the playbook shares with others.
func TestGitHubPush_WebhookLaunchRunsThePushedCommit(t *testing.T) {
	for _, tc := range []struct{ name, mode, path, changed string }{
		{"cached", models.PlaybookSourceModeCached, "playbooks/site.yml", "playbooks/site.yml"},
		{"fresh", models.PlaybookSourceModeFresh, "playbooks/site.yml", "playbooks/site.yml"},
		{"a shared role", models.PlaybookSourceModeCached, "playbooks/x/site.yml", "roles/common/tasks/main.yml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupInstallationWebhook(t)
			q := pushHandler(f)
			org := f.organization(t)
			installation := f.installation(t)
			conn := &models.VCSConnection{
				ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub,
				InstallationID: strconv.FormatInt(installation, 10), AccountName: "acme",
			}
			repo := "acme/webhook-launch-" + uuid.NewString()[:8]
			playbook, _ := ansibleOnlyRepo(t, f, q, org, conn, repo)
			at(t, f, playbook, tc.path)
			on, off := seedPushLaunch(t, f, org, playbook, tc.mode)

			wantDelivered(t, githubPush(t, f, repo, installation, tc.changed))
			wantLaunched(t, f, playbook, on, off)

			// Without a capture, a launch would run the code the push replaced.
			if n := f.handler.launchWebhookTemplates(playbook, repo, coreansible.PushLaunch{Ref: "main", Commit: captureNext}, nil); n != 0 {
				t.Errorf("%d job(s) launched without a capture, want none", n)
			}
			wantPushedCommit(t, f, playbook, on)
		})
	}
}

func TestAzureDevOpsPush_WebhookLaunchRunsThePushedCommit(t *testing.T) {
	for _, mode := range []string{models.PlaybookSourceModeCached, models.PlaybookSourceModeFresh} {
		t.Run(mode, func(t *testing.T) {
			f := setupInstallationWebhook(t)
			q := pushHandler(f)
			acceptAzureDevOpsPushes(t, f)
			org, verified := f.organization(t), time.Now()
			adoOrg := "ado-launch-" + uuid.NewString()[:8]
			conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: adoOrg, AccountVerifiedAt: &verified}
			repo := "infra/webhook-launch-" + uuid.NewString()[:8]
			playbook, _ := ansibleOnlyRepo(t, f, q, org, conn, repo)
			at(t, f, playbook, "playbooks/x/site.yml")
			on, off := seedPushLaunch(t, f, org, playbook, mode)

			wantDelivered(t, azureDevOpsPush(t, f, repo, adoOrg, pushedCommit, "/roles/common/tasks/main.yml"))
			wantLaunched(t, f, playbook, on, off)
			wantPushedCommit(t, f, playbook, on)
		})
	}
}

// A push launches a template once, however often it is delivered. A delivery that a later push has passed
// launches nothing, and one after which the branch is at its commit again does.
func TestPush_LaunchesATemplateOncePerPush(t *testing.T) {
	const first, second = pushedCommit, captureNext
	run := func(t *testing.T, f *installationWebhookFixture, q *syncRecorder, org *models.Organization, conn *models.VCSConnection, repo string, push func(commit string) *httptest.ResponseRecorder) {
		t.Helper()
		playbook, _ := ansibleOnlyRepo(t, f, q, org, conn, repo)
		on, off := seedPushLaunch(t, f, org, playbook, models.PlaybookSourceModeCached)
		if err := f.db.Model(on).Update("job_slice_count", 2).Error; err != nil {
			t.Fatal(err)
		}
		dbtest.InventoryHosts(t, f.db, on.InventoryID, 2)
		head, headErr := second, error(nil)
		f.handler.playbookHead = func(context.Context, *models.AnsiblePlaybook) (string, error) { return head, headErr }
		deliver := func(what, commit string, want ...string) {
			t.Helper()
			wantDelivered(t, push(commit))
			var got []string
			if err := f.db.Model(&models.AnsibleJob{}).Where("template_id IN ? AND slice_number = 1", []uuid.UUID{on.ID, off.ID}).
				Order("created_at").Pluck("push_commit", &got).Error; err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: the launches are of %q, want %q", what, got, want)
			}
		}
		deliver("a push", first, first)
		deliver("its replay", first, first)
		deliver("the next push", second, first, second)
		deliver("a replay of the first", first, first, second)
		headErr = errors.New("no answer")
		deliver("a replay of the first while the branch cannot be read", first, first, second)
		head, headErr = first, nil
		deliver("the branch set back to the first commit", first, first, second, first)
		deliver("a replay of that", first, first, second, first)

		// Two deliveries of one push at once.
		const third = "9876987698769876987698769876987698769876"
		var both sync.WaitGroup
		for range 2 {
			both.Go(func() { push(third) })
		}
		both.Wait()
		deliver("two deliveries at once", third, first, second, first, third)
	}
	t.Run("GitHub", func(t *testing.T) {
		f := setupInstallationWebhook(t)
		q := pushHandler(f)
		org, installation := f.organization(t), f.installation(t)
		conn := &models.VCSConnection{
			ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub,
			InstallationID: strconv.FormatInt(installation, 10), AccountName: "acme",
		}
		repo := "acme/push-once-" + uuid.NewString()[:8]
		run(t, f, q, org, conn, repo, func(commit string) *httptest.ResponseRecorder {
			return githubPushOf(t, f, repo, installation, commit, []map[string]any{{"id": commit, "modified": []string{"site.yml"}}})
		})
	})
	t.Run("Azure DevOps", func(t *testing.T) {
		f := setupInstallationWebhook(t)
		q := pushHandler(f)
		acceptAzureDevOpsPushes(t, f)
		org, verified := f.organization(t), time.Now()
		adoOrg := "ado-once-" + uuid.NewString()[:8]
		conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: adoOrg, AccountVerifiedAt: &verified}
		repo := "infra/push-once-" + uuid.NewString()[:8]
		// The push updates a tag and another branch as well, neither of which the playbook follows.
		run(t, f, q, org, conn, repo, func(commit string) *httptest.ResponseRecorder {
			return azureDevOpsPushOf(t, f, repo, adoOrg, []map[string]any{
				{"name": "refs/tags/v1", "newObjectId": commit}, {"name": "refs/heads/release", "newObjectId": captureHead}, {"name": "refs/heads/main", "newObjectId": commit},
			}, "/site.yml")
		})
	})
}

// A delivery is for the source it matched a playbook by. A playbook pointed at another branch before
// the request takes its lock gets no capture and no launch from it, and is not counted.
func TestPush_SkipsAPlaybookRetargetedBeforeTheRequest(t *testing.T) {
	run := func(t *testing.T, f *installationWebhookFixture, q *syncRecorder, org *models.Organization, conn *models.VCSConnection, repo string, push func() *httptest.ResponseRecorder) {
		t.Helper()
		playbook, inventory := ansibleOnlyRepo(t, f, q, org, conn, repo)
		if err := f.db.Delete(&models.AnsibleInventory{}, "id = ?", inventory.ID).Error; err != nil {
			t.Fatal(err)
		}
		on, off := seedPushLaunch(t, f, org, playbook, models.PlaybookSourceModeCached)
		loaded := 0
		f.handler.playbooksLoaded = func(playbooks []models.AnsiblePlaybook) {
			loaded += len(playbooks)
			if err := f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", playbook.ID).Update("vcs_branch", "release").Error; err != nil {
				t.Error(err)
			}
		}
		wantDelivered(t, push())
		if loaded != 1 {
			t.Fatalf("the delivery matched %d playbook(s), want the one that is then retargeted", loaded)
		}
		var items, jobs int64
		if err := f.db.Model(&models.WorkItem{}).Where("playbook_id = ?", playbook.ID).Count(&items).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.AnsibleJob{}).Where("template_id IN ?", []uuid.UUID{on.ID, off.ID}).Count(&jobs).Error; err != nil {
			t.Fatal(err)
		}
		if items != 0 || jobs != 0 {
			t.Errorf("the delivery requested %d capture(s) and launched %d job(s) for the retargeted playbook, want none", items, jobs)
		}
		if ev := lastEvent(t, f, repo); ev.Status != "ignored" {
			t.Errorf("event = %q (%q), want the playbook left out of the count", ev.Status, ev.Message)
		}
	}
	t.Run("GitHub", func(t *testing.T) {
		f := setupInstallationWebhook(t)
		q := pushHandler(f)
		org, installation := f.organization(t), f.installation(t)
		conn := &models.VCSConnection{
			ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub,
			InstallationID: strconv.FormatInt(installation, 10), AccountName: "acme",
		}
		repo := "acme/retarget-" + uuid.NewString()[:8]
		run(t, f, q, org, conn, repo, func() *httptest.ResponseRecorder {
			return githubPush(t, f, repo, installation, "playbooks/site.yml")
		})
	})
	t.Run("Azure DevOps", func(t *testing.T) {
		f := setupInstallationWebhook(t)
		q := pushHandler(f)
		acceptAzureDevOpsPushes(t, f)
		org, verified := f.organization(t), time.Now()
		adoOrg := "ado-retarget-" + uuid.NewString()[:8]
		conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: adoOrg, AccountVerifiedAt: &verified}
		repo := "infra/retarget-" + uuid.NewString()[:8]
		run(t, f, q, org, conn, repo, func() *httptest.ResponseRecorder {
			return azureDevOpsPush(t, f, repo, adoOrg, pushedCommit, "/playbooks/site.yml")
		})
	})
}

func TestGitHubPush_SyncsAnsibleWithoutAWorkspace(t *testing.T) {
	f := setupInstallationWebhook(t)
	q := pushHandler(f)
	org := f.organization(t)
	installation := f.installation(t)
	conn := &models.VCSConnection{
		ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub,
		InstallationID: strconv.FormatInt(installation, 10), AccountName: "acme",
	}
	repo := "acme/ansible-only-" + uuid.NewString()[:8]
	playbook, inventory := ansibleOnlyRepo(t, f, q, org, conn, repo)

	push := func(t *testing.T, changed ...string) *httptest.ResponseRecorder {
		t.Helper()
		return githubPush(t, f, repo, installation, changed...)
	}

	t.Run("a push to the tracked paths syncs the playbook and the inventory", func(t *testing.T) {
		w := push(t, "playbooks/site.yml", "inventories/prod.yml")
		if w.Code != http.StatusOK {
			t.Fatalf("delivery = %d, want 200.\nbody: %s", w.Code, w.Body.String())
		}
		if !q.waitFor("playbook_id", playbook.ID.String()) {
			t.Errorf("no sync work item for playbook %s; a repository no workspace tracks must still sync its playbooks", playbook.ID)
		}
		if !q.waitFor("inventory_id", inventory.ID.String()) {
			t.Errorf("no sync work item for inventory %s; a repository no workspace tracks must still sync its inventories", inventory.ID)
		}
		ev := lastEvent(t, f, repo)
		if ev.Status != "success" || ev.OrganizationID == nil || *ev.OrganizationID != org.ID {
			t.Errorf("event = status %q, org %v, message %q; want success in org %s", ev.Status, ev.OrganizationID, ev.Message, org.ID)
		}
		if want := "1 playbook(s) and 1 inventory(ies) synced; 0 workspace(s) triggered"; ev.Message != want {
			t.Errorf("event message = %q, want %q", ev.Message, want)
		}
	})

	t.Run("a push to a repository nothing tracks syncs nothing", func(t *testing.T) {
		before := q.count()
		untracked := repo + "-untracked"
		t.Cleanup(func() { f.db.Delete(&models.WebhookEvent{}, "repository = ?", untracked) })
		w := githubPush(t, f, untracked, installation, "playbooks/site.yml")
		if w.Code != http.StatusOK {
			t.Fatalf("delivery = %d, want 200.\nbody: %s", w.Code, w.Body.String())
		}
		time.Sleep(200 * time.Millisecond)
		if n := q.count() - before; n != 0 {
			t.Errorf("%d sync work item(s) requested for a push nothing tracks; want none", n)
		}
		if ev := lastEvent(t, f, untracked); ev.Status != "ignored" {
			t.Errorf("event status = %q (%q), want ignored", ev.Status, ev.Message)
		}
	})
}

func TestAzureDevOpsPush_SyncsAnsibleWithoutAWorkspace(t *testing.T) {
	f := setupInstallationWebhook(t)
	q := pushHandler(f)
	acceptAzureDevOpsPushes(t, f)

	org := f.organization(t)
	adoOrg := "ado-push-sync-" + uuid.NewString()[:8]
	// A connection made through the OAuth flow, which proves its token against the Azure DevOps
	// organization and records that; an unverified one receives no delivery
	// (TestADODeliveryTrustsOnlyVerifiedConnections).
	verified := time.Now()
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: adoOrg, AccountVerifiedAt: &verified}
	repo := "infra/ansible-only-" + uuid.NewString()[:8] // project/repository
	playbook, inventory := ansibleOnlyRepo(t, f, q, org, conn, repo)

	w := azureDevOpsPush(t, f, repo, adoOrg, pushedCommit, "/playbooks/site.yml", "/inventories/prod.yml")
	if w.Code != http.StatusOK {
		t.Fatalf("delivery = %d, want 200.\nbody: %s", w.Code, w.Body.String())
	}
	if !q.waitFor("playbook_id", playbook.ID.String()) {
		t.Errorf("no sync work item for playbook %s; a repository no workspace tracks must still sync its playbooks", playbook.ID)
	}
	if !q.waitFor("inventory_id", inventory.ID.String()) {
		t.Errorf("no sync work item for inventory %s; a repository no workspace tracks must still sync its inventories", inventory.ID)
	}
	ev := lastEvent(t, f, repo)
	if ev.Status != "success" || ev.OrganizationID == nil || *ev.OrganizationID != org.ID {
		t.Errorf("event = status %q, org %v, message %q; want success in org %s", ev.Status, ev.OrganizationID, ev.Message, org.ID)
	}
}
