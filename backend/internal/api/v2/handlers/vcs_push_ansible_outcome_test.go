// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What comes of the syncs a push requests (#1466): a refused capture is shown as failed, and a
// finished one reaches the inventory and the jobs that waited for it.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped. The held
// job is released through JobService.ReleaseHeldJobs, which does what the running scheduler does to the
// same database on its next tick.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// refuseCaptures makes every new work item of the playbook fail on the handler's database.
func refuseCaptures(t *testing.T, db *gorm.DB, playbook uuid.UUID) {
	t.Helper()
	name := "refuse-capture-" + uuid.NewString()[:6]
	if err := db.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) {
		if item, ok := tx.Statement.Dest.(*models.WorkItem); ok && item.PlaybookID != nil && *item.PlaybookID == playbook {
			_ = tx.AddError(errors.New("the hosted pool cannot be resolved"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Callback().Create().Remove(name) })
}

func playbookNow(t *testing.T, db *gorm.DB, id uuid.UUID) models.AnsiblePlaybook {
	t.Helper()
	var playbook models.AnsiblePlaybook
	if err := db.First(&playbook, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return playbook
}

// A capture that cannot be requested is not a synced playbook: the delivery counts it as failed, the
// playbook shows it, and no template launches.
func TestPush_ARefusedCaptureIsRecordedAsFailed(t *testing.T) {
	run := func(t *testing.T, f *installationWebhookFixture, q *syncRecorder, org *models.Organization, conn *models.VCSConnection, repo string, push func() *httptest.ResponseRecorder) {
		t.Helper()
		playbook, inventory := ansibleOnlyRepo(t, f, q, org, conn, repo)
		if err := f.db.Delete(&models.AnsibleInventory{}, "id = ?", inventory.ID).Error; err != nil {
			t.Fatal(err)
		}
		on, off := seedPushLaunch(t, f, org, playbook, models.PlaybookSourceModeCached)
		if err := f.db.Model(playbook).Update("last_sync_status", "successful").Error; err != nil {
			t.Fatal(err)
		}
		refuseCaptures(t, f.db, playbook.ID)

		wantDelivered(t, push())
		if ev := lastEvent(t, f, repo); ev.Status != "failed" || ev.Message != "1 playbook(s) failed to sync: site" {
			t.Errorf("event = %q (%q), want it failed and naming the playbook", ev.Status, ev.Message)
		}
		after := playbookNow(t, f.db, playbook.ID)
		if after.LastSyncStatus != "failed" || !strings.Contains(after.LastSyncError, "sync the playbook to retry") {
			t.Errorf("the playbook's last sync is %q (%q), want it failed with a way to retry", after.LastSyncStatus, after.LastSyncError)
		}
		if strings.Contains(after.LastSyncError, "hosted pool") {
			t.Errorf("the playbook shows the internal error: %q", after.LastSyncError)
		}
		var jobs int64
		if err := f.db.Model(&models.AnsibleJob{}).Where("template_id IN ?", []uuid.UUID{on.ID, off.ID}).Count(&jobs).Error; err != nil {
			t.Fatal(err)
		}
		if jobs != 0 {
			t.Errorf("%d job(s) launched without a capture, want none", jobs)
		}
	}
	t.Run("GitHub", func(t *testing.T) {
		f := setupInstallationWebhook(t)
		q := pushHandler(f)
		org, installation := f.organization(t), f.installation(t)
		conn := githubConnection(org.ID, installation)
		repo := "acme/refused-" + uuid.NewString()[:8]
		run(t, f, q, org, conn, repo, func() *httptest.ResponseRecorder {
			return githubPush(t, f, repo, installation, "playbooks/site.yml")
		})
	})
	t.Run("Azure DevOps", func(t *testing.T) {
		f := setupInstallationWebhook(t)
		q := pushHandler(f)
		acceptAzureDevOpsPushes(t, f)
		org, verified := f.organization(t), time.Now()
		adoOrg := "ado-refused-" + uuid.NewString()[:8]
		conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: adoOrg, AccountVerifiedAt: &verified}
		repo := "infra/refused-" + uuid.NewString()[:8]
		run(t, f, q, org, conn, repo, func() *httptest.ResponseRecorder {
			return azureDevOpsPush(t, f, repo, adoOrg, pushedCommit, "/playbooks/site.yml")
		})
	})
}

func githubConnection(org uuid.UUID, installation int64) *models.VCSConnection {
	return &models.VCSConnection{
		ID: uuid.New(), OrganizationID: org, Provider: models.VCSProviderGitHub,
		InstallationID: strconv.FormatInt(installation, 10), AccountName: "acme",
	}
}

// pushToPool is a repository of organization A that a GitHub installation delivers pushes of, beside a
// launcher of pool A.
func pushToPool(t *testing.T) (*workItemRunnerFixture, *installationWebhookFixture, *models.VCSConnection, string, func(changed string)) {
	t.Helper()
	f, hook := setupWorkItemRunner(t), setupInstallationWebhook(t)
	pushHandler(hook)
	installation := hook.installation(t)
	conn, repo := githubConnection(f.orgA, installation), "acme/outcome-"+uuid.NewString()[:8]
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.WebhookEvent{}, "repository = ?", repo) })
	return f, hook, conn, repo, func(changed string) {
		t.Helper()
		wantDelivered(t, githubPush(t, hook, repo, installation, changed))
	}
}

// trackedPlaybook is a cached playbook of project A that tracks main of repo.
func (f *workItemRunnerFixture) trackedPlaybook(t *testing.T, conn *models.VCSConnection, repo string) *models.AnsiblePlaybook {
	t.Helper()
	playbook := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	if err := f.db.Model(playbook).Updates(map[string]any{
		"vcs_connection_id": conn.ID, "vcs_repository": repo, "vcs_branch": "main", "last_sync_status": "successful",
	}).Error; err != nil {
		t.Fatal(err)
	}
	*playbook = playbookNow(t, f.db, playbook.ID)
	return playbook
}

// claimedCapture has a1 claim the playbook's one waiting capture.
func (f *workItemRunnerFixture) claimedCapture(t *testing.T, playbook uuid.UUID, token string) models.WorkItem {
	t.Helper()
	var item models.WorkItem
	if err := f.db.First(&item, "playbook_id = ? AND status = ?", playbook, models.WorkItemStatusPending).Error; err != nil {
		t.Fatalf("loading the push's capture: %v", err)
	}
	f.onPool(t, &item)
	if got := f.offered(t, "a1"); !slices.Contains(got, item.ID) {
		t.Fatalf("a1 was offered %v, want %s", got, item.ID)
	}
	f.claim(t, "a1", item.ID, token)
	return item
}

// completeCapture uploads a snapshot of commit for a claimed capture and completes it.
func (f *workItemRunnerFixture) completeCapture(t *testing.T, item models.WorkItem, token, commit string) {
	t.Helper()
	path := "/api/v2/runner/jobs/" + item.ID
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path+"/snapshot", strings.NewReader("snapshot of "+commit))
	req.Header.Set("X-Test-Key", token)
	req.Header.Set(runnercontract.HeaderSnapshotCommit, commit)
	rec := httptest.NewRecorder()
	f.r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload returned %d %s", rec.Code, rec.Body.String())
	}
	f.completeItem(t, item.ID, token, &runnercontract.WorkResult{Commit: commit})
}

func (f *workItemRunnerFixture) completeItem(t *testing.T, id, token string, result *runnercontract.WorkResult) {
	t.Helper()
	done := JobCompleteRequest{RunnerID: f.keyRunner("a1"), Status: "completed", WorkResult: result}
	if rec := runnerDo(t, f.r, token, http.MethodPost, "/api/v2/runner/jobs/"+id+"/complete", done); rec.Code != http.StatusOK {
		t.Fatalf("complete returned %d %s", rec.Code, rec.Body.String())
	}
}

// A capture that already runs may have cloned before the push, so when it ends it does not turn the
// refused request of the push into a success.
func TestPush_ARefusedCaptureStaysFailedWhenAnOlderOneEnds(t *testing.T) {
	f, hook, conn, repo, push := pushToPool(t)
	playbook := f.trackedPlaybook(t, conn, repo)
	push("docs/before.md")
	older := f.claimedCapture(t, playbook.ID, "older")

	refuseCaptures(t, hook.db, playbook.ID)
	push("docs/after.md")
	f.completeCapture(t, older, "older", "0ldc0mm1t")
	after := playbookNow(t, f.db, playbook.ID)
	if after.CachedCommit != "0ldc0mm1t" {
		t.Errorf("the playbook publishes %q, want the capture that ended", after.CachedCommit)
	}
	if after.LastSyncStatus != "failed" {
		t.Errorf("the playbook's last sync is %q, want the refused request of the push still shown", after.LastSyncStatus)
	}
}

// A request made after the delivery matched the playbook captures the push, so its status stays.
func TestPush_ARefusedCaptureLeavesANewerRequest(t *testing.T) {
	f, hook, conn, repo, push := pushToPool(t)
	playbook := f.trackedPlaybook(t, conn, repo)
	hook.handler.playbooksLoaded = func([]models.AnsiblePlaybook) {
		if _, err := f.items.RequestPlaybookSnapshot(t.Context(), playbook, "manual"); err != nil {
			t.Error(err)
		}
		f.claimedCapture(t, playbook.ID, "newer")
		refuseCaptures(t, hook.db, playbook.ID)
	}
	push("docs/readme.md")
	after := playbookNow(t, f.db, playbook.ID)
	if after.LastSyncStatus != "syncing" || after.LastSyncError != "" || after.LastSnapshotSequence != playbook.LastSnapshotSequence+1 {
		t.Errorf("the playbook's last sync is %q (%q) at %d, want the newer request's", after.LastSyncStatus, after.LastSyncError, after.LastSnapshotSequence)
	}
	if ev := lastEvent(t, hook, repo); ev.Status != "failed" {
		t.Errorf("event = %q (%q), want the refused request counted as failed", ev.Status, ev.Message)
	}
}

// The job of a Launch on push template runs what the capture of its push stored (AC-08).
func TestPush_TheCaptureReleasesItsHeldJob(t *testing.T) {
	f, hook, conn, repo, push := pushToPool(t)
	playbook := f.trackedPlaybook(t, conn, repo)
	on, off := seedPushLaunch(t, hook, &models.Organization{ID: f.orgA}, playbook, models.PlaybookSourceModeCached)
	push("roles/common/tasks/main.yml")
	wantLaunched(t, hook, playbook, on, off)

	item := f.claimedCapture(t, playbook.ID, "capture")
	f.completeCapture(t, item, "capture", pushedCommit)
	hook.handler.webhookJobService.ReleaseHeldJobs(t.Context())

	published := playbookNow(t, f.db, playbook.ID)
	var upload models.PlaybookSnapshotUpload
	if err := f.db.First(&upload, "work_item_id = ?", item.ID).Error; err != nil {
		t.Fatal(err)
	}
	if published.PublishedSnapshotID == nil || *published.PublishedSnapshotID != upload.ID {
		t.Errorf("the playbook publishes %v, want the push's upload %s", published.PublishedSnapshotID, upload.ID)
	}
	var job models.AnsibleJob
	if err := f.db.First(&job, "template_id = ?", on.ID).Error; err != nil {
		t.Fatal(err)
	}
	if job.QueuedAt == nil || job.PlaybookSnapshotUploadID == nil || *job.PlaybookSnapshotUploadID != upload.ID || job.SourceCommit != pushedCommit {
		t.Errorf("the job is queued at %v on snapshot %v at %q, want it released on %s at %s",
			job.QueuedAt, job.PlaybookSnapshotUploadID, job.SourceCommit, upload.ID, pushedCommit)
	}
}

// A push that changes only a group_vars file beside an inventory refreshes what the inventory's jobs
// read (AC-06). The results are what ansible-inventory --list --export prints for the two revisions
// (runner-images/ansible/tests/test_inventory_adjacent_vars.py).
func TestPush_TheInventoryRefreshAppliesTheChangedVariable(t *testing.T) {
	f, _, conn, repo, push := pushToPool(t)
	inventory := f.fileSyncInventory(t, models.InventoryTypeVCS)
	f.onConnection(t, inventory, conn.ID, repo)
	t.Cleanup(func() {
		f.db.Where("inventory_id = ?", inventory.ID).Delete(&models.AnsibleInventoryHost{})
		f.db.Where("inventory_id = ?", inventory.ID).Delete(&models.AnsibleInventoryGroup{})
	})
	export := coreansible.NewInventoryService(repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db))
	for _, region := range []string{"eu-west-1", "eu-central-1"} {
		push("group_vars/all.yml")
		var item models.WorkItem
		if err := f.db.First(&item, "inventory_id = ? AND status = ? AND triggered_by = ?", inventory.ID, models.WorkItemStatusPending, "webhook").Error; err != nil {
			t.Fatalf("loading the push's sync: %v", err)
		}
		f.onPool(t, &item)
		f.offered(t, "a1")
		f.claim(t, "a1", item.ID, region)
		f.completeItem(t, item.ID, region, &runnercontract.WorkResult{Commit: pushedCommit, Inventory: json.RawMessage(
			`{"_meta":{"hostvars":{}},"all":{"children":["ungrouped"],"vars":{"region":"` + region + `"}},"ungrouped":{"hosts":["web1"]}}`)})
		if status, syncErr, _ := f.webhookState(t, inventory.ID); status != "successful" {
			t.Fatalf("the sync ended %q (%q), want successful", status, syncErr)
		}
		content, err := export.GenerateInventoryJSON(t.Context(), inventory.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(content, "web1") || !strings.Contains(content, region) {
			t.Errorf("after the push the inventory reads\n%s\nwant web1 with region %s", content, region)
		}
	}
}

// A repeated push reaches the tracked inventory through the webhook handler. Its file
// syncs produce one launch even while independent sources are refreshing the inventory.
func TestPush_InventoryChangeLaunchesOnceWithMultipleSources(t *testing.T) {
	f, hook, conn, repo, push := pushToPool(t)
	inventory := f.fileSyncInventory(t, models.InventoryTypeVCS)
	f.onConnection(t, inventory, conn.ID, repo)
	playbook := f.seedPlaybook(t, playbookSpec{noVCS: true})
	template := &models.AnsibleJobTemplate{
		ProjectID: f.projectA, PlaybookID: playbook.ID, InventoryID: inventory.ID,
		Name: "inventory-push", LaunchOnInventoryChange: true,
	}
	if err := f.db.Create(template).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Delete(&models.AnsibleJob{}, "template_id = ?", template.ID)
		f.db.Delete(&models.AnsibleJobTemplate{}, "id = ?", template.ID)
		f.db.Delete(&models.AnsibleInventoryHost{}, "inventory_id = ?", inventory.ID)
		f.db.Delete(&models.AnsibleInventoryGroup{}, "inventory_id = ?", inventory.ID)
	})
	jobRepo := repository.NewAnsibleJobRepository(f.db)
	templateRepo := repository.NewAnsibleJobTemplateRepository(f.db)
	playbookRepo := repository.NewAnsiblePlaybookRepository(f.db)
	jobs := coreansible.NewJobService(jobRepo, playbookRepo, repository.NewAnsibleInventoryRepository(f.db), templateRepo, repository.NewProjectRepository(f.db), nil)
	jobs.SetWorkItems(f.items)
	scheduler := coreansible.NewSchedulerService(repository.NewAnsibleScheduleRepository(f.db), jobRepo, templateRepo, playbookRepo, nil, jobs)

	const initialCommit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	initial := json.RawMessage(`{"ungrouped":{"hosts":["first"]}}`)
	changed := json.RawMessage(`{"ungrouped":{"hosts":["first","second"]}}`)
	complete := func(item *models.WorkItem, commit string, output json.RawMessage) {
		t.Helper()
		f.completeItem(t, item.ID, "claim-"+item.ID, &runnercontract.WorkResult{Commit: commit, Inventory: output})
	}
	claim := func(item *models.WorkItem) {
		t.Helper()
		f.onPool(t, item)
		if offered := f.offered(t, "a1"); !slices.Contains(offered, item.ID) {
			t.Fatalf("a1 was offered %v, want %s", offered, item.ID)
		}
		f.claim(t, "a1", item.ID, "claim-"+item.ID)
	}
	baseline, err := f.items.RequestInventorySync(t.Context(), inventory, "manual")
	if err != nil {
		t.Fatal(err)
	}
	claim(baseline)
	complete(baseline, initialCommit, initial)

	var sources []string
	for _, name := range []string{"cloud-a", "cloud-b"} {
		source := &models.AnsibleInventorySource{
			InventoryID: inventory.ID, Name: name, Type: models.InventorySourceTypeCustom, Enabled: true,
		}
		if err := f.db.Create(source).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			f.db.Delete(&models.AnsibleInventorySync{}, "source_id = ?", source.ID)
			f.db.Delete(&models.WorkItem{}, "inventory_source_id = ?", source.ID)
			f.db.Delete(&models.AnsibleInventorySource{}, "id = ?", source.ID)
		})
		item, err := f.items.RequestSourceSync(t.Context(), source, "manual")
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, item.ID)
	}
	claimPushSync := func() models.WorkItem {
		t.Helper()
		var items []models.WorkItem
		if err := f.db.Find(&items, "inventory_id = ? AND kind = ? AND status = ? AND triggered_by = ?",
			inventory.ID, models.WorkItemInventoryFileSync, models.WorkItemStatusPending, "webhook").Error; err != nil {
			t.Fatal(err)
		}
		if len(items) != 1 {
			t.Fatalf("push queued %d inventory file syncs, want 1", len(items))
		}
		claim(&items[0])
		return items[0]
	}
	push(inventory.InventoryPath)
	first := claimPushSync()
	complete(&first, pushedCommit, changed)
	first = f.reload(t, first.ID)
	push(inventory.InventoryPath)
	replay := claimPushSync()
	complete(&replay, pushedCommit, changed)

	workItems := repository.NewWorkItemRepository(f.db)
	runtime := coreansible.NewWorkItemRuntime(f.db, nil, nil)
	for _, id := range sources {
		if claimed, err := workItems.ClaimForRunner(id, f.runnerA1.ID); err != nil || !claimed {
			t.Fatalf("claiming source sync %s: %t, %v", id, claimed, err)
		}
		item := f.reload(t, id)
		if err := runtime.Started(&item); err != nil {
			t.Fatal(err)
		}
		item = f.reload(t, id)
		result := &runnercontract.WorkResult{Inventory: json.RawMessage(`{"ungrouped":{"hosts":["cloud"]}}`)}
		if applied, err := runtime.FinishedContext(t.Context(), &item, models.WorkItemStatusCompleted, "", result); err != nil || !applied {
			t.Fatalf("completing source sync %s: %t, %v", id, applied, err)
		}
	}

	checkLaunch := func(commit string, syncID *uuid.UUID) {
		t.Helper()
		if err := scheduler.ReconcileInventoryChange(t.Context(), template.ID); err != nil {
			t.Fatal(err)
		}
		var current models.AnsibleJobTemplate
		if err := f.db.First(&current, "id = ?", template.ID).Error; err != nil {
			t.Fatal(err)
		}
		if current.InventoryTriggerCommit != commit {
			t.Fatalf("scheduler adopted %q, want %q; refusal: %s", current.InventoryTriggerCommit, commit, current.InventoryTriggerError)
		}
		var launched []models.AnsibleJob
		if err := f.db.Find(&launched, "template_id = ?", template.ID).Error; err != nil {
			t.Fatal(err)
		}
		if len(launched) != 1 {
			t.Fatalf("after %s the template has %d jobs, want 1", commit, len(launched))
		}
		if got := launched[0].TriggerInventorySyncID; syncID == nil || got == nil || *got != *syncID || launched[0].LaunchType != "inventory-change" {
			t.Fatalf("job attribution = %v (%s), want sync %v (inventory-change)", got, launched[0].LaunchType, syncID)
		}
	}
	checkLaunch(pushedCommit, first.SyncRunID)

	installation, err := strconv.ParseInt(conn.InstallationID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	wantDelivered(t, githubPushOf(t, hook, repo, installation, captureNext, []map[string]any{
		{"id": captureNext, "modified": []string{"README.md"}},
	}))
	neutral := claimPushSync()
	complete(&neutral, captureNext, changed)
	checkLaunch(captureNext, first.SyncRunID)
}
