// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the runner lifecycle of a work item (#933, D2, decision 18, AC10): a sync
// is offered to a runner that declared it runs work items, claimed as a new attempt, given a job
// token, fed its artifacts (a clone whose credential travels beside the URL, never inside it, and
// never for a connection of another organization), streams output into its sync history and
// completes, its result persisted on its target. A snapshot kind is offered to an OpenTofu-only
// runner; an inventory kind only to an Ansible-capable one.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/snapshotbudget"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

type workItemRunnerFixture struct {
	*agentPrepFixture
	h     *RunnerAgentHandler
	r     *gin.Engine
	svc   *apikey.Service
	store *snapshotStore
	items *ansible.WorkItemService
	// registration is the raw agent token launcherAPI minted for pool A.
	registration string
}

func setupWorkItemRunner(t *testing.T) *workItemRunnerFixture {
	t.Helper()
	f := setupAgentPrepFixture(t)
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	store := newSnapshotStore()
	inventoryRepo := repository.NewAnsibleInventoryRepository(f.db)
	export := ansible.NewInventoryService(inventoryRepo, repository.NewOrganizationRepository(f.db))
	h := &RunnerAgentHandler{
		db: f.db, apiKeyService: svc, runnerRepo: repository.NewRunnerRepository(f.db),
		jobExecRepo:    repository.NewRunnerJobExecutionRepository(f.db),
		ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		playbookRepo:   repository.NewAnsiblePlaybookRepository(f.db),
		inventoryRepo:  inventoryRepo,
		vcsRegistry:    vcs.NewProviderRegistry(nil, nil, nil, nil),
		storageClient:  store,
		cryptoService:  artifactTestKeyring(t),
	}
	h.SetWorkItems(ansible.NewWorkItemRuntime(f.db, export, nil))
	// The pool's runners declare that they run work items, as a launcher does, and place pods, so
	// the API issues them an identity binding (#1113, D3).
	for _, r := range []*models.Runner{f.runnerA1, f.runnerA2} {
		f.declareCapabilities(t, r, runnercontract.CapabilityJobToken, runnercontract.CapabilityWorkItems)
		if err := f.db.Model(r).Update("driver", "kubernetes").Error; err != nil {
			t.Fatal(err)
		}
	}
	// Pool A lets project A use it (setupAgentPrepFixtureWith), and organization A allows its GitLab
	// connection's stored credential on agent pools, so file syncs bound to pool A queue there (#1113, D2).
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("allow_stored_vcs_credentials_on_agent_pools", true).Error; err != nil {
		t.Fatal(err)
	}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/heartbeat", middleware.RequireRunnerToken(), h.Heartbeat)
		authed.POST("/jobs/:id/start", middleware.RequireRunnerToken(), h.JobStart)
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
		authed.GET("/jobs/:id/blob/*name", middleware.JobData(), h.GetJobBlob)
		authed.GET("/jobs/:id/playbook-snapshot", middleware.JobData(), h.GetPlaybookSnapshot)
		authed.GET("/jobs/:id/status", h.GetJobStatus)
		authed.POST("/jobs/:id/output", h.JobOutput)
		authed.POST("/jobs/:id/snapshot", middleware.JobData(), h.UploadSnapshot)
		authed.POST("/jobs/:id/complete", h.JobComplete)
		authed.POST("/work-items/:id/submodule-tokens", middleware.JobData(), h.SubmoduleToken)
	})
	return &workItemRunnerFixture{agentPrepFixture: f, h: h, r: r, svc: svc, store: store, items: ansible.NewWorkItemService(f.db, nil)}
}

func (f *workItemRunnerFixture) applyInventoryCommit(t *testing.T, inventory *models.AnsibleInventory, commit, output string) uuid.UUID {
	t.Helper()
	item, err := f.items.RequestInventorySync(t.Context(), inventory, "manual")
	require.NoError(t, err)
	f.onPool(t, item)
	f.offered(t, "a1")
	token := "claim-" + item.ID
	f.claim(t, "a1", item.ID, token)
	f.completeItem(t, item.ID, token, &runnercontract.WorkResult{Commit: commit, Inventory: json.RawMessage(output)})
	return *f.reload(t, item.ID).SyncRunID
}

func TestInventoryChangeClaimBindsArtifactsForEverySlice(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.h.inventoryService = ansible.NewInventoryService(f.h.inventoryRepo, repository.NewOrganizationRepository(f.db))
	inventory := f.fileSyncInventory(t, models.InventoryTypeVCS)
	playbook := f.seedPlaybook(t, playbookSpec{noVCS: true})
	older := f.applyInventoryCommit(t, inventory, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", `{"ungrouped":{"hosts":["before-a","before-b"]}}`)
	template := &models.AnsibleJobTemplate{
		ProjectID: f.projectA, PlaybookID: playbook.ID, InventoryID: inventory.ID,
		Name: "inventory-slices", LaunchOnInventoryChange: true,
	}
	if err := f.db.Create(template).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(template) })
	group := uuid.New()
	jobs := [2]*models.AnsibleJob{}
	for i := range jobs {
		jobs[i] = f.seedJob(t, &playbook.ID, nil)
		if err := f.db.Model(jobs[i]).Updates(map[string]any{
			"inventory_id": inventory.ID, "template_id": template.ID, "launch_type": models.JobLaunchInventoryChange,
			"trigger_inventory_sync_id": older, "slice_group_id": group, "slice_number": i + 1,
			"slice_count": len(jobs), "queued_at": time.Now(),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	f.claim(t, "a1", jobs[0].ID.String(), "inventory-slice-1")
	var copies int64
	if err := f.db.Model(&models.AnsibleJob{}).Where("slice_group_id = ? AND inventory_snapshot IS NOT NULL", group).Count(&copies).Error; err != nil {
		t.Fatal(err)
	}
	if copies != 1 {
		t.Errorf("the launch stored %d copies of its inventory, want one", copies)
	}
	siblings, err := f.h.ansibleJobRepo.ListBySliceGroup(f.projectA, group)
	if err != nil || len(siblings) != len(jobs) {
		t.Fatalf("listing slices: got %d, error %v", len(siblings), err)
	}
	for _, sibling := range siblings {
		if sibling.InventorySnapshot != nil {
			t.Errorf("slice %d metadata loaded the inventory payload", sibling.SliceNumber)
		}
	}
	newer := f.applyInventoryCommit(t, inventory, "cccccccccccccccccccccccccccccccccccccccc", `{"ungrouped":{"hosts":["after-a","after-b"]}}`)
	if err := f.db.First(template, "id = ?", template.ID).Error; err != nil {
		t.Fatal(err)
	}
	if pending := template.InventoryTriggerSyncID; pending == nil || *pending != newer {
		t.Fatalf("the newer sync should be awaiting reconciliation, got %v", pending)
	}
	f.claim(t, "a2", jobs[1].ID.String(), "inventory-slice-2")

	for i, token := range []string{"inventory-slice-1", "inventory-slice-2"} {
		if i == 1 {
			// A slice whose finished sibling has been deleted still needs the same snapshot.
			require.NoError(t, f.db.Model(jobs[0]).Update("status", models.AnsibleJobStatusSuccessful).Error)
			require.NoError(t, f.h.ansibleJobRepo.Delete(jobs[0].ID))
		}
		rec := runnerDo(t, f.r, token, http.MethodGet, "/api/v2/runner/jobs/"+jobs[i].ID.String()+"/artifacts", nil)
		var artifacts runnercontract.AnsibleArtifacts
		if err := json.Unmarshal(rec.Body.Bytes(), &artifacts); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("getting slice %d artifacts: %d %s (%v)", i+1, rec.Code, rec.Body, err)
		}
		want := []string{"before-a", "before-b"}
		if !strings.Contains(artifacts.InventoryContent, want[i]) ||
			strings.Contains(artifacts.InventoryContent, want[1-i]) || strings.Contains(artifacts.InventoryContent, "after-") {
			t.Errorf("slice %d inventory = %s, want only %s", i+1, artifacts.InventoryContent, want[i])
		}
	}
}

func TestInventoryChangeClaimKeepsOriginalSource(t *testing.T) {
	f := setupWorkItemRunner(t)
	inventories := ansible.NewInventoryService(f.h.inventoryRepo, repository.NewOrganizationRepository(f.db))
	f.h.inventoryService = inventories
	sibling := &models.Project{OrganizationID: f.orgA, Name: "inventory-" + uuid.NewString()[:8]}
	require.NoError(t, f.db.Create(sibling).Error)
	t.Cleanup(func() { f.db.Delete(sibling) })
	allowProjectOn(t, f.db, f.poolA, sibling.ID)
	inventory := f.fileSyncInventory(t, models.InventoryTypeVCS)
	require.NoError(t, f.db.Model(inventory).Update("project_id", sibling.ID).Error)
	inventory.ProjectID = &sibling.ID
	playbook := f.seedPlaybook(t, playbookSpec{noVCS: true})
	original := f.applyInventoryCommit(t, inventory, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", `{"ungrouped":{"hosts":["original-host"]}}`)
	template := &models.AnsibleJobTemplate{ProjectID: f.projectA, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "inventory-trigger"}
	require.NoError(t, f.db.Create(template).Error)
	t.Cleanup(func() { f.db.Delete(template) })
	job := f.seedJob(t, &playbook.ID, nil)
	require.NoError(t, f.db.Model(job).Updates(map[string]any{
		"inventory_id": inventory.ID, "template_id": template.ID, "launch_type": models.JobLaunchInventoryChange,
		"trigger_inventory_sync_id": original, "queued_at": time.Now(),
	}).Error)

	replacement := "replacement.yml"
	inventory, err := inventories.UpdateInventory(t.Context(), inventory.ID, nil, nil, nil, nil, nil, nil, nil, &replacement, ansible.IdentityChange{})
	require.NoError(t, err)
	f.applyInventoryCommit(t, inventory, "cccccccccccccccccccccccccccccccccccccccc", `{"ungrouped":{"hosts":["replacement-host"]}}`)

	f.claim(t, "a1", job.ID.String(), "inventory-original")
	rec := runnerDo(t, f.r, "inventory-original", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var artifacts runnercontract.AnsibleArtifacts
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &artifacts))
	require.Contains(t, artifacts.InventoryContent, "original-host")
	require.NotContains(t, artifacts.InventoryContent, "replacement-host")
	require.NoError(t, f.db.First(job, "id = ?", job.ID).Error)
	require.Equal(t, &original, job.TriggerInventorySyncID)
}

// onPool moves a work item onto organization A's pool A, where runners a1 and a2 are.
func (f *workItemRunnerFixture) onPool(t *testing.T, item *models.WorkItem) *models.WorkItem {
	t.Helper()
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", item.ID).Update("agent_pool_id", f.poolA).Error; err != nil {
		t.Fatal(err)
	}
	item.AgentPoolID = &f.poolA
	return item
}

func (f *workItemRunnerFixture) offered(t *testing.T, key string) []string {
	t.Helper()
	runner := map[string]*models.Runner{"a1": f.runnerA1, "a2": f.runnerA2, "a3": f.runnerA3}[key]
	rec := runnerDo(t, f.r, key, http.MethodPost, "/api/v2/runner/heartbeat", runnercontract.HeartbeatRequest{RunnerID: runner.ID.String(), Status: "online", AvailableCapacity: 100})
	if rec.Code != http.StatusOK {
		t.Fatalf("heartbeat as %s: %d %s", key, rec.Code, rec.Body.String())
	}
	var resp runnercontract.HeartbeatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, o := range resp.PendingJobs {
		if o.JobType == runnercontract.JobTypeWorkItem {
			ids = append(ids, o.JobID)
		}
	}
	return ids
}

// claim starts a work item as the runner behind key and mints its job token under name.
func (f *workItemRunnerFixture) claim(t *testing.T, key, id, name string) runnercontract.JobToken {
	t.Helper()
	if rec := runnerDo(t, f.r, key, http.MethodPost, "/api/v2/runner/jobs/"+id+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner(key)}); rec.Code != http.StatusOK {
		t.Fatalf("claiming %s as %s: %d %s", id, key, rec.Code, rec.Body.String())
	}
	code, tok := f.mintJobToken(t, f.r, f.svc, key, id, name)
	if code != http.StatusOK {
		t.Fatalf("minting the job token of %s: %d", id, code)
	}
	return tok
}

func (f *workItemRunnerFixture) keyRunner(key string) string {
	return map[string]*models.Runner{"a1": f.runnerA1, "a2": f.runnerA2, "a3": f.runnerA3}[key].ID.String()
}

func (f *workItemRunnerFixture) reload(t *testing.T, id string) models.WorkItem {
	t.Helper()
	var item models.WorkItem
	if err := f.db.First(&item, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return item
}

func TestWorkItemRunner_PlaybookSnapshotLifecycle(t *testing.T) {
	f := setupWorkItemRunner(t)
	cachedAt := time.Now().UTC()
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached, cachedAt: &cachedAt, commit: "previous", size: 8})
	key := ansible.PlaybookSnapshotKey(pb.ID)
	if err := f.store.Put(t.Context(), key, []byte("previous")); err != nil {
		t.Fatal(err)
	}
	item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)

	// Offered once, to one runner of the pool: a second runner's poll does not see it.
	if got := f.offered(t, "a1"); !slices.Contains(got, item.ID) {
		t.Fatalf("a1 was offered %v, want the work item %s", got, item.ID)
	}
	if got := f.offered(t, "a2"); slices.Contains(got, item.ID) {
		t.Errorf("a2 was offered %s too, reserved by a1", item.ID)
	}

	tok := f.claim(t, "a1", item.ID, "wi")
	if tok.Attempt != 1 {
		t.Errorf("first claim is attempt %d, want 1", tok.Attempt)
	}
	if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusRunning || got.RunnerID == nil || *got.RunnerID != f.runnerA1.ID {
		t.Errorf("claimed work item is %q on %v, want running on a1", got.Status, got.RunnerID)
	}
	if rec := runnerDo(t, f.r, "a2", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.runnerA2.ID.String()}); rec.Code == http.StatusOK {
		t.Error("a second runner claimed a work item a1 holds")
	}
	if got := f.reloadPlaybook(t, pb.ID).LastSyncStatus; got != "syncing" {
		t.Errorf("the playbook is %q while its snapshot is captured, want syncing", got)
	}

	f.h.SetMirror(&runnercontract.Mirror{
		PipIndexURL:   "https://operator:fixture@pip.example.test/simple",
		GalaxyServers: []runnercontract.GalaxyServer{{URL: "https://galaxy.example.test", Token: "fixture-token"}},
	})

	// The artifacts: the clone and its credential apart, the credential nowhere in the URL.
	rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts: %d %s", rec.Code, rec.Body.String())
	}
	var art runnercontract.WorkItemArtifacts
	if err := json.Unmarshal(rec.Body.Bytes(), &art); err != nil {
		t.Fatal(err)
	}
	if art.Mirror == nil || art.Mirror.PipIndexURL != "https://pip.example.test/simple" ||
		len(art.Mirror.GalaxyServers) != 1 || art.Mirror.GalaxyServers[0].Token != "" {
		t.Error("the snapshot job did not receive only the mirror addresses")
	}

	if art.Kind != models.WorkItemPlaybookSnapshot || art.Clone == nil || art.PlaybookPath != "site.yml" {
		t.Fatalf("artifacts = %+v, want a playbook snapshot clone of site.yml", art)
	}
	if art.Clone.URL != "https://gitlab.com/acme/playbooks.git" || art.Clone.Branch != "release" {
		t.Errorf("clone = %s @ %s, want the bare repository URL on release", art.Clone.URL, art.Clone.Branch)
	}
	if art.Clone.Username != "oauth2" || !strings.HasPrefix(art.Clone.Token, "glpat-") || strings.Contains(art.Clone.URL, "glpat-") {
		t.Errorf("clone credential = %q/%q in URL %q, want the token beside the URL", art.Clone.Username, art.Clone.Token, art.Clone.URL)
	}

	// Output, the snapshot, the completion.
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/output", JobOutputRequest{RunnerID: f.runnerA1.ID.String(), Output: "Cloning acme/playbooks\n"}); rec.Code != http.StatusOK {
		t.Fatalf("output: %d %s", rec.Code, rec.Body.String())
	}
	done := JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{Commit: "0123456789abcdef"}}
	complete := "/api/v2/runner/jobs/" + item.ID + "/complete"
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, complete, done); rec.Code != http.StatusInternalServerError {
		t.Fatalf("completion before upload returned %d, want retryable failure", rec.Code)
	}
	upload := func(data string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot", strings.NewReader(data))
		req.Header.Set("X-Test-Key", "wi")
		req.Header.Set(runnercontract.HeaderSnapshotCommit, "0123456789abcdef")
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, req)
		return rec
	}
	path := "/api/v2/runner/jobs/" + item.ID + "/snapshot"
	headers := map[string]string{runnercontract.HeaderSnapshotCommit: "0123456789abcdef"}
	t.Run("below the minimum pace", func(t *testing.T) {
		setRunnerUploadLimits(t, uploadLimits{bytesPerWindow: 16, window: time.Second, total: 10 * time.Second})
		body := uploadChunks{source: bytes.NewReader(make([]byte, 128)), chunk: 1, interval: 100 * time.Millisecond}
		code, answer := runnerUploadOverHTTP(t, f.r, path, "wi", body, headers)
		require.Equal(t, http.StatusBadRequest, code, "%s", answer)
		require.Contains(t, answer, "reading the snapshot failed")
		require.Nil(t, f.reload(t, item.ID).PlaybookSnapshotUploadID)
	})
	t.Run("next upload renews the read deadline", func(t *testing.T) {
		setRunnerUploadLimits(t, uploadLimits{bytesPerWindow: 4, window: 700 * time.Millisecond, total: 5 * time.Second})
		slowRunnerUpload(t, f.r, path, "wi", []byte("tarball"), headers)
	})
	if t.Failed() {
		return
	}
	if data, err := f.store.Get(t.Context(), key); err != nil || string(data) != "previous" {
		t.Fatalf("an unfinished capture changed the published archive to %q (%v)", data, err)
	}
	if afterUpload := f.reloadPlaybook(t, pb.ID); afterUpload.CachedCommit != "previous" || afterUpload.CachedSizeBytes != 8 {
		t.Fatalf("an unfinished capture changed the published metadata to %q (%d bytes)", afterUpload.CachedCommit, afterUpload.CachedSizeBytes)
	}
	accepted := f.reload(t, item.ID)
	if accepted.PlaybookSnapshotUploadID == nil {
		t.Fatal("the capture did not record a selected upload")
	}
	if rec := upload("tarball"); rec.Code != http.StatusOK {
		t.Fatalf("same upload retry returned %d", rec.Code)
	}
	if rec := upload("changed"); rec.Code != http.StatusBadRequest {
		t.Fatalf("different upload retry returned %d", rec.Code)
	}
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, complete, done); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
	got := f.reload(t, item.ID)
	if got.Status != models.WorkItemStatusCompleted || got.Commit != "0123456789abcdef" || !strings.Contains(got.Output, "Cloning acme/playbooks") {
		t.Errorf("work item = %q at %q with output %q, want completed at the commit with its output", got.Status, got.Commit, got.Output)
	}
	after := f.reloadPlaybook(t, pb.ID)
	if after.PublishedSnapshotID == nil || *after.PublishedSnapshotID != *accepted.PlaybookSnapshotUploadID {
		t.Fatal("completion did not publish the originally selected upload")
	}
	job := f.seedJob(t, &pb.ID, f.runnerA1)
	if err := f.db.Model(job).UpdateColumn("playbook_snapshot_upload_id", after.PublishedSnapshotID).Error; err != nil {
		t.Fatal(err)
	}
	snapshot := runnerGet(t, f.artifactsRouter(f.store), "a1", "/api/v2/runner/jobs/"+job.ID.String()+"/playbook-snapshot")
	if snapshot.Code != http.StatusOK || snapshot.Body.String() != "tarball" {
		t.Fatalf("download returned %d %q, want the originally selected archive", snapshot.Code, snapshot.Body.String())
	}
	if after.LastSyncStatus != "successful" || after.CachedCommit != "0123456789abcdef" || after.CachedAt == nil || after.CachedSizeBytes != int64(len("tarball")) {
		t.Errorf("playbook = %q, cached %q at %v (%d bytes), want the snapshot recorded", after.LastSyncStatus, after.CachedCommit, after.CachedAt, after.CachedSizeBytes)
	}
	// The job token ends with the work item.
	if rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil); rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Errorf("artifacts after completion with the job token = %d, want it refused", rec.Code)
	}
}

func TestWorkItemRunner_PlaybookUploadLeavesRoomForAnotherOrganization(t *testing.T) {
	first, other := setupWorkItemRunner(t), setupWorkItemRunner(t)
	require.NotEqual(t, first.orgA, other.orgA)
	prepare := func(f *workItemRunnerFixture, runner, token string) string {
		pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
		item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
		require.NoError(t, err)
		f.onPool(t, item)
		require.Contains(t, f.offered(t, runner), item.ID)
		f.claim(t, runner, item.ID, token)
		return "/api/v2/runner/jobs/" + item.ID + "/snapshot"
	}
	firstPath := prepare(first, "a1", "first")
	waitingPath := prepare(first, "a2", "waiting")
	otherPath := prepare(other, "a1", "other")
	upload := func(f *workItemRunnerFixture, path, token string, body io.Reader) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, body)
		req.Header.Set("X-Test-Key", token)
		req.Header.Set(runnercontract.HeaderSnapshotCommit, "0123456789abcdef")
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, req)
		return rec
	}

	body, send := io.Pipe()
	answered := make(chan struct{})
	var held *httptest.ResponseRecorder
	go func() {
		defer close(answered)
		defer body.Close()
		held = upload(first, firstPath, "first", body)
	}()
	defer func() {
		_ = send.Close()
		<-answered
	}()
	// The first handler has started reading, and cannot finish until send is closed.
	_, err := io.WriteString(send, "tarball")
	require.NoError(t, err)
	rec := upload(other, otherPath, "other", strings.NewReader("tarball"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	refusedBody := &unreadBody{Reader: strings.NewReader("tarball")}
	rec = upload(first, waitingPath, "waiting", refusedBody)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.NotEmpty(t, rec.Header().Get("Retry-After"))
	require.Zero(t, refusedBody.reads.Load())

	require.NoError(t, send.Close())
	<-answered
	require.Equal(t, http.StatusOK, held.Code, held.Body.String())
	rec = upload(first, waitingPath, "waiting", strings.NewReader("tarball"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestWorkItemRunner_PlaybookUploadWaitsForProcessingAfterReceipt(t *testing.T) {
	f := setupWorkItemRunner(t)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	require.NoError(t, err)
	f.onPool(t, item)
	require.Contains(t, f.offered(t, "a1"), item.ID)
	f.claim(t, "a1", item.ID, "wi")

	synctest.Test(t, func(t *testing.T) {
		require.True(t, snapshotbudget.TryAcquire())
		release := sync.OnceFunc(snapshotbudget.Release)
		defer release()

		body, send := io.Pipe()
		defer send.Close()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot", body)
		req.Header.Set("X-Test-Key", "wi")
		req.Header.Set(runnercontract.HeaderSnapshotCommit, "0123456789abcdef")
		rec := httptest.NewRecorder()
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			defer body.Close()
			f.r.ServeHTTP(rec, req)
		}()
		_, err := io.WriteString(send, "tarball")
		require.NoError(t, err)
		require.NoError(t, send.Close())
		synctest.Wait()
		select {
		case <-answered:
			t.Fatalf("completed upload returned HTTP %d while processing slot was busy: %s", rec.Code, rec.Body.String())
		default:
		}

		release()
		<-answered
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})
	require.NotNil(t, f.reload(t, item.ID).PlaybookSnapshotUploadID)
}

func TestWorkItemRunner_PlaybookPublicationKeepsNewerCapture(t *testing.T) {
	f := setupWorkItemRunner(t)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	reserve := func(runner string) *models.WorkItem {
		t.Helper()
		item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
		if err != nil {
			t.Fatal(err)
		}
		f.onPool(t, item)
		if !slices.Contains(f.offered(t, runner), item.ID) {
			t.Fatalf("%s did not reserve %s", runner, item.ID)
		}
		return item
	}
	older := reserve("a1")
	newer := reserve("a2")
	if newer.ID == older.ID || older.PlaybookSnapshotSequence <= 0 ||
		newer.PlaybookSnapshotSequence <= older.PlaybookSnapshotSequence {
		t.Fatal("the two reservations did not receive separate ordered capture identities")
	}
	uploadAndFinish := func(item *models.WorkItem, runner, token, commit string) {
		t.Helper()
		path := "/api/v2/runner/jobs/" + item.ID
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path+"/snapshot", strings.NewReader(commit))
		req.Header.Set("X-Test-Key", token)
		req.Header.Set(runnercontract.HeaderSnapshotCommit, commit)
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("upload %s returned %d %s", commit, rec.Code, rec.Body.String())
		}
		done := JobCompleteRequest{RunnerID: f.keyRunner(runner), Status: "completed", WorkResult: &runnercontract.WorkResult{Commit: commit}}
		if rec := runnerDo(t, f.r, token, http.MethodPost, path+"/complete", done); rec.Code != http.StatusOK {
			t.Fatalf("complete %s returned %d %s", commit, rec.Code, rec.Body.String())
		}
	}
	f.claim(t, "a2", newer.ID, "newer")
	uploadAndFinish(newer, "a2", "newer", "newer")
	f.claim(t, "a1", older.ID, "older")
	if got := f.reloadPlaybook(t, pb.ID).LastSyncStatus; got != "successful" {
		t.Errorf("starting the older capture changed the newer capture's status to %q", got)
	}
	uploadAndFinish(older, "a1", "older", "older")
	published := f.reloadPlaybook(t, pb.ID)
	if published.CachedCommit != "newer" || published.PublishedSnapshotSequence != newer.PlaybookSnapshotSequence ||
		published.LastSyncStatus != "successful" {
		t.Errorf("older completion changed the published capture or status: commit %q, sequence %d, status %q",
			published.CachedCommit, published.PublishedSnapshotSequence, published.LastSyncStatus)
	}
}

// A playbook deleted while its snapshot is captured stays gone: the delete pruned playbooks/<id>/,
// and the executor's upload puts nothing back there, where no playbook row would ever own it.
func TestWorkItemRunner_NoSnapshotIsStoredForADeletedPlaybook(t *testing.T) {
	f := setupWorkItemRunner(t)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	f.offered(t, "a1")
	f.claim(t, "a1", item.ID, "wi")

	if err := f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", pb.ID).Error; err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot", bytes.NewReader([]byte("tarball")))
	req.Header.Set("X-Test-Key", "wi")
	req.Header.Set(runnercontract.HeaderSnapshotCommit, "0123456789abcdef")
	up := httptest.NewRecorder()
	f.r.ServeHTTP(up, req)
	if up.Code != http.StatusNotFound {
		t.Errorf("snapshot of a deleted playbook: %d %s, want 404", up.Code, up.Body.String())
	}
	var allocations int64
	if err := f.db.Model(&models.PlaybookSnapshotUpload{}).Where("work_item_id = ?", item.ID).Count(&allocations).Error; err != nil {
		t.Fatal(err)
	}
	if allocations != 0 {
		t.Errorf("allocated %d uploads for a deleted playbook", allocations)
	}
}

// A playbook deleted after its capture stored the snapshot ends that capture on its first report. An error
// would have the executor repeat the report for two minutes, in which the project cannot be deleted.
func TestWorkItemRunner_CaptureOfADeletedPlaybookEnds(t *testing.T) {
	for _, reported := range []string{"completed", "failed"} {
		t.Run(reported, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
			item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
			if err != nil {
				t.Fatal(err)
			}
			f.onPool(t, item)
			f.offered(t, "a1")
			f.claim(t, "a1", item.ID, "wi")
			path := "/api/v2/runner/jobs/" + item.ID
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path+"/snapshot", strings.NewReader("tarball"))
			req.Header.Set("X-Test-Key", "wi")
			req.Header.Set(runnercontract.HeaderSnapshotCommit, "0123456789abcdef")
			up := httptest.NewRecorder()
			f.r.ServeHTTP(up, req)
			if up.Code != http.StatusOK {
				t.Fatalf("snapshot upload: %d %s", up.Code, up.Body.String())
			}

			t.Cleanup(func() {
				f.db.Where("target = ?", models.PlaybookStoragePrefix(pb.ID)).Delete(&models.ObjectDisposal{})
			})
			if err := repository.NewAnsiblePlaybookRepository(f.db).Delete(pb.ID); err != nil {
				t.Fatal(err)
			}
			done := JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Status: reported,
				WorkResult: &runnercontract.WorkResult{Commit: "0123456789abcdef"},
			}
			if rec := runnerDo(t, f.r, "wi", http.MethodPost, path+"/complete", done); rec.Code != http.StatusOK {
				t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
			}
			got := f.reload(t, item.ID)
			if got.Status != models.WorkItemStatusCanceled || got.ErrorMessage != repository.PlaybookDeletedReason || got.FinishedAt == nil {
				t.Errorf("work item = %q with %q, finished at %v, want it canceled with %q",
					got.Status, got.ErrorMessage, got.FinishedAt, repository.PlaybookDeletedReason)
			}
		})
	}
}

// The answer to a failed completion report carries no cause, so the API log has to.
func TestWorkItemRunner_FailedCompletionReportIsLogged(t *testing.T) {
	f := setupWorkItemRunner(t)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	f.offered(t, "a1")
	f.claim(t, "a1", item.ID, "wi")
	var logged bytes.Buffer
	logger.InitWithOptions(logger.Options{Level: "error", Output: &logged})
	t.Cleanup(func() { logger.Init("") })
	done := JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{}}
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", done); rec.Code != http.StatusInternalServerError {
		t.Fatalf("completion without an upload: %d, want 500", rec.Code)
	}
	if got := logged.String(); !strings.Contains(got, item.ID) || !strings.Contains(got, "no accepted snapshot upload") {
		t.Errorf("logged %q, want the work item and the cause", got)
	}
}

// claimedFileSync seeds a VCS inventory of project A with a claimed file sync on pool A.
func (f *workItemRunnerFixture) claimedFileSync(t *testing.T) (*models.AnsibleInventory, models.WorkItem) {
	t.Helper()
	// A project inventory: the test moves its sync onto pool A, which lets project A use it, and an
	// organization-scoped inventory may use only an organization-scoped pool (#1113, D2).
	inv := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.orgA, ProjectID: &f.projectA, Name: "wi-inv-" + uuid.NewString()[:8], Type: models.InventoryTypeVCS,
		VCSConnectionID: &f.vcsConn, VCSRepository: "acme/inventories", VCSBranch: "main", InventoryPath: "hosts.yml",
	}
	if err := f.db.Create(inv).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.WorkItem{})
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.AnsibleInventorySync{})
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.AnsibleInventoryHost{})
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.AnsibleInventoryGroup{})
		f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
	})
	item, err := f.items.RequestInventorySync(t.Context(), inv, "webhook")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	if got := f.offered(t, "a1"); !slices.Contains(got, item.ID) {
		t.Fatalf("a1 was offered %v, want %s", got, item.ID)
	}
	f.claim(t, "a1", item.ID, "wi")
	claimed := f.reload(t, item.ID)
	if claimed.SyncRunID == nil {
		t.Fatal("the claim opened no sync history row")
	}
	return inv, claimed
}

// A file sync whose executor reports that it was stopped ends canceled, not failed: on the work item,
// in its history and as the inventory's status, which a waiting job's warning is taken from (#1321).
func TestWorkItemRunner_CanceledInventoryFileSync(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv, item := f.claimedFileSync(t)
	done := JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "canceled", ErrorMessage: "the work item was stopped", WorkResult: &runnercontract.WorkResult{}}
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", done); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
	if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusCanceled {
		t.Errorf("work item status = %q, want canceled", got.Status)
	}
	var stored models.AnsibleInventory
	if err := f.db.First(&stored, "id = ?", inv.ID).Error; err != nil {
		t.Fatal(err)
	}
	var history models.AnsibleInventorySync
	if err := f.db.First(&history, "id = ?", *item.SyncRunID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.LastSyncStatus != "canceled" || history.Status != models.InventorySyncStatusCanceled {
		t.Errorf("inventory shows %q and its history %q, want canceled in both", stored.LastSyncStatus, history.Status)
	}
}

func TestWorkItemRunner_InventoryFileSyncPersistsTheResult(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv, claimed := f.claimedFileSync(t)
	item := &claimed

	rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
	var art runnercontract.WorkItemArtifacts
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &art) != nil || art.InventoryPath != "hosts.yml" || art.Clone == nil {
		t.Fatalf("artifacts: %d %s", rec.Code, rec.Body.String())
	}
	runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/output", JobOutputRequest{RunnerID: f.runnerA1.ID.String(), Output: "Parsing hosts.yml\n"})
	inventory := json.RawMessage(`{"_meta":{"hostvars":{"web1":{"ansible_host":"10.0.0.1"}}},"all":{"children":["web"]},"web":{"hosts":["web1"]}}`)
	done := JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{Inventory: inventory, Commit: "abc123"}}
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", done); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
	var hosts int64
	f.db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ?", inv.ID).Count(&hosts)
	if hosts != 1 {
		t.Errorf("%d hosts persisted, want the one the sync found", hosts)
	}
	var stored models.AnsibleInventory
	f.db.First(&stored, "id = ?", inv.ID)
	if stored.LastSyncStatus != "successful" {
		t.Errorf("inventory sync status = %q, want successful", stored.LastSyncStatus)
	}
	var history models.AnsibleInventorySync
	f.db.First(&history, "id = ?", *claimed.SyncRunID)
	if history.Status != models.InventorySyncStatusSuccessful || history.TriggeredBy != "webhook" || !strings.Contains(history.Output, "Parsing hosts.yml") || history.HostsDiscovered != 1 {
		t.Errorf("sync history = %q by %q, %d hosts, output %q", history.Status, history.TriggeredBy, history.HostsDiscovered, history.Output)
	}
}

// A work item whose target names another organization's connection gets no credential: it fails
// with the reason and the runner is told so.
func TestWorkItemRunner_NoCredentialForAnotherOrganizationsConnection(t *testing.T) {
	f := setupWorkItemRunner(t)
	other := f.seedOtherConnection(t)
	pb := f.storedPlaybookNaming(t, playbookSpec{}, other)
	item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	f.offered(t, "a1")
	f.claim(t, "a1", item.ID, "wi")
	rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal {
		t.Errorf("artifacts for another organization's connection = %d %s, want the coded terminal 403", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), other.AccessToken) {
		t.Error("the refusal carries the other organization's token")
	}
	if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusFailed {
		t.Errorf("work item = %q, want failed", got.Status)
	}
	if got := f.reloadPlaybook(t, pb.ID); got.LastSyncStatus != "failed" || got.LastSyncError == "" {
		t.Errorf("playbook = %q (%q), want the failure recorded", got.LastSyncStatus, got.LastSyncError)
	}
}

// A runner that has not declared it runs work items is offered none, and an OpenTofu-only runner
// is offered the snapshot kinds only.
func TestWorkItemRunner_OfferedByCapabilityAndEngine(t *testing.T) {
	f := setupWorkItemRunner(t)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	snapshot, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA, Name: "wi-con-" + uuid.NewString()[:8], Type: models.InventoryTypeConstructed}
	if err := f.db.Create(inv).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{}) })
	rebuild, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, snapshot)
	f.onPool(t, rebuild)

	// a1 without the capability.
	f.declareCapabilities(t, f.runnerA1, runnercontract.CapabilityJobToken)
	if got := f.offered(t, "a1"); len(got) != 0 {
		t.Errorf("a runner without the work-items capability was offered %v", got)
	}
	// a2 runs OpenTofu only, with capacity for both.
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA2.ID).
		Updates(map[string]any{"runner_type": models.RunnerTypeTofu, "max_concurrent_jobs": 4}).Error; err != nil {
		t.Fatal(err)
	}
	got := f.offered(t, "a2")
	if !slices.Contains(got, snapshot.ID) || slices.Contains(got, rebuild.ID) {
		t.Errorf("an OpenTofu-only runner was offered %v, want the snapshot %s and not the rebuild %s", got, snapshot.ID, rebuild.ID)
	}
}

// A VCS-backed run without a configuration version is offered to no runner until its
// configuration_snapshot work item uploads the configuration, which becomes the run's
// configuration version (#933, decision 18, AC68).
func TestWorkItemRunner_ConfigurationSnapshotGatesTheRun(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, run := f.storedWorkspaceNaming(t, f.vcsConn)
	// a2 runs OpenTofu and work items with room for both.
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA2.ID).Update("max_concurrent_jobs", 4).Error; err != nil {
		t.Fatal(err)
	}
	offeredRuns := func() []string {
		rec := runnerDo(t, f.r, "a2", http.MethodPost, "/api/v2/runner/heartbeat", runnercontract.HeartbeatRequest{RunnerID: f.runnerA2.ID.String(), Status: "online", AvailableCapacity: 100})
		var resp runnercontract.HeartbeatResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		var ids []string
		for _, o := range resp.PendingJobs {
			ids = append(ids, o.JobID)
		}
		return ids
	}
	if got := offeredRuns(); slices.Contains(got, run.ID) {
		t.Fatalf("a VCS-backed run without a configuration version was offered: %v", got)
	}

	if err := f.db.WithContext(t.Context()).Transaction(func(tx *gorm.DB) error {
		return repository.AttachFetchingVersion(tx, run)
	}); err != nil {
		t.Fatal(err)
	}
	item, err := f.items.RequestConfigurationSnapshot(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.items.RequestConfigurationSnapshot(t.Context(), run)
	if err != nil || again.ID != item.ID {
		t.Errorf("a second request made %v (%v), want the same work item %s", again, err, item.ID)
	}
	t.Cleanup(func() {
		// The run references the version, so it goes first.
		f.db.Where("run_id = ?", run.ID).Delete(&models.WorkItem{})
		f.db.Where("id = ?", run.ID).Delete(&models.Run{})
		f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.ConfigurationVersion{})
	})
	f.onPool(t, item)
	if got := offeredRuns(); !slices.Contains(got, item.ID) || slices.Contains(got, run.ID) {
		t.Fatalf("offered %v, want the configuration snapshot %s and not the run", got, item.ID)
	}
	f.claim(t, "a2", item.ID, "wi")
	rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
	var art runnercontract.WorkItemArtifacts
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &art) != nil || art.Clone == nil || art.Clone.URL != "https://gitlab.com/acme/infra.git" {
		t.Fatalf("artifacts: %d %s", rec.Code, rec.Body.String())
	}
	slowRunnerUpload(t, f.r, "/api/v2/runner/jobs/"+item.ID+"/snapshot", "wi", []byte("config tarball"),
		map[string]string{runnercontract.HeaderSnapshotCommit: "feedface"})
	done := JobCompleteRequest{RunnerID: f.runnerA2.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{Commit: "feedface"}}
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", done); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
	var after models.Run
	f.db.First(&after, "id = ?", run.ID)
	if after.ConfigurationVersionID == nil {
		t.Fatal("the run has no configuration version after its snapshot")
	}
	var cv models.ConfigurationVersion
	f.db.First(&cv, "id = ?", *after.ConfigurationVersionID)
	if cv.Status != models.ConfigurationVersionStatusUploaded || cv.CommitHash != "feedface" || cv.Source != "tfe-vcs" || cv.WorkspaceID != run.WorkspaceID {
		t.Errorf("configuration version = %+v", cv)
	}
	if data, err := f.store.Get(t.Context(), cv.TarballKey()); err != nil || cv.ArchiveKey == "" || string(data) != "config tarball" {
		t.Errorf("stored configuration = %q (%v)", data, err)
	}
	if got := offeredRuns(); !slices.Contains(got, run.ID) {
		t.Errorf("the run was not offered once it had its configuration: %v", got)
	}
}

func TestWorkItemRunner_ManualRunUsesCapturedBranch(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.h.variableService = variable.NewServiceWithVariableSetsAndWorkspace(repository.NewVariableRepository(f.db),
		nil, repository.NewWorkspaceRepository(f.db), secretVarsTestKey)
	ws, _ := f.storedWorkspaceNaming(t, f.vcsConn)
	require.NoError(t, f.db.Model(ws).Update("vcs_branch", "").Error)
	run := &models.Run{
		WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly, AgentPoolID: &f.poolA,
	}
	cv := &models.ConfigurationVersion{
		WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs", Speculative: true,
	}
	require.NoError(t, repository.NewRunRepository(f.db).CreateRunCapture(t.Context(), cv, run, ws, nil))
	t.Cleanup(func() {
		f.db.Where("run_id = ?", run.ID).Delete(&models.WorkItem{})
		f.db.Where("id = ?", run.ID).Delete(&models.Run{})
		f.db.Where("id = ?", cv.ID).Delete(&models.ConfigurationVersion{})
	})
	item := f.captureClaimed(t, run)
	rec := runnerDo(t, f.r, "wi", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var capture runnercontract.WorkItemArtifacts
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &capture))
	require.NotNil(t, capture.Clone)
	require.Empty(t, capture.Clone.Branch)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot", strings.NewReader("config tarball"))
	req.Header.Set("X-Test-Key", "wi")
	req.Header.Set(runnercontract.HeaderSnapshotCommit, captureCommit)
	req.Header.Set(runnercontract.HeaderSnapshotBranch, "trunk")
	up := httptest.NewRecorder()
	f.r.ServeHTTP(up, req)
	require.Equal(t, http.StatusOK, up.Code, up.Body.String())
	f.complete(t, item.ID, "completed", captureCommit)

	require.NoError(t, f.db.Model(ws).Update("vcs_branch", "develop").Error)
	require.NoError(t, f.db.Model(run).Updates(map[string]any{
		"status": models.RunStatusPlanning, "runner_id": f.runnerA1.ID, "attempt": 1,
	}).Error)
	artifacts := f.router(func(authed *gin.RouterGroup) {
		authed.GET("/jobs/:id/artifacts", f.h.GetJobArtifacts)
	})
	arts, _ := artifactsAs(t, artifacts, "a1", run.ID, "")
	require.Equal(t, captureCommit, arts.GeneratedTFCEnvironment["TFC_CONFIGURATION_VERSION_GIT_COMMIT_SHA"])
	require.Equal(t, "trunk", arts.GeneratedTFCEnvironment["TFC_CONFIGURATION_VERSION_GIT_BRANCH"])
	require.Equal(t, "trunk", arts.GeneratedTFCEnvironment["TF_VAR_TFC_CONFIGURATION_VERSION_GIT_BRANCH"])
}

func TestLegacySnapshotUploadTakesWorkspaceGuardBeforeWorkItem(t *testing.T) {
	f := setupWorkItemRunner(t)
	ws, run := f.storedWorkspaceNaming(t, f.vcsConn)
	item := models.WorkItem{
		OrganizationID: f.orgA, ProjectID: &ws.ProjectID, RunID: &run.ID,
		Kind: models.WorkItemConfigurationSnapshot, Status: models.WorkItemStatusRunning,
		RunnerID: &f.runnerA2.ID, Attempt: 1,
	}
	if err := f.db.Create(&item).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&item).Error; err != nil {
			t.Error(err)
		}
	})
	log := &statementLog{Interface: gormlogger.Discard}
	handler := *f.h
	handler.db = f.db.Session(&gorm.Session{Logger: log})
	reply := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(reply)
	ctx.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	handler.storeRunConfiguration(ctx, &item, "feedface", "", nil, []byte("config tarball"))
	if reply.Code != http.StatusOK {
		t.Fatalf("snapshot upload: %d %s", reply.Code, reply.Body.String())
	}
	for _, statement := range log.statements {
		switch {
		case strings.Contains(statement, "pg_advisory_xact_lock(") && strings.Contains(statement, "'"+ws.ID+"'"):
			return
		case strings.Contains(statement, `FROM "work_items"`) && strings.Contains(statement, "FOR UPDATE"):
			t.Fatal("snapshot upload locked the work item before the workspace mutation guard")
		}
	}
	t.Fatal("snapshot upload did not take the workspace mutation guard")
}

func (f *workItemRunnerFixture) claimConfigurationSnapshot(t *testing.T, run *models.Run) *models.WorkItem {
	t.Helper()
	item := f.requestConfigurationSnapshot(t, run)
	f.claim(t, "a2", item.ID, "capture")
	return item
}

func (f *workItemRunnerFixture) requestConfigurationSnapshot(t *testing.T, run *models.Run) *models.WorkItem {
	t.Helper()
	require.NoError(t, f.db.Transaction(func(tx *gorm.DB) error {
		return repository.AttachFetchingVersion(tx, run)
	}))
	item, err := f.items.RequestConfigurationSnapshot(t.Context(), run)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, f.db.Delete(&models.WorkItem{}, "id = ?", item.ID).Error)
	})
	f.onPool(t, item)
	return item
}

func TestConfigurationSnapshot_ConcurrentUploadAndFailure(t *testing.T) {
	for _, uploadFirst := range []bool{true, false} {
		name := "failure first"
		if uploadFirst {
			name = "upload first"
		}
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			ws, run := f.storedWorkspaceNaming(t, f.vcsConn)
			item := f.claimConfigurationSnapshot(t, run)
			base := "/api/v2/runner/jobs/" + item.ID
			upload := func(r *gin.Engine) *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, base+"/snapshot", strings.NewReader("config tarball"))
				req.Header.Set("X-Test-Key", "capture")
				req.Header.Set(runnercontract.HeaderSnapshotCommit, "feedface")
				reply := httptest.NewRecorder()
				r.ServeHTTP(reply, req)
				return reply
			}
			fail := func(r *gin.Engine) *httptest.ResponseRecorder {
				return runnerDo(t, r, "capture", http.MethodPost, base+"/complete",
					JobCompleteRequest{RunnerID: f.runnerA2.ID.String(), Status: "failed", ErrorMessage: "capture failed"})
			}
			first, second := fail, upload
			if uploadFirst {
				first, second = upload, fail
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			tx := f.db.WithContext(ctx).Begin()
			require.NoError(t, tx.Error)
			defer tx.Rollback()
			require.NoError(t, repository.NewWorkspaceRepository(tx).LockMutation(ws.ID))
			var pid int
			require.NoError(t, tx.Raw("SELECT pg_backend_pid()").Scan(&pid).Error)
			scoped := *f.h
			scoped.db = tx
			firstRouter := f.router(func(authed *gin.RouterGroup) {
				authed.POST("/jobs/:id/snapshot", middleware.JobData(), scoped.UploadSnapshot)
				authed.POST("/jobs/:id/complete", middleware.JobData(), scoped.JobComplete)
			})
			done := make(chan struct{})
			var secondReply *httptest.ResponseRecorder
			go func() {
				defer close(done)
				secondReply = second(f.r)
			}()
			defer func() {
				tx.Rollback()
				<-done
			}()
			waitUntil(t, "the second request waits for the workspace guard", func() bool {
				var blocked bool
				err := f.db.Raw("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))", pid).Scan(&blocked).Error
				require.NoError(t, err)
				return blocked
			})
			reply := first(firstRouter)
			require.Equal(t, http.StatusOK, reply.Code, reply.Body.String())
			require.NoError(t, tx.Commit().Error)
			<-done
			reply = secondReply
			wantReply, wantRun, wantVersion := http.StatusConflict, models.RunStatusErrored, models.ConfigurationVersionStatusErrored
			if uploadFirst {
				wantReply, wantRun, wantVersion = http.StatusOK, models.RunStatusPending, models.ConfigurationVersionStatusUploaded
			}
			require.Equal(t, wantReply, reply.Code, reply.Body.String())
			require.Equal(t, models.WorkItemStatusFailed, f.reload(t, item.ID).Status)
			var stored models.Run
			require.NoError(t, f.db.Take(&stored, "id = ?", run.ID).Error)
			require.Equal(t, wantRun, stored.Status)
			var version models.ConfigurationVersion
			require.NoError(t, f.db.Take(&version, "id = ?", *run.ConfigurationVersionID).Error)
			require.Equal(t, wantVersion, version.Status)
		})
	}
}
