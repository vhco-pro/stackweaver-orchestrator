// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A webhook-triggered file sync runs only for the source the delivery matched, and editing an
// inventory's source ends the file syncs requested for the old one: a waiting or running sync is
// canceled, and an artifacts request whose sync was canceled meanwhile hands out nothing.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestInventorySyncSource

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// editSource changes the inventory's repository as the inventory routes do.
func (f *workItemRunnerFixture) editSource(t *testing.T, id uuid.UUID, repo string) {
	t.Helper()
	svc := ansible.NewInventoryService(repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db))
	if _, err := svc.UpdateInventory(t.Context(), id, nil, nil, nil, nil, nil, &repo, nil, nil, ansible.IdentityChange{}); err != nil {
		t.Errorf("editing the inventory's source: %v", err)
	}
}

func (f *workItemRunnerFixture) wantCanceledBySourceEdit(t *testing.T, id string) {
	t.Helper()
	got := f.reload(t, id)
	if got.Status != models.WorkItemStatusCanceled || !strings.Contains(got.ErrorMessage, "sync source changed") || got.FinishedAt == nil {
		t.Errorf("work item = %s %q (finished %v), want canceled by the source edit", got.Status, got.ErrorMessage, got.FinishedAt)
	}
}

func TestInventorySyncSource_WebhookForAnEditedSourceQueuesNothing(t *testing.T) {
	f := setupWorkItemRunner(t)
	h := &VCSAppInstallationHandlerV2{workItems: f.items}
	for name, refused := range map[string]bool{"a sync it would queue": false, "a refusal it would record": true} {
		t.Run(name, func(t *testing.T) {
			inv := f.boundFileSyncInventory(t)
			if refused {
				restricted := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA, Name: "srcedit-restricted-" + uuid.NewString()[:6]}
				if err := f.db.Create(restricted).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.db.Where("id = ?", restricted.ID).Delete(&models.AgentPool{}) })
				b := f.binding(t, restricted.ID, "restricted")
				if err := f.db.Model(inv).Update("identity_binding_id", b.ID).Error; err != nil {
					t.Fatal(err)
				}
				inv.IdentityBindingID = &b.ID
			}
			// The delivery matched inv as it was loaded; the source changes before the request is
			// serialized.
			var once sync.Once
			f.onSyncLock(t, true, func(*gorm.DB) {
				once.Do(func() {
					if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE ansible_inventories SET vcs_repository = ? WHERE id = ?", "acme/replaced-"+uuid.NewString()[:6], inv.ID).Error; err != nil {
						t.Error(err)
					}
				})
			})
			if h.requestInventorySync(inv) {
				t.Error("the delivery counted an inventory whose source changed")
			}
			if status, syncErr, n := f.webhookState(t, inv.ID); status != "completed" || syncErr != "" || n != 0 {
				t.Errorf("a webhook for the former source: status %q error %q, %d active; want nothing queued or written", status, syncErr, n)
			}
		})
	}
}

func TestInventorySyncSource_EditCancelsTheSyncsOfTheOldSource(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	running, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, running)
	f.claim(t, "a1", running.ID, "srcedit")

	// An edit that keeps the source leaves the sync as it is.
	description := "edited"
	svc := ansible.NewInventoryService(repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db))
	if _, err := svc.UpdateInventory(t.Context(), inv.ID, nil, &description, nil, nil, nil, nil, nil, nil, ansible.IdentityChange{}); err != nil {
		t.Fatal(err)
	}
	if got := f.reload(t, running.ID); got.Status != models.WorkItemStatusRunning {
		t.Fatalf("after an edit of the description the sync is %s, want running", got.Status)
	}

	f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
	f.wantCanceledBySourceEdit(t, running.ID)
	if rec, art := f.artifacts(t, "srcedit", running.ID); rec.Code == http.StatusOK || art.Clone != nil {
		t.Errorf("artifacts of the canceled sync = %d, want no clone inputs", rec.Code)
	}
	var history models.AnsibleInventorySync
	if err := f.db.First(&history, "id = ?", f.reload(t, running.ID).SyncRunID).Error; err != nil {
		t.Fatal(err)
	}
	if history.Status != models.InventorySyncStatusCanceled || !strings.Contains(history.Error, "sync source changed") {
		t.Errorf("history = %s %q, want the canceled sync", history.Status, history.Error)
	}

	// A sync that waits for a launcher is canceled the same way.
	waiting, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
	f.wantCanceledBySourceEdit(t, waiting.ID)
}

// After an edit of the source cancels a running sync, a job token request naming its claim is
// refused and writes no job token row, and a completion sent with the token issued before the edit
// applies nothing: the inventory's hosts, groups and sync status and the cancellation stay as they
// were (#1113, D2; AC-23).
func TestInventorySyncSource_CanceledSyncGetsNoTokenAndAppliesNothing(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	running, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, running)
	f.claim(t, "a1", running.ID, "srcedit-late")
	f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
	f.wantCanceledBySourceEdit(t, running.ID)
	canceled := f.reload(t, running.ID)
	var before models.AnsibleInventory
	if err := f.db.First(&before, "id = ?", inv.ID).Error; err != nil {
		t.Fatal(err)
	}

	tokens := func() int64 {
		var n int64
		if err := f.db.Model(&models.APIKey{}).Where("kind = ? AND name LIKE ?", models.APIKeyKindJob, fmt.Sprintf("job %s %s attempt %%", models.JobTypeWorkItem, running.ID)).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	held := tokens()
	if held == 0 {
		t.Fatal("found no job token row of the claim, so the count proves nothing")
	}
	if code, _ := f.mintJobToken(t, f.r, f.svc, "a1", running.ID, "srcedit-after"); code == http.StatusOK {
		t.Errorf("a token request for the canceled sync = %d, want a refusal", code)
	}
	if n := tokens(); n != held {
		t.Errorf("the refused token request left %d job token rows, want %d", n, held)
	}

	late := JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{
		Inventory: json.RawMessage(`{"_meta":{"hostvars":{"late1":{}}},"all":{"children":["late"]},"late":{"hosts":["late1"]}}`), Commit: "late",
	}}
	runnerDo(t, f.r, "srcedit-late", http.MethodPost, "/api/v2/runner/jobs/"+running.ID+"/complete", late)
	var hosts, groups int64
	f.db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ?", inv.ID).Count(&hosts)
	f.db.Model(&models.AnsibleInventoryGroup{}).Where("inventory_id = ?", inv.ID).Count(&groups)
	if hosts != 0 || groups != 0 {
		t.Errorf("the late completion applied %d hosts and %d groups, want none", hosts, groups)
	}
	var after models.AnsibleInventory
	if err := f.db.First(&after, "id = ?", inv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if after.LastSyncStatus != before.LastSyncStatus || after.LastSyncError != before.LastSyncError {
		t.Errorf("inventory sync = %q %q after the late completion, want %q %q", after.LastSyncStatus, after.LastSyncError, before.LastSyncStatus, before.LastSyncError)
	}
	if got := f.reload(t, running.ID); got.Status != models.WorkItemStatusCanceled || got.ErrorMessage != canceled.ErrorMessage {
		t.Errorf("work item after the late completion = %s %q, want canceled with %q", got.Status, got.ErrorMessage, canceled.ErrorMessage)
	}
}

func TestInventorySyncSource_ArtifactsRequestDuringAnEdit(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	f.claim(t, "a1", item.ID, "srcedit-art")

	// The edit starts while the artifacts request reads the inventory. The request holds a share lock
	// on the work item from its attempt check to that read (#1166, D1), so the edit takes the
	// inventory's sync lock and then waits for the work item until the read's transaction ends; it
	// commits before the request's final authorization, which waits on that same sync lock and then
	// finds the sync canceled.
	// The flag is taken before the edit, whose own reads of the inventory pass through this hook.
	var started atomic.Bool
	edited := make(chan struct{})
	cb := "test:edit-during-artifacts-read-" + uuid.NewString()[:8]
	if err := f.db.Callback().Query().Before("gorm:query").Register(cb, func(tx *gorm.DB) {
		if tx.Statement.Table == "ansible_inventories" && started.CompareAndSwap(false, true) {
			go func() {
				defer close(edited)
				f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
			}()
			f.waitForRowLockWaiter(t)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(cb) })
	rec, art := f.artifacts(t, "srcedit-art", item.ID)
	select {
	case <-edited:
	case <-time.After(10 * time.Second):
		t.Fatal("the edit never finished")
	}
	if rec.Code == http.StatusOK || art.Clone != nil {
		t.Errorf("artifacts while the source changed = %d %s, want no clone inputs", rec.Code, rec.Body.String())
	}
	f.wantCanceledBySourceEdit(t, item.ID)
}

// waitForRowLockWaiter waits until another session of this fixture's pool waits for a row lock, as
// an edit waiting for a work item a request holds does.
func (f *workItemRunnerFixture) waitForRowLockWaiter(t *testing.T) {
	t.Helper()
	db := f.db.Session(&gorm.Session{NewDB: true})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var n int64
		if err := db.Raw(`SELECT count(*) FROM pg_stat_activity WHERE application_name = current_setting('application_name') AND wait_event_type = 'Lock' AND wait_event IN ('transactionid', 'tuple') AND query ILIKE '%work_items%'`).Scan(&n).Error; err != nil {
			t.Error(err)
			return
		}
		if n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("no session started waiting for a row lock")
}

// An edit takes the inventory's sync lock before its work items and its row, as a sync request does.
func TestInventorySyncSource_EditTakesTheSyncLockFirst(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	holder := f.db.Begin()
	if err := holder.Exec("SELECT pg_advisory_xact_lock(?)", ansible.InventorySyncLockKey(inv.ID)).Error; err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
	}()
	f.waitForSyncLockWaiter(t, inv.ID)
	select {
	case <-done:
		t.Fatal("the edit finished while another transaction held the inventory's sync lock")
	default:
	}
	holder.Rollback()
	<-done
}

// A source edit that commits while an artifacts request waits for its clone token leaves that request
// without clone inputs or credential.
func TestInventorySyncSource_EditWhileTheTokenIsFetched(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	inv, item := f.syncOnPoolA(t, conn.ID, "srcedit-token")
	g.beforeAnswer = func() {
		g.beforeAnswer = nil
		f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
	}
	rec, art := f.artifacts(t, "srcedit-token", item.ID)
	if len(g.requests()) != 1 {
		t.Fatalf("GitHub received %d token requests, want the one the edit interrupted", len(g.requests()))
	}
	if rec.Code == http.StatusOK || art.Clone != nil || strings.Contains(rec.Body.String(), "ghs_narrowed") {
		t.Errorf("artifacts of a sync canceled while its token was fetched = %d %s, want no clone inputs and no credential", rec.Code, rec.Body.String())
	}
	f.wantCanceledBySourceEdit(t, item.ID)
}
