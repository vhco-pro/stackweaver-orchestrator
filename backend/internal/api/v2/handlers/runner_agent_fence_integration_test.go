// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The attempt fence of #1166 (D1, AC-15) through the real handlers: an artifact request for a sync
// attempt that was canceled reads none of its inputs and is refused, for a file sync and for a dynamic
// source sync, and a request for a held attempt still gets its inputs.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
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

// countReads counts the queries of table on the fixture's database until the test ends or stop is
// called.
func (f *workItemRunnerFixture) countReads(t *testing.T, table string) (reads func() int64, stop func()) {
	t.Helper()
	var n atomic.Int64
	var on atomic.Bool
	on.Store(true)
	name := "fence-test:count-" + uuid.NewString()[:8]
	if err := f.db.Callback().Query().Before("gorm:query").Register(name, func(db *gorm.DB) {
		if on.Load() && db.Statement.Table == table {
			n.Add(1)
		}
	}); err != nil {
		t.Fatal(err)
	}
	stop = func() {
		on.Store(false)
		_ = f.db.Callback().Query().Remove(name)
	}
	t.Cleanup(stop)
	return n.Load, stop
}

func TestAttemptFence_CanceledFileSyncReadsNoInputs(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	f.claim(t, "a1", item.ID, "fence-file")
	f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
	f.wantCanceledBySourceEdit(t, item.ID)

	reads, stop := f.countReads(t, "ansible_inventories")
	rec, art := f.artifacts(t, "fence-file", item.ID)
	stop()
	if rec.Code == http.StatusOK || art.Clone != nil {
		t.Errorf("artifacts of the canceled file sync = %d with clone %v, want a refusal", rec.Code, art.Clone)
	}
	if n := reads(); n != 0 {
		t.Errorf("the refused request read the inventory %d time(s), want none", n)
	}
}

func TestAttemptFence_CanceledDynamicSyncReadsNoInputs(t *testing.T) {
	f := setupWorkItemRunner(t)
	inventoryRepo := repository.NewAnsibleInventoryRepository(f.db)
	sources := ansible.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(f.db), inventoryRepo,
		repository.NewAnsibleCredentialRepository(f.db), nil)
	f.h.SetWorkItems(ansible.NewWorkItemRuntime(f.db, ansible.NewInventoryService(inventoryRepo, repository.NewOrganizationRepository(f.db)), sources))

	inv := f.fileSyncInventory(t, models.InventoryTypeDynamic)
	src := &models.AnsibleInventorySource{
		ID: uuid.New(), InventoryID: inv.ID, Name: "fence-src-" + uuid.NewString()[:6], Type: models.InventorySourceTypeAWS,
		Enabled: true, Status: models.InventorySourceStatusNeverSynced, Config: models.InventorySourceConfig{"regions": []any{"eu-west-1"}},
	}
	if err := f.db.Create(src).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("inventory_source_id = ?", src.ID).Delete(&models.WorkItem{})
		f.db.Delete(&models.AnsibleInventorySource{}, "id = ?", src.ID)
	})

	held := func(name string) *models.WorkItem {
		t.Helper()
		item, err := f.items.RequestSourceSync(t.Context(), src, "manual")
		if err != nil {
			t.Fatalf("requesting the source sync: %v", err)
		}
		f.onPool(t, item)
		f.claim(t, "a1", item.ID, name)
		return item
	}

	// A held attempt reads its source and gets its command.
	live := held("fence-live")
	rec, art := f.artifacts(t, "fence-live", live.ID)
	if rec.Code != http.StatusOK || art.Inventory == nil {
		t.Fatalf("artifacts of the held source sync = %d %s, want its command", rec.Code, rec.Body.String())
	}

	// A canceled one reads nothing and is refused.
	canceled := held("fence-dyn")
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		if err := repository.LockInventorySync(tx, inv.ID); err != nil {
			return err
		}
		return repository.CancelSourceSyncs(tx, src.ID, repository.SourceConfigChangedReason)
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.reload(t, canceled.ID); got.Status != models.WorkItemStatusCanceled {
		t.Fatalf("the source sync is %s after the cancel, want canceled", got.Status)
	}
	reads, stop := f.countReads(t, "ansible_inventory_sources")
	rec, art = f.artifacts(t, "fence-dyn", canceled.ID)
	stop()
	if rec.Code == http.StatusOK || art.Inventory != nil {
		t.Errorf("artifacts of the canceled source sync = %d with command %v, want a refusal", rec.Code, art.Inventory != nil)
	}
	if n := reads(); n != 0 {
		t.Errorf("the refused request read the source %d time(s), want none", n)
	}
}

// AC-03: output that arrives after a sync's outcome is recorded changes neither its history row nor
// the work item's output.
func TestAttemptFence_OutputAfterCompletionChangesNothing(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	t.Cleanup(func() {
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.AnsibleInventoryHost{})
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.AnsibleInventoryGroup{})
	})
	item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	f.claim(t, "a1", item.ID, "fence-out")
	claimed := f.reload(t, item.ID)
	runnerDo(t, f.r, "fence-out", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/output", JobOutputRequest{RunnerID: f.runnerA1.ID.String(), Output: "before the outcome\n"})
	inventory := json.RawMessage(`{"_meta":{"hostvars":{"web1":{}}},"web":{"hosts":["web1"]}}`)
	done := JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{Inventory: inventory}}
	if rec := runnerDo(t, f.r, "fence-out", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", done); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}
	var before models.AnsibleInventorySync
	if err := f.db.First(&before, "id = ?", *claimed.SyncRunID).Error; err != nil {
		t.Fatal(err)
	}
	itemBefore := f.reload(t, item.ID)

	runnerDo(t, f.r, "fence-out", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/output", JobOutputRequest{RunnerID: f.runnerA1.ID.String(), Output: "after the outcome\n"})
	var after models.AnsibleInventorySync
	if err := f.db.First(&after, "id = ?", *claimed.SyncRunID).Error; err != nil {
		t.Fatal(err)
	}
	if after.Output != before.Output || after.Status != before.Status || strings.Contains(after.Output, "after the outcome") {
		t.Errorf("late output changed the history: %s %q, was %s %q", after.Status, after.Output, before.Status, before.Output)
	}
	if got := f.reload(t, item.ID); got.Output != itemBefore.Output {
		t.Errorf("late output changed the work item's output: %q, was %q", got.Output, itemBefore.Output)
	}
}

func TestAttemptFence_CacheReadAfterCancel(t *testing.T) {
	for _, kind := range []string{"inventory-sync", "ansible-job"} {
		t.Run(kind, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			var id string
			var cancel func()
			if kind == "inventory-sync" {
				inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
				item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
				if err != nil {
					t.Fatal(err)
				}
				f.onPool(t, item)
				id = item.ID
				f.claim(t, "a1", id, "cache-reader")
				cancel = func() {
					f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
					f.wantCanceledBySourceEdit(t, id)
				}
			} else {
				job := f.seedJob(t, nil, f.runnerA1)
				id = job.ID.String()
				if code, _ := f.mintJobToken(t, f.r, f.svc, "a1", id, "cache-reader"); code != http.StatusOK {
					t.Fatalf("minting the job token: %d", code)
				}
				cancel = func() {
					ok, err := f.h.ansibleJobRepo.WithContext(t.Context()).CancelIfActive(job.ID, time.Now())
					if err != nil || !ok {
						t.Fatalf("canceling the running job: updated=%v, error=%v", ok, err)
					}
				}
			}

			entry := f.seedCacheEntry(t, f.store, f.orgA, "tofu", []byte("cached package"))
			var before, after models.CacheEntry
			if err := f.db.First(&before, "id = ?", entry.ID).Error; err != nil {
				t.Fatal(err)
			}
			// Commit the cancel after the request passes its initial authorization and before it opens the object.
			fired := onQuery(t, f.agentPrepFixture, false, func(tx *gorm.DB) bool {
				return tx.Statement.Table == "cache_entries"
			}, cancel)
			path := "/api/v2/runner/jobs/" + id
			got := cacheDo(t, f.r, "cache-reader", http.MethodGet, path+"/blob/cache/tofu/"+entry.SHA256, nil)
			if !fired() {
				t.Fatalf("the request never reached the cache lookup: %d %s", got.Code, got.Body.String())
			}
			if got.Code != http.StatusForbidden || errorCode(t, got.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal {
				t.Errorf("cache after cancel = %d %q, want 403 %s", got.Code, got.Body.String(), runnercontract.ErrorCodeJobTerminal)
			}
			if f.store.opened != 0 {
				t.Errorf("cache after cancel opened %d stream(s), want none", f.store.opened)
			}
			if err := f.db.First(&after, "id = ?", entry.ID).Error; err != nil {
				t.Fatal(err)
			}
			if !after.LastUsedAt.Equal(before.LastUsedAt) {
				t.Errorf("cache after cancel moved last_used_at from %v to %v", before.LastUsedAt, after.LastUsedAt)
			}
		})
	}
}
