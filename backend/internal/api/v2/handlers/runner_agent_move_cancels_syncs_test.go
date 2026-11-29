// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Moving an inventory to another project cancels its unfinished syncs: a canceled sync gets no more
// inputs and its result is not applied.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestMoveCancelsSyncs

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

func (f *workItemRunnerFixture) otherProject(t *testing.T) uuid.UUID {
	t.Helper()
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: "movecancel-" + uuid.NewString()[:8]}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventory{}).Where("project_id = ?", other.ID).Update("project_id", f.projectA)
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})
	return other.ID
}

// editInventory updates the inventory as the inventory routes do; a nil project is no move.
func (f *workItemRunnerFixture) editInventory(t *testing.T, id uuid.UUID, project *uuid.UUID) {
	t.Helper()
	description := "edited"
	svc := ansible.NewInventoryService(repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db))
	if _, err := svc.UpdateInventory(id, project, nil, &description, nil, nil, nil, nil, nil, nil, ansible.IdentityChange{}); err != nil {
		t.Errorf("updating the inventory: %v", err)
	}
}

func (f *workItemRunnerFixture) wantCanceledByMove(t *testing.T, id string) models.WorkItem {
	t.Helper()
	got := f.reload(t, id)
	if got.Status != models.WorkItemStatusCanceled || !strings.Contains(got.ErrorMessage, "moved to another project") || got.FinishedAt == nil {
		t.Errorf("work item = %s %q (finished %v), want canceled by the move", got.Status, got.ErrorMessage, got.FinishedAt)
	}
	return got
}

func TestMoveCancelsSyncs_RunningFileSync(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	t.Cleanup(func() { f.db.Where("inventory_id = ?", inv.ID).Delete(&models.AnsibleInventoryHost{}) })
	item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	f.claim(t, "a1", item.ID, "mc")
	if rec, art := f.artifacts(t, "mc", item.ID); rec.Code != http.StatusOK || art.Clone == nil {
		t.Fatalf("artifacts before the move = %d %s", rec.Code, rec.Body.String())
	}

	// An edit that moves nothing leaves the sync running.
	f.editInventory(t, inv.ID, nil)
	f.editInventory(t, inv.ID, &f.projectA)
	if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusRunning {
		t.Fatalf("after an edit the sync is %s, want it running", got.Status)
	}

	other := f.otherProject(t)
	f.editInventory(t, inv.ID, &other)
	canceled := f.wantCanceledByMove(t, item.ID)
	done := JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{
		Inventory: json.RawMessage(`{"_meta":{"hostvars":{"web1":{}}},"all":{"children":["web"]},"web":{"hosts":["web1"]}}`),
	}}
	runnerDo(t, f.r, "mc", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", done)
	var hosts int64
	f.db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ?", inv.ID).Count(&hosts)
	if hosts != 0 {
		t.Errorf("the canceled sync wrote %d hosts", hosts)
	}
	if rec, art := f.artifacts(t, "mc", item.ID); rec.Code == http.StatusOK || art.Clone != nil {
		t.Errorf("artifacts after the move = %d, want no inputs", rec.Code)
	}
	f.wantCanceledByMove(t, item.ID)
	var stored models.AnsibleInventory
	if err := f.db.First(&stored, "id = ?", inv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.LastSyncStatus != "failed" || !strings.Contains(stored.LastSyncError, "moved to another project") {
		t.Errorf("last sync = %q %q, want the canceled sync", stored.LastSyncStatus, stored.LastSyncError)
	}
	var history models.AnsibleInventorySync
	if err := f.db.First(&history, "id = ?", canceled.SyncRunID).Error; err != nil {
		t.Fatal(err)
	}
	if history.Status != models.InventorySyncStatusFailed || !strings.Contains(history.Error, "moved to another project") {
		t.Errorf("history = %s %q, want the canceled sync", history.Status, history.Error)
	}

	stored.ProjectID = &other
	next, err := f.items.RequestInventorySync(t.Context(), &stored, "manual")
	if err != nil || next.ID == item.ID || next.ProjectID == nil || *next.ProjectID != other {
		t.Errorf("the next request gave %+v, %v; want a new sync in %s", next, err, other)
	}
}

func TestMoveCancelsSyncs_WaitingSyncs(t *testing.T) {
	f := setupWorkItemRunner(t)
	for name, typ := range map[string]models.InventoryType{"file sync": models.InventoryTypeVCS, "constructed rebuild": models.InventoryTypeConstructed} {
		t.Run(name, func(t *testing.T) {
			inv := f.fileSyncInventory(t, typ)
			item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
			if err != nil {
				t.Fatal(err)
			}
			other := f.otherProject(t)
			f.editInventory(t, inv.ID, &other)
			f.wantCanceledByMove(t, item.ID)
		})
	}
}

func TestMoveCancelsSyncs_RunningSourceSync(t *testing.T) {
	for _, inFlight := range []bool{false, true} {
		name := "before the artifacts request"
		if inFlight {
			name = "while the artifacts request reads the source"
		}
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			_, hostedPool, runner := f.hostedCapacity(t, "hosted-workload-identity")
			item := f.hostedSourceSync(t, hostedPool, runner)
			if _, err := f.tokenAs(t, runner, item.ID); err != nil {
				t.Fatal(err)
			}
			item2 := f.reload(t, item.ID)
			code, _ := f.mintJobToken(t, f.r, f.svc, "hosted", item.ID, "mc-src")
			if code != http.StatusOK {
				t.Fatalf("token = %d", code)
			}
			other := f.otherProject(t)
			var once sync.Once
			move := func() { once.Do(func() { f.editInventory(t, *item2.InventoryID, &other) }) }
			if inFlight {
				cb := "test:move-in-artifacts-" + uuid.NewString()[:8]
				if err := f.db.Callback().Query().After("gorm:query").Register(cb, func(tx *gorm.DB) {
					if tx.Statement.Table == "ansible_inventory_sources" {
						move()
					}
				}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.db.Callback().Query().Remove(cb) })
			} else {
				move()
			}
			rec, art := f.artifacts(t, "mc-src", item.ID)
			if rec.Code == http.StatusOK || art.Inventory != nil {
				t.Errorf("artifacts of the moved sync = %d, want no inputs", rec.Code)
			}
			f.wantCanceledByMove(t, item.ID)
			var src models.AnsibleInventorySource
			if err := f.db.First(&src, "id = ?", item.InventorySourceID).Error; err != nil {
				t.Fatal(err)
			}
			if src.Status != models.InventorySourceStatusFailed {
				t.Errorf("source status = %s, want failed by the move", src.Status)
			}
		})
	}
}
