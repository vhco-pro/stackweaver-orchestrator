// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A manual sync request queues a sync only in the project the caller's permission was checked in.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventorySyncPermission

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// duringSyncRequest runs fn once in front of a statement of the sync request: the advisory lock it
// starts with, or the write of the inventory's sync status it ends with.
func (f *syncEntryFixture) duringSyncRequest(t *testing.T, atEnd bool, fn func()) (ran func() bool) {
	t.Helper()
	name := "test:during-sync-request-" + uuid.NewString()[:8]
	var once sync.Once
	done := false
	run := func() { once.Do(func() { done = true; fn() }) }
	var err error
	if atEnd {
		err = f.db.Callback().Update().Before("gorm:update").Register(name, func(tx *gorm.DB) {
			if tx.Statement.Table == "ansible_inventories" {
				run()
			}
		})
		t.Cleanup(func() { _ = f.db.Callback().Update().Remove(name) })
	} else {
		err = f.db.Callback().Raw().Before("gorm:raw").Register(name, func(tx *gorm.DB) {
			if strings.Contains(tx.Statement.SQL.String(), "pg_advisory_xact_lock") {
				run()
			}
		})
		t.Cleanup(func() { _ = f.db.Callback().Raw().Remove(name) })
	}
	if err != nil {
		t.Fatal(err)
	}
	return func() bool { return done }
}

func TestInventorySyncPermission_FollowsAMove(t *testing.T) {
	for name, atEnd := range map[string]bool{"before the request is serialized": false, "before the request marks the inventory": true} {
		for _, owner := range []bool{false, true} {
			who := "a member with access to the first project only"
			if owner {
				who = "an owner"
			}
			t.Run(name+", "+who, func(t *testing.T) {
				f := setupSyncEntry(t)
				sfx := uuid.NewString()[:6]
				other := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "syncperm-" + sfx}
				if err := f.db.Create(other).Error; err != nil {
					t.Fatal(err)
				}
				inv := f.inventory(t, f.gitlab.ID, nil)
				t.Cleanup(func() {
					f.db.Where("inventory_id = ?", inv.ID).Delete(&models.WorkItem{})
					f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
					f.db.Where("id = ?", other.ID).Delete(&models.Project{})
				})
				if !owner {
					// Under another name the team's member holds only the grants on projects.
					if err := f.db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.orgID, "owners").Update("name", "editors-"+sfx).Error; err != nil {
						t.Fatal(err)
					}
				}
				ran := f.duringSyncRequest(t, atEnd, func() {
					if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE ansible_inventories SET project_id = ? WHERE id = ?", other.ID, inv.ID).Error; err != nil {
						t.Error(err)
					}
				})
				code, body := f.sync(t, inv.ID)
				if !ran() {
					t.Fatal("the request never reached the statement the move commits in front of")
				}
				status, _, n := f.state(t, inv.ID)
				if !owner {
					if code != http.StatusForbidden || n != 0 || status != "completed" {
						t.Errorf("manual sync = %d (%s) with %d work items and status %q, want 403 and nothing changed", code, body, n, status)
					}
					return
				}
				var item models.WorkItem
				if err := f.db.First(&item, "inventory_id = ?", inv.ID).Error; err != nil {
					t.Fatalf("manual sync = %d (%s), reading its work item: %v", code, body, err)
				}
				if code != http.StatusAccepted || n != 1 || status != "syncing" || item.ProjectID == nil || *item.ProjectID != other.ID {
					t.Errorf("manual sync = %d (%s) with %d work items, status %q, queued in %v; want 202 and one sync in %s", code, body, n, status, item.ProjectID, other.ID)
				}
			})
		}
	}
}

func TestInventorySyncPermission_SourceSyncFollowsAMove(t *testing.T) {
	for _, owner := range []bool{false, true} {
		who := "a member with access to the first project only"
		if owner {
			who = "an owner"
		}
		t.Run(who, func(t *testing.T) {
			f := setupSyncEntry(t)
			sfx := uuid.NewString()[:6]
			other := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "syncperm-" + sfx}
			inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgID, ProjectID: &f.projectID, Name: "syncentry-" + sfx, Type: models.InventoryTypeDynamic}
			src := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: inv.ID, Name: "syncperm-" + sfx, Type: models.InventorySourceTypeAWS, Enabled: true, Status: models.InventorySourceStatusSuccessful}
			for _, row := range []any{other, inv, src} {
				if err := f.db.Create(row).Error; err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				f.db.Where("inventory_id = ?", inv.ID).Delete(&models.WorkItem{})
				f.db.Where("id = ?", src.ID).Delete(&models.AnsibleInventorySource{})
				f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
				f.db.Where("id = ?", other.ID).Delete(&models.Project{})
			})
			if !owner {
				if err := f.db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.orgID, "owners").Update("name", "editors-"+sfx).Error; err != nil {
					t.Fatal(err)
				}
			}
			inventoryRepo, orgRepo, projectRepo := repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
			h := NewInventorySourceHandler(ansiblesvc.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(f.db), inventoryRepo, repository.NewAnsibleCredentialRepository(f.db), nil),
				ansiblesvc.NewInventoryService(inventoryRepo, orgRepo), auth.NewService(repository.NewUserRepository(f.db)),
				rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo), f.items)
			f.router.POST("/api/v2/ansible/inventory-sources/:source_id/actions/sync", h.Sync)

			// The request marks the source syncing first; the move commits in front of that.
			var once sync.Once
			name := "test:source-sync-" + sfx
			if err := f.db.Callback().Update().Before("gorm:update").Register(name, func(tx *gorm.DB) {
				if tx.Statement.Table == "ansible_inventory_sources" {
					once.Do(func() {
						if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE ansible_inventories SET project_id = ? WHERE id = ?", other.ID, inv.ID).Error; err != nil {
							t.Error(err)
						}
					})
				}
			}); err != nil {
				t.Fatal(err)
			}
			code, body := f.call(t, http.MethodPost, "/api/v2/ansible/inventory-sources/"+src.ID.String()+"/actions/sync", "")
			_ = f.db.Callback().Update().Remove(name)
			var items []models.WorkItem
			f.db.Where("inventory_id = ?", inv.ID).Find(&items)
			var stored models.AnsibleInventorySource
			if err := f.db.First(&stored, "id = ?", src.ID).Error; err != nil {
				t.Fatal(err)
			}
			if !owner {
				if code != http.StatusForbidden || len(items) != 0 || stored.Status != models.InventorySourceStatusSuccessful {
					t.Errorf("source sync = %d (%s) with %d work items and status %s, want 403 and nothing changed", code, body, len(items), stored.Status)
				}
				return
			}
			if code != http.StatusAccepted || len(items) != 1 || items[0].ProjectID == nil || *items[0].ProjectID != other.ID {
				t.Errorf("source sync = %d (%s) with %d work items, want 202 and one sync in %s", code, body, len(items), other.ID)
			}
		})
	}
}
