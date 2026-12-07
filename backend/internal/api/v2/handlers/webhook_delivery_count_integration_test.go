// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a push delivery matches and counts for inventories (#1113, D2 Source of a request; AC-23),
// through the GitHub and Azure DevOps entry points: only inventories of type vcs match, and a
// delivery counts an inventory it queued a sync for, recorded a refusal on or left to an active
// sync, never one whose source changed before the queueing or between a refusal and its failure
// record, nor one whose queueing or failure record failed.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestWebhookDelivery

//go:build integration

package handlers

import (
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// deliveryProvider delivers a push of repository on branch main through one provider's entry point
// and returns how many inventories it counted.
type deliveryProvider struct {
	name    string
	conn    *models.VCSConnection
	deliver func(repo string) int
}

// deliveryProviders returns a GitHub App connection and a trusted Azure DevOps connection of
// organization A, with the entry point of each; the Azure DevOps one is delivered with and without
// a changed-file list.
func (f *workItemRunnerFixture) deliveryProviders(t *testing.T, h *VCSAppInstallationHandlerV2) []deliveryProvider {
	t.Helper()
	verified := time.Now()
	github := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, InstallationID: strconv.FormatUint(uint64(uuid.New().ID())+9_000_000_000, 10), AccountName: "count-gh-" + uuid.NewString()[:6]}
	ado := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderAzureDevOps, AccountName: "count-ado-" + uuid.NewString()[:6], AccessToken: "stored-token", AccountVerifiedAt: &verified}
	for _, c := range []*models.VCSConnection{github, ado} {
		if err := f.db.Create(c).Error; err != nil {
			t.Fatal(err)
		}
		id := c.ID
		t.Cleanup(func() { f.db.Where("id = ?", id).Delete(&models.VCSConnection{}) })
	}
	return []deliveryProvider{
		{"GitHub", github, func(repo string) int {
			n, _ := h.syncAnsibleOnGitHubPush(repo, "main", github.InstallationID, []pushCommitFiles{{Modified: []string{"hosts.yml"}}}, deliveryAttribution{}, tallies{})
			return n
		}},
		{"Azure DevOps with changed files", ado, func(repo string) int {
			n, _ := h.syncAnsibleOnADOPush(repo, "main", ado.AccountName, []string{"/hosts.yml"}, deliveryAttribution{}, tallies{})
			return n
		}},
		{"Azure DevOps without changed files", ado, func(repo string) int {
			n, _ := h.syncAnsibleOnADOPush(repo, "main", ado.AccountName, nil, deliveryAttribution{}, tallies{})
			return n
		}},
	}
}

// onConnection gives inv the connection and a repository of its own, with a settled sync.
func (f *workItemRunnerFixture) onConnection(t *testing.T, inv *models.AnsibleInventory, conn uuid.UUID, repo string) {
	t.Helper()
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Updates(map[string]any{
		"vcs_connection_id": conn, "vcs_repository": repo, "vcs_branch": "main", "inventory_path": "hosts.yml", "last_sync_status": "completed",
	}).Error; err != nil {
		t.Fatal(err)
	}
}

// restrictedBinding is a binding of a pool that does not let project A use it.
func (f *workItemRunnerFixture) restrictedBinding(t *testing.T) *models.IdentityBinding {
	t.Helper()
	restricted := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA, Name: "count-restricted-" + uuid.NewString()[:6]}
	if err := f.db.Create(restricted).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", restricted.ID).Delete(&models.AgentPool{}) })
	return f.binding(t, restricted.ID, "restricted")
}

// onNthSyncLock runs fn before the nth statement that takes inventory id's sync advisory lock.
func (f *workItemRunnerFixture) onNthSyncLock(t *testing.T, n int32, fn func(tx *gorm.DB)) {
	t.Helper()
	var seen atomic.Int32
	f.onSyncLock(t, true, func(tx *gorm.DB) {
		if seen.Add(1) == n {
			fn(tx)
		}
	})
}

func TestWebhookDelivery_MatchesOnlyVCSInventories(t *testing.T) {
	f := setupWorkItemRunner(t)
	h := &VCSAppInstallationHandlerV2{workItems: f.items, inventoryRepo: repository.NewAnsibleInventoryRepository(f.db), vcsConnectionRepo: repository.NewVCSConnectionRepository(f.db)}
	for _, p := range f.deliveryProviders(t, h) {
		t.Run(p.name, func(t *testing.T) {
			repo := "acme/match-" + uuid.NewString()[:6]
			vcsInv := f.boundFileSyncInventory(t)
			f.onConnection(t, vcsInv, p.conn.ID, repo)
			others := map[models.InventoryType]*models.AnsibleInventory{}
			for _, typ := range []models.InventoryType{models.InventoryTypeStatic, models.InventoryTypeDynamic} {
				inv := f.fileSyncInventory(t, typ)
				f.onConnection(t, inv, p.conn.ID, repo)
				others[typ] = inv
			}
			if n := p.deliver(repo); n != 1 {
				t.Errorf("the delivery counted %d inventories, want the one VCS inventory", n)
			}
			if _, _, active := f.webhookState(t, vcsInv.ID); active != 1 {
				t.Errorf("the VCS inventory has %d active syncs, want 1", active)
			}
			for typ, inv := range others {
				if _, _, active := f.webhookState(t, inv.ID); active != 0 {
					t.Errorf("the %s inventory with the same repository and branch has %d active syncs, want none", typ, active)
				}
			}
		})
	}
}

func TestWebhookDelivery_CountsWhatItQueuedOrRecorded(t *testing.T) {
	f := setupWorkItemRunner(t)
	h := &VCSAppInstallationHandlerV2{workItems: f.items, inventoryRepo: repository.NewAnsibleInventoryRepository(f.db), vcsConnectionRepo: repository.NewVCSConnectionRepository(f.db)}
	for _, p := range f.deliveryProviders(t, h) {
		t.Run(p.name+", queued", func(t *testing.T) {
			repo := "acme/queued-" + uuid.NewString()[:6]
			inv := f.boundFileSyncInventory(t)
			f.onConnection(t, inv, p.conn.ID, repo)
			if n := p.deliver(repo); n != 1 {
				t.Errorf("counted %d, want the queued inventory", n)
			}
		})
		t.Run(p.name+", refused and recorded", func(t *testing.T) {
			repo := "acme/refused-" + uuid.NewString()[:6]
			inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
			f.onConnection(t, inv, p.conn.ID, repo)
			if err := f.db.Model(inv).Update("identity_binding_id", f.restrictedBinding(t).ID).Error; err != nil {
				t.Fatal(err)
			}
			if n := p.deliver(repo); n != 1 {
				t.Errorf("counted %d, want the refused inventory whose refusal was recorded", n)
			}
			if status, _, _ := f.webhookState(t, inv.ID); status != "failed" {
				t.Errorf("status %q, want the refusal recorded", status)
			}
		})
		t.Run(p.name+", source changed before the queueing", func(t *testing.T) {
			repo := "acme/before-" + uuid.NewString()[:6]
			inv := f.boundFileSyncInventory(t)
			f.onConnection(t, inv, p.conn.ID, repo)
			f.onNthSyncLock(t, 1, func(*gorm.DB) {
				if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE ansible_inventories SET inventory_path = ? WHERE id = ?", "elsewhere.yml", inv.ID).Error; err != nil {
					t.Error(err)
				}
			})
			if n := p.deliver(repo); n != 0 {
				t.Errorf("counted %d, want none for a source that changed", n)
			}
			if status, syncErr, active := f.webhookState(t, inv.ID); status != "completed" || syncErr != "" || active != 0 {
				t.Errorf("status %q error %q, %d active; want nothing written", status, syncErr, active)
			}
		})
		t.Run(p.name+", source changed between the refusal and its record", func(t *testing.T) {
			repo := "acme/between-" + uuid.NewString()[:6]
			inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
			f.onConnection(t, inv, p.conn.ID, repo)
			if err := f.db.Model(inv).Update("identity_binding_id", f.restrictedBinding(t).ID).Error; err != nil {
				t.Fatal(err)
			}
			// The second sync lock is the failure record's.
			f.onNthSyncLock(t, 2, func(*gorm.DB) {
				if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE ansible_inventories SET inventory_path = ? WHERE id = ?", "elsewhere.yml", inv.ID).Error; err != nil {
					t.Error(err)
				}
			})
			if n := p.deliver(repo); n != 0 {
				t.Errorf("counted %d, want none for a source that changed before the record", n)
			}
			if status, syncErr, _ := f.webhookState(t, inv.ID); status != "completed" || syncErr != "" {
				t.Errorf("status %q error %q, want no failure record", status, syncErr)
			}
		})
	}
}

// A refusal left to an active sync is counted; a failure record that fails is not (AC-23).
func TestWebhookDelivery_ActiveSyncAndFailedRecord(t *testing.T) {
	f := setupWorkItemRunner(t)
	h := &VCSAppInstallationHandlerV2{workItems: f.items}
	b := f.restrictedBinding(t)

	busy := f.fileSyncInventory(t, models.InventoryTypeVCS)
	queued := time.Now()
	waiting := &models.WorkItem{OrganizationID: f.orgA, ProjectID: &f.projectA, Kind: models.WorkItemInventoryFileSync, InventoryID: &busy.ID, AgentPoolID: &f.poolA, Status: models.WorkItemStatusPending, QueuedAt: &queued}
	if err := f.db.Create(waiting).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(busy).Updates(map[string]any{"identity_binding_id": b.ID, "last_sync_status": "syncing"}).Error; err != nil {
		t.Fatal(err)
	}
	busy.IdentityBindingID = &b.ID
	if !h.requestInventorySync(busy) {
		t.Error("a refusal left to an active sync was not counted")
	}

	failing := f.fileSyncInventory(t, models.InventoryTypeVCS)
	if err := f.db.Model(failing).Updates(map[string]any{"identity_binding_id": b.ID, "last_sync_status": "completed"}).Error; err != nil {
		t.Fatal(err)
	}
	failing.IdentityBindingID = &b.ID
	// The second sync lock from here is the failure record's.
	f.onNthSyncLock(t, 2, func(tx *gorm.DB) { _ = tx.AddError(errors.New("database write interrupted")) })
	if h.requestInventorySync(failing) {
		t.Error("an inventory whose failure record failed was counted")
	}
	if status, syncErr, _ := f.webhookState(t, failing.ID); status != "completed" || syncErr != "" {
		t.Errorf("status %q error %q, want nothing written", status, syncErr)
	}
}
