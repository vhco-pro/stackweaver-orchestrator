// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A file sync's artifacts request hands out clone inputs only while the claim it was authorized for
// still holds the work item when the response is written: not after the sync was requeued, claimed
// again, canceled during the last read before the response, or left without its VCS connection.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestFileSyncHandout

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// wantNoHandout asserts the artifacts response carries no clone inputs and no credential.
func wantNoHandout(t *testing.T, code int, body string, clone bool) {
	t.Helper()
	if code == http.StatusOK || clone || strings.Contains(body, "ghs_narrowed") {
		t.Errorf("artifacts = %d %s, want no clone inputs and no credential", code, body)
	}
}

func TestFileSyncHandout_RequeuedOrReclaimedDuringTheTokenFetch(t *testing.T) {
	for _, reclaimed := range []bool{false, true} {
		name := "requeued"
		if reclaimed {
			name = "claimed again by a later attempt"
		}
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			g, conn := f.githubApp(t)
			_, item := f.syncOnPoolA(t, conn.ID, "handout-old")
			g.beforeAnswer = func() {
				g.beforeAnswer = nil
				// What the lost-launcher monitor does to a sync whose launcher went offline.
				if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE work_items SET status = ?, runner_id = NULL, started_at = NULL, sync_run_id = NULL WHERE id = ?", models.WorkItemStatusPending, item.ID).Error; err != nil {
					t.Error(err)
				}
				if reclaimed {
					if rec := runnerDo(t, f.r, "a2", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a2")}); rec.Code != http.StatusOK {
						t.Errorf("claiming again: %d %s", rec.Code, rec.Body.String())
					}
				}
			}
			rec, art := f.artifacts(t, "handout-old", item.ID)
			if len(g.requests()) != 1 {
				t.Fatalf("GitHub received %d token requests, want the one the requeue interrupted", len(g.requests()))
			}
			wantNoHandout(t, rec.Code, rec.Body.String(), art.Clone != nil)
		})
	}
}

func TestFileSyncHandout_CanceledDuringTheSubscriptionRead(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.h.azureOIDCRepo = repository.NewAzureOIDCConfigurationRepository(f.db)
	_, conn := f.githubApp(t)
	inv, item := f.syncOnPoolA(t, conn.ID, "handout-sub")
	var started atomic.Bool
	cb := "test:cancel-during-subscription-read-" + uuid.NewString()[:8]
	if err := f.db.Callback().Query().Before("gorm:query").Register(cb, func(tx *gorm.DB) {
		if tx.Statement.Table == "azure_o_id_c_configurations" && started.CompareAndSwap(false, true) {
			f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(cb) })
	rec, art := f.artifacts(t, "handout-sub", item.ID)
	if !started.Load() {
		t.Fatal("the artifacts request never read the organization's Azure subscription")
	}
	wantNoHandout(t, rec.Code, rec.Body.String(), art.Clone != nil)
	f.wantCanceledBySourceEdit(t, item.ID)
}

func TestFileSyncHandout_ConnectionRemovedDuringTheTokenFetch(t *testing.T) {
	for _, uninstall := range []bool{false, true} {
		name := "connection deleted"
		if uninstall {
			name = "App uninstalled"
		}
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			g, conn := f.githubApp(t)
			inv, item := f.syncOnPoolA(t, conn.ID, "handout-conn")
			waiting, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
			if err != nil {
				t.Fatal(err)
			}
			repo := repository.NewVCSConnectionRepository(f.db)
			// A connection of the same organization on another installation, which neither removal may touch.
			other := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, InstallationID: uniqueInstallationID(), AccountName: "acme-" + uuid.NewString()[:6]}
			if err := f.db.Create(other).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.VCSConnection{}) })
			g.beforeAnswer = func() {
				g.beforeAnswer = nil
				if uninstall {
					removed, err := repo.DeleteByInstallationID(conn.InstallationID)
					if err != nil {
						t.Error(err)
					}
					if len(removed) != 1 || removed[0] != conn.ID {
						t.Errorf("uninstall removed %d connections, want only the fixture's %s", len(removed), conn.ID)
					}
				} else if err := repo.Delete(conn.ID); err != nil {
					t.Error(err)
				}
			}
			rec, art := f.artifacts(t, "handout-conn", item.ID)
			wantNoHandout(t, rec.Code, rec.Body.String(), art.Clone != nil)
			f.wantCanceledBySourceEdit(t, item.ID)
			if waiting.ID != item.ID {
				f.wantCanceledBySourceEdit(t, waiting.ID)
			}
			var kept int64
			if err := f.db.Model(&models.VCSConnection{}).Where("id = ?", other.ID).Count(&kept).Error; err != nil || kept != 1 {
				t.Errorf("the other installation's connection is gone (%d, %v)", kept, err)
			}
		})
	}
}
