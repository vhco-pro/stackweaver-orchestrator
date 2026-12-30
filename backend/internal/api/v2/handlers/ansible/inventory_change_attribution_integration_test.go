// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// How the API names what an inventory change started (#1398, AC-01, AC-02): a job carries the
// `inventory-sync` relationship, and a sync the commit it applied. Which launches record the sync is
// pinned in core (core/services/ansible/inventory_change_launch_integration_test.go).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestInventoryChangeAttribution_JobResource(t *testing.T) {
	f := setupErrorEnvelope(t)
	triggered, manual := f.insertJob(t, nil, nil), f.insertJob(t, nil, nil)
	sync := uuid.New() // the sync's row may be gone with its inventory; the job keeps naming it
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", triggered.ID).Update("trigger_inventory_sync_id", sync).Error; err != nil {
		t.Fatal(err)
	}
	for id, want := range map[uuid.UUID]string{triggered.ID: sync.String(), manual.ID: ""} {
		rec := f.get(t, "/ansible/jobs/"+id.String(), f.owner.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET job: %d %s", rec.Code, rec.Body.String())
		}
		var doc struct{ Data jobDoc }
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		rel, has := doc.Data.Relationships["inventory-sync"]
		if has != (want != "") || (has && (rel.Data == nil || rel.Data.Type != "inventory-syncs" || rel.Data.ID != want)) {
			t.Errorf("job %s: inventory-sync relationship %+v (present %v), want %q", id, rel.Data, has, want)
		}
	}
}

func TestInventoryChangeAttribution_SyncResource(t *testing.T) {
	for _, commit := range []string{"4f2c9e1a7b3d5e8f0a1b2c3d4e5f6a7b8c9d0e1f", ""} {
		got := formatInventorySyncResponse(&models.AnsibleInventorySync{ID: uuid.New(), InventoryID: uuid.New(), Commit: commit}, false)
		if got.Attributes.Commit != commit {
			t.Errorf("commit = %q, want %q", got.Attributes.Commit, commit)
		}
	}
}
