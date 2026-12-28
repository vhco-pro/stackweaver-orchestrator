// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestMigrationAddsAutoApplyPolicy(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	runID := w.run(t, db, "planned", "plan-and-apply", time.Time{})

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating the previous release: %v", err)
	}

	checkWorkspace := func(id string, wantHours int) {
		t.Helper()
		var policy string
		var hours int
		err := db.Raw(`SELECT auto_apply_policy, plan_expiry_hours FROM workspaces WHERE id = ?`, id).Row().Scan(&policy, &hours)
		if err != nil {
			t.Fatalf("reading workspace %s: %v", id, err)
		}
		if policy != "all-changes" || hours != wantHours {
			t.Errorf("workspace %s policy and expiry = %q, %d, want all-changes, %d", id, policy, hours, wantHours)
		}
	}
	checkWorkspace(w.workspace, 336)

	var explicit bool
	var detail string
	var expires *time.Time
	err := db.Raw(`SELECT auto_apply_explicit, status_detail, plan_expires_at FROM runs WHERE id = ?`, runID).
		Row().Scan(&explicit, &detail, &expires)
	if err != nil {
		t.Fatalf("reading the migrated run: %v", err)
	}
	if explicit || detail != "" || expires != nil {
		t.Errorf("migrated run has explicit auto-apply %t, detail %q, expiry %v", explicit, detail, expires)
	}

	workspace := models.Workspace{ID: "ws-" + uuid.NewString()[:16], Name: "no-expiry", ProjectID: w.project}
	if err := db.Create(&workspace).Error; err != nil {
		t.Fatalf("creating a workspace with expiry disabled: %v", err)
	}
	checkWorkspace(workspace.ID, 0)
}
