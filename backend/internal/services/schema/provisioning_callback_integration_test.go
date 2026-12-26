// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
)

// TestCallbackColumnsMigrate (#1647, D4): migrating a previous-release database that holds a job adds the
// address and the names of a provisioning callback's caller, empty on the existing job, and leaves its
// other values as they were.
func TestCallbackColumnsMigrate(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	job := uuid.New()
	mustExec(t, db, `INSERT INTO ansible_jobs (id, project_id, inventory_id, playbook_id, name, status, "limit", created_at, updated_at)
		VALUES (?, ?, ?, ?, 'nightly', 'successful', 'web1', now(), now())`, job, w.project, w.inventory, w.playbook)

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating the previous release's database: %v", err)
	}

	if got := scalar[string](t, db, `SELECT callback_address || '|' || callback_names || '|' || name || '|' || status || '|' || "limit" FROM ansible_jobs WHERE id = ?`, job); got != "||nightly|successful|web1" {
		t.Errorf("the existing job reads %q, want an empty address and names beside its unchanged values", got)
	}
	for column, want := range map[string]string{
		"callback_address":   "NO|64|''::character varying",
		"callback_names":     "NO|0|''::text",
		"callback_refreshes": "NO|0|''::text",
	} {
		if got := scalar[string](t, db, `SELECT is_nullable || '|' || coalesce(character_maximum_length, 0)::text || '|' || coalesce(column_default, '') FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'ansible_jobs' AND column_name = ?`, column); got != want {
			t.Errorf("%s is %q, want %q", column, got, want)
		}
	}
	if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != baseVersion {
		t.Errorf("the recorded schema version is %d, want %d", got, baseVersion)
	}
}
