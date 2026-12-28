// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
)

func TestTombstoneNamesMigration(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}

	// Start with the index definitions from before the tombstone migration.
	for _, sql := range []string{
		`DROP INDEX idx_org_project, idx_project_workspace, idx_organization_workspace`,
		`CREATE UNIQUE INDEX idx_org_project ON projects (organization_id, name)`,
		`CREATE UNIQUE INDEX idx_project_workspace ON workspaces (project_id, name)`,
		`CREATE UNIQUE INDEX idx_organization_workspace ON workspaces (organization_id, name)`,
		`UPDATE schema_version SET version = 38, in_progress_version = 38`,
	} {
		mustExec(t, db, sql)
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}

	org, project := uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO organizations (id, name, ansible_job_retention_days, cost_estimation_enabled) VALUES (?, 'recovery', 30, false)`, org)
	mustExec(t, db, `INSERT INTO projects (id, name, organization_id) VALUES (?, 'project', ?)`, project, org)
	seedWorkspace(t, db, "ws-deleted", project, "app", "2026-01-01")
	mustExec(t, db, `UPDATE workspaces SET deleted_at = now(), deleted_name = name WHERE id = 'ws-deleted'`)
	seedWorkspace(t, db, "ws-live", project, "app", "2026-01-02")
	mustExec(t, db, `UPDATE projects SET deleted_at = now(), deleted_name = name WHERE id = ?`, project)
	mustExec(t, db, `INSERT INTO projects (id, name, organization_id) VALUES (?, 'project', ?)`, uuid.New(), org)

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	names := workspaceNames(t, db)
	if len(names) != 2 || names["ws-deleted"] != "app" || names["ws-live"] != "app" {
		t.Fatalf("migrated workspace names = %v, want both rows named app", names)
	}
}
