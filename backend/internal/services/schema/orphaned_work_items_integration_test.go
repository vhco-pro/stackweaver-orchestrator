// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// The one-time schema step deletes the work items that organizations, projects and workspaces left behind
// when they were deleted before their deletes removed them (#1497). Work items of what still exists stay,
// among them those that have no project or run by design.
func TestSchemaStep_DeletesOrphanedWorkItems(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)

	run := w.run(t, db, "pending", "plan_and_apply", time.Time{})
	missing := uuid.New()
	items := map[string]struct {
		org          uuid.UUID
		project, run any
		kind, status string
		kept         bool
	}{
		"missing organization, running":            {org: missing, kind: "module_tag_snapshot", status: "running"},
		"missing organization, pending":            {org: missing, kind: "module_tag_snapshot", status: "pending"},
		"missing project, running":                 {org: w.org, project: missing, kind: "playbook_snapshot", status: "running"},
		"missing project, completed":               {org: w.org, project: missing, kind: "playbook_snapshot", status: "completed"},
		"missing run, running":                     {org: w.org, project: w.project, run: "run-missing", kind: "configuration_snapshot", status: "running"},
		"missing run, failed":                      {org: w.org, project: w.project, run: "run-missing", kind: "configuration_snapshot", status: "failed"},
		"a module capture, without a project":      {org: w.org, kind: "module_tag_snapshot", status: "running", kept: true},
		"a sync of an organization's inventory":    {org: w.org, kind: "inventory_file_sync", status: "completed", kept: true},
		"a playbook capture, without a run":        {org: w.org, project: w.project, kind: "playbook_snapshot", status: "running", kept: true},
		"a configuration capture of a present run": {org: w.org, project: w.project, run: run, kind: "configuration_snapshot", status: "pending", kept: true},
	}
	ids := map[string]string{}
	for name, item := range items {
		ids[name] = "wi-" + uuid.NewString()[:8]
		mustExec(t, db, `INSERT INTO work_items (id, organization_id, project_id, run_id, kind, status) VALUES (?, ?, ?, ?, ?, ?)`,
			ids[name], item.org, item.project, item.run, item.kind, item.status)
	}
	assertItems := func(stage string) {
		t.Helper()
		for name, item := range items {
			if kept := scalar[int](t, db, `SELECT count(*) FROM work_items WHERE id = ?`, ids[name]) == 1; kept != item.kept {
				t.Errorf("%s: %s: kept is %v, want %v", stage, name, kept, item.kept)
			}
		}
	}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}

	assertItems("the migration")
	if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != baseVersion {
		t.Errorf("recorded schema version is %d, want %d", got, baseVersion)
	}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	assertItems("a second migration")
}
