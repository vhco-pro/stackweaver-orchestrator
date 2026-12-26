// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
)

// TestWorkflowSnapshotColumnsMigrate (workflow run control, D1 and D9): migrating a previous-release
// database that holds a workflow run adds the copy a run keeps of its graph and the run's cancel and
// relaunch columns. An existing run has no copy, keeps its values, and keeps its step when the node
// is deleted afterwards.
func TestWorkflowSnapshotColumnsMigrate(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	workflow, node, run, step := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO ansible_workflows (id, name, organization_id, project_id) VALUES (?, 'nightly', ?, ?)`, workflow, w.org, w.project)
	mustExec(t, db, `INSERT INTO ansible_workflow_nodes (id, workflow_id, node_type, identifier) VALUES (?, ?, 'approval', 'gate')`, node, workflow)
	mustExec(t, db, `INSERT INTO ansible_workflow_jobs (id, workflow_id, name, status, started_at) VALUES (?, ?, 'nightly #1', 'running', now())`, run, workflow)
	mustExec(t, db, `INSERT INTO ansible_workflow_node_jobs (id, workflow_job_id, node_id, status, started_at) VALUES (?, ?, ?, 'running', now())`, step, run, node)

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating the previous release's database: %v", err)
	}

	for _, column := range []string{
		"ansible_workflow_node_jobs.node_id", "ansible_workflow_node_jobs.node_type",
		"ansible_workflow_node_jobs.job_template_id", "ansible_workflow_node_jobs.inventory_source_id",
		"ansible_workflow_node_jobs.identifier", "ansible_workflow_node_jobs.status_reason",
		"ansible_workflow_jobs.cancel_requested_at", "ansible_workflow_jobs.canceled_by",
		"ansible_workflow_jobs.launch_extra_vars", "ansible_workflow_jobs.relaunched_from_id",
		"ansible_workflow_jobs.admitted_inventory_id",
		"ansible_schedules.last_skipped_at", "ansible_schedules.last_skip_reason",
	} {
		if got := scalar[string](t, db, `SELECT coalesce((SELECT is_nullable FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name || '.' || column_name = ?), 'missing')`, column); got != "YES" {
			t.Errorf("%s nullable is %q, want YES", column, got)
		}
	}
	if got := scalar[bool](t, db, `SELECT to_regclass('ansible_workflow_job_edges') IS NOT NULL`); !got {
		t.Error("the table ansible_workflow_job_edges does not exist")
	}
	if t.Failed() {
		return
	}
	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_workflow_node_jobs WHERE id = ? AND node_id = ? AND status = 'running' AND node_type IS NULL AND identifier IS NULL`, step, node); got != 1 {
		t.Error("the existing step changed or was given a copy of its node")
	}
	mustExec(t, db, `DELETE FROM ansible_workflow_nodes WHERE id = ?`, node)
	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_workflow_node_jobs WHERE id = ? AND node_id IS NULL`, step); got != 1 {
		t.Error("deleting the node did not leave its step without a node")
	}
	if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != baseVersion {
		t.Errorf("the recorded schema version is %d, want %d", got, baseVersion)
	}
}
