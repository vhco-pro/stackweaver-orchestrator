// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
)

// TestJobLaunchColumnsMigrate (job variables, D1 and D7): a job and a workflow run of the previous
// release become manual ones, the job without a workflow run and without job variables.
func TestJobLaunchColumnsMigrate(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	workflow, run, job, inventory := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO ansible_inventories (id, name, organization_id, type) VALUES (?, 'hosts', ?, 'static')`, inventory, w.org)
	mustExec(t, db, `INSERT INTO ansible_jobs (id, name, project_id, inventory_id, status) VALUES (?, 'deploy', ?, ?, 'pending')`, job, w.project, inventory)
	mustExec(t, db, `INSERT INTO ansible_workflows (id, name, organization_id, project_id) VALUES (?, 'nightly', ?, ?)`, workflow, w.org, w.project)
	mustExec(t, db, `INSERT INTO ansible_workflow_jobs (id, workflow_id, name, status) VALUES (?, ?, 'nightly #1', 'running')`, run, workflow)

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating the previous release's database: %v", err)
	}

	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_jobs
		WHERE id = ? AND launch_type = 'manual' AND workflow_job_id IS NULL AND job_variables = '{}'::jsonb`, job); got != 1 {
		t.Error("the existing job is not a manual one without a workflow run and variables")
	}
	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_workflow_jobs WHERE id = ? AND launch_type = 'manual'`, run); got != 1 {
		t.Error("the existing workflow run is not a manual one")
	}
	for _, table := range []string{"ansible_jobs", "ansible_workflow_jobs"} {
		if got := scalar[string](t, db, `SELECT is_nullable FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ? AND column_name = 'launch_type'`, table); got != "NO" {
			t.Errorf("%s.launch_type nullable is %q, want NO", table, got)
		}
	}
}
