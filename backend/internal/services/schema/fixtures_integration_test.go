// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// world is the legacy data the upgrade tests seed with raw SQL on the previous release's schema, so a
// seed never depends on a column the schema under test may lack.
type world struct {
	org, project, inventory, playbook, workflow uuid.UUID
	workspace                                   string
}

func seedWorld(t *testing.T, db *gorm.DB) *world {
	t.Helper()
	w := &world{org: uuid.New(), project: uuid.New(), inventory: uuid.New(), playbook: uuid.New(), workflow: uuid.New(), workspace: "ws-" + uuid.NewString()[:8]}
	mustExec(t, db, `INSERT INTO organizations (id, name, ansible_job_retention_days, cost_estimation_enabled) VALUES (?, ?, 30, false)`, w.org, "org-"+w.workspace)
	mustExec(t, db, `INSERT INTO projects (id, name, organization_id) VALUES (?, 'p', ?)`, w.project, w.org)
	mustExec(t, db, `INSERT INTO workspaces (id, name, project_id, allow_destroy_plan, file_triggers_enabled, queue_all_runs, speculative_enabled, structured_run_output_enabled)
		VALUES (?, 'w', ?, true, false, false, true, true)`, w.workspace, w.project)
	mustExec(t, db, `INSERT INTO ansible_inventories (id, name, organization_id) VALUES (?, 'inv', ?)`, w.inventory, w.org)
	mustExec(t, db, `INSERT INTO ansible_playbooks (id, name, project_id) VALUES (?, 'site.yml', ?)`, w.playbook, w.project)
	mustExec(t, db, `INSERT INTO ansible_workflows (id, name, organization_id) VALUES (?, 'wf', ?)`, w.workflow, w.org)
	return w
}

// run inserts a run with the given status, finished at completed (zero for none).
func (w *world) run(t *testing.T, db *gorm.DB, status, operation string, completed time.Time) string {
	t.Helper()
	id := "run-" + uuid.NewString()[:16]
	var at any
	if !completed.IsZero() {
		at = completed
	}
	mustExec(t, db, `INSERT INTO runs (id, workspace_id, operation, status, completed_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, w.workspace, operation, status, at, completed.Add(-time.Minute), completed)
	return id
}

// job inserts an Ansible job created, started and finished at the given times (zero for none).
func (w *world) job(t *testing.T, db *gorm.DB, status string, started, finished time.Time) uuid.UUID {
	t.Helper()
	id := uuid.New()
	nullable := func(at time.Time) any {
		if at.IsZero() {
			return nil
		}
		return at
	}
	created := started
	if created.IsZero() {
		created = time.Now().Add(-3 * time.Hour)
	}
	mustExec(t, db, `INSERT INTO ansible_jobs (id, project_id, inventory_id, playbook_id, status, created_at, updated_at, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, w.project, w.inventory, w.playbook, status, created, created, nullable(started), nullable(finished))
	return id
}

// workflowJob inserts an Ansible workflow job started and finished at the given times.
func (w *world) workflowJob(t *testing.T, db *gorm.DB, started, finished time.Time) uuid.UUID {
	t.Helper()
	id := uuid.New()
	mustExec(t, db, `INSERT INTO ansible_workflow_jobs (id, name, workflow_id, status, created_at, updated_at, started_at, finished_at)
		VALUES (?, 'wfj', ?, 'successful', ?, ?, ?, ?)`, id, w.workflow, started, finished, started, finished)
	return id
}

// variableSet inserts a legacy org-owned variable set with scope 'organization' and no attachments,
// which the variable-set step marks global.
func (w *world) variableSet(t *testing.T, db *gorm.DB) string {
	t.Helper()
	id := "varset-" + uuid.NewString()[:16]
	mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, scope) VALUES (?, ?, ?, 'organization')`, id, id, w.org)
	return id
}

// credential inserts an Ansible credential of the given type.
func (w *world) credential(t *testing.T, db *gorm.DB, typ string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	mustExec(t, db, `INSERT INTO ansible_credentials (id, name, organization_id, type) VALUES (?, ?, ?, ?)`, id, "cred-"+id.String()[:8], w.org, typ)
	return id
}

// template inserts an Ansible job template.
func (w *world) template(t *testing.T, db *gorm.DB) uuid.UUID {
	t.Helper()
	id := uuid.New()
	mustExec(t, db, `INSERT INTO ansible_job_templates (id, name, project_id, inventory_id, playbook_id) VALUES (?, ?, ?, ?, ?)`,
		id, "tpl-"+id.String()[:8], w.project, w.inventory, w.playbook)
	return id
}
