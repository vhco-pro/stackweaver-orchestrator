// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// TestWorkflowScheduleColumnsMigrate (workflow schedule outcomes, part of AC-08): migrating a
// database with the schema of baselineCoreTag's models that holds a workflow schedule and workflow runs adds the run's schedule
// and due time, the schedule's last workflow job and the run-history index. The new columns are
// empty on existing rows and every existing value is as it was. The baseline is older than the
// preceding release and has no version or step ledger, so this does not prove the upgrade from that
// release's own database.
func TestWorkflowScheduleColumnsMigrate(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	workflow, schedule, finished, running := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO ansible_workflows (id, name, organization_id, project_id) VALUES (?, 'nightly', ?, ?)`, workflow, w.org, w.project)
	mustExec(t, db, `INSERT INTO ansible_schedules (id, organization_id, name, type, status, workflow_id, cron_expression, timezone, next_run_at, last_run_at, last_run_status, run_count, created_at, updated_at)
		VALUES (?, ?, 'every night', 'workflow', 'enabled', ?, '0 2 * * *', 'UTC', '2026-12-02 02:00:00+00', '2026-12-01 02:00:00+00', 'successful', 7, now(), now())`,
		schedule, w.org, workflow)
	// The runs carry their notification markers, which every start fills in for runs without them.
	for id, status := range map[uuid.UUID]string{finished: "failed", running: "running"} {
		mustExec(t, db, `INSERT INTO ansible_workflow_jobs (id, workflow_id, name, status, started_at, notified_started_at, notified_finished_at, created_at, updated_at)
			VALUES (?, ?, 'nightly #1', ?, '2026-12-01 02:00:00+00', '2026-12-01 02:00:05+00', '2026-12-01 02:00:05+00', '2026-12-01 02:00:00+00', '2026-12-01 02:00:00+00')`, id, workflow, status)
	}
	// Every column of the row that the previous release wrote, as text.
	rows := func(table string) map[string]string {
		t.Helper()
		var read []struct{ ID, Row string }
		if err := db.Raw(`SELECT id::text AS id, (to_jsonb(r) - 'schedule_id' - 'scheduled_for' - 'last_workflow_job_id')::text AS row FROM ` + table + ` r`).Scan(&read).Error; err != nil {
			t.Fatalf("reading %s: %v", table, err)
		}
		out := map[string]string{}
		for _, r := range read {
			out[r.ID] = r.Row
		}
		return out
	}
	before := map[string]map[string]string{"ansible_schedules": rows("ansible_schedules"), "ansible_workflow_jobs": rows("ansible_workflow_jobs")}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating the previous release's database: %v", err)
	}

	for table, want := range before {
		got := rows(table)
		if len(got) != len(want) {
			t.Errorf("%s holds %d rows after the upgrade, want %d", table, len(got), len(want))
		}
		for id, row := range want {
			// The release may add other columns; what the row held must read the same.
			if !scalar[bool](t, db, `SELECT ?::jsonb @> ?::jsonb`, got[id], row) {
				t.Errorf("%s %s reads %s after the upgrade, want %s", table, id, got[id], row)
			}
		}
	}
	for _, column := range []string{"ansible_workflow_jobs.schedule_id", "ansible_workflow_jobs.scheduled_for", "ansible_schedules.last_workflow_job_id"} {
		if got := scalar[string](t, db, `SELECT coalesce((SELECT is_nullable || '|' || coalesce(column_default, '') FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name || '.' || column_name = ?), 'missing')`, column); got != "YES|" {
			t.Errorf("%s is %q, want nullable without a default", column, got)
		}
	}
	if t.Failed() {
		return
	}
	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_workflow_jobs WHERE schedule_id IS NOT NULL OR scheduled_for IS NOT NULL`); got != 0 {
		t.Errorf("%d existing runs name a schedule or a due time, want none", got)
	}
	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_schedules WHERE last_workflow_job_id IS NOT NULL`); got != 0 {
		t.Errorf("%d existing schedules name a last workflow job, want none", got)
	}
	if got := scalar[string](t, db, `SELECT coalesce((SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_ansible_workflow_jobs_schedule_created'), 'missing')`); got != "CREATE INDEX idx_ansible_workflow_jobs_schedule_created ON public.ansible_workflow_jobs USING btree (schedule_id, created_at)" {
		t.Errorf("the schedule run-history index is %q", got)
	}
	if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != baseVersion {
		t.Errorf("the recorded schema version is %d, want %d", got, baseVersion)
	}
}

// TestTemplateSchedulesMigrate_LongName turns a template's embedded cron into a schedule whose name
// fits its column, so one long template name does not keep every other template from its schedule.
func TestTemplateSchedulesMigrate_LongName(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	long := strings.Repeat("é", 255)
	for _, name := range []string{"nightly", long} {
		mustExec(t, db, `INSERT INTO ansible_job_templates (id, project_id, inventory_id, playbook_id, name, schedule_enabled, schedule_cron) VALUES (?, ?, ?, ?, ?, true, '0 2 * * *')`, uuid.New(), w.project, w.inventory, w.playbook, name)
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	var names []string
	if err := db.Raw(`SELECT name FROM ansible_schedules ORDER BY length(name)`).Scan(&names).Error; err != nil {
		t.Fatal(err)
	}
	if want := []string{"Migrated: nightly", "Migrated: " + strings.Repeat("é", 245)}; !slices.Equal(names, want) {
		t.Errorf("the schedules are %q, want %q", names, want)
	}
}
