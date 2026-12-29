// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// releaseWithoutSkips is the last release before the schedule skips: version 34 of the schema.
const releaseWithoutSkips = "core/v0.687.0"

// migrateRelease migrates db as the API of the source revision does at its start, with its own
// tree and testdata/releasemigrate, so the database holds that revision's recorded version and steps.
func migrateRelease(t *testing.T, db *gorm.DB, ref string) {
	t.Helper()
	top, err := exec.CommandContext(t.Context(), "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("locating the repository: %v", err)
	}
	root := strings.TrimSpace(string(top))
	if exec.CommandContext(t.Context(), "git", "-C", root, "rev-parse", "--verify", "--quiet", ref+"^{commit}").Run() != nil { //nolint:gosec // G204: the test's own repository and revision
		if !strings.HasPrefix(ref, "core/") {
			t.Fatalf("schema source revision %s is missing from the checkout", ref)
		}
		if out, err := exec.CommandContext(t.Context(), "git", "-C", root, "fetch", "origin", "tag", ref, "--no-tags", "--depth=1").CombinedOutput(); err != nil { //nolint:gosec // G204: the test's own repository and revision
			t.Fatalf("the release tag %s is missing and fetching it failed: %v: %s", ref, err, out)
		}
	}
	dir := t.TempDir()
	archive := exec.CommandContext(t.Context(), "sh", "-c", `git -C "$1" archive "$2" core backend go.work | tar -x -C "$3"`, "sh", root, ref, dir) //nolint:gosec // G204: the test's own repository and revision
	if out, err := archive.CombinedOutput(); err != nil {
		t.Fatalf("extracting %s: %v: %s", ref, err, out)
	}
	src, err := os.ReadFile(filepath.Join("testdata", "releasemigrate", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "backend", "internal", "releasemigrate")
	if err := os.MkdirAll(prog, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prog, "main.go"), src, 0o600); err != nil { //nolint:gosec // G703: the test's own temporary directory
		t.Fatal(err)
	}
	run := exec.CommandContext(t.Context(), "go", "run", "-buildvcs=false", "./internal/releasemigrate", databaseURL(t, db).String()) //nolint:gosec // G204: the test's own program
	run.Dir = filepath.Join(dir, "backend")
	run.Env = append(os.Environ(), "GOWORK="+filepath.Join(dir, "go.work"))
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("migrating with schema source revision %s: %v: %s", ref, err, out)
	}
}

// TestScheduleSkipsMigrate (late and overlapping occurrences, AC-17): a database of the previous
// release with a schedule of each type gets the one-hour limit on every schedule and an empty skip
// history, keeps what the schedules held, and starts each schedule's next occurrence as before. A
// schedule's skips are deleted with it.
func TestScheduleSkipsMigrate(t *testing.T) {
	db := throwaway(t)
	migrateRelease(t, db, releaseWithoutSkips)
	if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != 34 {
		t.Fatalf("the release %s recorded schema version %d, want 34", releaseWithoutSkips, got)
	}

	w := seedWorld(t, db)
	template := w.template(t, db)
	connection, repositoryInventory, source := uuid.New(), uuid.New(), uuid.New()
	mustExec(t, db, `UPDATE ansible_playbooks SET source_mode = 'cached', cached_at = now(), playbook_path = 'site.yml' WHERE id = ?`, w.playbook)
	mustExec(t, db, `UPDATE ansible_workflows SET project_id = ?, allow_simultaneous = true WHERE id = ?`, w.project, w.workflow)
	mustExec(t, db, `INSERT INTO ansible_workflow_nodes (id, workflow_id, node_type, identifier) VALUES (?, ?, 'approval', 'gate')`, uuid.New(), w.workflow)
	mustExec(t, db, `INSERT INTO vcs_connections (id, organization_id, provider, installation_id, account_name) VALUES (?, ?, 'github', '4242', 'acme')`, connection, w.org)
	mustExec(t, db, `INSERT INTO ansible_inventories (id, name, organization_id, project_id, type, vcs_connection_id, vcs_repository, inventory_path, last_sync_sequence, applied_sync_sequence)
		VALUES (?, 'from-repository', ?, ?, 'vcs', ?, 'acme/inventory', 'hosts.yml', 1, 1)`, repositoryInventory, w.org, w.project, connection)
	mustExec(t, db, `INSERT INTO ansible_inventory_sources (id, inventory_id, name, type, enabled, update_on_launch, group_by_region, status) VALUES (?, ?, 'cloud', 'custom', true, false, false, 'never_synced')`, source, w.inventory)
	synced := uuid.New()
	mustExec(t, db, `INSERT INTO ansible_playbooks (id, name, project_id, source_mode, vcs_connection_id, vcs_repository, vcs_branch, playbook_path) VALUES (?, 'synced', ?, 'cached', ?, 'acme/playbooks', 'main', 'site.yml')`, synced, w.project, connection)
	schedules := map[string]uuid.UUID{}
	for kind, target := range map[string]struct {
		column string
		id     uuid.UUID
	}{
		"job_template":     {"job_template_id", template},
		"workflow":         {"workflow_id", w.workflow},
		"inventory_source": {"inventory_source_id", source},
		"playbook_sync":    {"playbook_id", synced},
		"inventory_sync":   {"inventory_id", repositoryInventory},
	} {
		id := uuid.New()
		schedules[kind] = id
		mustExec(t, db, `INSERT INTO ansible_schedules (id, organization_id, name, type, status, `+target.column+`, cron_expression, timezone, next_run_at, run_count, created_at, updated_at)
			VALUES (?, ?, ?, ?, 'enabled', ?, '0 2 1 1 *', 'UTC', now() - interval '10 minutes', 7, now(), now())`, id, w.org, kind, kind, target.id)
	}
	rows := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for kind, id := range schedules {
			out[kind] = scalar[string](t, db, `SELECT to_jsonb(s)::text FROM ansible_schedules s WHERE id = ?`, id)
		}
		return out
	}
	before := rows()

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating the previous release's database: %v", err)
	}

	for kind, row := range rows() {
		if !scalar[bool](t, db, `SELECT ?::jsonb @> ?::jsonb`, row, before[kind]) {
			t.Errorf("the %s schedule reads %s after the upgrade, want %s", kind, row, before[kind])
		}
	}
	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_schedules WHERE misfire_grace_seconds = 3600`); got != len(schedules) {
		t.Errorf("%d schedules have the one-hour limit after the upgrade, want %d", got, len(schedules))
	}
	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_schedule_skips`); got != 0 {
		t.Errorf("%d skips after the upgrade, want none", got)
	}
	if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != baseVersion {
		t.Errorf("the recorded schema version is %d, want %d", got, baseVersion)
	}

	// The started API sends one tick at once.
	scheduler := schedulerOver(db)
	scheduler.Start()
	defer scheduler.Stop()
	waitFor(t, "every schedule to move on", func() bool {
		return scalar[int](t, db, `SELECT count(*) FROM ansible_schedules WHERE next_run_at > now() AND run_count = 8`) == len(schedules)
	})
	for kind, id := range schedules {
		var got struct {
			LastRunStatus string
			Started       int
		}
		if err := db.Raw(`SELECT last_run_status, (last_job_id IS NOT NULL)::int + (last_work_item_id IS NOT NULL)::int + (last_workflow_job_id IS NOT NULL)::int AS started
			FROM ansible_schedules WHERE id = ?`, id).Scan(&got).Error; err != nil {
			t.Fatal(err)
		}
		if got.Started != 1 || got.LastRunStatus == "failed" {
			t.Errorf("the %s schedule started %d runs with status %q, want one that did not fail", kind, got.Started, got.LastRunStatus)
		}
	}

	mustExec(t, db, `INSERT INTO ansible_schedule_skips (schedule_id, scheduled_for, skipped_at, reason) SELECT id, now(), now(), 'late' FROM ansible_schedules`)
	mustExec(t, db, `DELETE FROM ansible_schedules WHERE id = ?`, schedules["workflow"])
	if got := scalar[int](t, db, `SELECT count(*) FROM ansible_schedule_skips`); got != len(schedules)-1 {
		t.Errorf("%d skips after one of %d schedules was deleted, want its skip gone and the others kept", got, len(schedules))
	}
}

// schedulerOver is the scheduler as the API wires it, without a queue or Redis: a launch stores what it
// starts and dispatches nothing.
func schedulerOver(db *gorm.DB) *ansible.SchedulerService {
	jobRepo, templates, playbooks := repository.NewAnsibleJobRepository(db), repository.NewAnsibleJobTemplateRepository(db), repository.NewAnsiblePlaybookRepository(db)
	inventories, sourceRepo := repository.NewAnsibleInventoryRepository(db), repository.NewAnsibleInventorySourceRepository(db)
	items := ansible.NewWorkItemService(db, nil)
	items.SetSyncTimeout(int((15 * time.Minute).Seconds()))
	jobs := ansible.NewJobService(jobRepo, playbooks, inventories, templates, repository.NewProjectRepository(db), nil)
	jobs.SetInventorySourceRepo(sourceRepo)
	jobs.SetWorkItems(items)
	sources := ansible.NewInventorySourceService(sourceRepo, inventories, repository.NewAnsibleCredentialRepository(db), nil)
	scheduler := ansible.NewSchedulerService(repository.NewAnsibleScheduleRepository(db), jobRepo, templates, playbooks, sources, jobs)
	scheduler.SetWorkItems(items)
	scheduler.SetWorkflowEngine(ansible.NewWorkflowEngineService(repository.NewAnsibleWorkflowRepository(db), jobRepo, jobs, sources, items))
	return scheduler
}
