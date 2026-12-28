// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

var markerSteps = []string{stepVariableSetsGlobal, stepRunTriggersFiredAt, stepQueuedAt, stepNotificationMarkers}

// preMarkerWorld seeds one row for each marker step on the pre-marker schema.
type preMarkerWorld struct {
	*world
	varset     string
	applied    string
	legacyJob  uuid.UUID
	legacyHost uuid.UUID
}

func seedPreMarker(t *testing.T, db *gorm.DB) *preMarkerWorld {
	t.Helper()
	w := &preMarkerWorld{world: seedWorld(t, db)}
	w.varset = w.variableSet(t, db)
	w.applied = w.run(t, db, "applied", "plan_and_apply", time.Now().Add(-48*time.Hour))
	w.legacyJob = w.job(t, db, "successful", time.Now().Add(-49*time.Hour), time.Now().Add(-48*time.Hour))
	w.legacyHost = uuid.New()
	mustExec(t, db, `INSERT INTO ansible_inventory_hosts (id, inventory_id, name, port, enabled) VALUES (?, ?, 'legacy-host', 22, true)`, w.legacyHost, w.inventory)
	return w
}

// assertMarkersApplied checks the rows hold what one application of each marker step gives.
func (w *preMarkerWorld) assertMarkersApplied(t *testing.T, db *gorm.DB) {
	t.Helper()
	if !scalar[bool](t, db, `SELECT global FROM variable_sets WHERE id = ?`, w.varset) {
		t.Error("the legacy organization variable set is not global")
	}
	if !scalar[sql.NullTime](t, db, `SELECT run_triggers_fired_at FROM runs WHERE id = ?`, w.applied).Valid {
		t.Error("the historical apply's triggers are not marked fired")
	}
	if !scalar[bool](t, db, `SELECT queued_at = created_at FROM ansible_jobs WHERE id = ?`, w.legacyJob) {
		t.Error("the legacy job is not released")
	}
	if !scalar[bool](t, db, `SELECT notified_started_at IS NOT NULL AND notified_finished_at IS NOT NULL FROM ansible_jobs WHERE id = ?`, w.legacyJob) {
		t.Error("the finished legacy job is not marked notified")
	}
	if scalar[sql.NullInt64](t, db, `SELECT port FROM ansible_inventory_hosts WHERE id = ?`, w.legacyHost).Valid {
		t.Error("the legacy host's default port 22 was not cleared")
	}
}

// TestConcurrentMigrationsMigrateOnce (AC-01): two migrations started together both succeed, one
// waits on the lock while the other migrates, and each marker step runs exactly once.
func TestConcurrentMigrationsMigrateOnce(t *testing.T) {
	db := throwaway(t)
	preMarkerSchema(t, db)
	w := seedPreMarker(t, db)

	var c counter
	release := make(chan struct{})
	first := Options{hook: func(point string) error {
		if point == "locked" {
			<-release
		}
		return c.hook(point)
	}}
	second := Options{hook: c.hook}
	other := openAgain(t, db)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Go(func() { errs[0] = Migrate(t.Context(), db, first) })
	waitFor(t, "the first migrator to hold the lock", func() bool {
		return scalar[int](t, other, `SELECT count(*) FROM pg_stat_activity WHERE application_name = ? AND datname = current_database()`, ApplicationName) == 1
	})
	wg.Go(func() { errs[1] = Migrate(t.Context(), other, second) })
	waitFor(t, "the second migrator to wait on the lock", func() bool { return lockWaiters(t, other) == 1 })
	close(release)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("migrator %d: %v", i, err)
		}
	}
	for _, s := range append(slices.Clone(markerSteps), stepHostDefaultPort, stepOrphanedWorkItems) {
		if got := c.get(s); got != 1 {
			t.Errorf("%s ran %d times, want once", s, got)
		}
	}
	w.assertMarkersApplied(t, db)
}

// businessRows describes the rows the marker steps touch, without timestamps the ledger generates.
func businessRows(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT id || ' ' || global || ' ' || scope FROM variable_sets ORDER BY id`,
		`SELECT variable_set_id || ' ' || project_id FROM variable_set_projects ORDER BY 1`,
		`SELECT id || ' ' || status || ' ' || COALESCE(run_triggers_fired_at::text, '-') FROM runs ORDER BY id`,
		`SELECT id || ' ' || COALESCE(queued_at::text, '-') || ' ' || COALESCE(notified_started_at::text, '-') || ' ' || COALESCE(notified_finished_at::text, '-') FROM ansible_jobs ORDER BY id`,
		`SELECT id || ' ' || COALESCE(port::text, '-') FROM ansible_inventory_hosts ORDER BY id`,
		`SELECT ansible_job_template_id || ' ' || ansible_credential_id FROM ansible_job_template_credentials ORDER BY 1`,
		`SELECT ansible_job_id || ' ' || ansible_credential_id FROM ansible_job_credentials ORDER BY 1`,
		`SELECT name FROM schema_migration_steps ORDER BY name`,
		`SELECT version::text FROM schema_version`,
	} {
		for _, r := range scalarSlice(t, db, q) {
			b.WriteString(r + "\n")
		}
	}
	return b.String()
}

// TestKilledMigrationConverges (AC-02): a migration killed at each boundary leaves a database the
// next migration completes, with the same rows, ledger and version as an uninterrupted one.
func TestKilledMigrationConverges(t *testing.T) {
	points := []string{"in:seed", "after:" + stepNameAutoMigrate, "before-publish"}
	for _, s := range RecordedStepNames() {
		points = append(points, "in:"+s)
	}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			ref := throwaway(t)
			preMarkerSchema(t, ref)
			db := throwaway(t)
			preMarkerSchema(t, db)
			// Identical rows in both, so the comparison is row for row.
			id := uuid.New()
			for _, d := range []*gorm.DB{ref, db} {
				w := &world{org: id, project: uuid.NewSHA1(id, []byte("p")), inventory: uuid.NewSHA1(id, []byte("i")), playbook: uuid.NewSHA1(id, []byte("b")), workflow: uuid.NewSHA1(id, []byte("w")), workspace: "ws-fixed"}
				seedFixedWorld(t, d, w)
			}
			if err := Migrate(t.Context(), ref, Options{}); err != nil {
				t.Fatal(err)
			}
			killAt(t, db, point)
			if err := Migrate(t.Context(), db, Options{}); err != nil {
				t.Fatalf("migrating after the kill at %s: %v", point, err)
			}
			if got, want := businessRows(t, db), businessRows(t, ref); got != want {
				t.Fatalf("after a kill at %s the rows differ from an uninterrupted migration:\n%s\nwant:\n%s", point, got, want)
			}
		})
	}
}

// seedFixedWorld seeds w with fixed identifiers and times, so two databases hold the same rows.
func seedFixedWorld(t *testing.T, db *gorm.DB, w *world) {
	t.Helper()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	mustExec(t, db, `INSERT INTO organizations (id, name, ansible_job_retention_days, cost_estimation_enabled) VALUES (?, 'org', 30, false)`, w.org)
	mustExec(t, db, `INSERT INTO projects (id, name, organization_id) VALUES (?, 'p', ?)`, w.project, w.org)
	mustExec(t, db, `INSERT INTO workspaces (id, name, project_id, allow_destroy_plan, file_triggers_enabled, queue_all_runs, speculative_enabled, structured_run_output_enabled)
		VALUES (?, 'w', ?, true, false, false, true, true)`, w.workspace, w.project)
	mustExec(t, db, `INSERT INTO ansible_inventories (id, name, organization_id) VALUES (?, 'inv', ?)`, w.inventory, w.org)
	mustExec(t, db, `INSERT INTO ansible_inventory_hosts (id, inventory_id, name, port, enabled) VALUES (?, ?, 'host-22', 22, true)`, uuid.NewSHA1(w.org, []byte("host-22")), w.inventory)
	mustExec(t, db, `INSERT INTO ansible_inventory_hosts (id, inventory_id, name, port, enabled) VALUES (?, ?, 'host-2222', 2222, true)`, uuid.NewSHA1(w.org, []byte("host-2222")), w.inventory)
	mustExec(t, db, `INSERT INTO ansible_playbooks (id, name, project_id) VALUES (?, 'site.yml', ?)`, w.playbook, w.project)
	mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, scope) VALUES ('varset-fixed', 'v', ?, 'organization')`, w.org)
	mustExec(t, db, `INSERT INTO runs (id, workspace_id, operation, status, completed_at, created_at, updated_at) VALUES ('run-fixed', ?, 'plan_and_apply', 'applied', ?, ?, ?)`, w.workspace, at, at, at)
	mustExec(t, db, `INSERT INTO ansible_jobs (id, project_id, inventory_id, playbook_id, status, created_at, updated_at, started_at, finished_at)
		VALUES (?, ?, ?, ?, 'successful', ?, ?, ?, ?)`, uuid.NewSHA1(w.org, []byte("job")), w.project, w.inventory, w.playbook, at, at, at, at)
	// Legacy credential columns, so both credential steps are pending too.
	cred, tpl := uuid.NewSHA1(w.org, []byte("cred")), uuid.NewSHA1(w.org, []byte("tpl"))
	mustExec(t, db, `ALTER TABLE ansible_job_templates ADD COLUMN credential_id uuid`)
	mustExec(t, db, `ALTER TABLE ansible_jobs ADD COLUMN credential_id uuid`)
	mustExec(t, db, `INSERT INTO ansible_credentials (id, name, organization_id, type) VALUES (?, 'c', ?, 'machine')`, cred, w.org)
	mustExec(t, db, `INSERT INTO ansible_job_templates (id, name, project_id, inventory_id, playbook_id, credential_id) VALUES (?, 't', ?, ?, ?, ?)`, tpl, w.project, w.inventory, w.playbook, cred)
	mustExec(t, db, `UPDATE ansible_jobs SET credential_id = ?, template_id = ?`, cred, tpl)
}

// TestTerminatedSessionRollsBackItsStep (AC-03): a migrator whose session is terminated inside a
// recorded step leaves the step's rows unchanged and unrecorded, and a waiting migrator completes it.
func TestTerminatedSessionRollsBackItsStep(t *testing.T) {
	db := throwaway(t)
	preMarkerSchema(t, db)
	w := seedPreMarker(t, db)
	other := openAgain(t, db)
	observer := openAgain(t, db)

	inStep := make(chan struct{})
	hold := make(chan struct{})
	a := Options{hook: func(point string) error {
		if point == "in:"+stepQueuedAt {
			close(inStep)
			<-hold
		}
		return nil
	}}
	bLocked := make(chan struct{})
	bRelease := make(chan struct{})
	b := Options{hook: func(point string) error {
		if point == "locked" {
			close(bLocked)
			<-bRelease
		}
		return nil
	}}
	var aErr, bErr error
	var wg sync.WaitGroup
	wg.Go(func() { aErr = Migrate(t.Context(), db, a) })
	<-inStep
	pid := scalar[int](t, observer, `SELECT pid FROM pg_stat_activity WHERE application_name = ? AND datname = current_database()`, ApplicationName)
	wg.Go(func() { bErr = Migrate(t.Context(), other, b) })
	waitFor(t, "the second migrator to wait on the lock", func() bool { return lockWaiters(t, observer) == 1 })
	mustExec(t, observer, `SELECT pg_terminate_backend(?)`, pid)
	close(hold)
	<-bLocked
	if scalar[sql.NullTime](t, observer, `SELECT queued_at FROM ansible_jobs WHERE id = ?`, w.legacyJob).Valid {
		t.Error("the terminated step's update survived")
	}
	if ledger(t, observer)[stepQueuedAt] {
		t.Error("the terminated step is recorded")
	}
	close(bRelease)
	wg.Wait()
	if aErr == nil {
		t.Error("the terminated migrator reported success")
	}
	if bErr != nil {
		t.Fatalf("the waiting migrator: %v", bErr)
	}
	w.assertMarkersApplied(t, db)
}

// TestSeedOnPreviousRelease (AC-04): on the previous release's schema the queued-at and variable-set
// steps are recorded without running; the run-trigger and notification cutovers mark transitions
// older than an hour and leave newer ones pending, also after a kill and a retry; a historical destroy
// rewritten to applied never enters the run-trigger queue; a later apply does.
func TestSeedOnPreviousRelease(t *testing.T) {
	for _, killed := range []bool{false, true} {
		t.Run(fmt.Sprintf("killed=%v", killed), func(t *testing.T) {
			db := throwaway(t)
			migrateBaseline(t, db)
			w := seedWorld(t, db)
			now := time.Now()
			held := w.job(t, db, "pending", time.Time{}, time.Time{}) // queued_at NULL: held by the concurrency gate
			varset := w.variableSet(t, db)
			oldRun := w.run(t, db, "applied", "plan_and_apply", now.Add(-2*time.Hour))
			newRun := w.run(t, db, "applied", "plan_and_apply", now.Add(-10*time.Minute))
			destroy := w.run(t, db, "completed", "destroy", now.Add(-72*time.Hour))
			oldJob := w.job(t, db, "successful", now.Add(-3*time.Hour), now.Add(-2*time.Hour))
			newJob := w.job(t, db, "successful", now.Add(-2*time.Hour), now.Add(-10*time.Minute))
			oldWF := w.workflowJob(t, db, now.Add(-3*time.Hour), now.Add(-2*time.Hour))
			newWF := w.workflowJob(t, db, now.Add(-30*time.Minute), now.Add(-10*time.Minute))
			// Terminal jobs without the timestamps: one failed before it started, one stored only
			// updated_at when it errored. Both are finished for the notification worker.
			neverStarted := w.job(t, db, "failed", time.Time{}, time.Time{})
			mustExec(t, db, `UPDATE ansible_jobs SET updated_at = ? WHERE id = ?`, now.Add(-3*time.Hour), neverStarted)
			noFinish := w.job(t, db, "error", now.Add(-4*time.Hour), time.Time{})
			mustExec(t, db, `UPDATE ansible_jobs SET updated_at = ? WHERE id = ?`, now.Add(-3*time.Hour), noFinish)
			// The finish-notification worker takes only jobs launched from a template.
			tpl := w.template(t, db)
			mustExec(t, db, `UPDATE ansible_jobs SET template_id = ? WHERE id IN (?, ?, ?, ?)`, tpl, oldJob, newJob, neverStarted, noFinish)

			if killed {
				killAt(t, db, "after:"+stepNameAutoMigrate)
				// Shift every seeded time back an hour: a freshly computed cutoff would now select the
				// ten-minute rows; the stored one must not.
				for _, q := range []string{
					`UPDATE runs SET completed_at = completed_at - interval '1 hour', updated_at = updated_at - interval '1 hour'`,
					`UPDATE ansible_jobs SET started_at = started_at - interval '1 hour', finished_at = finished_at - interval '1 hour', updated_at = updated_at - interval '1 hour'`,
					`UPDATE ansible_workflow_jobs SET started_at = started_at - interval '1 hour', finished_at = finished_at - interval '1 hour'`,
				} {
					mustExec(t, db, q)
				}
				mustExec(t, db, `UPDATE schema_migration_seed SET cutover_cutoff = cutover_cutoff - interval '1 hour'`)
			}
			if err := Migrate(t.Context(), db, Options{}); err != nil {
				t.Fatal(err)
			}

			if scalar[sql.NullTime](t, db, `SELECT queued_at FROM ansible_jobs WHERE id = ?`, held).Valid {
				t.Error("the held job was released")
			}
			if scalar[bool](t, db, `SELECT global FROM variable_sets WHERE id = ?`, varset) {
				t.Error("the variable set was changed")
			}
			l := ledger(t, db)
			for _, s := range RecordedStepNames() {
				if !l[s] {
					t.Errorf("step %s is not recorded", s)
				}
			}
			unfired, err := repository.NewRunRepository(db).ListAppliedWithUnfiredTriggers(100)
			if err != nil {
				t.Fatal(err)
			}
			ids := map[string]bool{}
			for _, r := range unfired {
				ids[r.ID] = true
			}
			if ids[oldRun] || ids[destroy] || !ids[newRun] || len(ids) != 1 {
				t.Errorf("run-trigger queue = %v, want only the ten-minute apply %s", ids, newRun)
			}
			if got := scalar[string](t, db, `SELECT status FROM runs WHERE id = ?`, destroy); got != "applied" {
				t.Errorf("the legacy destroy run is %s, want applied", got)
			}
			check := func(table string, id uuid.UUID, started, finished bool) {
				t.Helper()
				var row struct{ S, F bool }
				db.Raw(`SELECT notified_started_at IS NOT NULL AS s, notified_finished_at IS NOT NULL AS f FROM `+table+` WHERE id = ?`, id).Scan(&row)
				if row.S != started || row.F != finished {
					t.Errorf("%s %s: start marked %v finish marked %v, want %v %v", table, id, row.S, row.F, started, finished)
				}
			}
			check("ansible_jobs", oldJob, true, true)
			check("ansible_jobs", newJob, true, false) // finished, so its start can never be delivered
			check("ansible_workflow_jobs", oldWF, true, true)
			check("ansible_workflow_jobs", newWF, true, false)
			check("ansible_jobs", neverStarted, true, true)
			check("ansible_jobs", noFinish, true, true)
			// The worker's own queues hold exactly the transitions within the hour.
			notifications := repository.NewAnsibleNotificationRepository(db)
			pending, err := notifications.ListPendingNotifications(t.Context(), 100)
			if err != nil {
				t.Fatal(err)
			}
			got := map[repository.AnsibleNotificationEvent][]uuid.UUID{}
			for _, p := range pending {
				got[p.Event] = append(got[p.Event], p.ID)
			}
			if jobs := got[repository.AnsibleJobFinished]; len(jobs) != 1 || jobs[0] != newJob {
				t.Errorf("finish-notification queue = %v, want only the ten-minute job %s", jobs, newJob)
			}
			if wfs := got[repository.AnsibleWorkflowJobFinished]; len(wfs) != 1 || wfs[0] != newWF {
				t.Errorf("workflow finish-notification queue = %v, want only the ten-minute workflow job %s", wfs, newWF)
			}

			// A run applied after the migration is in the queue.
			later := w.run(t, db, "applied", "plan_and_apply", time.Now())
			unfired, _ = repository.NewRunRepository(db).ListAppliedWithUnfiredTriggers(100)
			found := false
			for _, r := range unfired {
				found = found || r.ID == later
			}
			if !found {
				t.Error("a run applied after the migration is not in the run-trigger queue")
			}
			if err := Migrate(t.Context(), db, Options{}); err != nil {
				t.Fatal(err)
			}
			if scalar[sql.NullTime](t, db, `SELECT run_triggers_fired_at FROM runs WHERE id = ?`, later).Valid {
				t.Error("a second migration marked a new apply fired")
			}
		})
	}
}

var errInjected = errors.New("injected failure")

// TestFailedStepRollsBackAndRetries (AC-05): a recorded step that fails after its write rolls the write
// back, stays unrecorded and leaves the version unpublished; earlier steps stay recorded; the next
// migration runs the same step once.
func TestFailedStepRollsBackAndRetries(t *testing.T) {
	db := throwaway(t)
	preMarkerSchema(t, db)
	w := seedPreMarker(t, db)
	err := Migrate(t.Context(), db, Options{hook: func(point string) error {
		if point == "in:"+stepQueuedAt {
			return errInjected
		}
		return nil
	}})
	if !errors.Is(err, errInjected) {
		t.Fatalf("Migrate = %v, want the injected failure", err)
	}
	if scalar[sql.NullTime](t, db, `SELECT queued_at FROM ansible_jobs WHERE id = ?`, w.legacyJob).Valid {
		t.Error("the failed step's update survived")
	}
	l := ledger(t, db)
	if l[stepQueuedAt] {
		t.Error("the failed step is recorded")
	}
	if !l[stepVariableSetsGlobal] || !l[stepRunTriggersFiredAt] {
		t.Error("the steps before the failure are not recorded")
	}
	if v, _, _ := RecordedVersion(t.Context(), db); v != 0 {
		t.Errorf("published version %d after a failed migration", v)
	}
	var c counter
	if err := Migrate(t.Context(), db, Options{hook: c.hook}); err != nil {
		t.Fatal(err)
	}
	if c.get(stepQueuedAt) != 1 || c.get(stepVariableSetsGlobal) != 0 {
		t.Errorf("retry ran queued-at %d times and variable sets %d times, want 1 and 0", c.get(stepQueuedAt), c.get(stepVariableSetsGlobal))
	}
	w.assertMarkersApplied(t, db)
}

// TestRepeatMigrationKeepsState (AC-08 at the package level): a second migration leaves the
// catalogue, rows, ledger and version as they were, with only migrated_at advanced.
func TestRepeatMigrationKeepsState(t *testing.T) {
	db := throwaway(t)
	mustExec(t, db, `DROP EXTENSION "uuid-ossp"`)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if !scalar[bool](t, db, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'uuid-ossp')`) {
		t.Fatal("the migration did not create uuid-ossp")
	}
	w := seedWorld(t, db)
	w.run(t, db, "applied", "plan_and_apply", time.Now())
	cat, rows := dumpCatalogue(t, db), businessRows(t, db)
	first := scalar[time.Time](t, db, `SELECT migrated_at FROM schema_version`)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if dumpCatalogue(t, db) != cat || businessRows(t, db) != rows {
		t.Error("a repeated migration changed the catalogue or rows")
	}
	if !scalar[time.Time](t, db, `SELECT migrated_at FROM schema_version`).After(first) {
		t.Error("migrated_at did not advance")
	}
}

// TestNewerVersionIsRefusedFirst (AC-06 at the package level): a database at a newer published or
// in-progress version is refused before anything changes.
func TestNewerVersionIsRefusedFirst(t *testing.T) {
	for _, col := range []string{"version", "in_progress_version"} {
		t.Run(col, func(t *testing.T) {
			db := throwaway(t)
			if err := Migrate(t.Context(), db, Options{}); err != nil {
				t.Fatal(err)
			}
			mustExec(t, db, `UPDATE schema_version SET `+col+` = ?`, baseVersion+1)
			before := dumpCatalogue(t, db) + businessRows(t, db)
			err := Migrate(t.Context(), db, Options{})
			var newer *NewerVersionError
			if !errors.As(err, &newer) || !strings.Contains(err.Error(), fmt.Sprint(baseVersion+1)) || !strings.Contains(err.Error(), fmt.Sprint(baseVersion)) {
				t.Fatalf("Migrate = %v, want a refusal naming both versions", err)
			}
			if dumpCatalogue(t, db)+businessRows(t, db) != before {
				t.Error("the refused migration changed the database")
			}
		})
	}
}

// TestStateHistoryNeverDropped (AC-14): state_data is never dropped; a version killed mid
// materialization is untouched; failures leave versions as they are; materialized IDs stay stable.
func TestStateHistoryNeverDropped(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	w := seedWorld(t, db)
	mustExec(t, db, `ALTER TABLE state_versions ADD COLUMN state_data jsonb`)
	valid := `{"outputs":{"o":{"value":"v","type":"string"}},"resources":[{"mode":"managed","type":"null_resource","name":"r","provider":"provider[\"registry.opentofu.org/hashicorp/null\"]","instances":[{"attributes":{"id":"1"}}]}]}`
	versions := map[string]string{"sv-valid": valid, "sv-bad": `"not an object"`, "sv-partial": valid, "sv-empty": `{"outputs":{},"resources":[]}`}
	i := 0
	for id, data := range versions {
		i++
		mustExec(t, db, `INSERT INTO state_versions (id, workspace_id, version, state_data) VALUES (?, ?, ?, ?::jsonb)`, id, w.workspace, i, data)
	}
	mustExec(t, db, `INSERT INTO state_version_outputs (id, state_version_id, name, value, type) VALUES ('wsout-partial', 'sv-partial', 'o', '"v"', 'string')`)

	rawBefore := scalarSlice(t, db, `SELECT id || ' ' || state_data::text FROM state_versions ORDER BY id`)
	// The populated version's materialization is killed inside its transaction, after its writes.
	killAt(t, db, "in:state_version:sv-valid")
	if n := scalar[int](t, db, `SELECT count(*) FROM state_version_outputs WHERE state_version_id <> 'sv-partial'`) + scalar[int](t, db, `SELECT count(*) FROM state_version_resources`); n != 0 {
		t.Errorf("%d rows of a killed materialization survived", n)
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if !scalar[bool](t, db, `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'state_versions' AND column_name = 'state_data')`) {
		t.Fatal("state_data was dropped")
	}
	if raw := scalarSlice(t, db, `SELECT id || ' ' || state_data::text FROM state_versions ORDER BY id`); strings.Join(raw, "\n") != strings.Join(rawBefore, "\n") {
		t.Error("the legacy state_data values changed")
	}
	rows := func(id string) string {
		return fmt.Sprintf("%v %v",
			scalarSlice(t, db, `SELECT name FROM state_version_outputs WHERE state_version_id = ? ORDER BY name`, id),
			scalarSlice(t, db, `SELECT type || '.' || name FROM state_version_resources WHERE state_version_id = ? ORDER BY 1`, id))
	}
	for id, want := range map[string]string{
		"sv-valid":   "[o] [null_resource.r]", // fully materialized
		"sv-bad":     "[] []",                 // unparseable: untouched
		"sv-partial": "[o] []",                // an older release's partial version: untouched
		"sv-empty":   "[] []",                 // a valid empty state has nothing to project
	} {
		if got := rows(id); got != want {
			t.Errorf("%s materialized rows = %s, want %s", id, got, want)
		}
	}
	materialized := func() string {
		return strings.Join(scalarSlice(t, db, `SELECT 'o ' || id::text FROM state_version_outputs UNION ALL SELECT 'r ' || id::text FROM state_version_resources ORDER BY 1`), ",")
	}
	ids := materialized()
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if materialized() != ids {
		t.Error("a later migration rewrote materialized output or resource IDs")
	}
}

// TestCredentialStepsRollBackAndKeepColumns (AC-15): neither legacy credential column is dropped; a
// failing credential step rolls back its own copies while earlier committed steps stay; a job with a
// credential set keeps exactly its set.
func TestCredentialStepsRollBackAndKeepColumns(t *testing.T) {
	for _, failing := range []string{stepTemplateCredentialSets, stepJobCredentialSets} {
		t.Run(failing, func(t *testing.T) {
			db := throwaway(t)
			migrateBaseline(t, db)
			w := seedWorld(t, db)
			mustExec(t, db, `ALTER TABLE ansible_job_templates ADD COLUMN credential_id uuid`)
			mustExec(t, db, `ALTER TABLE ansible_jobs ADD COLUMN credential_id uuid`)
			legacy, curated, changed := w.credential(t, db, "machine"), w.credential(t, db, "vault"), w.credential(t, db, "cloud")
			tpl := w.template(t, db)
			mustExec(t, db, `UPDATE ansible_job_templates SET credential_id = ? WHERE id = ?`, legacy, tpl)
			mustExec(t, db, `INSERT INTO ansible_job_template_credentials VALUES (?, ?)`, tpl, changed) // the template changed since
			bare := w.job(t, db, "successful", time.Now().Add(-time.Hour), time.Now())
			mustExec(t, db, `UPDATE ansible_jobs SET credential_id = ?, template_id = ? WHERE id = ?`, legacy, tpl, bare)
			kept := w.job(t, db, "successful", time.Now().Add(-time.Hour), time.Now())
			mustExec(t, db, `UPDATE ansible_jobs SET credential_id = ?, template_id = ? WHERE id = ?`, legacy, tpl, kept)
			mustExec(t, db, `INSERT INTO ansible_job_credentials VALUES (?, ?)`, kept, curated)

			err := Migrate(t.Context(), db, Options{hook: func(point string) error {
				if point == "in:"+failing {
					return errInjected
				}
				return nil
			}})
			if !errors.Is(err, errInjected) {
				t.Fatalf("Migrate = %v, want the injected failure", err)
			}
			tplRows := scalar[int](t, db, `SELECT count(*) FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?`, tpl)
			jobRows := scalar[int](t, db, `SELECT count(*) FROM ansible_job_credentials WHERE ansible_job_id = ?`, bare)
			l := ledger(t, db)
			switch failing {
			case stepTemplateCredentialSets:
				if tplRows != 1 || l[failing] {
					t.Errorf("the failed template step left %d template rows, recorded %v", tplRows, l[failing])
				}
			case stepJobCredentialSets:
				if tplRows != 2 || !l[stepTemplateCredentialSets] {
					t.Errorf("the committed template step did not survive: %d rows, recorded %v", tplRows, l[stepTemplateCredentialSets])
				}
				if jobRows != 0 || l[failing] {
					t.Errorf("the failed job step left %d job rows, recorded %v", jobRows, l[failing])
				}
			}
			checkLegacy := func(stage string) {
				t.Helper()
				if got := scalarSlice(t, db, `SELECT credential_id::text FROM ansible_job_templates WHERE id = ?`, tpl); len(got) != 1 || got[0] != legacy.String() {
					t.Errorf("%s: the template's legacy credential_id = %v, want %s", stage, got, legacy)
				}
				if got := scalarSlice(t, db, `SELECT DISTINCT credential_id::text FROM ansible_jobs WHERE id IN (?, ?)`, bare, kept); len(got) != 1 || got[0] != legacy.String() {
					t.Errorf("%s: the jobs' legacy credential_id = %v, want %s", stage, got, legacy)
				}
			}
			checkLegacy("after the failure")
			var c counter
			if err := Migrate(t.Context(), db, Options{hook: c.hook}); err != nil {
				t.Fatal(err)
			}
			checkLegacy("after the retry")
			wantTemplate := []string{legacy.String(), changed.String()}
			slices.Sort(wantTemplate)
			if got := scalarSlice(t, db, `SELECT ansible_credential_id::text FROM ansible_job_template_credentials WHERE ansible_job_template_id = ? ORDER BY 1`, tpl); !slices.Equal(got, wantTemplate) {
				t.Errorf("the template's credential set after the retry = %v, want %v", got, wantTemplate)
			}
			if failing == stepJobCredentialSets && c.get(stepTemplateCredentialSets) != 0 {
				t.Error("the committed template step ran again")
			}
			if got := scalarSlice(t, db, `SELECT ansible_credential_id::text FROM ansible_job_credentials WHERE ansible_job_id = ?`, bare); len(got) != 1 || got[0] != legacy.String() {
				t.Errorf("the bare job's set = %v, want only its own legacy credential", got)
			}
			if got := scalarSlice(t, db, `SELECT ansible_credential_id::text FROM ansible_job_credentials WHERE ansible_job_id = ?`, kept); len(got) != 1 || got[0] != curated.String() {
				t.Errorf("the job with a set now has %v, want exactly its own set", got)
			}
			for _, table := range []string{"ansible_job_templates", "ansible_jobs"} {
				if !scalar[bool](t, db, `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = ? AND column_name = 'credential_id')`, table) {
					t.Errorf("%s.credential_id was dropped", table)
				}
			}
		})
	}
}

// TestLegacyColumnInAnotherSchemaIsIgnored (AC-15): a legacy credential column in another schema on
// the search path triggers no copy.
func TestLegacyColumnInAnotherSchemaIsIgnored(t *testing.T) {
	db := throwaway(t)
	mustExec(t, db, `CREATE SCHEMA legacy_other`)
	mustExec(t, db, `CREATE TABLE legacy_other.ansible_jobs (id uuid, credential_id uuid)`)
	mustExec(t, db, fmt.Sprintf(`ALTER DATABASE %q SET search_path TO public, legacy_other`, scalar[string](t, db, `SELECT current_database()`)))
	fresh := openAgain(t, db) // new connections pick up the search path
	if got := scalar[string](t, fresh, `SHOW search_path`); !strings.Contains(got, "legacy_other") {
		t.Fatalf("search_path = %q", got)
	}
	if err := Migrate(t.Context(), fresh, Options{}); err != nil {
		t.Fatalf("a legacy column in another schema broke the migration: %v", err)
	}
}

// TestSkipUnversioned (AC-17 at the package level): SkipUnversioned leaves a database without a
// published version untouched, also one with an empty version table, and migrates a versioned one.
func TestSkipUnversioned(t *testing.T) {
	t.Run("empty database", func(t *testing.T) {
		db := throwaway(t)
		before := dumpCatalogue(t, db)
		if err := Migrate(t.Context(), db, Options{SkipUnversioned: true}); !errors.Is(err, ErrSkippedUnversioned) {
			t.Fatalf("Migrate = %v, want ErrSkippedUnversioned", err)
		}
		if dumpCatalogue(t, db) != before {
			t.Error("the skipped migration changed the database")
		}
	})
	t.Run("empty version table", func(t *testing.T) {
		db := throwaway(t)
		mustExec(t, db, createVersionTable)
		before := dumpCatalogue(t, db)
		if err := Migrate(t.Context(), db, Options{SkipUnversioned: true}); !errors.Is(err, ErrSkippedUnversioned) {
			t.Fatalf("Migrate = %v, want ErrSkippedUnversioned", err)
		}
		if dumpCatalogue(t, db) != before {
			t.Error("the skipped migration changed the database")
		}
	})
	t.Run("migration started but never published", func(t *testing.T) {
		db := throwaway(t)
		killAt(t, db, "in-progress")
		before := dumpCatalogue(t, db)
		if err := Migrate(t.Context(), db, Options{SkipUnversioned: true}); !errors.Is(err, ErrSkippedUnversioned) {
			t.Fatalf("Migrate = %v, want ErrSkippedUnversioned", err)
		}
		if dumpCatalogue(t, db) != before {
			t.Error("the skipped migration changed the database")
		}
	})
	t.Run("versioned database", func(t *testing.T) {
		db := throwaway(t)
		if err := Migrate(t.Context(), db, Options{}); err != nil {
			t.Fatal(err)
		}
		if err := Migrate(t.Context(), db, Options{SkipUnversioned: true}); err != nil {
			t.Fatalf("Migrate on a versioned database = %v", err)
		}
	})
}

// TestSessionLeavesNothingBehind (AC-18): after success, failure or cancellation while waiting, no
// migrating session, lock or session setting remains; a recorded step whose checkpoint runs on a
// session that does not hold the lock fails before it writes.
func TestSessionLeavesNothingBehind(t *testing.T) {
	db := throwaway(t)
	observer := openAgain(t, db)
	keepalive := func() string {
		t.Helper()
		var v string
		if err := db.Raw(`SHOW tcp_keepalives_idle`).Scan(&v).Error; err != nil || v == "" {
			t.Fatalf("reading tcp_keepalives_idle from the pool: %q, %v", v, err)
		}
		return v
	}
	poolDefault := keepalive()
	clean := func(stage string) {
		t.Helper()
		// The server ends a discarded session when it sees the socket close, which can take a moment.
		waitFor(t, stage+": the migrating session to end", func() bool {
			return scalar[int](t, observer, `SELECT count(*) FROM pg_stat_activity WHERE application_name = ? AND datname = current_database()`, ApplicationName) == 0
		})
		if n := scalar[int](t, observer, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid <> pg_backend_pid()
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
			AND ((classid::bigint << 32) | objid::bigint) = hashtextextended(?, 0)`, lockKey); n != 0 {
			t.Errorf("%s: %d migration lock holds or requests remain", stage, n)
		}
		if got := keepalive(); got != poolDefault {
			t.Errorf("%s: a pool connection has tcp_keepalives_idle %s, want the pool's %s", stage, got, poolDefault)
		}
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	clean("after success")
	if err := Migrate(t.Context(), db, Options{hook: func(p string) error {
		if p == "after:"+stepNameAutoMigrate {
			return errInjected
		}
		return nil
	}}); !errors.Is(err, errInjected) {
		t.Fatalf("Migrate = %v, want the injected failure", err)
	}
	clean("after a failure")

	// The observer holds the lock, so the migration waits until its context is cancelled.
	mustExec(t, observer, `SELECT pg_advisory_lock(hashtextextended(?, 0))`, lockKey)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Migrate(ctx, db, Options{}) }()
	waitFor(t, "the migration to wait", func() bool { return lockWaiters(t, observer) == 1 })
	cancel()
	if err := <-done; err == nil {
		t.Fatal("a cancelled migration reported success")
	}
	waitFor(t, "the cancelled migration's session to end", func() bool {
		return scalar[int](t, observer, `SELECT count(*) FROM pg_stat_activity WHERE application_name = ? AND datname = current_database()`, ApplicationName) == 0
	})
	mustExec(t, observer, `SELECT pg_advisory_unlock(hashtextextended(?, 0))`, lockKey)
	clean("after cancellation")
}

// TestCheckpointRefusesASessionWithoutTheLock (AC-18): when a recorded step's transaction would run on
// a session that does not hold the lock, as behind a transaction-mode pooler, its checkpoint fails
// before the step writes, and nothing is recorded.
func TestCheckpointRefusesASessionWithoutTheLock(t *testing.T) {
	db := throwaway(t)
	preMarkerSchema(t, db)
	w := seedPreMarker(t, db)
	err := Migrate(t.Context(), db, Options{connHook: func(point string, conn *gorm.DB) error {
		if point == "before:"+stepQueuedAt {
			// The migrating session gives up the lock, so the step's real checkpoint finds it missing.
			return conn.Exec(`SELECT pg_advisory_unlock(hashtextextended(?, 0))`, lockKey).Error
		}
		return nil
	}})
	if !errors.Is(err, ErrSessionAffinity) {
		t.Fatalf("Migrate = %v, want ErrSessionAffinity", err)
	}
	if scalar[sql.NullTime](t, db, `SELECT queued_at FROM ansible_jobs WHERE id = ?`, w.legacyJob).Valid {
		t.Error("the step wrote despite its failed checkpoint")
	}
	if ledger(t, db)[stepQueuedAt] {
		t.Error("the step is recorded despite its failed checkpoint")
	}
}

// TestInProgressComesBeforeTheLedger (#1119 R-4 F-05): a migration killed right after recording its
// version as started has created no ledger, and an older binary is already refused.
func TestInProgressComesBeforeTheLedger(t *testing.T) {
	db := throwaway(t)
	killAtVersion(t, db, "in-progress", fmt.Sprint(baseVersion+1))
	if scalar[bool](t, db, `SELECT to_regclass('schema_migration_steps') IS NOT NULL`) {
		t.Error("the ledger exists before the in-progress version")
	}
	if p, ip, err := RecordedVersion(t.Context(), db); err != nil || p != 0 || ip != baseVersion+1 {
		t.Fatalf("RecordedVersion = %d, %d, %v; want 0 and %d", p, ip, err, baseVersion+1)
	}
	var newer *NewerVersionError
	if err := Migrate(t.Context(), db, Options{}); !errors.As(err, &newer) || newer.Database != baseVersion+1 {
		t.Fatalf("Migrate at version %d = %v, want the refusal", baseVersion, err)
	}
}
