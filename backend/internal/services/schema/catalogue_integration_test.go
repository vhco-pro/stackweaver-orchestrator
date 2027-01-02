// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

var update = flag.Bool("update", false, "rewrite testdata/catalogue.golden")

// dumpCatalogue is a normalized description of the schema in the session's current schema: every
// column's type, nullability and default, every index and constraint definition, the installed
// extensions and the recorded step names in order.
func dumpCatalogue(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var b strings.Builder
	var cols []struct {
		TableName, ColumnName, Type, IsNullable string
		ColumnDefault                           *string
	}
	if err := db.Raw(`SELECT table_name, column_name, format_type(a.atttypid, a.atttypmod) AS type, c.is_nullable, c.column_default
		FROM information_schema.columns c
		JOIN pg_attribute a ON a.attrelid = (quote_ident(c.table_schema) || '.' || quote_ident(c.table_name))::regclass AND a.attname = c.column_name
		WHERE c.table_schema = current_schema()
		ORDER BY table_name, column_name`).Scan(&cols).Error; err != nil {
		t.Fatalf("dumping columns: %v", err)
	}
	for _, c := range cols {
		def := ""
		if c.ColumnDefault != nil {
			def = " default " + *c.ColumnDefault
		}
		fmt.Fprintf(&b, "column %s.%s %s nullable=%s%s\n", c.TableName, c.ColumnName, c.Type, c.IsNullable, def)
	}
	for _, ix := range scalarSlice(t, db, `SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() ORDER BY tablename, indexname`) {
		fmt.Fprintf(&b, "index %s\n", ix)
	}
	for _, c := range scalarSlice(t, db, `SELECT conrelid::regclass::text || ' ' || conname || ' ' || pg_get_constraintdef(oid)
		FROM pg_constraint WHERE connamespace = current_schema()::regnamespace ORDER BY conrelid::regclass::text, conname`) {
		fmt.Fprintf(&b, "constraint %s\n", c)
	}
	for _, trigger := range scalarSlice(t, db, `SELECT pg_get_triggerdef(t.oid)
		FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
		WHERE c.relnamespace = current_schema()::regnamespace AND NOT t.tgisinternal
		ORDER BY c.relname, t.tgname`) {
		fmt.Fprintf(&b, "trigger %s\n", trigger)
	}
	for _, e := range scalarSlice(t, db, `SELECT extname FROM pg_extension ORDER BY extname`) {
		fmt.Fprintf(&b, "extension %s\n", e)
	}
	for _, s := range RecordedStepNames() {
		fmt.Fprintf(&b, "step %s\n", s)
	}
	return b.String()
}

// catalogues are the two dumps the golden file holds: an empty database after Migrate, and the
// previous release's schema after Migrate, which shows a drop or retirement a fresh database never has.
func catalogues(t *testing.T) (fresh, upgraded string) {
	t.Helper()
	a := throwaway(t)
	if err := Migrate(t.Context(), a, Options{}); err != nil {
		t.Fatalf("migrating an empty database: %v", err)
	}
	b := throwaway(t)
	migrateBaseline(t, b)
	if err := Migrate(t.Context(), b, Options{}); err != nil {
		t.Fatalf("migrating the previous release's schema: %v", err)
	}
	return dumpCatalogue(t, a), dumpCatalogue(t, b)
}

func goldenText(version int, inputs, fresh, upgraded string) string {
	return fmt.Sprintf("version: %d\ninputs: %s\nbaseline: %s\n== fresh\n%s== upgraded\n%s", version, inputs, baselineCoreTag, fresh, upgraded)
}

// TestCatalogueGolden (AC-07): the catalogue Migrate produces, fresh and upgraded, is the one the
// golden file records at this release's schema version.
func TestCatalogueGolden(t *testing.T) {
	fresh, upgraded := catalogues(t)
	want := goldenText(baseVersion, inputsDigest(t), fresh, upgraded)
	if *update {
		if err := os.WriteFile(goldenPath, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	_, gotBody, _ := strings.Cut(string(got), "== fresh")
	_, wantBody, _ := strings.Cut(want, "== fresh")
	if gotBody != wantBody {
		t.Fatalf("the migrated catalogue differs from %s: rerun with -update and raise baseVersion", goldenPath)
	}
}

// TestCatalogueDumpSeesHandwrittenChanges (AC-07): the dump changes with a handwritten index, a
// column drop and an FK rule change, so none of them can pass the golden comparison unnoticed.
func TestCatalogueDumpSeesHandwrittenChanges(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	base := dumpCatalogue(t, db)
	for _, change := range []string{
		`CREATE INDEX sw_schema_test_idx ON runs (created_at)`,
		`ALTER TABLE ansible_jobs DROP COLUMN playbook_name`,
	} {
		mustExec(t, db, change)
		after := dumpCatalogue(t, db)
		if after == base {
			t.Errorf("the dump did not change after %s", change)
		}
		base = after
	}
	var fk struct{ Table, Name, Def string }
	if err := db.Raw(`SELECT conrelid::regclass::text AS table, conname AS name, pg_get_constraintdef(oid) AS def
		FROM pg_constraint WHERE contype = 'f' AND connamespace = current_schema()::regnamespace
		  AND pg_get_constraintdef(oid) LIKE '%ON DELETE CASCADE%' LIMIT 1`).Scan(&fk).Error; err != nil || fk.Name == "" {
		t.Fatalf("finding a cascading foreign key: %v", err)
	}
	mustExec(t, db, fmt.Sprintf(`ALTER TABLE %s DROP CONSTRAINT %q`, fk.Table, fk.Name))
	mustExec(t, db, fmt.Sprintf(`ALTER TABLE %s ADD CONSTRAINT %q %s`, fk.Table, fk.Name, strings.Replace(fk.Def, "ON DELETE CASCADE", "ON DELETE RESTRICT", 1)))
	if dumpCatalogue(t, db) == base {
		t.Errorf("the dump did not change after an FK delete rule change on %s", fk.Name)
	}
}

func TestMigrationAddsRunEngineVersion(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	if db.Migrator().HasColumn("runs", "engine_version") {
		t.Fatal("baseline already has runs.engine_version")
	}
	w := seedWorld(t, db)
	completed := w.run(t, db, "applied", "plan_and_apply", time.Now())
	pending := w.run(t, db, "pending", "plan_only", time.Time{})
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{completed, pending} {
		var got string
		if err := db.Raw("SELECT engine_version FROM runs WHERE id = ?", id).Row().Scan(&got); err != nil {
			t.Fatalf("reading the migrated run %s: %v", id, err)
		}
		if got != "" {
			t.Errorf("run %s has engine version %q, want an empty decision", id, got)
		}
	}
}

func TestSavedPlanStorage(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	w := seedWorld(t, db)
	version := models.ConfigurationVersion{WorkspaceID: w.workspace, Status: models.ConfigurationVersionStatusUploaded}
	if err := db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	run := models.Run{
		WorkspaceID: w.workspace, ConfigurationVersionID: &version.ID,
		Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPending,
	}
	if err := db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	if scalar[bool](t, db, "SELECT provisional FROM configuration_versions WHERE id = ?", version.ID) ||
		scalar[bool](t, db, "SELECT save_plan FROM runs WHERE id = ?", run.ID) {
		t.Fatal("ordinary configuration versions and runs must default to false")
	}
	version.Provisional = true
	run.SavePlan = true
	run.Status = models.RunStatusPlannedAndSaved
	if err := db.Save(&version).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Save(&run).Error; err != nil {
		t.Fatal(err)
	}
	var reloadedVersion models.ConfigurationVersion
	if err := db.Take(&reloadedVersion, "id = ?", version.ID).Error; err != nil {
		t.Fatal(err)
	}
	var reloadedRun models.Run
	if err := db.Take(&reloadedRun, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !reloadedVersion.Provisional || !reloadedRun.SavePlan {
		t.Fatal("saved plan and provisional flags did not round-trip")
	}
	if reloadedRun.Status != models.RunStatusPlannedAndSaved || !reloadedRun.Status.IsNonFinal() {
		t.Fatalf("reloaded run has status %q, want a non-final saved plan", reloadedRun.Status)
	}
	savedAt := time.Now().UTC().Truncate(time.Microsecond)
	run.PlannedAndSavedAt = &savedAt
	if err := db.Save(&run).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Take(&reloadedRun, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got := reloadedRun.PlannedAndSavedAt; got == nil || !got.Equal(savedAt) {
		t.Errorf("reloaded planned_and_saved_at = %v, want %v", got, savedAt)
	}
}

func TestWorkspaceRunQueueIndex(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for the workspace queue index proof")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	var index struct {
		Valid      bool
		Definition string
	}
	err = db.Raw(`SELECT i.indisvalid AS valid, pg_get_indexdef(i.indexrelid) AS definition
		FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		WHERE c.relnamespace = current_schema()::regnamespace AND c.relname = 'idx_runs_workspace_queue'`).Scan(&index).Error
	if err != nil || !index.Valid || !strings.Contains(index.Definition, "(workspace_id, created_at, id) WHERE") {
		t.Fatalf("workspace queue index = %+v, %v, want a valid partial ordering index", index, err)
	}
}
