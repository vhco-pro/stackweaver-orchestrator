// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestBackfillJobPlaybookNamesConverges: the playbook name backfill runs on every start, so a start
// that stopped after the column was added but before the backfill ran is completed by the next one,
// and it never changes a name a job already has.
func TestBackfillJobPlaybookNamesConverges(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("opening the test database: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrating: %v", err)
	}
	// The backfill updates every matching job in the database, so the whole test runs in one
	// transaction that is rolled back: neither its fixtures nor any row the backfill touches outside
	// them survive, whichever database TEST_DATABASE_URL names.
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatalf("beginning the test transaction: %v", tx.Error)
	}
	t.Cleanup(func() { tx.Rollback() })
	db = tx
	create := func(v any, table string, id uuid.UUID) {
		t.Helper()
		if err := db.Create(v).Error; err != nil {
			t.Fatalf("creating %s: %v", table, err)
		}
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "backfill-org-" + sfx}
	create(org, "organizations", org.ID)
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "backfill-proj-" + sfx}
	create(project, "projects", project.ID)
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, Name: "backfill-inv-" + sfx, Type: models.InventoryTypeStatic}
	create(inv, "ansible_inventories", inv.ID)
	pb := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project.ID, Name: "site-" + sfx}
	create(pb, "ansible_playbooks", pb.ID)
	job := func(playbook *uuid.UUID, name string) uuid.UUID {
		j := &models.AnsibleJob{ID: uuid.New(), ProjectID: project.ID, InventoryID: inv.ID, PlaybookID: playbook, PlaybookName: name, Status: models.AnsibleJobStatusSuccessful}
		create(j, "ansible_jobs", j.ID)
		return j.ID
	}
	missed := job(&pb.ID, "")    // created before the column, left unfilled by an interrupted start
	named := job(&pb.ID, "kept") // already named at launch
	adhoc := job(nil, "")        // no playbook to take a name from
	nameOf := func(id uuid.UUID) string {
		t.Helper()
		var n string
		if err := db.Raw("SELECT COALESCE(playbook_name, '') FROM ansible_jobs WHERE id = ?", id).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The column already exists here, as after an interrupted start: the backfill must still run.
	if err := backfillJobPlaybookNames(db); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if got := nameOf(missed); got != pb.Name {
		t.Errorf("a job the interrupted start left unnamed has %q, want %q", got, pb.Name)
	}
	if got := nameOf(named); got != "kept" {
		t.Errorf("an already named job has %q, want it unchanged", got)
	}
	if got := nameOf(adhoc); got != "" {
		t.Errorf("a job with no playbook has %q, want no name", got)
	}

	// A later start finds nothing to do: a renamed playbook does not rename jobs that have a name.
	if err := db.Exec("UPDATE ansible_playbooks SET name = ? WHERE id = ?", "renamed-"+sfx, pb.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := backfillJobPlaybookNames(db); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if got := nameOf(missed); got != pb.Name {
		t.Errorf("after a rename a second start changed the job's name to %q, want %q", got, pb.Name)
	}
}

// TestBackfillJobPlaybookNamesReportsFailure: a backfill that cannot run returns its error, so startup
// stops and the next start retries it instead of serving with names still missing.
func TestBackfillJobPlaybookNamesReportsFailure(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("opening the test database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := backfillJobPlaybookNames(db); err == nil {
		t.Fatal("the backfill reported no error on a closed connection, want the failure returned")
	}
}
