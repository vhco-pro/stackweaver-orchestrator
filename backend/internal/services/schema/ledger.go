// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// The ledger tables are created here, not by models, so models.AllModels, models.MissingSchema and
// the test fixture stay unaware of them.
const (
	createStepsTable = `CREATE TABLE IF NOT EXISTS schema_migration_steps (
		name text PRIMARY KEY,
		applied_at timestamptz NOT NULL DEFAULT now())`
	createVersionTable = `CREATE TABLE IF NOT EXISTS schema_version (
		id smallint PRIMARY KEY CHECK (id = 1),
		version integer NOT NULL DEFAULT 0,
		in_progress_version integer NOT NULL DEFAULT 0,
		migrated_at timestamptz)`
	createSeedTable = `CREATE TABLE IF NOT EXISTS schema_migration_seed (
		id smallint PRIMARY KEY CHECK (id = 1),
		cutover_cutoff timestamptz NOT NULL,
		run_triggers_bounded boolean NOT NULL,
		notifications_bounded boolean NOT NULL)`
)

// tableExists reports whether table exists in the session's current schema.
func tableExists(db *gorm.DB, table string) (bool, error) {
	var exists bool
	err := db.Raw(`SELECT EXISTS (SELECT 1 FROM information_schema.tables
		WHERE table_schema = current_schema() AND table_name = ?)`, table).Scan(&exists).Error
	if err != nil {
		return false, fmt.Errorf("looking up table %s: %w", table, err)
	}
	return exists, nil
}

// columnExists reports whether table.column exists in the session's current schema.
func columnExists(db *gorm.DB, table, column string) (bool, error) {
	var exists bool
	err := db.Raw(`SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?)`, table, column).Scan(&exists).Error
	if err != nil {
		return false, fmt.Errorf("looking up column %s.%s: %w", table, column, err)
	}
	return exists, nil
}

// RecordedVersion returns the database's published schema version and the highest version that
// started migrating it. Both are 0 when schema_version is missing or has no row, which is the state
// of a database no gated release has finished migrating.
func RecordedVersion(ctx context.Context, db *gorm.DB) (published, inProgress int, err error) {
	db = db.WithContext(ctx)
	exists, err := tableExists(db, "schema_version")
	if err != nil || !exists {
		return 0, 0, err
	}
	var row struct {
		Version           int
		InProgressVersion int
	}
	res := db.Raw(`SELECT version, in_progress_version FROM schema_version WHERE id = 1`).Scan(&row)
	if res.Error != nil {
		return 0, 0, fmt.Errorf("reading the schema version: %w", res.Error)
	}
	return row.Version, row.InProgressVersion, nil
}

// seedState is the row the first start with the ledger writes: the fixed cutoff and the mode of the two
// cutovers it reruns, so a retry after a kill decides exactly as the first attempt did.
type seedState struct {
	CutoverCutoff        time.Time
	RunTriggersBounded   bool
	NotificationsBounded bool
}

func readSeed(db *gorm.DB) (seedState, error) {
	var s seedState
	res := db.Raw(`SELECT cutover_cutoff, run_triggers_bounded, notifications_bounded
		FROM schema_migration_seed WHERE id = 1`).Scan(&s)
	if res.Error != nil {
		return s, fmt.Errorf("reading the migration seed: %w", res.Error)
	}
	return s, nil
}

func appliedSteps(db *gorm.DB) (map[string]bool, error) {
	var names []string
	if err := db.Raw(`SELECT name FROM schema_migration_steps`).Scan(&names).Error; err != nil {
		return nil, fmt.Errorf("reading the migration ledger: %w", err)
	}
	applied := make(map[string]bool, len(names))
	for _, n := range names {
		applied[n] = true
	}
	return applied, nil
}

func recordStep(tx *gorm.DB, name string) error {
	if err := tx.Exec(`INSERT INTO schema_migration_steps (name) VALUES (?) ON CONFLICT (name) DO NOTHING`, name).Error; err != nil {
		return fmt.Errorf("recording migration step %s: %w", name, err)
	}
	return nil
}

// ensureLedger creates the ledger tables and, when the steps table did not exist yet, seeds it in the
// same transaction: a crash before the commit leaves nothing, so the next start seeds identically.
// at is the migration's test hook; seeding calls it before the seed commits.
func ensureLedger(conn *gorm.DB, at func(point string) error) error {
	existed, err := tableExists(conn, "schema_migration_steps")
	if err != nil {
		return err
	}
	return conn.Transaction(func(tx *gorm.DB) error {
		for _, ddl := range []string{createStepsTable, createSeedTable} {
			if err := tx.Exec(ddl).Error; err != nil {
				return fmt.Errorf("creating the migration ledger: %w", err)
			}
		}
		if existed {
			return nil
		}
		if err := seedLedger(tx); err != nil {
			return err
		}
		return at("in:seed")
	})
}

// seedLedger records the steps an earlier release already completed. The queued-at and variable-set
// cutovers cannot be told apart from a skipped one, and rerunning them would damage rows created
// since, so a present marker column counts as done. A legacy credential column that is already gone was
// copied and dropped by an earlier release. The run-trigger and notification cutovers are never seeded:
// they run in their bounded form when their column already exists.
func seedLedger(tx *gorm.DB) error {
	probe := func(table, column string) (bool, error) { return columnExists(tx, table, column) }
	seed := []struct {
		step, table, column string
		whenPresent         bool
	}{
		{stepQueuedAt, "ansible_jobs", "queued_at", true},
		{stepVariableSetsGlobal, "variable_sets", "global", true},
		{stepTemplateCredentialSets, "ansible_job_templates", "credential_id", false},
		{stepJobCredentialSets, "ansible_jobs", "credential_id", false},
	}
	for _, s := range seed {
		present, err := probe(s.table, s.column)
		if err != nil {
			return err
		}
		if present == s.whenPresent {
			if err := recordStep(tx, s.step); err != nil {
				return err
			}
		}
	}
	runTriggers, err := probe("runs", "run_triggers_fired_at")
	if err != nil {
		return err
	}
	notifications, err := probe("ansible_jobs", "notified_finished_at")
	if err != nil {
		return err
	}
	if err := tx.Exec(`INSERT INTO schema_migration_seed (id, cutover_cutoff, run_triggers_bounded, notifications_bounded)
		VALUES (1, now() - interval '1 hour', ?, ?)`, runTriggers, notifications).Error; err != nil {
		return fmt.Errorf("recording the migration seed: %w", err)
	}
	return nil
}

// markInProgress creates the version table when missing and records version as started, in one
// transaction: the only DDL of a migration that precedes its in-progress version.
func markInProgress(conn *gorm.DB, version int) error {
	return conn.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(createVersionTable).Error; err != nil {
			return fmt.Errorf("creating the schema version table: %w", err)
		}
		err := tx.Exec(`INSERT INTO schema_version (id, in_progress_version) VALUES (1, ?)
			ON CONFLICT (id) DO UPDATE SET in_progress_version = GREATEST(schema_version.in_progress_version, EXCLUDED.in_progress_version)`,
			version).Error
		if err != nil {
			return fmt.Errorf("recording the migration in progress: %w", err)
		}
		return nil
	})
}

// publish records version as the database's schema version, in a transaction that first checks the
// session still holds the migration lock.
func publish(conn *gorm.DB, version int) error {
	return conn.Transaction(func(tx *gorm.DB) error {
		if err := checkLockHeld(tx); err != nil {
			return err
		}
		err := tx.Exec(`INSERT INTO schema_version (id, version, in_progress_version, migrated_at) VALUES (1, ?, ?, now())
			ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, migrated_at = now(),
				in_progress_version = GREATEST(schema_version.in_progress_version, EXCLUDED.in_progress_version)`,
			version, version).Error
		if err != nil {
			return fmt.Errorf("publishing schema version %d: %w", version, err)
		}
		return nil
	})
}
