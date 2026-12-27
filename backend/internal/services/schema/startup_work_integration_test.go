// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"sync"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// stateVersion inserts a version of the workspace's state with n managed resources and a data source.
func stateVersion(t *testing.T, db *gorm.DB, workspace string, version, n int) {
	t.Helper()
	id := "sv-" + uuid.NewString()[:16]
	mustExec(t, db, `INSERT INTO state_versions (id, workspace_id, version) VALUES (?, ?, ?)`, id, workspace, version)
	mustExec(t, db, `INSERT INTO state_version_resources (id, state_version_id, mode, type, name, address, instance_count)
		SELECT 'wsr-' || substr(md5(? || g), 1, 16), ?, CASE WHEN g = 0 THEN 'data' ELSE 'managed' END, 'null_resource', 'r' || g, 'null_resource.r' || g, 1
		FROM generate_series(0, ?::int) g`, id, id, n)
}

// TestResourceCountStepConverges: the upgrade counts a workspace that was never counted from its latest
// state, and touches no other row: not an emptied workspace, whose old versions still have resources,
// nor one with a count its latest version cannot confirm. A later start touches no workspace at all.
func TestResourceCountStepConverges(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	emptied, uncounted, counted := seedWorld(t, db).workspace, seedWorld(t, db).workspace, seedWorld(t, db).workspace
	stateVersion(t, db, emptied, 1, 3)
	stateVersion(t, db, emptied, 2, 0)
	stateVersion(t, db, uncounted, 1, 5)
	stateVersion(t, db, uncounted, 2, 2)
	stateVersion(t, db, counted, 1, 4)
	mustExec(t, db, `INSERT INTO state_versions (id, workspace_id, version) VALUES ('sv-bare', ?, 2)`, counted)
	mustExec(t, db, `UPDATE workspaces SET resource_count = 4 WHERE id = ?`, counted)
	mustExec(t, db, `DELETE FROM schema_migration_steps WHERE name = ?`, stepResourceCount)

	rowVersion := func(ws string) string {
		return scalar[string](t, db, `SELECT xmin::text FROM workspaces WHERE id = ?`, ws)
	}
	untouched := map[string]string{emptied: rowVersion(emptied), counted: rowVersion(counted)}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for ws, want := range map[string]int{emptied: 0, uncounted: 2, counted: 4} {
		if got := scalar[int](t, db, `SELECT resource_count FROM workspaces WHERE id = ?`, ws); got != want {
			t.Errorf("workspace %s counts %d resources, want %d", ws, got, want)
		}
	}
	untouched[uncounted] = rowVersion(uncounted)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for ws, before := range untouched {
		if rowVersion(ws) != before {
			t.Errorf("workspace %s was rewritten", ws)
		}
	}
}

// TestIndexBuildWithAWaitingMigrator: a second migrator that waits for the lock does not keep the first
// from building an index. A migrator waiting inside a statement would: a concurrent build waits for
// every open statement, and PostgreSQL ends the build as a deadlock.
func TestIndexBuildWithAWaitingMigrator(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `DROP INDEX idx_api_keys_key_prefix`)
	other, observer := openAgain(t, db), openAgain(t, db)

	locked, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	var firstErr, secondErr error
	present := func() bool {
		return scalar[bool](t, observer, `SELECT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
			WHERE c.relname = 'idx_api_keys_key_prefix' AND i.indisvalid)`)
	}
	builtByFirst := false
	wg.Go(func() {
		firstErr = Migrate(t.Context(), db, Options{hook: func(point string) error {
			switch point {
			case "locked":
				close(locked)
				<-release
			case "before-publish":
				builtByFirst = present()
			}
			return nil
		}})
	})
	<-locked
	wg.Go(func() { secondErr = Migrate(t.Context(), other, Options{}) })
	waitFor(t, "the second migrator to wait on the lock", func() bool { return lockWaiters(t, observer) == 1 })
	close(release)
	wg.Wait()
	if firstErr != nil || secondErr != nil {
		t.Fatalf("migrators: %v, %v", firstErr, secondErr)
	}
	if !builtByFirst {
		t.Error("the first migrator did not build the index while the second waited")
	}
}
