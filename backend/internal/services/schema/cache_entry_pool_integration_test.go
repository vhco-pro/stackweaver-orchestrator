// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// cacheEntriesWithoutPool takes a database this release migrated back to schema version 22, the last
// one whose cache was not divided by pool.
func cacheEntriesWithoutPool(t *testing.T, db *gorm.DB) {
	t.Helper()
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`DROP INDEX idx_cache_entry_pool_key`,
		`ALTER TABLE cache_entries DROP COLUMN agent_pool_id`,
		`CREATE UNIQUE INDEX idx_cache_entry_key ON cache_entries (organization_id, kind, sha256)`,
		`ALTER TABLE cache_promotions DROP COLUMN entry_sha256`,
		`UPDATE schema_version SET version = 22, in_progress_version = 22`,
	} {
		mustExec(t, db, sql)
	}
}

// TestMigrate_CacheEntriesGainAPool (#1462, AC-13): migrating a database that holds cache entries,
// at the previous schema version or from an earlier release without one, keeps them as entries of no
// pool, lets two pools of one organization hold the same artifact, and a second start changes
// nothing: not a cache row, nor another row, nor the catalogue.
func TestMigrate_CacheEntriesGainAPool(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T, *gorm.DB){
		"the previous schema version": cacheEntriesWithoutPool,
		"an earlier release":          migrateBaseline,
	} {
		t.Run(name, func(t *testing.T) {
			db := throwaway(t)
			prepare(t, db)
			testCacheEntriesGainAPool(t, db)
		})
	}
}

func testCacheEntriesGainAPool(t *testing.T, db *gorm.DB) {
	t.Helper()
	w := seedWorld(t, db)
	const sha = "00000000000000000000000000000000000000000000000000000000000000aa"
	entry, promotion := uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO cache_entries (id, organization_id, kind, sha256, name, version, last_used_at, created_at)
		VALUES (?, ?, 'tofu', ?, 'tofu', '1.10.0', now(), now())`, entry, w.org, sha)
	mustExec(t, db, `INSERT INTO cache_promotions (id, organization_id, runner_id, job_kind, job_id, entry, created_at)
		VALUES (?, ?, ?, 'tofu_run', 'run-1', '{"name":"tofu"}', now())`, promotion, w.org, uuid.New())

	// state is everything a start may not change: the catalogue, the cache's whole rows and the others.
	state := func() string {
		rows := scalarSlice(t, db, `SELECT to_jsonb(e)::text FROM cache_entries e UNION ALL SELECT to_jsonb(p)::text FROM cache_promotions p ORDER BY 1`)
		return dumpCatalogue(t, db) + strings.Join(rows, "\n") + businessRows(t, db)
	}
	var first string
	for start := range 2 {
		if err := Migrate(t.Context(), db, Options{}); err != nil {
			t.Fatalf("start %d: %v", start+1, err)
		}
		if got := scalar[string](t, db, `SELECT name || '|' || version || '|' || coalesce(agent_pool_id::text, 'none') FROM cache_entries WHERE id = ?`, entry); got != "tofu|1.10.0|none" {
			t.Errorf("start %d: the existing entry reads %q", start+1, got)
		}
		if got := scalar[string](t, db, `SELECT status || '|' || coalesce(entry_sha256, 'none') FROM cache_promotions WHERE id = ?`, promotion); got != "pending|none" {
			t.Errorf("start %d: the existing promotion reads %q", start+1, got)
		}
		if got := scalar[int](t, db, `SELECT count(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_cache_entry_key'`); got != 0 {
			t.Errorf("start %d: the index without the pool is still there", start+1)
		}
		if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != baseVersion {
			t.Errorf("start %d: the recorded schema version is %d, want %d", start+1, got, baseVersion)
		}
		if start == 0 {
			first = state()
		} else if state() != first {
			t.Error("the second start changed the catalogue or rows")
		}
	}

	insert := `INSERT INTO cache_entries (id, organization_id, agent_pool_id, kind, sha256, last_used_at) VALUES (?, ?, ?, 'tofu', ?, now())`
	poolA, poolB := uuid.New(), uuid.New()
	mustExec(t, db, insert, uuid.New(), w.org, poolA, sha)
	mustExec(t, db, insert, uuid.New(), w.org, poolB, sha)
	if err := db.Exec(insert, uuid.New(), w.org, poolA, sha).Error; err == nil {
		t.Error("one pool holds the same artifact twice")
	}
}
