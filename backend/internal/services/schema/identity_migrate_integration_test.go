// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// identityTables are the tables the deprovisioned-user revocation feature adds (#1128, D2, D3).
var identityTables = []string{"user_identities", "identity_sweep_lease", "jit_token_origins"}

type leaseRow struct {
	ID        int
	Token     *uuid.UUID
	ExpiresAt time.Time
}

// TestIdentityTablesMigrate proves the identity tables and the lease seed come from the API's one
// locked migration (#1128, D3, AC-13): two migrations at once both succeed and leave one expired lease
// row, a later migration leaves a live lease alone, and readiness names a missing identity table.
func TestIdentityTablesMigrate(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("TEST_DATABASE_URL is not set: this test migrates a throwaway database on that server")
	}
	db := throwaway(t)
	other := openAgain(t, db)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, conn := range []*gorm.DB{db, other} {
		wg.Go(func() { errs[i] = Migrate(t.Context(), conn, Options{}) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("migration %d: %v", i, err)
		}
	}

	for _, table := range identityTables {
		if !db.Migrator().HasTable(table) {
			t.Errorf("table %s is missing after the migration", table)
		}
	}
	var rows []leaseRow
	if err := db.Raw(`SELECT id, token, expires_at FROM identity_sweep_lease`).Scan(&rows).Error; err != nil {
		t.Fatalf("reading the lease: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("the lease has %d rows, want 1", len(rows))
	}
	if rows[0].ID != 1 || rows[0].Token != nil || !rows[0].ExpiresAt.Before(time.Now()) {
		t.Fatalf("the seeded lease is %+v, want id 1, no token and an expiry in the past", rows[0])
	}

	// A start while a token holds the lease leaves it in place.
	token := uuid.New()
	if err := db.Exec(`UPDATE identity_sweep_lease SET token = ?, expires_at = clock_timestamp() + interval '1 hour' WHERE id = 1`, token).Error; err != nil {
		t.Fatalf("taking the lease: %v", err)
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatalf("migrating again: %v", err)
	}
	rows = nil
	if err := db.Raw(`SELECT id, token, expires_at FROM identity_sweep_lease`).Scan(&rows).Error; err != nil {
		t.Fatalf("reading the lease again: %v", err)
	}
	if len(rows) != 1 || rows[0].Token == nil || *rows[0].Token != token {
		t.Fatalf("a later migration changed a live lease: %+v", rows)
	}

	// Readiness reports a missing identity table.
	if err := db.Exec(`DROP TABLE jit_token_origins`).Error; err != nil {
		t.Fatalf("dropping a table: %v", err)
	}
	missing, err := models.MissingSchema(db)
	if err != nil {
		t.Fatalf("reading the missing schema: %v", err)
	}
	if !slices.Contains(missing, "jit_token_origins") {
		t.Fatalf("readiness reports %v, want jit_token_origins among them", missing)
	}
}
