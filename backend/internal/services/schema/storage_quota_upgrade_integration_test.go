// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestStorageQuotaUpgradePreservesSealedRunRecord(t *testing.T) {
	const mainVersion = 75
	db := throwaway(t)
	require.NoError(t, Migrate(t.Context(), db, Options{}))
	// Recreate the schema at the quota migration boundary in this test's disposable database.
	mustExec(t, db, "DROP TABLE IF EXISTS organization_storage_snapshots")
	mustExec(t, db, "ALTER TABLE organizations DROP COLUMN IF EXISTS storage_quota")
	mustExec(t, db, "ALTER TABLE runs DROP COLUMN IF EXISTS log_bytes, DROP COLUMN IF EXISTS artifact_bytes")
	mustExec(t, db, "ALTER TABLE configuration_versions DROP COLUMN IF EXISTS size_bytes")
	mustExec(t, db, "UPDATE schema_version SET version = ?, in_progress_version = ?", mainVersion, mainVersion)
	world := seedWorld(t, db)
	run := world.run(t, db, "applied", "plan_and_apply", time.Now())
	ring, err := crypto.NewKeyring([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	want := []repository.JobSecretEntry{{Name: "secret", Class: repository.JobSecret, Value: "recorded-run-secret"}}
	require.NoError(t, db.Transaction(func(tx *gorm.DB) error {
		return repository.AppendRunSecretRecord(tx, ring, run, "apply", true, want)
	}))
	const query = "SELECT entries FROM job_secret_records WHERE run_id = ? AND phase = 'apply'"
	sealed := scalar[string](t, db, query, run)
	require.NotEmpty(t, sealed)
	require.NotContains(t, sealed, want[0].Value)

	require.NoError(t, Migrate(t.Context(), db, Options{}))
	require.Greater(t, scalar[int](t, db, "SELECT version FROM schema_version"), mainVersion)
	require.True(t, db.Migrator().HasTable("organization_storage_snapshots"))
	require.True(t, db.Migrator().HasColumn("organizations", "storage_quota"))
	require.True(t, db.Migrator().HasColumn("runs", "log_bytes"))
	require.True(t, db.Migrator().HasColumn("runs", "artifact_bytes"))
	require.True(t, db.Migrator().HasColumn("configuration_versions", "size_bytes"))
	require.Equal(t, sealed, scalar[string](t, db, query, run))
	got, known, err := repository.ReadRunSecretRecord(t.Context(), db, ring, world.org, run, "apply")
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, want, got)
}
