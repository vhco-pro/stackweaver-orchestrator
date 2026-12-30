// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package keyrotation

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func withoutRecountDelay(t *testing.T) {
	t.Helper()
	before := recountDelay
	recountDelay = 0
	t.Cleanup(func() { recountDelay = before })
}

func TestRetireRefusesWhileTheKeyCanBeNeeded(t *testing.T) {
	withoutRecountDelay(t)
	in := newInstallation(t, 20*time.Minute)
	in.holder(newKey, time.Hour, oldKey)
	refused := func(keyID, reason string) {
		t.Helper()
		err := in.rotation().Retire(t.Context(), keyID)
		require.ErrorIs(t, err, ErrRetireRefused)
		require.ErrorContains(t, err, reason)
		var retired int64
		require.NoError(t, in.db.Model(&models.EncryptionKey{}).Where("retired_at IS NOT NULL").Count(&retired).Error)
		require.Zero(t, retired)
	}
	old := crypto.KeyID(oldKey)
	refused(crypto.KeyID(newKey), "is the active key")
	refused("0badf00d", "has no key 0badf00d")
	refused(old, "signing window is open until")
	ended, err := repository.EndSigningWindow(in.db)
	require.NoError(t, err)
	require.Equal(t, old, ended)
	refused(old, "no complete keys reencrypt pass")

	// A process that restarted has not sealed with the active key long enough, and a pass that
	// starts now does not count.
	recent := in.holder(newKey, time.Minute, oldKey)
	refused(old, recent.InstanceID.String()+" has not sealed with the active key for 15 minutes")
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	require.False(t, in.lastPass().Settled)
	require.NoError(t, in.db.Delete(&recent).Error)
	refused(old, "no complete keys reencrypt pass")

	// The pass counts, but a value under the old key or in legacy form appeared after it.
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	columns, err := presentColumns(t.Context(), in.db)
	require.NoError(t, err)
	stale, err := keyring(t, oldKey).Encrypt("stale")
	require.NoError(t, err)
	location := in.addValue(columns[0], stale, "stale")
	refused(old, "1 values are still sealed with key "+old)
	require.NoError(t, in.db.Exec("UPDATE variables SET value = ? WHERE value = ?", legacyCiphertext(t, oldKey, "stale"), stale).Error)
	refused(old, "1 legacy values name no key")
	require.NoError(t, in.db.Exec("UPDATE variables SET value = 'sw1:damaged' WHERE id = ?", variableID(location)).Error)
	refused(old, "1 values have a damaged envelope")
	require.NoError(t, in.db.Exec("DELETE FROM variables WHERE id = ?", variableID(location)).Error)

	require.NoError(t, in.rotation().Retire(t.Context(), old))
	require.NoError(t, in.rotation().Retire(t.Context(), old), "retiring a retired key again")
	// A start without the retired key succeeds, and without the active one it does not.
	require.NoError(t, repository.UseRecordedEncryptionKey(in.db, keyring(t, newKey)))
	require.ErrorIs(t, repository.UseRecordedEncryptionKey(in.db, keyring(t, oldKey)), repository.ErrEncryptionKeyRefused)
}

func TestRetireRefusesWhileAPreparationArchiveNeedsTheKey(t *testing.T) {
	withoutRecountDelay(t)
	in := newInstallation(t, 2*time.Hour)
	ctx := t.Context()
	key := models.ConfigurationCaptureKey("cv-prepared", "source")
	oldID := crypto.KeyID(oldKey)
	require.NoError(t, in.rotation().Reencrypt(ctx, ReencryptOptions{}))
	require.True(t, in.lastPass().Settled)

	// A restore can put a source sealed with the old key back after a completed pass.
	stale, err := keyring(t, oldKey).EncryptAtRest([]byte("captured CDK source"))
	require.NoError(t, err)
	require.NoError(t, in.store.Put(ctx, key, stale))
	err = in.rotation().Retire(ctx, oldID)
	require.ErrorIs(t, err, ErrRetireRefused)
	require.ErrorContains(t, err, "1 objects are still sealed with key "+oldID)

	require.NoError(t, in.rotation().Reencrypt(ctx, ReencryptOptions{}))
	require.NoError(t, in.rotation().Retire(ctx, oldID))
}

func variableID(location string) string { return location[len("variables.value "):] }

// A task result that a transaction copied before the pass, and that commits after it, must not be
// left behind under a retired key.
func TestRetireSeesATransactionHeldOpenAcrossThePass(t *testing.T) {
	withoutRecountDelay(t)
	in := newInstallation(t, 2*time.Hour)
	columns, err := presentColumns(t.Context(), in.db)
	require.NoError(t, err)
	var entry column
	for _, candidate := range columns {
		if candidate.Table == "task_results" {
			entry = candidate
		}
	}
	stale, err := keyring(t, oldKey).Encrypt("an HMAC key")
	require.NoError(t, err)
	location := in.addValue(entry, stale, "an HMAC key")
	id := location[len("task_results.hmac_key_encrypted "):]
	tx := in.db.Begin()
	require.NoError(t, tx.Error)
	t.Cleanup(func() { tx.Rollback() })
	copied := "taskrs-" + uuid.NewString()[:8]
	require.NoError(t, tx.Exec("SET LOCAL session_replication_role = replica").Error)
	require.NoError(t, tx.Exec(`INSERT INTO task_results SELECT (jsonb_populate_record(r, jsonb_build_object('id', ?::text))).*
		FROM task_results r WHERE id = ?`, copied, id).Error)

	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	old := crypto.KeyID(oldKey)
	err = in.rotation().Retire(t.Context(), old)
	require.ErrorIs(t, err, ErrRetireRefused)
	require.ErrorContains(t, err, "transactions from before the end of the pass are still open")
	require.NoError(t, tx.Commit().Error)
	require.ErrorContains(t, in.rotation().Retire(t.Context(), old), "1 values are still sealed with key "+old)
	in.values["task_results.hmac_key_encrypted "+copied] = "an HMAC key"

	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	require.NoError(t, in.rotation().Retire(t.Context(), old))
	in.requireUnder(newKey)
	require.NoError(t, repository.UseRecordedEncryptionKey(in.db, keyring(t, newKey)))
}

// A role that cannot see the sessions of another role would count no open transaction at all.
func TestRetireRefusesWhenOtherSessionsAreHidden(t *testing.T) {
	in := newInstallation(t, time.Hour)
	role := "keys_probe_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	require.NoError(t, in.db.Exec(`CREATE ROLE `+role+` NOLOGIN`).Error)
	t.Cleanup(func() {
		_ = in.db.Exec(`DROP OWNED BY ` + role).Error
		_ = in.db.Exec(`DROP ROLE IF EXISTS ` + role).Error
	})
	other := in.db.Begin()
	require.NoError(t, other.Error)
	t.Cleanup(func() { _ = other.Rollback().Error })
	require.NoError(t, other.Exec("SELECT 1").Error)
	finished := time.Now()
	run := models.EncryptionReencryptRun{FinishedAt: &finished}
	require.NoError(t, in.db.Connection(func(conn *gorm.DB) error {
		require.NoError(t, conn.Exec("SET ROLE "+role).Error)
		defer conn.Exec("RESET ROLE")
		rotation := &Rotation{DB: conn, Store: in.store, Ring: in.ring, Out: in.out}
		err := rotation.checkOpenTransactions(t.Context(), run)
		require.ErrorIs(t, err, ErrRetireRefused)
		require.ErrorContains(t, err, "pg_read_all_stats")
		return nil
	}))
	require.NoError(t, other.Rollback().Error)
	require.NoError(t, in.rotation().checkOpenTransactions(t.Context(), run))
}
