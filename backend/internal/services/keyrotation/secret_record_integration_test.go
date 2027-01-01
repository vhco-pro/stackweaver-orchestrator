// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package keyrotation

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func secretRecordRun(t *testing.T, db *gorm.DB) (uuid.UUID, string) {
	t.Helper()
	org := models.Organization{Name: "record-rotation-" + uuid.NewString()[:8]}
	require.NoError(t, db.Create(&org).Error)
	project := models.Project{OrganizationID: org.ID, Name: "record-rotation"}
	require.NoError(t, db.Create(&project).Error)
	ws := models.Workspace{ProjectID: project.ID, Name: "record-rotation"}
	require.NoError(t, db.Create(&ws).Error)
	run := models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPlanning}
	require.NoError(t, db.Create(&run).Error)
	return org.ID, run.ID
}

func writeRotationRecord(t *testing.T, db *gorm.DB, ring *crypto.Keyring, runID string, entries ...repository.JobSecretEntry) {
	t.Helper()
	require.NoError(t, db.WithContext(t.Context()).Transaction(func(tx *gorm.DB) error {
		var run models.Run
		if err := tx.Select("id").Clauses(clause.Locking{Strength: "UPDATE"}).Take(&run, "id = ?", runID).Error; err != nil {
			return err
		}
		return repository.AppendRunSecretRecord(tx, ring, runID, "plan", true, entries)
	}))
}

func TestSecretRecordsSurviveRotation(t *testing.T) {
	withoutRecountDelay(t)
	in := newInstallation(t, time.Hour)
	in.holder(newKey, time.Hour, oldKey)
	org, runID := secretRecordRun(t, in.db)
	otherOrg, otherRun := secretRecordRun(t, in.db)
	emptyOrg, emptyRun := secretRecordRun(t, in.db)
	before := repository.JobSecretEntry{Name: "input", Value: "before-the-pass-fixture", Class: repository.JobSecret}
	during := repository.JobSecretEntry{Name: "input", Value: "during-the-pass-fixture", Class: repository.JobSecret}
	old := keyring(t, oldKey)
	writeRotationRecord(t, in.db, old, runID, before)
	writeRotationRecord(t, in.db, old, otherRun, before)
	writeRotationRecord(t, in.db, old, emptyRun)
	require.NoError(t, in.db.Create(&models.JobSecretRecord{RunID: &runID, Phase: "apply"}).Error)
	var plan models.JobSecretRecord
	require.NoError(t, in.db.Take(&plan, "run_id = ? AND phase = 'plan'", runID).Error)

	writer := in.rotation()
	raced := false
	writer.afterRead = func(location string) {
		if location == "job_secret_records.entries "+plan.ID.String() && !raced {
			raced = true
			writeRotationRecord(t, in.db, in.ring, runID, during)
		}
	}
	require.NoError(t, writer.Reencrypt(t.Context(), ReencryptOptions{}))
	if !raced {
		t.Fatal("rotation did not read the record before the handout rewrote it")
	}
	_, err := repository.EndSigningWindow(in.db)
	require.NoError(t, err)
	require.NoError(t, in.rotation().Retire(t.Context(), crypto.KeyID(oldKey)))

	newOnly := keyring(t, newKey)
	for _, want := range []struct {
		org     uuid.UUID
		run     string
		entries []repository.JobSecretEntry
	}{
		{org, runID, []repository.JobSecretEntry{before, during}},
		{otherOrg, otherRun, []repository.JobSecretEntry{before}},
		{emptyOrg, emptyRun, nil},
	} {
		got, known, err := repository.ReadRunSecretRecord(t.Context(), in.db, newOnly, want.org, want.run, "plan")
		if err != nil || !known || !slices.Equal(got, want.entries) {
			t.Fatal("the retired key's removal changed recorded entries")
		}
	}
	got, known, err := repository.ReadRunSecretRecord(t.Context(), in.db, newOnly, org, runID, "apply")
	if err != nil || known || got != nil {
		t.Fatal("rotation made an emptied record known")
	}
}

func TestRetireRefusesWhileARunSecretRecordNeedsTheKey(t *testing.T) {
	withoutRecountDelay(t)
	in := newInstallation(t, 2*time.Hour)
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	require.True(t, in.lastPass().Settled)

	// A record restored after the pass still needs its key.
	org, runID := secretRecordRun(t, in.db)
	entry := repository.JobSecretEntry{Name: "input", Value: "restored-record-fixture", Class: repository.JobSecret}
	writeRotationRecord(t, in.db, keyring(t, oldKey), runID, entry)
	oldID := crypto.KeyID(oldKey)
	err := in.rotation().Retire(t.Context(), oldID)
	require.ErrorIs(t, err, ErrRetireRefused)
	require.ErrorContains(t, err, "1 values are still sealed with key "+oldID)

	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	require.NoError(t, in.rotation().Retire(t.Context(), oldID))
	got, known, err := repository.ReadRunSecretRecord(t.Context(), in.db, keyring(t, newKey), org, runID, "plan")
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, []repository.JobSecretEntry{entry}, got)
}

func TestSecretRecordBecomesUnknownAfterForgettingItsKey(t *testing.T) {
	in := loseTheOldKey(t)
	org, runID := secretRecordRun(t, in.db)
	writeRotationRecord(t, in.db, keyring(t, oldKey), runID,
		repository.JobSecretEntry{Name: "input", Value: "lost-key-fixture", Class: repository.JobSecret})
	got, known, err := repository.ReadRunSecretRecord(t.Context(), in.db, in.ring, org, runID, "plan")
	if known || got != nil || !errors.Is(err, crypto.ErrKeyNotHeld) {
		t.Fatal("a record encrypted with an unavailable key must be unreadable")
	}

	require.NoError(t, in.rotation().Forget(t.Context(), in.dryRun()))
	got, known, err = repository.ReadRunSecretRecord(t.Context(), in.db, in.ring, org, runID, "plan")
	if err != nil || known || got != nil {
		t.Fatal("forgetting the key did not leave the record unknown")
	}
	var row models.JobSecretRecord
	require.NoError(t, in.db.Take(&row, "run_id = ? AND phase = 'plan'", runID).Error)
	if row.Entries != "" {
		t.Fatal("forgetting the key did not empty the retained row")
	}
}
