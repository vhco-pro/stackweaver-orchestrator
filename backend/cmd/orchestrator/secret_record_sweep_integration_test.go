// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestSweepRunSecretRecords(t *testing.T) {
	db := setupSweepDB(t)
	now := time.Date(2028, time.February, 1, 0, 0, 0, 0, time.UTC)
	old := now.Add(-8 * 24 * time.Hour)
	cutoff := now.Add(-7 * 24 * time.Hour)
	justBeforeExpiry := cutoff.Add(time.Minute)
	project := &models.Project{Name: "record-sweep"}
	org := &models.Organization{Name: "record-sweep-" + uuid.NewString()[:8]}
	put := func(row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T fixture", row)
		}
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T fixture", row)
			}
		})
	}
	put(org)
	project.OrganizationID = org.ID
	put(project)
	live := &models.Workspace{ProjectID: project.ID, Name: "live"}
	deleted := &models.Workspace{ProjectID: project.ID, Name: "deleted"}
	deleted.DeletedAt = gorm.DeletedAt{Time: old, Valid: true}
	put(live)
	put(deleted)
	ring, err := crypto.NewKeyring(bytes.Repeat([]byte{27}, 32))
	if err != nil {
		t.Fatal("creating the test keyring")
	}
	sealed, err := ring.Encrypt(`[{"name":"fixture","class":"secret","value":"synthetic-retention-value"}]`)
	if err != nil {
		t.Fatal("sealing the retention fixture")
	}

	cases := []struct {
		name      string
		workspace *models.Workspace
		status    models.RunStatus
		ended     *time.Time
		updated   time.Time
		wantEmpty bool
	}{
		{"ended at the cutoff", live, models.RunStatusApplied, &cutoff, now, true},
		{"missing end time", live, models.RunStatusErrored, nil, old, true},
		{"waiting for approval", live, models.RunStatusPlanned, nil, old, false},
		{"deleted workspace", deleted, models.RunStatusErrored, &old, old, true},
		{"recent end with old update", live, models.RunStatusApplied, &justBeforeExpiry, old, false},
	}
	type expectedRecord struct {
		id        uuid.UUID
		name      string
		wantEmpty bool
	}
	var records []expectedRecord
	for _, tt := range cases {
		run := &models.Run{WorkspaceID: tt.workspace.ID, Status: tt.status, CompletedAt: tt.ended, UpdatedAt: tt.updated}
		put(run)
		for _, phase := range []string{"plan", "apply"} {
			row := &models.JobSecretRecord{RunID: &run.ID, Phase: phase, Entries: sealed}
			put(row)
			records = append(records, expectedRecord{row.ID, tt.name + "/" + phase, tt.wantEmpty})
		}
	}
	busy := &models.Run{WorkspaceID: live.ID, Status: models.RunStatusErrored, CompletedAt: &old}
	put(busy)
	busyRecord := &models.JobSecretRecord{RunID: &busy.ID, Phase: "apply", Entries: sealed}
	put(busyRecord)
	locker := db.Begin()
	defer locker.Rollback()
	var locked models.Run
	if err := locker.Select("id").Clauses(clause.Locking{Strength: "UPDATE"}).Take(&locked, "id = ?", busy.ID).Error; err != nil {
		t.Fatal("locking the busy run")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := sweepRunSecretRecords(ctx, db, now); err != nil {
		t.Fatal("sweeping the records while one run is busy")
	}
	assertEmpty := func(id uuid.UUID, wantEmpty bool) bool {
		t.Helper()
		var row models.JobSecretRecord
		if err := db.Take(&row, "id = ?", id).Error; err != nil {
			t.Fatal("reading the retained record")
		}
		return wantEmpty && row.Entries == "" || !wantEmpty && row.Entries == sealed
	}
	for _, want := range records {
		if !assertEmpty(want.id, want.wantEmpty) {
			t.Errorf("%s has the wrong empty state", want.name)
		}
	}
	if !assertEmpty(busyRecord.ID, false) {
		t.Error("the sweep did not skip the busy run")
	}
	if err := locker.Rollback().Error; err != nil {
		t.Fatal("releasing the busy run")
	}
	if err := sweepRunSecretRecords(t.Context(), db, now); err != nil {
		t.Fatal("sweeping the records after the run is released")
	}
	if !assertEmpty(busyRecord.ID, true) {
		t.Error("the sweep did not empty the released run")
	}
}
