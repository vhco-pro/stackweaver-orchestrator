// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package handler holds AC-06's guard examples as if they lived in a handler package: every Bad*
// function must fail the writer guard and every Good* function must pass it.
package handler

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/google/uuid"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type holder struct{ Rec coreaudit.Recorder }

func discard(error) {}

func BadCreateInBatches(db *gorm.DB, rows []models.AuditLog) {
	db.CreateInBatches(rows, 500)
}

func BadCreateVar(db *gorm.DB) {
	var l models.AuditLog
	l.Action = "x"
	db.Create(&l)
}

func BadUpdateColumns(db *gorm.DB, id uuid.UUID) {
	db.Model(&models.AuditLog{}).Where("id = ?", id).UpdateColumns(map[string]any{"action": "x"})
}

func BadDelete(db *gorm.DB, id uuid.UUID) {
	db.Where("id = ?", id).Delete(&models.AuditLog{})
}

func BadRawDelete(db *gorm.DB) {
	db.Exec("DELETE FROM audit_logs")
}

func BadIgnoredRecord(ctx context.Context, rec coreaudit.Recorder, ev coreaudit.Event) {
	rec.Record(ctx, ev) //nolint:errcheck // must-fail example
}

func BadBlankRecord(ctx context.Context, a holder, ev coreaudit.Event) {
	_ = a.Rec.Record(ctx, ev)
}

func BadOverwritten(ctx context.Context, rec coreaudit.Recorder, ev coreaudit.Event) error {
	err := rec.Record(ctx, ev)
	err = nil
	return err
}

func BadEmptyBranch(ctx context.Context, rec coreaudit.Recorder, ev coreaudit.Event) {
	if err := rec.Record(ctx, ev); err != nil {
	}
}

func BadCountBranch(ctx context.Context, rec coreaudit.Recorder, ev coreaudit.Event) int {
	n := 0
	if err := rec.Record(ctx, ev); err != nil {
		n++
	}
	return n
}

func BadDiscardBranch(ctx context.Context, rec coreaudit.Recorder, ev coreaudit.Event) {
	if err := rec.Record(ctx, ev); err != nil {
		discard(err)
	}
}

func BadSQLUpdate(ctx context.Context, sqlDB *sql.DB, a string) {
	_, _ = sqlDB.ExecContext(ctx, "UPDATE audit_logs SET action = $1", a)
}

func BadOnConflict(db *gorm.DB, row models.AuditLog) {
	db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
}

func BadSetAt(ev coreaudit.Event) coreaudit.Event {
	return coreaudit.Event{Action: ev.Action, At: ev.At}
}

func GoodRawSelect(db *gorm.DB) {
	db.Raw("SELECT action, COUNT(*) FROM audit_logs GROUP BY action")
}

func GoodCount(db *gorm.DB) int64 {
	var n int64
	db.Model(&models.AuditLog{}).Count(&n)
	return n
}

func GoodReported(ctx context.Context, rec coreaudit.Recorder, ev coreaudit.Event, report func(context.Context, string, error)) {
	if err := rec.Record(ctx, ev); err != nil {
		audit.ReportWriteFailure(ctx, "create", err)
	}
	_ = report
}

func GoodWrapped(ctx context.Context, rec coreaudit.Recorder, ev coreaudit.Event) error {
	if err := rec.Record(ctx, ev); err != nil {
		return fmt.Errorf("recording: %w", err)
	}
	return nil
}

func GoodReturned(ctx context.Context, rec coreaudit.Recorder, ev coreaudit.Event) error {
	return rec.Record(ctx, ev)
}

func GoodLegacyRead(db *gorm.DB) {
	db.Exec("SELECT 1 FROM audit_logs_legacy")
}

// audit stands in for backend/internal/services/audit in this example package.
var audit = struct {
	ReportWriteFailure func(context.Context, string, error)
}{ReportWriteFailure: func(context.Context, string, error) {}}
