// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const runSecretLifetime = 7 * 24 * time.Hour

// sweepRunSecretRecords locks eligible runs before their records, in the handout order.
// It leaves a busy run to the next pass and includes runs in retained workspaces.
func sweepRunSecretRecords(ctx context.Context, db *gorm.DB, now time.Time) error {
	db = db.WithContext(ctx)
	expired := db.Model(&models.Run{}).Select("runs.id").
		Where("runs.status IN ? AND COALESCE(runs.completed_at, runs.updated_at) <= ?", models.FinalRunStatuses(), now.UTC().Add(-runSecretLifetime)).
		Where("EXISTS (SELECT 1 FROM job_secret_records s WHERE s.run_id = runs.id AND s.entries <> '')").
		Order("runs.id").
		Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"})
	return repository.EmptyJobSecretRecords(db, expired, nil)
}
