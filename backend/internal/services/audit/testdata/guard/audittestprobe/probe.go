// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package audittestprobe stands in for core/audit/audittest: the same conflict-clause probe that fails
// in a handler package passes here.
package audittestprobe

import (
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func GoodOnConflictInAudittest(db *gorm.DB, row models.AuditLog) {
	db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
}
