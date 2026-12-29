// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package schematest gives a test a database with the schema a release's start leaves.
package schematest

import (
	"context"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/gorm"
)

// Throwaway is dbtest.Throwaway with what schema.Migrate makes of an empty database, copied from a
// template instead of migrated for this test. A test that proves something of the migration uses
// dbtest.Throwaway and migrates itself.
func Throwaway(tb testing.TB, prefix string, cfg *gorm.Config) *gorm.DB {
	tb.Helper()
	return dbtest.ThrowawayFrom(tb, prefix, cfg, func(_ *gorm.DB, base, name string) error {
		return dbtest.CopyTemplate(base, name, "release", func(db *gorm.DB) error {
			return schema.Migrate(context.Background(), db, schema.Options{})
		})
	})
}
