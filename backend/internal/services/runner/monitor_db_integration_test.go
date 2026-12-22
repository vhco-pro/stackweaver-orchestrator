// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package runner

import (
	"fmt"
	"os"
	"testing"

	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"gorm.io/gorm"
)

// monitorDatabase is this package's own database. A monitor cycle settles every lost runner of the
// database it runs on, so on the shared test database it would end or re-queue the work of any
// runner without a recent heartbeat that a package running beside this one had seeded.
var monitorDatabase = dbtest.NewSharedThrowaway("runnermonitor_")

func TestMain(m *testing.M) {
	code := m.Run()
	if err := monitorDatabase.Drop(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}

// monitorDB opens the package's own database with the current schema.
func monitorDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := dbtest.Open(t, monitorDatabase.DSN(t), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	return db
}
