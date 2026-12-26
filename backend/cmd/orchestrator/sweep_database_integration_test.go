// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"fmt"
	"os"
	"testing"

	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"gorm.io/gorm"
)

// sweepDB is the database of the tests that run a sweep. A sweep acts on the work of every organization, so
// it never runs on the database $TEST_DATABASE_URL names.
var sweepDB = dbtest.NewSharedThrowaway("sweeps_")

func TestMain(m *testing.M) {
	code := m.Run()
	if err := sweepDB.Drop(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = max(code, 1)
	}
	os.Exit(code)
}

// setupSweepDB opens sweepDB with the full schema. The test is skipped without $TEST_DATABASE_URL.
func setupSweepDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := dbtest.Open(t, sweepDB.DSN(t), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	return db
}
