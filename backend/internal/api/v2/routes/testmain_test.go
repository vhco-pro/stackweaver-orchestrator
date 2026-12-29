// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"os"
	"testing"

	"github.com/michielvha/stackweaver/core/audit/audittest"
)

// TestMain drops the package's migrated audit template when its tests have finished; the tests take
// copies of it with Fixture.CloneTemplate (audit feature 1a, D2).
func TestMain(m *testing.M) {
	// The router's cache cleanup runs until the process ends, so it would outlive the test that built the
	// router and fail on its closed database.
	if err := os.Setenv("CACHE_JANITOR", "off"); err != nil {
		panic(err)
	}
	// No test reads cloud storage through instance credentials. Without this every router built without a
	// storage key asks the cloud metadata address for one and waits eight seconds for an answer nobody gives.
	if err := os.Setenv("AWS_EC2_METADATA_DISABLED", "true"); err != nil {
		panic(err)
	}
	os.Exit(audittest.Run(m))
}
