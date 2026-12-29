// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metrics_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
)

// metricsDatabase is this package's own database. The gauges count the whole database, so on the
// shared one a package that runs beside this one would change them between two scrapes.
var metricsDatabase = testschema.NewShared("metrics_")

func TestMain(m *testing.M) {
	// As main does: the logger sets itself up at its first use otherwise, which two tests race for.
	logger.Init("")
	code := m.Run()
	if err := metricsDatabase.Drop(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}
