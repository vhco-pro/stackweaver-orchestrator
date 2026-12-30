// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

func TestRunTriggersRecoverAfterProcessDeath(t *testing.T) {
	db := schematest.Throwaway(t, "orchestrator_trigger_kill_", nil)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: childKeyring(t)}))
	source, _ := seedRunTriggerSource(t, &deliveryFixture{db: db}, 2)
	var database string
	require.NoError(t, db.Raw("SELECT current_database()").Scan(&database).Error)
	vars, control := stopTestEnv(t, database)
	setFaultMode(t, control, `stall-statement FROM "run_triggers"`)
	child, done := startStopTestChild(t, vars, &bytes.Buffer{}, 35*time.Second)
	waitForFaultMatch(t, control, done)
	require.NoError(t, child.Process.Kill())
	require.Error(t, <-done)
	assertRunTriggerResult(t, db, source, false, 0)

	setFaultMode(t, control, "pass")
	restarted, restartedDone := startStopTestChild(t, vars, &bytes.Buffer{}, 40*time.Second)
	waitForEndpoint(t, "http://127.0.0.1:"+vars["ORCHESTRATOR_HEALTH_PORT"]+"/readyz", http.StatusOK)
	require.Eventually(t, func() bool {
		var stored models.Run
		return db.Take(&stored, "id = ?", source.ID).Error == nil && stored.RunTriggersFiredAt != nil
	}, 25*time.Second, 100*time.Millisecond)
	assertRunTriggerResult(t, db, source, true, 2)
	expectStopTestExit(t, restartedDone, 0, signalStopTestChild(t, restarted), 0, 3*time.Second)
}
