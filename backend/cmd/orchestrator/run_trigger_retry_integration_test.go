// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"errors"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestRunTriggerClaimSurvivesReadFailure(t *testing.T) {
	f := newDeliveryFixture(t)
	source := f.tenant(t, "trigger-retry")
	completed := time.Now()
	run := &models.Run{
		WorkspaceID: source.workspace.ID, Status: models.RunStatusApplied,
		Operation: models.RunOperationPlanAndApply, CompletedAt: &completed,
	}
	f.create(t, run)

	var readAttempted bool
	require.NoError(t, f.db.Callback().Query().Before("gorm:query").Register("test:trigger_read_failure", func(query *gorm.DB) {
		if query.Statement.Table == "run_triggers" {
			readAttempted = true
			_ = query.AddError(errors.New("test trigger read error"))
		}
	}))
	runs := repository.NewRunRepository(f.db)
	require.NoError(t, processRunTriggers(t.Context(), runs))
	require.True(t, readAttempted, "reading trigger targets")
	require.NoError(t, f.db.Take(run, "id = ?", run.ID).Error)
	require.Nil(t, run.RunTriggersFiredAt, "a read error must leave the source eligible for retry")
}
