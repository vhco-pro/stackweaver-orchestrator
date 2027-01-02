// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// The sweep frees the workspace of an ended apply that never reported its stop, and ends an apply that runs
// past its timeout. A workspace it cannot free now does not keep it from the rest (#1450).
func TestCleanupStuckRuns_EndsOverdueHolds(t *testing.T) {
	db := setupSweepDB(t)
	long := time.Now().Add(-48 * time.Hour)
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "stuck-" + sfx}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "stuck-" + sfx}
	for _, obj := range []any{org, proj} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	add := func(name string, status models.RunStatus) *models.Run {
		t.Helper()
		ws := &models.Workspace{ProjectID: proj.ID, Name: "stuck-" + name + "-" + sfx, ExecutionMode: "remote"}
		if err := db.Create(ws).Error; err != nil {
			t.Fatal(err)
		}
		run := &models.Run{
			WorkspaceID: ws.ID, Status: status, Operation: models.RunOperationPlanAndApply, HoldsState: true, ClaimedPhase: "apply",
			StartedAt: &long, ApplyStartedAt: &long, DispatchedAt: &long, ApplyDeadline: &long,
		}
		if status != models.RunStatusApplying {
			run.CompletedAt = &long
		}
		if err := db.Create(run).Error; err != nil {
			t.Fatal(err)
		}
		return run
	}
	busy := add("busy", models.RunStatusCancelled)
	canceled := add("canceled", models.RunStatusCancelled)
	applying := add("applying", models.RunStatusApplying)
	timedOut := add("timed-out", models.RunStatusErrored)

	injected := errors.New("injected")
	if err := db.Callback().Delete().Before("gorm:delete").Register("fail_release", func(tx *gorm.DB) {
		if tx.Statement.Table != "state_locks" {
			return
		}
		if where, ok := tx.Statement.Clauses["WHERE"]; ok && mentions(where.Expression, busy.WorkspaceID) {
			_ = tx.AddError(injected)
		}
	}); err != nil {
		t.Fatal(err)
	}
	runs := repository.NewRunRepository(db)
	metrics := newOrchestratorMetrics(watchdog.New(time.Minute))
	ctx := context.WithValue(t.Context(), orchestratorMetricsKey{}, metrics)
	check := func(run *models.Run, status models.RunStatus, holds bool) {
		t.Helper()
		var got models.Run
		if err := db.First(&got, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got.Status != status || got.HoldsState != holds {
			t.Errorf("run %s is %s and holds the state = %t, want %s and %t", run.WorkspaceID, got.Status, got.HoldsState, status, holds)
		}
	}
	if err := cleanupStuckRuns(ctx, runs); err != nil {
		t.Fatal(err)
	}
	check(busy, models.RunStatusCancelled, true)
	check(canceled, models.RunStatusCancelled, false)
	check(timedOut, models.RunStatusErrored, false)
	// Nothing stopped its apply yet, so it holds the workspace until the launcher says so.
	check(applying, models.RunStatusErrored, true)

	if err := db.Callback().Delete().Remove("fail_release"); err != nil {
		t.Fatal(err)
	}
	if err := cleanupStuckRuns(ctx, runs); err != nil {
		t.Fatal(err)
	}
	check(busy, models.RunStatusCancelled, false)
	checkOrchestratorMetrics(t, metrics,
		`stackweaver_orchestrator_work_failed_total{kind="tofu_run",reason="timeout"} 1`,
		`stackweaver_orchestrator_errors_total{operation="release_overdue_hold"} 1`,
	)
}

// mentions reports whether a WHERE clause has value among its arguments.
func mentions(where clause.Expression, value string) bool {
	w, ok := where.(clause.Where)
	if !ok {
		return false
	}
	for _, e := range w.Exprs {
		if expr, ok := e.(clause.Expr); ok && slices.Contains(expr.Vars, any(value)) {
			return true
		}
	}
	return false
}
