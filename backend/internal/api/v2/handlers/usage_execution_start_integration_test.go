// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func usageExecutionsFor(t *testing.T, db *gorm.DB, orgID uuid.UUID) []models.UsageExecution {
	t.Helper()
	var rows []models.UsageExecution
	if err := db.Where("organization_id = ?", orgID).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestUsageExecution_StartOpensOneRecord(t *testing.T) {
	for _, capacity := range []string{"own", "hosted"} {
		for _, cfg := range startRouteCases {
			t.Run(capacity+"/"+cfg.name, func(t *testing.T) {
				var f *claimRouteFixture
				var runner *models.Runner
				if capacity == "hosted" {
					hosted := setupHostedRunnerFixture(t)
					f = &claimRouteFixture{agentPrepFixture: hosted.agentPrepFixture, handler: hosted.handler}
					runner = hosted.runner
				} else {
					f = setupClaimRouteFixture(t)
					runner = f.runnerA1
				}
				id, table := f.seedStart(t, cfg)
				if capacity == "hosted" {
					var hostedPool models.AgentPool
					if err := f.db.Take(&hostedPool, "organization_id = ? AND kind = ?", f.orgA, models.AgentPoolKindHosted).Error; err != nil {
						t.Fatal(err)
					}
					if err := f.db.Model(&hostedPool).Update("placement_group", runner.HostedGroup).Error; err != nil {
						t.Fatal(err)
					}
					if err := f.db.Table(table).Where("id = ?", id).Updates(map[string]any{
						"agent_pool_id": hostedPool.ID, "runner_id": runner.ID,
					}).Error; err != nil {
						t.Fatal(err)
					}
				}

				wantKind := cfg.phase
				switch cfg.kind {
				case "work_item":
					wantKind = models.UsageKindSync
				case "ansible":
					wantKind = models.UsageKindAnsibleJob
				}
				req := f.expected(cfg)
				req.RunnerID = runner.ID.String()
				f.handler.pauseRegistration = true
				if _, err := f.handler.startExpectedClaim(t.Context(), id, runner.ID, req); !errors.Is(err, errUpgradeAdmissionPaused) {
					t.Fatalf("paused start returned %v, want admission pause", err)
				}
				if got := len(usageExecutionsFor(t, f.db, f.orgA)); got != 0 {
					t.Fatalf("paused start left %d records, want 0", got)
				}

				f.handler.pauseRegistration = false
				rollingBack := *f.handler
				rollingBack.db = f.db.Session(&gorm.Session{NewDB: true, Context: t.Context()})
				seen := false
				rollingBack.db.Statement.ConnPool = &completionCommitPool{ConnPool: f.db.Statement.ConnPool, seen: &seen}
				if _, err := rollingBack.startExpectedClaim(t.Context(), id, runner.ID, req); err == nil || !seen {
					t.Fatalf("start did not reach the injected commit error: %v", err)
				}
				if got := len(usageExecutionsFor(t, f.db, f.orgA)); got != 0 {
					t.Fatalf("rolled-back start left %d records, want 0", got)
				}
				for range 2 {
					if resp, err := f.handler.startExpectedClaim(t.Context(), id, runner.ID, req); err != nil || resp.Attempt != req.Attempt {
						t.Fatalf("start returned %+v, %v", resp, err)
					}
					rows := usageExecutionsFor(t, f.db, f.orgA)
					if len(rows) != 1 {
						t.Fatalf("start left %d records, want 1", len(rows))
					}
					if row := rows[0]; row.WorkID != id || row.Kind != wantKind || row.Attempt != req.Attempt ||
						row.Capacity != capacity || row.StartedAt.IsZero() || row.EndedAt != nil {
						t.Fatalf("unexpected start record: %+v", row)
					}
				}
			})
		}
	}
}
