// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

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

// A launcher may spell a job's ID another way than the API does. The record carries the one spelling
// every settlement looks for.
func TestUsageExecution_AnotherSpellingOfTheJobID(t *testing.T) {
	cfg := startRouteCases[0]
	for name, end := range map[string]func(*testing.T, *claimRouteFixture, string){
		"cancel": func(t *testing.T, f *claimRouteFixture, id string) {
			if ok, err := f.handler.ansibleJobRepo.CancelIfActive(uuid.MustParse(id), time.Now()); err != nil || !ok {
				t.Fatalf("cancel = %t, %v", ok, err)
			}
		},
		"startup report": func(t *testing.T, f *claimRouteFixture, id string) {
			if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+strings.ToUpper(id)+"/complete", f.startupFailure(cfg)); rec.Code != http.StatusOK {
				t.Fatalf("startup report = HTTP %d: %s", rec.Code, rec.Body)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			id, _ := f.seedStart(t, cfg)
			if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+strings.ToUpper(id)+"/start", f.expected(cfg)); rec.Code != http.StatusOK {
				t.Fatalf("start = HTTP %d: %s", rec.Code, rec.Body)
			}
			end(t, f, id)
			rows := usageExecutionsFor(t, f.db, f.orgA)
			if len(rows) != 1 || rows[0].WorkID != id || rows[0].EndedAt == nil {
				t.Fatalf("want one closed record for %s, got %+v", id, rows)
			}
		})
	}
}

// A launcher that reports an offer as failed without ever having started it did no work.
func TestUsageExecution_FailedOfferIsNoExecution(t *testing.T) {
	for _, cfg := range startRouteCases {
		t.Run(cfg.name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			id, table := f.seedStart(t, cfg)
			if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/complete", f.startupFailure(cfg)); rec.Code != http.StatusOK {
				t.Fatalf("startup report = HTTP %d: %s", rec.Code, rec.Body)
			}
			if status := f.unplacedRow(t, table, id).Status; status != "failed" && status != "errored" {
				t.Fatalf("the offer ended as %q, want it failed", status)
			}
			if rows := usageExecutionsFor(t, f.db, f.orgA); len(rows) != 0 {
				t.Fatalf("an offer that never started left usage records: %+v", rows)
			}
		})
	}
}
