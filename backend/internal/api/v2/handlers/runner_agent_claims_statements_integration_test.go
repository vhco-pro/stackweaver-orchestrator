// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// statementLog keeps the text of every statement that ran through a handle.
type statementLog struct {
	gormlogger.Interface
	statements []string
}

func (l *statementLog) LogMode(gormlogger.LogLevel) gormlogger.Interface { return l }

func (l *statementLog) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	sql, _ := fc()
	l.statements = append(l.statements, sql)
}

// reportStatements sends a report and returns the statements the handler ran for it.
func reportStatements(t *testing.T, f *claimRouteFixture, token, id string, report runnercontract.JobCompleteRequest) []string {
	t.Helper()
	log := &statementLog{Interface: gormlogger.Discard}
	original := f.handler.db
	f.handler.db = original.Session(&gorm.Session{NewDB: true, Logger: log})
	defer func() { f.handler.db = original }()
	report.RunnerID, report.Attempt = f.runnerA1.ID.String(), 1
	if rec := f.do(t, token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code != http.StatusOK {
		t.Fatalf("the report = HTTP %d: %s", rec.Code, rec.Body)
	}
	return log.statements
}

// TestClaimsMetric_CostsNoStatement: counting a claim asks the database nothing. A report runs as many
// statements with metrics as without, and the outcome comes from the write that ended the claim: the
// work item is not read again to learn it, which would also cost an API without metrics.
func TestClaimsMetric_CostsNoStatement(t *testing.T) {
	placed := func(status string) func(*testing.T, *claimRouteFixture, startRouteCase) []string {
		return func(t *testing.T, f *claimRouteFixture, cfg startRouteCase) []string {
			id, _, token := f.startCompletion(t, cfg)
			report := runnercontract.JobCompleteRequest{Phase: cfg.phase, Status: status}
			if cfg.kind == "work_item" {
				report.WorkResult = &runnercontract.WorkResult{Inventory: json.RawMessage(`{"fleet":{"hosts":["one"]}}`)}
			}
			return reportStatements(t, f, token.Token, id, report)
		}
	}
	paths := []struct {
		name string
		send func(*testing.T, *claimRouteFixture, startRouteCase) []string
	}{
		{"completed", placed("completed")},
		{"failed", placed("failed")},
		{"fails to start", func(t *testing.T, f *claimRouteFixture, cfg startRouteCase) []string {
			id, _ := f.seedStart(t, cfg)
			return reportStatements(t, f, f.token, id, f.startupFailure(cfg))
		}},
		{"not placed", func(t *testing.T, f *claimRouteFixture, cfg startRouteCase) []string {
			id, _, _ := f.startCompletion(t, cfg)
			report := f.startupFailure(cfg)
			report.Unplaced = true
			return reportStatements(t, f, f.token, id, report)
		}},
	}
	for _, kind := range claimKinds {
		for _, path := range paths {
			t.Run(kind.label+" "+path.name, func(t *testing.T) {
				off := path.send(t, setupClaimRouteFixture(t), kind.cfg)
				counting := setupClaimsFixture(t)
				on := path.send(t, counting.claimRouteFixture, kind.cfg)
				t.Logf("%d statements", len(off))
				if len(off) == 0 || len(on) != len(off) {
					t.Errorf("%d statements with metrics and %d without, want as many:\n%s", len(on), len(off), strings.Join(on, "\n"))
				}
				ended := slices.IndexFunc(off, func(s string) bool {
					return strings.HasPrefix(s, `UPDATE "work_items"`) && strings.Contains(s, `"finished_at"='`)
				})
				if ended < 0 {
					if kind.cfg.kind == "work_item" && path.name != "not placed" {
						t.Fatalf("no statement ends the work item:\n%s", strings.Join(off, "\n"))
					}
					return
				}
				for _, s := range off[ended+1:] {
					if strings.Contains(s, `FROM "work_items" WHERE id = `) {
						t.Errorf("the work item is read again after its end was written: %s", s)
					}
				}
			})
		}
	}
}
