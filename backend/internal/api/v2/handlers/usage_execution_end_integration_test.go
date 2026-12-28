// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

func TestUsageExecution_ReportCloses(t *testing.T) {
	for _, cfg := range startRouteCases {
		t.Run(cfg.name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			id, _, token := f.startCompletion(t, cfg)
			f.storeApplyState(t, cfg, id)
			body := runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Attempt: token.Attempt, Phase: cfg.phase,
				Status: "completed", HasChanges: true, ResourceAdditions: 1,
			}
			if cfg.kind == "work_item" {
				body.WorkResult = &runnercontract.WorkResult{Inventory: json.RawMessage(`{}`), Commit: "verified-revision"}
			}

			read := func() models.UsageExecution {
				t.Helper()
				rows := usageExecutionsFor(t, f.db, f.orgA)
				if len(rows) != 1 || rows[0].WorkID != id || rows[0].Attempt != token.Attempt {
					t.Fatalf("want one usage record for %s attempt %d, got %+v", id, token.Attempt, rows)
				}
				return rows[0]
			}
			if row := read(); row.EndedAt != nil {
				t.Fatal("usage record already closed before the completion report")
			}
			path := "/jobs/" + id + "/complete"
			original := f.handler.db
			rollingBack := original.Session(&gorm.Session{NewDB: true, Context: t.Context()})
			seen := false
			rollingBack.Statement.ConnPool = &completionCommitPool{ConnPool: original.Statement.ConnPool, seen: &seen}
			f.handler.db = rollingBack
			rec := f.do(t, token.Token, http.MethodPost, path, body)
			f.handler.db = original
			if !seen || rec.Code != http.StatusInternalServerError {
				t.Fatalf("completion with an injected commit error = HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if row := read(); row.EndedAt != nil {
				t.Fatal("rolled-back completion closed the usage record")
			}
			if rec := f.do(t, token.Token, http.MethodPost, path, body); rec.Code != http.StatusOK {
				t.Fatalf("completion report = HTTP %d: %s", rec.Code, rec.Body.String())
			}
			first := read()
			if first.EndedAt == nil || first.ClosedBy == nil || *first.ClosedBy != "claim" {
				t.Fatalf("completion report left the usage record unclosed: %+v", first)
			}
			if rec := f.do(t, token.Token, http.MethodPost, path, body); rec.Code != http.StatusForbidden {
				t.Fatalf("replayed report = HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if end := read().EndedAt; end == nil || !end.Equal(*first.EndedAt) {
				t.Fatalf("replayed report changed end from %v to %v", first.EndedAt, end)
			}
		})
	}
}

func TestUsageExecution_StartFailureCloses(t *testing.T) {
	check := func(t *testing.T, f *claimRouteFixture, id string, closed bool) models.UsageExecution {
		t.Helper()
		rows := usageExecutionsFor(t, f.db, f.orgA)
		if len(rows) != 1 || rows[0].WorkID != id || rows[0].Attempt != 1 {
			t.Fatalf("want one usage record for %s attempt 1, got %+v", id, rows)
		}
		row := rows[0]
		if (row.EndedAt != nil) != closed || closed && (row.ClosedBy == nil || *row.ClosedBy != "claim") {
			t.Fatalf("usage record closed = %t, want %t by the claim", row.EndedAt != nil, closed)
		}
		return row
	}
	for _, cfg := range startRouteCases {
		for _, unplaced := range []bool{false, true} {
			if unplaced && cfg.phase == "apply" {
				continue
			}
			name := "failed start"
			if unplaced {
				name = "unplaced requeue"
			}
			t.Run(name+"/"+cfg.name, func(t *testing.T) {
				f := setupClaimRouteFixture(t)
				id, table := f.seedStart(t, cfg)
				if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(cfg)); rec.Code != http.StatusOK {
					t.Fatalf("start = HTTP %d: %s", rec.Code, rec.Body)
				}
				check(t, f, id, false)
				report := f.startupFailure(cfg)
				report.Unplaced = unplaced
				path := "/jobs/" + id + "/complete"
				if rec := f.do(t, f.token, http.MethodPost, path, report); rec.Code != http.StatusOK {
					t.Fatalf("startup report = HTTP %d: %s", rec.Code, rec.Body)
				}
				if state := f.unplacedRow(t, table, id); unplaced && (state.Status != "pending" || state.RunnerID != nil) ||
					!unplaced && state.Status != "failed" && state.Status != "errored" {
					t.Fatalf("unexpected work after startup report: %+v", state)
				}
				first := check(t, f, id, true)
				f.do(t, f.token, http.MethodPost, path, report)
				if end := check(t, f, id, true).EndedAt; !end.Equal(*first.EndedAt) {
					t.Fatalf("replayed report moved end from %v to %v", first.EndedAt, end)
				}
			})
		}
	}
	t.Run("token refusal", func(t *testing.T) {
		f := setupClaimRouteFixture(t)
		cfg := startRouteCases[0]
		id, table := f.seedStart(t, cfg)
		if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(cfg)); rec.Code != http.StatusOK {
			t.Fatalf("start = HTTP %d: %s", rec.Code, rec.Body)
		}
		check(t, f, id, false)
		if err := f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ? AND project_id = ?", f.poolA, f.projectA).Error; err != nil {
			t.Fatal(err)
		}
		path := "/jobs/" + id + "/token"
		rec := f.do(t, f.token, http.MethodPost, path, runnercontract.JobTokenRequest{Attempt: 1})
		if rec.Code != http.StatusForbidden || f.unplacedRow(t, table, id).Status != "failed" {
			t.Fatalf("token refusal = HTTP %d: %s", rec.Code, rec.Body)
		}
		check(t, f, id, true)
	})
	for _, tc := range []struct {
		name, detail string
		status       int
	}{
		{"invalid slice", "invalid slice 3 of 2", http.StatusInternalServerError},
		{"unusable credential", "credential not found", http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			f.router.Group("/api/v2/runner", middleware.RunnerAuth(repository.NewRunnerRepository(f.db), nil)).
				GET("/jobs/:id/artifacts", middleware.JobData(), f.handler.GetJobArtifacts)
			id, table, token := f.startCompletion(t, startRouteCases[0])
			check(t, f, id, false)
			if tc.name == "invalid slice" {
				f.handler.inventoryService = ansible.NewInventoryService(f.handler.inventoryRepo, repository.NewOrganizationRepository(f.db))
				if err := f.db.Table(table).Where("id = ?", id).Updates(map[string]any{"slice_number": 3, "slice_count": 2}).Error; err != nil {
					t.Fatal(err)
				}
			} else {
				credential := models.AnsibleCredential{
					Name: "usage-" + uuid.NewString(), OrganizationID: *f.runnerB1.OrganizationID, Type: models.CredentialTypeVault,
				}
				if err := f.db.Create(&credential).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := f.handler.ansibleJobRepo.SetCredentials(uuid.MustParse(id), nil); err != nil {
						t.Error(err)
					}
					if err := f.db.Delete(&credential).Error; err != nil {
						t.Error(err)
					}
				})
				if err := f.handler.ansibleJobRepo.SetCredentials(uuid.MustParse(id), []uuid.UUID{credential.ID}); err != nil {
					t.Fatal(err)
				}
			}
			rec := f.do(t, token.Token, http.MethodGet, "/jobs/"+id+"/artifacts", nil)
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.detail) || f.unplacedRow(t, table, id).Status != "failed" {
				t.Fatalf("artifacts = HTTP %d: %s", rec.Code, rec.Body)
			}
			check(t, f, id, true)
		})
	}
}
