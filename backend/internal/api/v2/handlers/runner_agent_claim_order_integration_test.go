// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
)

// A claim locks the job and then ends the tokens of its earlier attempts, and an organization delete takes
// them in the other order. The claim takes the organization before both, so it waits there and holds
// nothing the delete needs.
func TestRunnerStart_WaitsForAnOrganizationDelete(t *testing.T) {
	kinds := map[string]models.JobType{"ansible": models.JobTypeAnsibleJob, "work_item": models.JobTypeWorkItem, "tofu": models.JobTypeTofuRun}
	for _, cfg := range startRouteCases[:3] {
		t.Run(cfg.name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			id, table := f.seedStart(t, cfg)
			token, _, err := f.keys.CreateJobToken(f.orgA, &f.poolA, apikey.JobPrincipal{Kind: kinds[cfg.kind], JobID: id, RunnerID: f.runnerA1.ID, Attempt: 1}, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}

			// The locks an organization delete holds when it reaches the jobs.
			deleting := f.db.Begin()
			defer deleting.Rollback()
			if err := deleting.Exec("SELECT 1 FROM organizations WHERE id = ? FOR UPDATE", f.orgA).Error; err != nil {
				t.Fatal(err)
			}
			if err := deleting.Exec("UPDATE api_keys SET expires_at = now() WHERE id = ?", token.ID).Error; err != nil {
				t.Fatal(err)
			}
			done, result := make(chan struct{}), make(chan *httptest.ResponseRecorder, 1)
			go func() {
				defer close(done)
				result <- f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(cfg))
			}()
			dbtest.WaitUntilBlocked(t, f.db, dbtest.BackendPID(t, deleting), done)
			if err := deleting.Exec("SELECT 1 FROM "+table+" WHERE id = ? FOR UPDATE NOWAIT", id).Error; err != nil {
				t.Errorf("the waiting claim holds the job the delete needs next: %v", err)
			}
			if err := deleting.Rollback().Error; err != nil {
				t.Fatal(err)
			}
			if rec := <-result; rec.Code != http.StatusOK {
				t.Errorf("the claim after the delete ended = HTTP %d %s, want 200", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRunnerStart_RetriesWhenTheOrganizationStaysLocked(t *testing.T) {
	f := setupClaimRouteFixture(t)
	start := startRouteCases[0]
	id, _ := f.seedStart(t, start)
	holder := f.db.Begin()
	defer holder.Rollback()
	if err := holder.Exec("SELECT 1 FROM organizations WHERE id = ? FOR NO KEY UPDATE", f.orgA).Error; err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(start)) }()
	select {
	case rec := <-done:
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("start while locked = HTTP %d %s, want 503", rec.Code, rec.Body.String())
		}
	case <-time.After(3 * time.Second):
		t.Error("start waited for the organization lock instead of returning 503")
		if err := holder.Rollback().Error; err != nil {
			t.Fatal(err)
		}
		<-done
		return
	}
	if err := holder.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(start)); rec.Code != http.StatusOK {
		t.Errorf("retry after unlocking = HTTP %d %s, want 200", rec.Code, rec.Body.String())
	}
}
