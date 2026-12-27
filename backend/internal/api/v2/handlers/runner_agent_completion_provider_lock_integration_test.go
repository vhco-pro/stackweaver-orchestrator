// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestProviderLockCompletion(t *testing.T) {
	for _, phase := range []string{"plan", "apply"} {
		for _, name := range []string{"missing", "before", "after", "matching", "failed"} {
			t.Run(phase+"/"+name, func(t *testing.T) {
				f := setupAgentPrepFixture(t)
				r, svc := f.jobDataRouter(t)
				run := f.seedRunWithConfig(t, f.jobDataStore, gzTar(t, map[string]string{".terraform.lock.hcl": testProviderLock}))
				setProviderLockMode(t, f, run, "readonly")
				if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan-job"); code != 200 {
					t.Fatal(code)
				}
				arts, _ := artifactsAs(t, r, "plan-job", run.ID, runnercontract.CapabilityProviderLockReadonly)
				key := "plan-job"
				base := "/api/v2/runner/jobs/" + run.ID
				if phase == "apply" {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, base+"/plan", bytes.NewReader(providerLockPlan(t, testProviderLock)))
					req.Header.Set("X-Test-Key", key)
					req.Header.Set(runnercontract.PlanInvocationHeader, strings.Repeat("a", 64))
					req.Header.Set(runnercontract.PlanEngineHeader, strings.Repeat("b", 64))
					rec := httptest.NewRecorder()
					r.ServeHTTP(rec, req)
					if rec.Code != 200 {
						t.Fatal(rec.Body.String())
					}
					f.startSavedPlanApply(t, r, svc, run.ID)
					key = "apply-job"
					stale := jobDataCall{method: http.MethodPost, path: base + "/complete", body: map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "failed", "provider_lock": &runnercontract.ProviderLockObservation{}}}
					if code, _, _ := f.doJobData(t, r, "plan-job", stale); code < 400 {
						t.Fatal("superseded report accepted")
					}
					if code, _, body := f.doJobData(t, r, key, jobDataCall{method: http.MethodPost, path: base + "/state", body: f.stateUpload()}); code != 200 {
						t.Fatal(code, body)
					}
				}
				digest := arts.ProviderLock.LockFileSHA256
				obs := &runnercontract.ProviderLockObservation{BeforeSHA256: digest, AfterSHA256: digest}
				status := "completed"
				switch name {
				case "missing":
					obs = nil
				case "before":
					obs.BeforeSHA256 = ""
				case "after":
					obs.AfterSHA256 = ""
				case "failed":
					status = "failed"
				}
				report := jobDataCall{method: http.MethodPost, path: base + "/complete", body: map[string]any{"runner_id": f.runnerA1.ID.String(), "status": status, "provider_lock": obs}}
				if code, _, body := f.doJobData(t, r, key, report); code != 200 {
					t.Fatal(code, body)
				}
				run = &models.Run{ID: run.ID}
				if err := f.db.First(run, "id = ?", run.ID).Error; err != nil {
					t.Fatal(err)
				}
				if name == "matching" {
					if run.Status == models.RunStatusErrored || run.DispatchedAt != nil {
						t.Fatalf("matching report: %s", run.Status)
					}
				} else if run.Status != models.RunStatusErrored || name != "failed" && !strings.Contains(run.ErrorMessage, f.runnerA1.Name) {
					t.Errorf("status %s, reason %q", run.Status, run.ErrorMessage)
				}
				rows, err := repository.NewRunRepository(f.db).ProviderLocks(t.Context(), run.ID)
				if err != nil {
					t.Fatal(err)
				}
				if obs != nil && (rows[phase].Observation.BeforeSHA256 != obs.BeforeSHA256 || rows[phase].Attempt != run.Attempt) {
					t.Errorf("report %+v", rows)
				}
			})
		}
	}
}
