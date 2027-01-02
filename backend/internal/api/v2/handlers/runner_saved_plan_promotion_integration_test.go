// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func TestSavedPlanPromotesConfigurationOnlyOnApplied(t *testing.T) {
	for _, tc := range []struct {
		name, report, stage string
		newer               bool
		want                models.RunStatus
	}{
		{name: "applied", report: "completed", want: models.RunStatusApplied},
		{name: "newer ordinary version", report: "completed", newer: true, want: models.RunStatusApplied},
		{name: "post-apply stage", report: "completed", stage: models.TaskStagePostApply, want: models.RunStatusApplied},
		{name: "failed apply", report: "failed", want: models.RunStatusErrored},
		{name: "canceled apply", report: "canceled", want: models.RunStatusCancelled},
		{name: "pre-apply task error", stage: models.TaskStagePreApply, want: models.RunStatusErrored},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			router, keys := f.jobDataRouter(t)
			run := f.seedApplyingRun(t)
			now := time.Now()
			ordinary := models.ConfigurationVersion{WorkspaceID: run.WorkspaceID, Status: models.ConfigurationVersionStatusUploaded, CreatedAt: now.Add(-time.Hour)}
			saved := models.ConfigurationVersion{WorkspaceID: run.WorkspaceID, Status: models.ConfigurationVersionStatusUploaded, CreatedAt: now, Provisional: true}
			if tc.newer {
				ordinary.CreatedAt = now.Add(time.Hour)
			}
			for _, cv := range []*models.ConfigurationVersion{&ordinary, &saved} {
				if err := f.db.Create(cv).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := f.db.Model(run).Updates(map[string]any{"save_plan": true, "configuration_version_id": saved.ID}).Error; err != nil {
				t.Fatal(err)
			}
			versions := repository.NewConfigurationVersionRepository(f.db)
			assertCurrent := func(id string) {
				t.Helper()
				got, err := versions.GetCurrentByWorkspaceID(run.WorkspaceID)
				if err != nil {
					t.Fatal(err)
				}
				if got.ID != id {
					t.Fatalf("current configuration = %s, want %s", got.ID, id)
				}
			}
			assertCurrent(ordinary.ID)
			stage := models.TaskStage{RunID: run.ID, Stage: tc.stage, Status: models.TaskStageStatusPassed}
			if tc.stage == models.TaskStagePreApply {
				stage.Status = models.TaskStageStatusErrored
				if err := f.db.Model(run).Updates(map[string]any{
					"status": models.RunStatusPreApplyRunning, "dispatched_at": nil, "claimed_phase": "plan", "holds_state": false,
				}).Error; err != nil {
					t.Fatal(err)
				}
			}
			if tc.stage != "" {
				if err := f.db.Create(&stage).Error; err != nil {
					t.Fatal(err)
				}
			}
			if tc.report != "" {
				if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "apply"); code != http.StatusOK {
					t.Fatalf("minting the apply token: %d", code)
				}
				base := "/api/v2/runner/jobs/" + run.ID
				if tc.report == "completed" {
					rec := runnerDo(t, router, "apply", http.MethodPost, base+"/state", f.stateUpload())
					if rec.Code != http.StatusOK {
						t.Fatalf("publishing the apply state: %d %s", rec.Code, rec.Body.String())
					}
				}
				body := map[string]any{"runner_id": f.runnerA1.ID.String(), "status": tc.report}
				rec := runnerDo(t, router, "apply", http.MethodPost, base+"/complete", body)
				if rec.Code != http.StatusOK {
					t.Fatalf("completing the apply attempt: %d %s", rec.Code, rec.Body.String())
				}
			}
			runs := repository.NewRunRepository(f.db)
			if tc.stage != "" {
				assertCurrent(ordinary.ID)
				engine := runtask.NewEngine(runs, repository.NewTaskStageRepository(f.db))
				if err := engine.ResumeRun(&stage); err != nil {
					t.Fatal(err)
				}
			}
			got, err := runs.GetByID(run.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.want {
				t.Fatalf("completed saved plan = %s, want %s", got.Status, tc.want)
			}
			configuration, err := versions.GetByIDForWorkspace(saved.ID, run.WorkspaceID)
			if err != nil {
				t.Fatal(err)
			}
			applied := tc.want == models.RunStatusApplied
			if configuration.Provisional == applied {
				t.Errorf("configuration provisional = %t after %s", configuration.Provisional, tc.want)
			}
			if applied && !tc.newer {
				assertCurrent(saved.ID)
			} else {
				assertCurrent(ordinary.ID)
			}
		})
	}
}
