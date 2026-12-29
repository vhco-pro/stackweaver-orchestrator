// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestRunnerCompletion_SettlesUnreachedTaskStages(t *testing.T) {
	for _, tc := range []struct {
		name, report        string
		startup, unreadPlan bool
		wantRun             models.RunStatus
	}{
		{name: "failed plan", report: "failed", wantRun: models.RunStatusErrored},
		{name: "failed startup", startup: true, wantRun: models.RunStatusErrored},
		{name: "unread empty plan", report: "completed", unreadPlan: true, wantRun: models.RunStatusErrored},
		{name: "launcher canceled", report: "canceled", wantRun: models.RunStatusCancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupClaimsFixture(t)
			plan := startRouteCases[2]
			var runID, token string
			report := runnercontract.JobCompleteRequest{Phase: "plan", Status: tc.report}
			if tc.startup {
				runID, _ = f.seedStart(t, plan)
				token = f.token
				report = f.startupFailure(plan)
			} else {
				id, _, claim := f.startCompletion(t, plan)
				runID, token = id, claim.Token
			}
			if tc.unreadPlan {
				if err := f.db.Model(&models.Run{}).Where("id = ?", runID).Update("allow_empty_apply", true).Error; err != nil {
					t.Fatal(err)
				}
			}
			stage := models.TaskStage{RunID: runID, Stage: models.TaskStagePostPlan}
			if err := f.db.Create(&stage).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(&models.TaskStage{}, "id = ?", stage.ID).Error; err != nil {
					t.Errorf("deleting fixture stage: %v", err)
				}
			})
			result := models.TaskResult{TaskStageID: stage.ID, TaskName: "post-plan check", EnforcementLevel: models.TaskEnforcementMandatory}
			if err := f.db.Create(&result).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(&models.TaskResult{}, "id = ?", result.ID).Error; err != nil {
					t.Errorf("deleting fixture result: %v", err)
				}
			})

			f.complete(t, token, runID, http.StatusOK, report)
			if got := f.state(t, "runs", runID).Status; got != string(tc.wantRun) {
				t.Fatalf("run status = %s, want %s", got, tc.wantRun)
			}
			if err := f.db.First(&stage, "id = ?", stage.ID).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.First(&result, "id = ?", result.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stage.Status != models.TaskStageStatusCanceled || stage.CanceledAt == nil ||
				result.Status != models.TaskResultStatusCanceled || result.CanceledAt == nil {
				t.Errorf("terminal run left stage %s and result %s, want both canceled with timestamps", stage.Status, result.Status)
			}
		})
	}
}
