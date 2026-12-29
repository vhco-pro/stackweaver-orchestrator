// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// awaitOverride puts the fixture's run at runStatus with a post-plan stage that awaits an override.
func awaitOverride(t *testing.T, f *runAuthzFixture, runStatus models.RunStatus) *models.TaskStage {
	t.Helper()
	if err := f.db.Model(&models.Run{ID: f.runID}).Updates(&models.Run{
		Status: runStatus, PlanOutput: models.PlanOutput{"AddCount": 1},
	}).Error; err != nil {
		t.Fatal(err)
	}
	stage := models.TaskStage{RunID: f.runID, Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusAwaitingOverride}
	if err := f.db.Create(&stage).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&models.TaskStage{}, "id = ?", stage.ID).Error; err != nil {
			t.Errorf("deleting fixture stage: %v", err)
		}
	})
	return &stage
}

func overrideStage(t *testing.T, f *runAuthzFixture, stageID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/task-stages/"+stageID+"/actions/override", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func assertRunAndStage(t *testing.T, f *runAuthzFixture, stageID string, wantRun models.RunStatus, wantStage string) {
	t.Helper()
	var run models.Run
	var stage models.TaskStage
	if err := f.db.Select("status").Take(&run, "id = ?", f.runID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Take(&stage, "id = ?", stageID).Error; err != nil {
		t.Fatal(err)
	}
	if run.Status != wantRun || stage.Status != wantStage {
		t.Errorf("run %s with stage %s, want run %s with stage %s", run.Status, stage.Status, wantRun, wantStage)
	}
}

// An override answers 200 only when the run moved on with its stage (#1622).
func TestOverrideTaskStage_AnswersForTheRun(t *testing.T) {
	t.Run("continues", func(t *testing.T) {
		f := setupRunAuthzFixture(t)
		f.router.POST("/task-stages/:id/actions/override", f.handler.OverrideTaskStage)
		stage := awaitOverride(t, f, models.RunStatusPostPlanRunning)

		const refuse = "test:refuse-run-update"
		callbacks := f.db.Callback().Update()
		if err := callbacks.Before("gorm:update").Register(refuse, func(tx *gorm.DB) {
			if tx.Statement.Table == "runs" {
				_ = tx.AddError(errors.New("refusing the test run update"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		rec := overrideStage(t, f, stage.ID)
		if err := callbacks.Remove(refuse); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("override with a refused run update = HTTP %d: %s", rec.Code, rec.Body)
		}
		assertRunAndStage(t, f, stage.ID, models.RunStatusPostPlanRunning, models.TaskStageStatusAwaitingOverride)

		rec = overrideStage(t, f, stage.ID)
		var doc struct {
			Data struct {
				Attributes struct{ Status string }
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK || doc.Data.Attributes.Status != models.TaskStageStatusPassed {
			t.Errorf("override = HTTP %d: %s", rec.Code, rec.Body)
		}
		assertRunAndStage(t, f, stage.ID, models.RunStatusPostPlanCompleted, models.TaskStageStatusPassed)

		if rec := overrideStage(t, f, stage.ID); rec.Code != http.StatusConflict {
			t.Errorf("a second override = HTTP %d, want 409", rec.Code)
		}
	})
	t.Run("run already canceled", func(t *testing.T) {
		f := setupRunAuthzFixture(t)
		f.router.POST("/task-stages/:id/actions/override", f.handler.OverrideTaskStage)
		stage := awaitOverride(t, f, models.RunStatusCancelled)
		if rec := overrideStage(t, f, stage.ID); rec.Code != http.StatusConflict {
			t.Errorf("override on a canceled run = HTTP %d, want 409: %s", rec.Code, rec.Body)
		}
		assertRunAndStage(t, f, stage.ID, models.RunStatusCancelled, models.TaskStageStatusCanceled)
	})
}
