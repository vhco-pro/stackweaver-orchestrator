// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"gorm.io/gorm"
)

// A stage is marked passed before its run is continued, and the continuation reads the run, its
// lifecycle operation and its pre-apply stage. When one of those reads fails, or the process stops
// between the two writes, the run waits at the stage's running status behind a stage that has
// already passed. The sweep continues it.
func TestTaskStageSweepContinuesARunBehindAPassedStage(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_task_stage_continue_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "stage-continuation"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	workspace := models.Workspace{ProjectID: project.ID, Name: "continued"}
	for _, row := range []any{&org, &project, &workspace} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	runs := repository.NewRunRepository(db)
	stages := repository.NewTaskStageRepository(db)
	deps := taskStageDeps{
		runRepo: runs, stageRepo: stages, resultRepo: repository.NewTaskResultRepository(db),
		taskRepo: repository.NewRunTaskRepository(db), orgRepo: repository.NewOrganizationRepository(db),
		engine: runtask.NewEngine(runs, stages), progressTimeout: time.Minute, maxDuration: time.Minute,
	}
	changes := models.PlanOutput{"format_version": "1.2", "AddCount": float64(1)}
	speculative := models.ConfigurationVersion{WorkspaceID: workspace.ID, Status: models.ConfigurationVersionStatusUploaded, Speculative: true}
	if err := db.Create(&speculative).Error; err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		stage       string
		stageStatus string
		want        models.RunStatus
		destroyOn   *models.ConfigurationVersion
	}{
		{models.TaskStagePostPlan, models.TaskStageStatusPassed, models.RunStatusApplying, nil},
		{models.TaskStagePreApply, models.TaskStageStatusPassed, models.RunStatusApplying, nil},
		{models.TaskStagePostPlan, models.TaskStageStatusAwaitingOverride, models.RunStatusPostPlanRunning, nil},
		// A destroy on a speculative configuration version confirmed before Apply refused it: the
		// stage passed, the run never moved. It finishes as the plan-only run it is.
		{models.TaskStagePreApply, models.TaskStageStatusPassed, models.RunStatusPlannedAndFinished, &speculative},
	} {
		name := tc.stage + "_" + tc.stageStatus
		if tc.destroyOn != nil {
			name += "_speculative_destroy"
		}
		t.Run(name, func(t *testing.T) {
			run := models.Run{
				WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
				Status: runtask.RunStatusForStageRunning(tc.stage), AutoApplyResolved: true, PlanOutput: changes,
			}
			if tc.destroyOn != nil {
				run.Operation, run.ConfigurationVersionID = models.RunOperationDestroy, &tc.destroyOn.ID
			}
			if err := db.Create(&run).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Create(&models.TaskStage{RunID: run.ID, Stage: tc.stage, Status: tc.stageStatus}).Error; err != nil {
				t.Fatal(err)
			}

			processTaskStages(t.Context(), &deps)

			var got models.Run
			if err := db.Select("status").First(&got, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.want {
				t.Errorf("run status %s, want %s", got.Status, tc.want)
			}
		})
	}
}

// A run the sweep cannot move stays listed, and it must not hold back the runs behind it: each
// tick takes the next page of finished stages, so later runs, behind a passed stage or an errored
// one, are resumed even while an older one stays stuck and fills the page.
func TestTaskStageSweepIsNotStarvedByARunItCannotMove(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_task_stage_starve_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "stage-starvation"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	workspace := models.Workspace{ProjectID: project.ID, Name: "starved"}
	for _, row := range []any{&org, &project, &workspace} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	runs := repository.NewRunRepository(db)
	stages := repository.NewTaskStageRepository(db)
	deps := taskStageDeps{
		runRepo: runs, stageRepo: stages, resultRepo: repository.NewTaskResultRepository(db),
		taskRepo: repository.NewRunTaskRepository(db), orgRepo: repository.NewOrganizationRepository(db),
		engine: runtask.NewEngine(runs, stages), progressTimeout: time.Minute, maxDuration: time.Minute,
		continuationPage: 1,
	}
	seed := func(stage, status string, created time.Time) string {
		t.Helper()
		run := models.Run{
			WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
			Status: models.RunStatus(stage + "_running"), AutoApplyResolved: true,
			PlanOutput: models.PlanOutput{"format_version": "1.2", "AddCount": float64(1)},
		}
		if err := db.Create(&run).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&models.TaskStage{RunID: run.ID, Stage: stage, Status: status, CreatedAt: created}).Error; err != nil {
			t.Fatal(err)
		}
		return run.ID
	}
	// A stage the engine does not know leaves its run where it is, the way a continuation that
	// keeps failing does.
	now := time.Now()
	seed("unknown", models.TaskStageStatusPassed, now.Add(-time.Hour))
	errored := seed(models.TaskStagePostPlan, models.TaskStageStatusErrored, now.Add(-time.Minute))
	passed := seed(models.TaskStagePreApply, models.TaskStageStatusPassed, now)

	for range 3 {
		processTaskStages(t.Context(), &deps)
	}
	for id, want := range map[string]models.RunStatus{errored: models.RunStatusErrored, passed: models.RunStatusApplying} {
		var got models.Run
		if err := db.Select("status").First(&got, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		if got.Status != want {
			t.Errorf("run %s behind a stuck one is %s after three ticks, want %s", id, got.Status, want)
		}
	}
}
