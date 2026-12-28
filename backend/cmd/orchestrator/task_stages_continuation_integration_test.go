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
		lanes: newDeliveryLanes(),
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
		expired     bool
	}{
		{models.TaskStagePostPlan, models.TaskStageStatusPassed, models.RunStatusApplying, nil, false},
		{models.TaskStagePreApply, models.TaskStageStatusPassed, models.RunStatusApplying, nil, false},
		{models.TaskStagePostPlan, models.TaskStageStatusAwaitingOverride, models.RunStatusPostPlanRunning, nil, false},
		{models.TaskStagePostPlan, models.TaskStageStatusPassed, models.RunStatusDiscarded, nil, true},
		// A destroy on a speculative configuration version confirmed before Apply refused it: the
		// stage passed, the run never moved. It finishes as the plan-only run it is.
		{models.TaskStagePreApply, models.TaskStageStatusPassed, models.RunStatusPlannedAndFinished, &speculative, false},
	} {
		name := tc.stage + "_" + tc.stageStatus
		if tc.destroyOn != nil {
			name += "_speculative_destroy"
		}
		if tc.expired {
			name += "_expired"
		}
		t.Run(name, func(t *testing.T) {
			run := models.Run{
				WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
				Status: runtask.RunStatusForStageRunning(tc.stage), AutoApplyResolved: true, PlanOutput: changes,
			}
			if tc.destroyOn != nil {
				run.Operation, run.ConfigurationVersionID = models.RunOperationDestroy, &tc.destroyOn.ID
			}
			if tc.expired {
				run.PlanCompletedAt = new(time.Now().Add(-337 * time.Hour))
				run.PlanExpiresAt = new(run.PlanCompletedAt.Add(336 * time.Hour))
			} else if tc.stage == models.TaskStagePostPlan && tc.want == models.RunStatusApplying {
				run.PlanExpiresAt = new(time.Now().Add(time.Hour))
			}
			if err := db.Create(&run).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Create(&models.TaskStage{RunID: run.ID, Stage: tc.stage, Status: tc.stageStatus}).Error; err != nil {
				t.Fatal(err)
			}

			processTaskStages(t.Context(), &deps)

			var got models.Run
			if err := db.Select("status", "status_detail", "dispatched_at", "plan_expires_at").First(&got, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.want {
				t.Errorf("run status %s, want %s", got.Status, tc.want)
			}
			if tc.want == models.RunStatusApplying && got.PlanExpiresAt != nil {
				t.Errorf("applying run still has a deadline: %v", got.PlanExpiresAt)
			}
			if tc.expired && (got.StatusDetail != "Discarded: the plan was not confirmed within 336 hours." || got.DispatchedAt != nil) {
				t.Errorf("expired run has detail %q and dispatch %v", got.StatusDetail, got.DispatchedAt)
			}
		})
	}
	t.Run("automatic apply outlasts the deadline in pre-apply", func(t *testing.T) {
		now := time.Now()
		run := models.Run{
			WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
			Status: models.RunStatusPostPlanRunning, AutoApplyResolved: true, PlanOutput: changes,
			PlanCompletedAt: new(now.Add(-50 * time.Minute)), PlanExpiresAt: new(now.Add(10 * time.Minute)),
		}
		postPlan := models.TaskStage{Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusPassed}
		preApply := models.TaskStage{Stage: models.TaskStagePreApply, Status: models.TaskStageStatusPending}
		if err := db.Create(&run).Error; err != nil {
			t.Fatal(err)
		}
		postPlan.RunID, preApply.RunID = run.ID, run.ID
		for _, stage := range []*models.TaskStage{&postPlan, &preApply} {
			if err := db.Create(stage).Error; err != nil {
				t.Fatal(err)
			}
		}

		processTaskStages(t.Context(), &deps)
		var got models.Run
		if err := db.Take(&got, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got.Status != models.RunStatusPreApplyRunning {
			t.Fatalf("after post-plan: status %s, want %s", got.Status, models.RunStatusPreApplyRunning)
		}
		if got.PlanExpiresAt != nil {
			t.Errorf("pre-apply run still has a deadline: %v", got.PlanExpiresAt)
		}

		// Move any remaining deadline into the past to simulate time passing during pre-apply.
		if err := db.Model(&run).Where("plan_expires_at IS NOT NULL").Update("plan_expires_at", now.Add(-5*time.Minute)).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Model(&preApply).Update("status", models.TaskStageStatusPassed).Error; err != nil {
			t.Fatal(err)
		}
		processTaskStages(t.Context(), &deps)
		if err := db.Take(&got, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got.Status != models.RunStatusApplying || got.PlanExpiresAt != nil {
			t.Errorf("after pre-apply: status %s, detail %q, deadline %v; want applying with no deadline", got.Status, got.StatusDetail, got.PlanExpiresAt)
		}
	})
	t.Run("confirmed pre-apply run with a stale plan", func(t *testing.T) {
		run := models.Run{
			WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
			Status: models.RunStatusPreApplyRunning, PlanOutput: changes, Attempt: 1,
		}
		if err := db.Create(&run).Error; err != nil {
			t.Fatal(err)
		}
		input := models.RunnerPlanInput{RunID: run.ID, WorkspaceID: workspace.ID, Attempt: 1}
		stage := models.TaskStage{RunID: run.ID, Stage: models.TaskStagePreApply, Status: models.TaskStageStatusPassed}
		if err := db.Create(&input).Error; err != nil {
			t.Fatal(err)
		}
		for _, row := range []any{
			&models.RunnerPlanArtifact{ID: uuid.New(), RunID: run.ID, InputID: input.ID, Attempt: 1, Digest: make([]byte, 32), SizeBytes: 1},
			&models.StateVersion{WorkspaceID: workspace.ID, Version: 1}, &stage,
		} {
			if err := db.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}

		processTaskStages(t.Context(), &deps)

		var got models.Run
		if err := db.Take(&got, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got.Status != models.RunStatusDiscarded || got.StatusDetail != repository.StalePlanDetail || got.DispatchedAt != nil {
			t.Errorf("stale confirmed run = %s, %q, dispatch %v", got.Status, got.StatusDetail, got.DispatchedAt)
		}
	})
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
		lanes:            newDeliveryLanes(),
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
