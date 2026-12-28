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

// A stage that finished without moving its run on, as a process stopped between the two writes
// leaves it, is picked up by the next pass (R-01 in
// docs/internal/analysis/lost-update-race-audit.md).
func TestProcessTaskStages_ResumesARunItsFinishedStageLeftBehind(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_task_stage_resume_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "resume-task-stages"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	workspace := models.Workspace{ProjectID: project.ID, Name: "resume"}
	for _, row := range []any{&org, &project, &workspace} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	runs, stages := repository.NewRunRepository(db), repository.NewTaskStageRepository(db)
	deps := taskStageDeps{
		runRepo: runs, stageRepo: stages, resultRepo: repository.NewTaskResultRepository(db),
		taskRepo: repository.NewRunTaskRepository(db), orgRepo: repository.NewOrganizationRepository(db),
		engine: runtask.NewEngine(runs, stages), progressTimeout: time.Minute, maxDuration: time.Minute, lanes: newDeliveryLanes(),
	}
	for _, tc := range []struct {
		name, phase, outcome string
		runStatus, want      models.RunStatus
	}{
		{"passed after the apply", models.TaskStagePostApply, models.TaskStageStatusPassed, "", models.RunStatusApplied},
		{"passed before the plan", models.TaskStagePrePlan, models.TaskStageStatusPassed, "", models.RunStatusPrePlanCompleted},
		{"errored", models.TaskStagePostPlan, models.TaskStageStatusErrored, "", models.RunStatusErrored},
		{"a canceled run stays canceled", models.TaskStagePostPlan, models.TaskStageStatusPassed, models.RunStatusCancelled, models.RunStatusCancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.runStatus
			if status == "" {
				status = runtask.RunStatusForStageRunning(tc.phase)
			}
			run := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply, Status: status, PlanOutput: models.PlanOutput{"format_version": "1.2"}}
			if err := db.Create(&run).Error; err != nil {
				t.Fatal(err)
			}
			stage := models.TaskStage{RunID: run.ID, Stage: tc.phase, Status: models.TaskStageStatusRunning}
			if err := db.Create(&stage).Error; err != nil {
				t.Fatal(err)
			}
			if ok, err := stages.TransitionStatus(stage.ID, []string{models.TaskStageStatusRunning}, tc.outcome); err != nil || !ok {
				t.Fatalf("finishing the stage: %v %v", ok, err)
			}
			processTaskStages(t.Context(), &deps)
			got, err := runs.GetByID(run.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.want {
				t.Errorf("run is %s, want %s", got.Status, tc.want)
			}
		})
	}
}
