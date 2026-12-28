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

func TestPrivateMandatoryStagesStayClosedWithoutCurrentGrant(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	db := dbtest.Throwaway(t, "sw_task_stage_delivery_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "protected-task-stages"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	owner := models.User{ID: uuid.New(), ZitadelSubject: "fixture-owner", Email: "owner@example.test"}
	workspace := models.Workspace{ProjectID: project.ID, Name: "protected"}
	for _, row := range []any{&org, &project, &owner, &workspace} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	tasks := repository.NewRunTaskRepository(db)
	runs := repository.NewRunRepository(db)
	stages := repository.NewTaskStageRepository(db)
	results := repository.NewTaskResultRepository(db)
	deps := taskStageDeps{
		runRepo: runs, stageRepo: stages, resultRepo: results, taskRepo: tasks,
		orgRepo: repository.NewOrganizationRepository(db), engine: runtask.NewEngine(runs, stages),
		progressTimeout: time.Minute, maxDuration: time.Minute, lanes: newDeliveryLanes(),
	}
	for _, phase := range []string{models.TaskStagePostPlan, models.TaskStagePreApply, models.TaskStagePostApply} {
		for _, revoke := range []bool{false, true} {
			caseName := phase + "_missing"
			if revoke {
				caseName = phase + "_revoked"
			}
			t.Run(caseName, func(t *testing.T) {
				task := models.RunTask{
					OrganizationID: org.ID, Name: caseName, URL: "https://task-fixture.example.test/plan", Enabled: true,
					GlobalEnabled: true, GlobalStages: models.StringArray{phase}, GlobalEnforcementLevel: models.TaskEnforcementMandatory,
				}
				if err := tasks.Create(&task); err != nil {
					t.Fatal(err)
				}
				if err := tasks.SetPlanData(t.Context(), task.ID, org.ID, models.TaskPlanFull); err != nil {
					t.Fatal(err)
				}
				grant, err := tasks.PlanAccess(t.Context(), workspace.ID, task.ID, org.ID)
				if err != nil {
					t.Fatal(err)
				}
				if revoke {
					grant, err = tasks.SetPlanAccess(t.Context(), workspace.ID, task.ID, org.ID, owner.ID, true)
					if err != nil {
						t.Fatal(err)
					}
				}
				run := models.Run{
					WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply, Status: runtask.RunStatusForStageRunning(phase),
					PlanOutput: models.PlanOutput{"format_version": "1.2"},
				}
				if err := db.Create(&run).Error; err != nil {
					t.Fatal(err)
				}
				stage := models.TaskStage{RunID: run.ID, Stage: phase, Status: models.TaskStageStatusPending}
				if err := db.Create(&stage).Error; err != nil {
					t.Fatal(err)
				}
				result := models.TaskResult{
					TaskStageID: stage.ID, TaskID: &task.ID, TaskName: task.Name, TaskURL: task.URL,
					Status: models.TaskResultStatusPending, EnforcementLevel: models.TaskEnforcementMandatory,
					PlanData: models.TaskPlanFull, PlanAssociation: grant.Association, DestinationRev: grant.DestinationRevision,
				}
				if err := db.Create(&result).Error; err != nil {
					t.Fatal(err)
				}
				if revoke {
					if _, err := tasks.SetPlanAccess(t.Context(), workspace.ID, task.ID, org.ID, owner.ID, false); err != nil {
						t.Fatal(err)
					}
				}
				// No outbound service is available to this fixture. Any delivery attempt fails the test.
				processTaskStages(t.Context(), &deps)
				deps.lanes.Wait(t.Context())
				gotStage, err := stages.GetByID(stage.ID)
				if err != nil || gotStage.Status != models.TaskStageStatusErrored || len(gotStage.TaskResults) != 1 ||
					gotStage.TaskResults[0].Status != models.TaskResultStatusUnreachable {
					t.Fatalf("mandatory stage did not stay closed: %+v, %v", gotStage, err)
				}
				gotRun, err := runs.GetByID(run.ID)
				if err != nil || gotRun.Status != models.RunStatusErrored || gotRun.DispatchedAt != nil || gotRun.ApplyStartedAt != nil {
					t.Fatalf("mandatory stage allowed a dispatch: %+v, %v", gotRun, err)
				}
			})
		}
	}
}
