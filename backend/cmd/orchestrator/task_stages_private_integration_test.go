// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"gorm.io/gorm"
)

func TestMandatoryTaskStageDeliveryFollowsPlanAccess(t *testing.T) {
	terraform.SetTaskTokenSecret([]byte("fixture-only-task-signature-key"))
	t.Cleanup(func() { terraform.SetTaskTokenSecret(nil) })
	for _, protected := range []string{"false", "true"} {
		t.Run("protected delivery "+protected, func(t *testing.T) {
			t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", protected)
			checkMandatoryTaskStageDelivery(t)
		})
	}
}

func checkMandatoryTaskStageDelivery(t *testing.T) {
	t.Helper()
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	deliveries := make(chan runtask.Request, 2)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload runtask.Request
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case deliveries <- payload:
			w.WriteHeader(http.StatusAccepted)
		default:
			t.Error("unexpected extra webhook delivery")
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(receiver.Close)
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
		orgRepo: repository.NewOrganizationRepository(db), taskSvc: runtask.NewServiceForTLSFixture(receiver.Certificate()), engine: runtask.NewEngine(runs, stages),
		progressTimeout: time.Minute, maxDuration: time.Minute, lanes: newDeliveryLanes(),
	}
	for _, phase := range []string{models.TaskStagePostPlan, models.TaskStagePreApply, models.TaskStagePostApply} {
		for _, approval := range []string{"missing", "revoked", "approved", "approved_after_retry", "approved_without_plan"} {
			caseName := phase + "_" + approval
			plan := models.PlanOutput{"format_version": "1.2"}
			wantMessage := "Task authorization unavailable"
			if approval == "approved_without_plan" {
				plan, wantMessage = nil, "This run has no plan data to share with the task"
			}
			t.Run(caseName, func(t *testing.T) {
				task := models.RunTask{
					OrganizationID: org.ID, Name: caseName, URL: receiver.URL + "/plan", Enabled: true,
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
				if approval != "missing" {
					grant, err = tasks.SetPlanAccess(t.Context(), workspace.ID, task.ID, org.ID, owner.ID, true)
					if err != nil {
						t.Fatal(err)
					}
				}
				run := models.Run{
					WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply, Status: runtask.RunStatusForStageRunning(phase),
					PlanOutput: plan,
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
				if approval == "revoked" {
					if _, err := tasks.SetPlanAccess(t.Context(), workspace.ID, task.ID, org.ID, owner.ID, false); err != nil {
						t.Fatal(err)
					}
				}
				var grantReads atomic.Int32
				if approval == "approved_after_retry" {
					if err := db.Callback().Query().After("gorm:query").Register("fixture:approval", func(tx *gorm.DB) {
						if tx.Statement.Table == "task_plan_grants" && grantReads.Add(1) == 1 {
							_ = tx.AddError(errors.New("connection lost"))
						}
					}); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := db.Callback().Query().Remove("fixture:approval"); err != nil {
							t.Error(err)
						}
					})
				}
				processTaskStages(t.Context(), &deps)
				deps.lanes.Wait(t.Context())
				if approval == "approved" || approval == "approved_after_retry" {
					if got := len(deliveries); got != 1 {
						t.Fatalf("approved task deliveries = %d, want 1", got)
					}
					payload := <-deliveries
					encoded, _, _ := strings.Cut(payload.AccessToken, ".")
					raw, err := base64.RawURLEncoding.DecodeString(encoded)
					if err != nil {
						t.Fatal(err)
					}
					var claims terraform.TaskPlanTokenClaims
					tokenJSON := strings.TrimPrefix(string(raw), "task-result-v2:")
					if err := json.Unmarshal([]byte(tokenJSON), &claims); err != nil {
						t.Fatal(err)
					}
					if claims.ResultID != result.ID || claims.Purpose != models.TaskPlanFull ||
						claims.GrantRevision != grant.Revision || claims.DestinationRevision != grant.DestinationRevision {
						t.Error("webhook did not carry the approved result's Full token")
					}
					if approval == "approved_after_retry" && grantReads.Load() != 2 {
						t.Errorf("approval reads = %d, want 2", grantReads.Load())
					}
					return
				}
				if got := len(deliveries); got != 0 {
					t.Fatalf("task deliveries without authorization = %d, want 0", got)
				}
				gotStage, err := stages.GetByID(stage.ID)
				if err != nil || gotStage.Status != models.TaskStageStatusErrored || len(gotStage.TaskResults) != 1 ||
					gotStage.TaskResults[0].Status != models.TaskResultStatusUnreachable {
					t.Fatalf("mandatory stage did not stay closed: %+v, %v", gotStage, err)
				}
				if got := gotStage.TaskResults[0].Message; got != wantMessage {
					t.Errorf("task result message = %q, want %q", got, wantMessage)
				}
				gotRun, err := runs.GetByID(run.ID)
				if err != nil || gotRun.Status != models.RunStatusErrored || gotRun.DispatchedAt != nil || gotRun.ApplyStartedAt != nil {
					t.Fatalf("mandatory stage allowed a dispatch: %+v, %v", gotRun, err)
				}
			})
		}
	}
}
