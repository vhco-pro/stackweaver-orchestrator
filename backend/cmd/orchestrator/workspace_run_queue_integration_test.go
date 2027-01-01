// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"gorm.io/gorm"
)

func TestRunQueue_StalePrePlanCandidateDoesNotStart(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	terraform.SetTaskTokenSecret([]byte("fixture-only-task-signature-key"))
	t.Cleanup(func() { terraform.SetTaskTokenSecret(nil) })
	delivered := make(chan runtask.Request, 2)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload runtask.Request
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		delivered <- payload
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(receiver.Close)

	db := setupSweepDB(t)
	org := models.Organization{ID: uuid.New(), Name: "task-queue-" + uuid.NewString()[:8]}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	workspace := models.Workspace{ProjectID: project.ID, Name: "task-queue"}
	run := models.Run{Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply}
	task := models.RunTask{OrganizationID: org.ID, Name: "pre-plan", URL: receiver.URL, Enabled: true}
	for _, row := range []any{&org, &project, &workspace, &task} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	run.WorkspaceID = workspace.ID
	if err := db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	stage := models.TaskStage{RunID: run.ID, Stage: models.TaskStagePrePlan, Status: models.TaskStageStatusPending}
	if err := db.Create(&stage).Error; err != nil {
		t.Fatal(err)
	}
	result := models.TaskResult{
		TaskStageID: stage.ID, TaskID: &task.ID, TaskName: task.Name, TaskURL: task.URL,
		Status: models.TaskResultStatusPending, EnforcementLevel: models.TaskEnforcementMandatory,
	}
	if err := db.Create(&result).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Delete(&result)
		db.Delete(&stage)
		db.Delete(&run)
		db.Delete(&task)
		db.Delete(&workspace)
		db.Delete(&project)
		db.Delete(&org)
	})
	runs, stages := repository.NewRunRepository(db), repository.NewTaskStageRepository(db)
	deps := taskStageDeps{
		runRepo: runs, stageRepo: stages, resultRepo: repository.NewTaskResultRepository(db),
		taskRepo: repository.NewRunTaskRepository(db), orgRepo: repository.NewOrganizationRepository(db),
		taskSvc: runtask.NewServiceForTLSFixture(receiver.Certificate()), engine: runtask.NewEngine(runs, stages),
		progressTimeout: time.Minute, maxDuration: time.Minute, lanes: newDeliveryLanes(),
	}
	ahead := models.Run{WorkspaceID: workspace.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationDestroy}
	var overtook atomic.Bool
	query := db.Callback().Query()
	if err := query.After("gorm:query").Register("fixture:queue-predecessor", func(tx *gorm.DB) {
		list, ok := tx.Statement.Dest.(*[]models.TaskStage)
		if !ok || len(*list) != 1 || (*list)[0].ID != stage.ID || !overtook.CompareAndSwap(false, true) {
			return
		}
		if err := db.Create(&ahead).Error; err != nil {
			_ = tx.AddError(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := query.Remove("fixture:queue-predecessor"); err != nil {
			t.Error(err)
		}
		if ahead.ID != "" {
			db.Delete(&ahead)
		}
	})
	tick := func() models.RunStatus {
		t.Helper()
		processTaskStages(t.Context(), &deps)
		deps.lanes.Wait(t.Context())
		got, err := runs.GetByID(run.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.Status
	}
	status := tick()
	if ahead.ID == "" {
		t.Fatal("the test did not insert a predecessor after listing the candidate")
	}
	if status != models.RunStatusPending || len(delivered) != 0 {
		t.Fatalf("stale candidate is %s with %d webhook deliveries, want pending and none", status, len(delivered))
	}
	if ok, err := runs.TransitionStatus(ahead.ID, []models.RunStatus{models.RunStatusPlanned}, models.RunStatusDiscarded, nil); err != nil || !ok {
		t.Fatalf("ending the predecessor: %v, %v", ok, err)
	}
	if status := tick(); status != models.RunStatusPrePlanRunning || len(delivered) != 1 {
		t.Fatalf("eligible run is %s with %d webhook deliveries, want pre_plan_running and one", status, len(delivered))
	}
	if payload := <-delivered; payload.RunID != run.ID || payload.Stage != stage.Stage {
		t.Errorf("webhook named run %s, stage %s", payload.RunID, payload.Stage)
	}
}
