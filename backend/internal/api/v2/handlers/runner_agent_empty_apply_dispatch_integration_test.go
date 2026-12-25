// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An empty apply behind a pre-apply stage, end to end through the launcher's own paths: its plan is
// offered, started and completed as an empty plan; the apply is offered to the launcher only once
// the stage has passed; and the apply it then starts publishes a state version of that run (#1076).
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestEmptyApply_OfferedAfterItsGateAndPublishesItsState

//go:build integration

package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/services/state"
)

func TestEmptyApply_OfferedAfterItsGateAndPublishesItsState(t *testing.T) {
	for _, outcome := range []struct {
		result  string
		offered bool
	}{
		{models.TaskResultStatusPassed, true},
		{models.TaskResultStatusFailed, false},
		{models.TaskResultStatusErrored, false},
	} {
		t.Run(outcome.result, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			h := f.handler
			h.stateService = state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db),
				repository.NewWorkspaceRepository(f.db), h.storageClient, nil, h.cryptoService)
			f.router.Group("/api/v2/runner", middleware.RunnerAuth(repository.NewRunnerRepository(f.db), nil)).
				POST("/jobs/:id/state", middleware.JobData(), h.UploadState)

			runs := repository.NewRunRepository(f.db)
			stages := repository.NewTaskStageRepository(f.db)
			engine := runtask.NewEngine(runs, stages)

			run := f.seedRun(t, f.runnerA1)
			if err := f.db.Model(run).Updates(map[string]any{
				"status": models.RunStatusPending, "operation": models.RunOperationPlanAndApply, "runner_id": nil, "attempt": 0,
				"auto_apply_after_plan": true, "allow_empty_apply": true,
			}).Error; err != nil {
				t.Fatal(err)
			}
			stage := &models.TaskStage{ID: "ts-gate-" + run.ID[4:], RunID: run.ID, Stage: models.TaskStagePreApply, Status: models.TaskStageStatusPending}
			if err := f.db.Create(stage).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Where("task_stage_id = ?", stage.ID).Delete(&models.TaskResult{})
				f.db.Where("id = ?", stage.ID).Delete(&models.TaskStage{})
				f.db.Where("run_id = ?", run.ID).Delete(&models.StateVersion{})
				f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateLock{})
				f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.RunnerJobExecution{})
			})

			// offered is whether the launcher's next reservation hands it this run.
			offered := func() bool {
				t.Helper()
				reserved, err := repository.ReserveFromPool(f.db, f.runnerA1.ID, f.poolA, 1, repository.RunnerEngines{Tofu: true})
				if err != nil {
					t.Fatal(err)
				}
				return len(reserved) == 1 && reserved[0].Run != nil && reserved[0].Run.ID == run.ID
			}
			// phase starts the reserved phase and returns its job token.
			phase := func(name, runType string) string {
				t.Helper()
				var stored models.Run
				if err := f.db.Select("attempt").First(&stored, "id = ?", run.ID).Error; err != nil {
					t.Fatal(err)
				}
				start := runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String(), Attempt: stored.Attempt + 1, Phase: name, RunType: runType}
				if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+run.ID+"/start", start); rec.Code != http.StatusOK {
					t.Fatalf("%s start: %d %s", name, rec.Code, rec.Body.String())
				}
				rec := f.do(t, f.token, http.MethodPost, "/jobs/"+run.ID+"/token", runnercontract.JobTokenRequest{Attempt: start.Attempt, Phase: name, RunType: runType})
				if rec.Code != http.StatusOK {
					t.Fatalf("%s token: %d %s", name, rec.Code, rec.Body.String())
				}
				var token runnercontract.JobToken
				if err := json.Unmarshal(rec.Body.Bytes(), &token); err != nil {
					t.Fatal(err)
				}
				return token.Token
			}
			status := func() models.RunStatus {
				t.Helper()
				var stored models.Run
				if err := f.db.Select("status").First(&stored, "id = ?", run.ID).Error; err != nil {
					t.Fatal(err)
				}
				return stored.Status
			}

			// The plan: offered, started, and completed as a plan the executor read back and found empty.
			if !offered() {
				t.Fatal("the pending plan was not offered")
			}
			planToken := phase("plan", "plan")
			emptyPlan := `{"format_version":"1.2","resource_changes":[{"address":"terraform_data.a","change":{"actions":["no-op"]}}]}`
			if rec := f.do(t, planToken, http.MethodPost, "/jobs/"+run.ID+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Status: "completed", Phase: "plan", PlanJSON: emptyPlan,
			}); rec.Code != http.StatusOK {
				t.Fatalf("plan complete: %d %s", rec.Code, rec.Body.String())
			}
			if got := status(); got != models.RunStatusPreApplyRunning {
				t.Fatalf("after the empty plan: %s, want pre_apply_running", got)
			}
			if offered() {
				t.Fatal("the apply was offered before its pre-apply stage finished")
			}

			// The orchestrator starts the stage and the task answers.
			if err := f.db.Model(stage).Update("status", models.TaskStageStatusRunning).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Create(&models.TaskResult{
				TaskStageID: stage.ID, Status: outcome.result, TaskName: "gate", TaskURL: "https://gate.example.test",
				EnforcementLevel: models.TaskEnforcementMandatory,
			}).Error; err != nil {
				t.Fatal(err)
			}
			loaded, err := stages.GetByID(stage.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := engine.FinalizeStage(loaded); err != nil {
				t.Fatalf("FinalizeStage: %v", err)
			}
			if got := offered(); got != outcome.offered {
				t.Fatalf("the apply offered after a %s stage: %v, want %v (run %s)", outcome.result, got, outcome.offered, status())
			}
			if !outcome.offered {
				return
			}

			// The apply the launcher was offered: started, its state uploaded, completed.
			applyToken := phase("apply", "apply")
			doc := `{"version":4,"serial":1,"lineage":"empty-apply","outputs":{},"resources":[]}`
			body := map[string]any{"runner_id": f.runnerA1.ID.String(), "state": base64.StdEncoding.EncodeToString([]byte(doc))}
			if rec := f.do(t, applyToken, http.MethodPost, "/jobs/"+run.ID+"/state", body); rec.Code != http.StatusOK {
				t.Fatalf("state upload: %d %s", rec.Code, rec.Body.String())
			}
			if rec := f.do(t, applyToken, http.MethodPost, "/jobs/"+run.ID+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Status: "completed", Phase: "apply",
			}); rec.Code != http.StatusOK {
				t.Fatalf("apply complete: %d %s", rec.Code, rec.Body.String())
			}
			if got := status(); got != models.RunStatusApplied {
				t.Errorf("after the apply: %s, want applied", got)
			}
			var versions []models.StateVersion
			if err := f.db.Where("run_id = ?", run.ID).Find(&versions).Error; err != nil {
				t.Fatal(err)
			}
			if len(versions) != 1 || versions[0].WorkspaceID != run.WorkspaceID {
				t.Errorf("state versions of the run: %d, want 1 in its workspace", len(versions))
			}
		})
	}
}
