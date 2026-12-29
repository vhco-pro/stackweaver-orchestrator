// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	terraform "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func TestRunnerCompletion_RefreshOnlyPlanChanges(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	f := setupClaimRouteFixture(t)
	models.SetPlanOutputSealer(f.handler.cryptoService)
	t.Cleanup(func() { models.SetPlanOutputSealer(nil) })
	owner := f.operatorOwner(t)
	runs := repository.NewRunRepository(f.db)
	orgs := repository.NewOrganizationRepository(f.db)
	workspaces := repository.NewWorkspaceRepository(f.db)
	tasks := repository.NewTaskStageRepository(f.db)
	handler := terraform.NewRunHandlerV2(runs, workspaces, orgs,
		auth.NewService(repository.NewUserRepository(f.db)), f.handler.storageClient, nil, nil, nil, nil, nil,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		nil, nil, f.handler.cryptoService, tasks, nil, nil)
	api := gin.New()
	api.Use(testUserAuth())
	api.GET("/api/v2/runs/:id", handler.Get)
	api.GET("/api/v2/runs/:id/plan", handler.GetPlan)
	cfg := startRouteCase{kind: "tofu", status: models.RunStatusPending, operation: models.RunOperationPlanAndApply, phase: "plan", runType: "plan"}

	for _, tt := range []struct {
		name       string
		plan       string
		hasChanges bool
		autoApply  bool
		emptyApply bool
		postPlan   bool
		want       models.RunStatus
	}{
		{name: "drift waits for confirmation", plan: "resource-drift", hasChanges: true, want: models.RunStatusPlanned},
		{name: "drift after a post-plan task is confirmable", plan: "resource-drift", hasChanges: true, postPlan: true, want: models.RunStatusPostPlanCompleted},
		{name: "drift auto-applies", plan: "resource-drift", hasChanges: true, autoApply: true, want: models.RunStatusApplying},
		{name: "empty refresh finishes", plan: "no-op", want: models.RunStatusPlannedAndFinished},
		{name: "explicit empty apply", plan: "no-op", emptyApply: true, want: models.RunStatusApplying},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id, _, token := f.startCompletion(t, cfg)
			if err := f.db.Model(&models.Run{}).Where("id = ?", id).Updates(map[string]any{
				"refresh_only": true, "auto_apply_after_plan": true, "auto_apply": tt.autoApply, "allow_empty_apply": tt.emptyApply,
			}).Error; err != nil {
				t.Fatal(err)
			}
			stage := &models.TaskStage{ID: "ts-" + id, RunID: id, Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusPending}
			if tt.postPlan {
				if err := f.db.Create(stage).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.db.Delete(stage) })
			}

			raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "core", "models", "testdata", "refresh-only", tt.plan+".json"))
			if err != nil {
				t.Fatal(err)
			}
			base := "/jobs/" + id
			rec := f.do(t, token.Token, http.MethodPost, base+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: "plan", Status: "completed", PlanJSON: string(raw),
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("plan completion = %d (%s)", rec.Code, rec.Body)
			}
			var ciphertext string
			if err := f.db.Raw("SELECT plan_output ->> ? FROM runs WHERE id = ?", models.PlanOutputSealedKey, id).Scan(&ciphertext).Error; err != nil || ciphertext == "" {
				t.Fatalf("plan output was not sealed: %v", err)
			}

			checkRead := func(suffix string) models.RunStatus {
				t.Helper()
				resp := authzRequest(t, api, http.MethodGet, "/api/v2/runs/"+id+suffix, owner, nil)
				var doc struct {
					Data struct {
						Attributes struct {
							Status       models.RunStatus `json:"status"`
							HasChanges   *bool            `json:"has-changes"`
							Additions    int              `json:"resource-additions"`
							Changes      int              `json:"resource-changes"`
							Destructions int              `json:"resource-destructions"`
							PlanJSON     struct {
								DriftCount *int `json:"resource_drift_count"`
							} `json:"plan-json"`
						} `json:"attributes"`
					} `json:"data"`
				}
				if err := json.Unmarshal(resp.Body.Bytes(), &doc); err != nil || resp.Code != http.StatusOK {
					t.Fatalf("read %q: status %d, error %v (%s)", suffix, resp.Code, err, resp.Body)
				}
				attrs := doc.Data.Attributes
				if attrs.HasChanges == nil || *attrs.HasChanges != tt.hasChanges {
					t.Errorf("read %q did not report has-changes = %t", suffix, tt.hasChanges)
				}
				if attrs.Additions != 0 || attrs.Changes != 0 || attrs.Destructions != 0 {
					t.Errorf("read %q reports resource mutations for a refresh-only plan", suffix)
				}
				if suffix == "/plan" {
					wantDrift := 0
					if tt.plan == "resource-drift" {
						wantDrift = 1
					}
					if count := attrs.PlanJSON.DriftCount; count == nil || *count != wantDrift {
						t.Errorf("the protected plan did not report %d resources with drift", wantDrift)
					}
				}
				return attrs.Status
			}
			if tt.postPlan {
				if got := checkRead(""); got != models.RunStatusPostPlanRunning {
					t.Fatalf("run status = %s, want post_plan_running", got)
				}
				checkRead("/plan")
				if err := f.db.Model(stage).Update("status", models.TaskStageStatusPassed).Error; err != nil {
					t.Fatal(err)
				}
				if err := runtask.NewEngine(runs, tasks).ContinueRun(stage); err != nil {
					t.Fatal(err)
				}
			}
			if got := checkRead(""); got != tt.want {
				t.Errorf("run status = %s, want %s", got, tt.want)
			}
			checkRead("/plan")
		})
	}
}
