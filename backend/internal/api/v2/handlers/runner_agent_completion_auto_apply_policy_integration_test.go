// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func TestRunnerCompletion_WorkspacePageRunUsesPolicy(t *testing.T) {
	f := setupClaimRouteFixture(t)
	workspace := models.Workspace{
		ProjectID: f.projectA, Name: "workspace-page", ExecutionMode: "agent", AgentPoolID: &f.poolA,
		AutoApply: true, AutoApplyPolicy: "creates-only",
	}
	if err := f.db.Create(&workspace).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&workspace).Error; err != nil {
			t.Error(err)
		}
	})
	user := models.User{ID: uuid.New(), ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	team := models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "owners"}
	for _, row := range []any{
		&user, &team,
		&models.ConfigurationVersion{WorkspaceID: workspace.ID, Status: models.ConfigurationVersionStatusUploaded},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectA, Access: new("admin")},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Error(err)
			}
		})
	}
	allowWorkspace(t, f.db, f.poolA, workspace.ID)
	orgs := repository.NewOrganizationRepository(f.db)
	access := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	h := terraform.NewRunHandlerV2(
		repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgs, auth.NewService(repository.NewUserRepository(f.db)),
		nil, repository.NewConfigurationVersionRepository(f.db), repository.NewVCSConnectionRepository(f.db), nil, nil,
		repository.NewRunPhaseStateRepository(f.db), access, nil, nil, nil, repository.NewTaskStageRepository(f.db), nil, middleware.NewDBOrgResolver(f.db),
	)
	ui := gin.New()
	ui.POST("/api/v2/runs", func(c *gin.Context) {
		c.Set("auth_method", "session")
		c.Set("user_id", user.ID)
		h.Create(c)
	})
	// This is the body the workspace-page Vitest asserts at the API boundary.
	body := fmt.Sprintf(`{"data":{"type":"runs","attributes":{},"relationships":{"workspace":{"data":{"type":"workspaces","id":%q}}}}}`, workspace.ID)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	response := httptest.NewRecorder()
	ui.ServeHTTP(response, req)
	if response.Code != http.StatusCreated {
		t.Fatalf("queue workspace-page run = HTTP %d: %s", response.Code, response.Body.String())
	}
	var created struct{ Data struct{ ID string } }
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	id := created.Data.ID
	if id == "" {
		t.Fatal("created run lacks an ID")
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&models.Run{}, "id = ?", id).Error; err != nil {
			t.Error(err)
		}
	})
	token := f.claimCompletion(t, startRouteCases[2], id)
	raw, err := os.ReadFile("../../../services/autoapply/testdata/destroy.json")
	if err != nil {
		t.Fatal(err)
	}
	finish := runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Status: "completed", Attempt: 1, Phase: "plan", PlanJSON: string(raw),
	}
	if rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", finish); rec.Code != http.StatusOK {
		t.Fatalf("complete = HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var run models.Run
	if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if run.Status != models.RunStatusPlanned || run.AutoApplyExplicit || !run.AutoApply || run.Source != models.RunSourceUI || !strings.Contains(run.StatusDetail, "destroys 1") {
		t.Errorf("workspace-page run = %s, %q, source %s, auto-apply %t, explicit %t", run.Status, run.StatusDetail, run.Source, run.AutoApply, run.AutoApplyExplicit)
	}
}

func TestRunnerCompletion_AutoApplyPolicy(t *testing.T) {
	f := setupClaimRouteFixture(t)
	for _, tc := range []struct {
		name, source, policy, fixture string
		explicit                      bool
		noChanges                     bool
		wantHold                      string
	}{
		{name: "API omitted allows creates", source: models.RunSourceAPI, policy: "creates-only", fixture: "create"},
		{name: "VCS push holds deletion", source: models.RunSourceConfigurationVersion, policy: "creates-only", fixture: "destroy", wantHold: "destroys 1"},
		{name: "run trigger holds replacement", source: models.RunSourceAPI, policy: "creates-and-updates", fixture: "replace-delete-first", wantHold: "replaces 1"},
		{name: "workspace page holds an update", source: models.RunSourceUI, policy: "creates-only", fixture: "update", wantHold: "updates 1"},
		{name: "explicit approval allows deletion", source: models.RunSourceAPI, policy: "creates-only", fixture: "destroy", explicit: true},
		{name: "all changes allows deletion", source: models.RunSourceAPI, policy: "all-changes", fixture: "destroy"},
		{name: "creates and updates allows an import", source: models.RunSourceAPI, policy: "creates-and-updates", fixture: "import"},
		{name: "creates and updates allows a move", source: models.RunSourceConfigurationVersion, policy: "creates-and-updates", fixture: "moved"},
		{name: "creates only allows a new output", source: models.RunSourceAPI, policy: "creates-only", fixture: "output-create"},
		{name: "creates and updates allows output updates", source: models.RunSourceAPI, policy: "creates-and-updates", fixture: "output-update"},
		{name: "creates and updates holds a create-first replacement", source: models.RunSourceAPI, policy: "creates-and-updates", fixture: "replace-create-first", wantHold: "replaces 1"},
		{name: "creates and updates holds an unknown action", source: models.RunSourceAPI, policy: "creates-and-updates", fixture: "forget", wantHold: "1 unrecognized"},
		{name: "creates only holds refresh output changes", source: models.RunSourceAPI, policy: "creates-only", fixture: "refresh-output-update", wantHold: "updates 1"},
		{name: "creates only finishes a no-op", source: models.RunSourceAPI, policy: "creates-only", fixture: "no-op", noChanges: true},
		{name: "creates only finishes a refresh without changes", source: models.RunSourceAPI, policy: "creates-only", fixture: "refresh-no-op", noChanges: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("../../../services/autoapply/testdata", tc.fixture+".json"))
			if err != nil {
				t.Fatal(err)
			}
			// Classifier fixtures represent stored plans. Report only the runner's plan
			// and let completion add the storage marker from the run's refresh-only option.
			var plan map[string]json.RawMessage
			if err := json.Unmarshal(raw, &plan); err != nil {
				t.Fatal(err)
			}
			refreshOnly := string(plan[models.PlanOutputRefreshOnlyKey]) == "true"
			delete(plan, models.PlanOutputRefreshOnlyKey)
			reportedPlan, err := json.Marshal(plan)
			if err != nil {
				t.Fatal(err)
			}
			for _, stageCase := range []struct {
				name     string
				postPlan bool
			}{
				{name: "without post-plan stage"},
				{name: "with post-plan stage", postPlan: true},
			} {
				t.Run(stageCase.name, func(t *testing.T) {
					id, _, token := f.startCompletion(t, startRouteCases[2])
					var run models.Run
					if err := f.db.First(&run, "id = ?", id).Error; err != nil {
						t.Fatal(err)
					}
					if err := f.db.Model(&models.Run{}).Where("id = ?", id).Updates(map[string]any{
						"auto_apply": true, "auto_apply_explicit": tc.explicit, "source": tc.source, "refresh_only": refreshOnly,
					}).Error; err != nil {
						t.Fatal(err)
					}
					policy := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID)
					if err := policy.Updates(map[string]any{"auto_apply_policy": tc.policy, "plan_expiry_hours": 1}).Error; err != nil {
						t.Fatal(err)
					}
					stage := models.TaskStage{RunID: id, Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusPassed}
					if stageCase.postPlan {
						if err := f.db.Create(&stage).Error; err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if err := f.db.Delete(&stage).Error; err != nil {
								t.Error(err)
							}
						})
					}

					report := runnercontract.JobCompleteRequest{
						RunnerID: f.runnerA1.ID.String(), Status: "completed", Attempt: 1, Phase: "plan",
						HasChanges: !tc.noChanges, PlanJSON: string(reportedPlan),
					}
					if rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code != http.StatusOK {
						t.Fatalf("complete = HTTP %d: %s", rec.Code, rec.Body.String())
					}
					run = models.Run{}
					if err := f.db.First(&run, "id = ?", id).Error; err != nil {
						t.Fatal(err)
					}
					held := tc.wantHold != ""
					if held {
						if !strings.HasPrefix(run.StatusDetail, "Held for confirmation:") || !strings.Contains(run.StatusDetail, tc.wantHold) {
							t.Errorf("status-detail = %q, want a hold with %q", run.StatusDetail, tc.wantHold)
						}
					} else if run.StatusDetail != "" {
						t.Errorf("unexpected status-detail %q", run.StatusDetail)
					}
					want := models.RunStatusApplying
					if held {
						want = models.RunStatusPlanned
					}
					if stageCase.postPlan {
						if tc.noChanges && run.PlanExpiresAt != nil {
							t.Errorf("no-op plan has a confirmation deadline of %s", run.PlanExpiresAt)
						}
						if run.Status != models.RunStatusPostPlanRunning || run.AutoApplyResolved == held {
							t.Errorf("completion = %s, resolved %t, want post_plan_running, resolved %t", run.Status, run.AutoApplyResolved, !held)
						}
						if err := policy.Update("auto_apply_policy", "all-changes").Error; err != nil {
							t.Fatal(err)
						}
						engine := runtask.NewEngine(repository.NewRunRepository(f.db), repository.NewTaskStageRepository(f.db))
						if err := engine.ContinueRun(&stage); err != nil {
							t.Fatal(err)
						}
						if err := f.db.First(&run, "id = ?", id).Error; err != nil {
							t.Fatal(err)
						}
						if held {
							want = models.RunStatusPostPlanCompleted
						}
					}
					if tc.noChanges {
						want = models.RunStatusPlannedAndFinished
					}
					if run.Status != want || run.DispatchedAt != nil || !run.AutoApply {
						t.Errorf("run = %s, dispatched %v, auto-apply %t, want %s, unclaimed, auto-apply true", run.Status, run.DispatchedAt, run.AutoApply, want)
					}
					if held {
						runs := repository.NewRunRepository(f.db)
						notified, claimed, err := runs.ClaimNotification(t.Context(), id)
						if err != nil || !claimed || notified.Status != want {
							t.Fatalf("claiming the confirmation notification: run %v, claimed %t, %v", notified, claimed, err)
						}
						if _, claimed, err := runs.ClaimNotification(t.Context(), id); err != nil || claimed {
							t.Errorf("claiming the confirmation notification twice: claimed %t, %v", claimed, err)
						}
					}
				})
			}
		})
	}
}

func TestRunnerCompletion_PlanExpiryUsesCompletionSettings(t *testing.T) {
	f := setupClaimRouteFixture(t)
	for _, hours := range []int{0, 336} {
		t.Run(strconv.Itoa(hours), func(t *testing.T) {
			id, _, token := f.startCompletion(t, startRouteCases[2])
			workspaceID := f.db.Model(&models.Run{}).Select("workspace_id").Where("id = ?", id)
			settings := f.db.Model(&models.Workspace{}).Where("id = (?)", workspaceID)
			if err := settings.Update("plan_expiry_hours", hours).Error; err != nil {
				t.Fatal(err)
			}
			report := runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Status: "completed", Attempt: 1, Phase: "plan",
				HasChanges: true, ResourceAdditions: 1,
			}
			if rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code != http.StatusOK {
				t.Fatalf("complete = HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if err := settings.Update("plan_expiry_hours", 2).Error; err != nil {
				t.Fatal(err)
			}
			var run models.Run
			if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			if run.Status != models.RunStatusPlanned || run.PlanCompletedAt == nil {
				t.Fatalf("run = %s, plan completed %v", run.Status, run.PlanCompletedAt)
			}
			if hours == 0 {
				if run.PlanExpiresAt != nil {
					t.Errorf("unlimited plan expires at %v", run.PlanExpiresAt)
				}
				return
			}
			if want := run.PlanCompletedAt.Add(time.Duration(hours) * time.Hour); run.PlanExpiresAt == nil || !run.PlanExpiresAt.Equal(want) {
				t.Errorf("plan expires at %v, want %s", run.PlanExpiresAt, want)
			}
		})
	}
}
