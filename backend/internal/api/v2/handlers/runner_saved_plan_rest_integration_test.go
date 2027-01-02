// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestSavedPlanCompletionNeverAutoApplies(t *testing.T) {
	f := setupClaimRouteFixture(t)
	for _, tc := range []struct {
		name, fixture, postPlan string
		preApply                bool
		want                    models.RunStatus
	}{
		{name: "changes", fixture: "create", want: models.RunStatusPlannedAndSaved},
		{name: "post-plan recovery", fixture: "create", postPlan: models.TaskStageStatusPassed, want: models.RunStatusPlannedAndSaved},
		{name: "post-plan override with a pre-apply stage", fixture: "create", postPlan: models.TaskStageStatusAwaitingOverride, preApply: true, want: models.RunStatusPlannedAndSaved},
		{name: "pre-apply stage", fixture: "create", preApply: true, want: models.RunStatusPlannedAndSaved},
		{name: "no changes", fixture: "no-op", want: models.RunStatusPlannedAndFinished},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := startRouteCases[2]
			id, _ := f.seedStart(t, cfg)
			var run models.Run
			if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).
				Updates(map[string]any{"auto_apply": true, "plan_expiry_hours": 336}).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(&run).Updates(map[string]any{"save_plan": true, "auto_apply": true}).Error; err != nil {
				t.Fatal(err)
			}
			postPlan := models.TaskStage{RunID: id, Stage: models.TaskStagePostPlan, Status: tc.postPlan}
			if tc.postPlan != "" {
				if err := f.db.Create(&postPlan).Error; err != nil {
					t.Fatal(err)
				}
			}
			if tc.preApply {
				preApply := models.TaskStage{RunID: id, Stage: models.TaskStagePreApply, Status: models.TaskStageStatusPending}
				if err := f.db.Create(&preApply).Error; err != nil {
					t.Fatal(err)
				}
			}
			plan, err := os.ReadFile(filepath.Join("../../../services/autoapply/testdata", tc.fixture+".json"))
			if err != nil {
				t.Fatal(err)
			}
			token := f.claimCompletion(t, cfg, id)
			report := runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Status: "completed", Attempt: 1, Phase: "plan", PlanJSON: string(plan),
			}
			if rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code != http.StatusOK {
				t.Fatalf("completing the saved plan: %d %s", rec.Code, rec.Body.String())
			}
			beforeStageContinues := time.Now().Truncate(time.Microsecond)
			engine := runtask.NewEngine(repository.NewRunRepository(f.db), repository.NewTaskStageRepository(f.db))
			switch tc.postPlan {
			case models.TaskStageStatusAwaitingOverride:
				if err := engine.OverrideStage(&postPlan, uuid.New(), "reviewed"); err != nil {
					t.Fatal(err)
				}
				postPlan.Status = models.TaskStageStatusPassed
				fallthrough
			case models.TaskStageStatusPassed:
				if err := engine.ResumeRun(&postPlan); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			if run.Status != tc.want || run.AutoApplyResolved || run.DispatchedAt != nil {
				t.Fatalf("saved plan ended at %s, resolved auto-apply %t, dispatched at %v, want %s and no apply", run.Status, run.AutoApplyResolved, run.DispatchedAt, tc.want)
			}
			if tc.want == models.RunStatusPlannedAndSaved {
				if run.PlanCompletedAt == nil || run.PlanExpiresAt == nil || run.PlanExpiresAt.Sub(*run.PlanCompletedAt) != 336*time.Hour {
					t.Fatalf("saved plan completed at %v and expires at %v, want a 336-hour window", run.PlanCompletedAt, run.PlanExpiresAt)
				}
				if run.PlannedAndSavedAt == nil {
					t.Fatal("entering planned_and_saved did not record its timestamp")
				}
				if tc.postPlan == "" && !run.PlannedAndSavedAt.Equal(*run.PlanCompletedAt) {
					t.Errorf("saved at %v, want plan completion %v", run.PlannedAndSavedAt, run.PlanCompletedAt)
				}
				if tc.postPlan != "" && run.PlannedAndSavedAt.Before(beforeStageContinues) {
					t.Errorf("saved at %v before the post-plan continuation at %v", run.PlannedAndSavedAt, beforeStageContinues)
				}
			} else if run.PlanExpiresAt != nil || run.CompletedAt == nil {
				t.Fatalf("no-op saved plan completed at %v and expires at %v, want a completed run with no deadline", run.CompletedAt, run.PlanExpiresAt)
			} else if run.PlannedAndSavedAt != nil {
				t.Errorf("no-op saved plan entered planned_and_saved at %v", run.PlannedAndSavedAt)
			}
			_, eligible, err := repository.NewRunnerRepository(f.db).PrepareOffer(t.Context(), f.runnerA1.ID,
				runnercontract.PendingJob{JobID: id, JobType: string(models.JobTypeTofuRun)})
			if err != nil || eligible {
				t.Fatalf("preparing unsolicited apply offer: eligible %t, %v", eligible, err)
			}
		})
	}
}

func TestSavedPlanWithStaleInputDoesNotStartWaitingAfterPostPlan(t *testing.T) {
	f := setupAgentPrepFixture(t)
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(run).Updates(map[string]any{
		"save_plan": true, "operation": models.RunOperationPlanAndApply, "status": models.RunStatusPostPlanRunning,
		"plan_output": models.PlanOutput{"AddCount": 1},
	}).Error; err != nil {
		t.Fatal(err)
	}
	input := models.RunnerPlanInput{RunID: run.ID, Attempt: run.Attempt, WorkspaceID: run.WorkspaceID}
	stage := models.TaskStage{RunID: run.ID, Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusAwaitingOverride}
	for _, row := range []any{&input, &stage} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	artifact := models.RunnerPlanArtifact{
		ID: uuid.New(), RunID: run.ID, Attempt: run.Attempt, InputID: input.ID, Digest: make([]byte, 32), SizeBytes: 1,
	}
	if err := f.db.Create(&artifact).Error; err != nil {
		t.Fatal(err)
	}
	version := models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1}
	if err := f.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&version).Error; err != nil {
			t.Error(err)
		}
	})

	runs := repository.NewRunRepository(f.db)
	engine := runtask.NewEngine(runs, repository.NewTaskStageRepository(f.db))
	// Like a post-plan override, recovery of a previously passed stage must recheck the plan.
	stage.Status = models.TaskStageStatusPassed
	if err := f.db.Model(&stage).Update("status", stage.Status).Error; err != nil {
		t.Fatal(err)
	}
	if err := engine.ResumeRun(&stage); err != nil {
		t.Fatal(err)
	}
	got, err := runs.GetByID(run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != models.RunStatusDiscarded || got.StatusDetail != repository.StalePlanDetail {
		t.Errorf("resumed saved plan is %s with detail %q, want stale discard", got.Status, got.StatusDetail)
	}
}

func TestSavedPlanWithStaleInputDoesNotStartWaitingAtCompletion(t *testing.T) {
	f := setupClaimRouteFixture(t)
	cfg := startRouteCases[2]
	id, _ := f.seedStart(t, cfg)
	var run models.Run
	require.NoError(t, f.db.Take(&run, "id = ?", id).Error)
	require.NoError(t, f.db.Model(&run).Update("save_plan", true).Error)
	token := f.claimCompletion(t, cfg, id)

	var workspace models.Workspace
	require.NoError(t, f.db.Select("state_generation").Take(&workspace, "id = ?", run.WorkspaceID).Error)
	input := models.RunnerPlanInput{RunID: id, Attempt: token.Attempt, WorkspaceID: run.WorkspaceID, Generation: workspace.StateGeneration}
	require.NoError(t, f.db.Create(&input).Error)
	artifact := models.RunnerPlanArtifact{
		ID: uuid.New(), RunID: id, Attempt: token.Attempt, InputID: input.ID, Digest: make([]byte, 32), SizeBytes: 1,
	}
	require.NoError(t, f.db.Create(&artifact).Error)

	// Another run can publish after the saved artifact was finalized and before its plan reports.
	version := models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1}
	require.NoError(t, f.db.Create(&version).Error)
	t.Cleanup(func() {
		if err := f.db.Delete(&version).Error; err != nil {
			t.Error(err)
		}
	})
	rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Status: "completed", Attempt: token.Attempt, Phase: "plan",
		HasChanges: true, ResourceAdditions: 1,
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got, err := repository.NewRunRepository(f.db).GetByID(id)
	require.NoError(t, err)
	require.Equal(t, models.RunStatusDiscarded, got.Status)
	require.Equal(t, repository.StalePlanDetail, got.StatusDetail)
	require.Nil(t, got.PlannedAndSavedAt)
	require.Nil(t, got.PlanExpiresAt)
}

func savedPlansAtCurrentGeneration(t *testing.T, db *gorm.DB, workspaceID string) []string {
	t.Helper()
	var workspace models.Workspace
	if err := db.Select("state_generation").Take(&workspace, "id = ?", workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 2)
	for range 2 {
		run := models.Run{
			WorkspaceID: workspaceID, SavePlan: true, Attempt: 1,
			Status: models.RunStatusPlannedAndSaved, Operation: models.RunOperationPlanAndApply,
		}
		if err := db.Create(&run).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Delete(&run).Error; err != nil {
				t.Error(err)
			}
		})
		input := models.RunnerPlanInput{RunID: run.ID, WorkspaceID: workspaceID, Attempt: run.Attempt, Generation: workspace.StateGeneration}
		if err := db.Create(&input).Error; err != nil {
			t.Fatal(err)
		}
		artifact := models.RunnerPlanArtifact{ID: uuid.New(), RunID: run.ID, Attempt: run.Attempt, InputID: input.ID, Digest: make([]byte, 32), SizeBytes: 1}
		if err := db.Create(&artifact).Error; err != nil {
			t.Fatal(err)
		}
		ids = append(ids, run.ID)
	}
	return ids
}

func sweepAndCheckSavedPlans(t *testing.T, db *gorm.DB, ids []string, status models.RunStatus, detail string) {
	t.Helper()
	if _, err := repository.NewRunRepository(db).DiscardStaleOrExpiredPlans(t.Context(), time.Now(), 100); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		var run models.Run
		if err := db.Take(&run, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		if run.Status != status || run.StatusDetail != detail {
			t.Errorf("saved plan %s after the sweep = %s, %q, want %s, %q", id, run.Status, run.StatusDetail, status, detail)
		}
	}
}

func (f *agentPrepFixture) checkSavedPlanDiscardRead(t *testing.T, workspaceID string, ids []string) {
	t.Helper()
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	reader := models.User{ID: uuid.New(), ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	team := models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "plan readers"}
	for _, row := range []any{
		&reader,
		&team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: reader.ID},
		&models.TeamMember{TeamID: team.ID, UserID: reader.ID},
		&models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: workspaceID, Access: new("custom"), Runs: new("read"), StateVersions: new("read-outputs")},
	} {
		require.NoError(t, f.db.Create(row).Error)
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Error(err)
			}
		})
	}
	orgs := repository.NewOrganizationRepository(f.db)
	access := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	h := terraform.NewRunHandlerV2(repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgs,
		auth.NewService(repository.NewUserRepository(f.db)), nil, nil, nil, nil, nil, nil,
		access, nil, nil, nil, repository.NewTaskStageRepository(f.db), nil, nil)
	router := gin.New()
	router.Use(testUserAuth())
	router.GET("/api/v2/runs/:id", h.Get)
	for _, id := range ids {
		rec := authzRequest(t, router, http.MethodGet, "/api/v2/runs/"+id, reader.ID, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var doc struct {
			Data struct{ Attributes terraform.RunAttributes }
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
		attrs := doc.Data.Attributes
		require.Equal(t, string(models.RunStatusDiscarded), attrs.Status)
		require.Equal(t, repository.StalePlanDetail, attrs.StatusDetail)
		require.False(t, attrs.Permissions.CanApply)
	}
}
