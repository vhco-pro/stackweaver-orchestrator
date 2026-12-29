// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// A run a run trigger queues applies without a confirmation only when its target auto-applies and
// the configuration it plans came from the target's repository, which is what the plan's completion
// decided before it read only the run's own auto-apply. The run stores that decision when it is
// queued. The target's auto-apply-run-trigger does not take part (#1297).
func TestRunTriggerRunStoresTheTargetAutoApply(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("set TEST_DATABASE_URL to the test database")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	db = db.Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	t.Cleanup(func() {
		if err := db.Rollback().Error; err != nil {
			t.Error(err)
		}
	})
	org := models.Organization{ID: uuid.New(), Name: "run-trigger-auto-apply-" + uuid.NewString()[:8]}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	source := models.Workspace{ProjectID: project.ID, Name: "source"}
	pool := models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "plan-policy", OrganizationScoped: true}
	runner := models.Runner{ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: "plan-policy", Status: models.RunnerStatusOnline}
	for _, row := range []any{&org, &project, &source, &pool, &runner} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	retired := models.Workspace{ProjectID: project.ID, Name: "retired-source"}
	if err := db.Create(&retired).Error; err != nil {
		t.Fatal(err)
	}

	type target struct {
		name                     string
		autoApply                bool
		configurationVersionFrom string
		want                     bool
	}
	targets := []target{
		{"on-vcs", true, "tfe-vcs", true},
		{"on-cli", true, "tfe-cli", false},
		{"off-vcs", false, "tfe-vcs", false},
		{"off-cli", false, "tfe-cli", false},
	}
	ids := map[string]target{}
	for _, tc := range targets {
		ws := models.Workspace{
			ProjectID: project.ID, Name: tc.name, AgentPoolID: &pool.ID, ExecutionMode: "agent",
			AutoApplyPolicy: "creates-only",
		}
		if err := db.Create(&ws).Error; err != nil {
			t.Fatal(err)
		}
		// GORM skips a false bool on create, so the column default would decide; set both. The
		// run-trigger setting is the opposite of auto-apply, to show it changes nothing.
		if err := db.Model(&ws).Updates(map[string]any{"auto_apply": tc.autoApply, "auto_apply_run_trigger": !tc.autoApply}).Error; err != nil {
			t.Fatal(err)
		}
		cv := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, Source: tc.configurationVersionFrom}
		if err := db.Create(&cv).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&models.RunTrigger{WorkspaceID: ws.ID, SourceableID: source.ID}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&models.RunTrigger{WorkspaceID: ws.ID, SourceableID: retired.ID}).Error; err != nil {
			t.Fatal(err)
		}
		ids[ws.ID] = tc
	}
	completed := time.Now()
	runs := repository.NewRunRepository(db)
	if err := runs.Create(&models.Run{
		WorkspaceID: source.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply,
		CompletedAt: &completed, TargetAddrs: []string{"terraform_data.source"}, RefreshOnly: true,
		Variables: []models.RunVariable{{Key: "token", SealedValue: "fixture"}},
	}); err != nil {
		t.Fatal(err)
	}

	retiredRun := models.Run{WorkspaceID: retired.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply, CompletedAt: &completed}
	if err := db.Create(&retiredRun).Error; err != nil {
		t.Fatal(err)
	}
	if removed, err := repository.NewWorkspaceRepository(db).Tombstone(retired.ID, uuid.New()); !removed || err != nil {
		t.Fatalf("tombstoning the trigger source = %v, %v", removed, err)
	}

	// Limit the worker's sweep to the sources this test seeded.
	scoped := db.Scopes(func(query *gorm.DB) *gorm.DB {
		if _, selectingRuns := query.Statement.Dest.(*[]models.Run); selectingRuns {
			return query.Where("workspace_id IN ?", []string{source.ID, retired.ID})
		}
		return query
	}).Session(&gorm.Session{})
	err = processRunTriggers(t.Context(), repository.NewRunRepository(scoped))
	if err != nil {
		t.Fatal(err)
	}
	for id, tc := range ids {
		var count int64
		if err := db.Model(&models.Run{}).Where("workspace_id = ?", id).Count(&count).Error; err != nil || count != 1 {
			t.Errorf("workspace %s received %d triggered runs, want 1 from the live source, error %v", tc.name, count, err)
		}
		var run models.Run
		if err := db.First(&run, "workspace_id = ?", id).Error; err != nil {
			t.Fatalf("the triggered run in %s: %v", tc.name, err)
		}
		keys, err := runs.RunVariableKeys(run.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(run.TargetAddrs) != 0 || len(run.ReplaceAddrs) != 0 || run.SkipRefresh || run.RefreshOnly || len(keys) != 0 {
			t.Errorf("triggered run in %s inherited options", tc.name)
		}
		if run.AutoApply != tc.want {
			t.Errorf("triggered run in %s stores auto-apply %v, want %v", tc.name, run.AutoApply, tc.want)
		}
		if !run.AutoApplyAfterPlan {
			t.Errorf("triggered run in %s has no apply phase", tc.name)
		}
		if run.AutoApplyExplicit {
			t.Errorf("triggered run in %s stored an explicit approval", tc.name)
		}
		if tc.want {
			t.Run("completing a triggered run holds deletion", func(t *testing.T) {
				assertDeletingPlanHeld(t, db, &runner, run.ID)
			})
		}
	}

	t.Run("completing a VCS push run holds deletion", func(t *testing.T) {
		conn := models.VCSConnection{OrganizationID: org.ID, Provider: models.VCSProviderGitHub, AccountName: "push-" + uuid.NewString()[:8]}
		if err := db.Create(&conn).Error; err != nil {
			t.Fatal(err)
		}
		ws := models.Workspace{
			VCSConnectionID: &conn.ID, VCSRepository: "acme/push", VCSBranch: "main", AutoQueueRuns: true,
			ProjectID: project.ID, Name: "push", AgentPoolID: &pool.ID, ExecutionMode: "agent",
			AutoApply: true, AutoApplyPolicy: "creates-only",
		}
		if err := db.Create(&ws).Error; err != nil {
			t.Fatal(err)
		}
		dispatch := vcsdispatch.Dispatcher{Runs: runs}
		run, created, err := dispatch.QueueRun(t.Context(), &ws, vcsdispatch.Capture{
			Commit: strings.Repeat("a", 40), Branch: "main", SourceBranch: "main", AtHead: true,
		}, nil)
		if err != nil || !created {
			t.Fatalf("queueing VCS run = %t, %v", created, err)
		}
		// The capture worker has uploaded the configuration the real queue entry was waiting for.
		if err := db.Model(&models.ConfigurationVersion{}).Where("id = ?", *run.ConfigurationVersionID).
			Update("status", models.ConfigurationVersionStatusUploaded).Error; err != nil {
			t.Fatal(err)
		}
		assertDeletingPlanHeld(t, db, &runner, run.ID)
	})
}

func assertDeletingPlanHeld(t *testing.T, db *gorm.DB, runner *models.Runner, id string) {
	t.Helper()
	runs := repository.NewRunRepository(db)
	if _, created, err := runs.ClaimAttempt(t.Context(), id, runner.ID, runnercontract.JobStartRequest{
		RunnerID: runner.ID.String(), Attempt: 1, Phase: "plan", RunType: "plan",
	}); err != nil || !created {
		t.Fatalf("claiming queued run = %t, %v", created, err)
	}
	runners := repository.NewRunnerRepository(db)
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), nil, nil, nil)
	_, token, err := keys.CreateJobToken(*runner.OrganizationID, runner.AgentPoolID, apikey.JobPrincipal{
		Kind: models.JobTypeTofuRun, JobID: id, RunnerID: runner.ID, Attempt: 1,
	}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	h := handlers.NewRunnerAgentHandlerWithRepos(runners, repository.NewRunnerJobExecutionRepository(db),
		nil, keys, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, db)
	router := gin.New()
	router.POST("/api/v2/runner/jobs/:id/complete", middleware.AuthMiddleware(authService), middleware.RunnerAuth(runners, nil), h.JobComplete)

	plan, err := os.ReadFile("../../internal/services/autoapply/testdata/destroy.json")
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(runnercontract.JobCompleteRequest{
		RunnerID: runner.ID.String(), Status: "completed", Attempt: 1, Phase: "plan",
		HasChanges: true, ResourceDestructions: 1, PlanJSON: string(plan),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+id+"/complete", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("completing deleting plan = HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var run models.Run
	if err := db.Take(&run, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if run.Status != models.RunStatusPlanned || !run.AutoApply || run.AutoApplyExplicit ||
		run.DispatchedAt != nil || !strings.Contains(run.StatusDetail, "destroys 1") {
		t.Errorf("queued run = %s, %q, auto-apply %t, explicit %t, dispatch %v; want a held plan",
			run.Status, run.StatusDetail, run.AutoApply, run.AutoApplyExplicit, run.DispatchedAt)
	}
}

// A run trigger queues its run on a locked target too. It waits for the unlock (#1450).
func TestRunTriggerRunWaitsForALockedTarget(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_run_trigger_locked_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "run-trigger-locked"}
	pool := models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "locked"}
	runner := models.Runner{ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: "locked", Status: models.RunnerStatusOnline}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	source := models.Workspace{ProjectID: project.ID, Name: "source"}
	target := models.Workspace{ProjectID: project.ID, Name: "target", ExecutionMode: "agent", AgentPoolID: &pool.ID}
	user := models.User{ID: uuid.New(), ZitadelSubject: "trigger-locker", Email: "trigger-locker@test.local"}
	for _, row := range []any{&org, &pool, &runner, &project, &source, &target, &user} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	completed := time.Now()
	for _, row := range []any{
		&models.ConfigurationVersion{WorkspaceID: target.ID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs"},
		&models.RunTrigger{WorkspaceID: target.ID, SourceableID: source.ID},
		&models.Run{WorkspaceID: source.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply, CompletedAt: &completed},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	workspaces := repository.NewWorkspaceRepository(db)
	if ok, err := workspaces.Lock(target.ID, repository.LockHolder{UserID: user.ID}, "freeze", time.Now()); err != nil || !ok {
		t.Fatalf("locking the target: %v, %v", ok, err)
	}
	if err := processRunTriggers(t.Context(), repository.NewRunRepository(db)); err != nil {
		t.Fatal(err)
	}
	var run models.Run
	if err := db.First(&run, "workspace_id = ?", target.ID).Error; err != nil {
		t.Fatalf("the triggered run: %v", err)
	}
	reserve := func() []repository.Reserved {
		t.Helper()
		got, err := repository.ReserveFromPool(db, runner.ID, pool.ID, 1, repository.RunnerEngines{Tofu: true})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := reserve(); len(got) != 0 {
		t.Fatalf("a launcher reserved %d runs of the locked target", len(got))
	}
	if ok, err := workspaces.Unlock(target.ID, &repository.LockHolder{UserID: user.ID}); err != nil || !ok {
		t.Fatalf("unlocking the target: %v, %v", ok, err)
	}
	if got := reserve(); len(got) != 1 || got[0].Run == nil || got[0].Run.ID != run.ID {
		t.Errorf("after the unlock reserved %d runs, want the triggered one", len(got))
	}
}
