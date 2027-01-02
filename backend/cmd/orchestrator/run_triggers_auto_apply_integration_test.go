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
		name        string
		source      string
		autoApply   bool
		destroys    bool
		newerStatus models.ConfigurationVersionStatus
		speculative bool
	}
	targets := []target{
		{name: "on-vcs", source: "tfe-vcs", autoApply: true},
		{name: "on-cli", source: "tfe-cli", autoApply: true},
		{name: "off-vcs", source: "tfe-vcs"},
		{name: "off-cli", source: "tfe-cli"},
		{name: "on-api", source: "tfe-api", autoApply: true},
		{name: "on-ui", source: "tfe-ui", autoApply: true},
		{name: "policy-holds-deletion", source: "tfe-vcs", autoApply: true, destroys: true},
		{name: "newer-speculative", source: "tfe-vcs", autoApply: true, newerStatus: models.ConfigurationVersionStatusUploaded, speculative: true},
		{name: "newer-fetching", source: "tfe-vcs", autoApply: true, newerStatus: models.ConfigurationVersionStatusFetching},
		{name: "newer-pending", source: "tfe-cli", autoApply: true, newerStatus: models.ConfigurationVersionStatusPending},
		{name: "newer-errored", source: "tfe-cli", autoApply: true, newerStatus: models.ConfigurationVersionStatusErrored},
		{name: "no-configuration", autoApply: true},
	}
	ids := map[string]target{}
	versions := map[string]string{}
	for _, tc := range targets {
		ws := models.Workspace{
			ProjectID: project.ID, Name: tc.name, AgentPoolID: &pool.ID, ExecutionMode: "agent",
			AutoApplyPolicy: "creates-only",
		}
		if err := db.Create(&ws).Error; err != nil {
			t.Fatal(err)
		}
		// Use opposing values to check that only the run-trigger setting controls the intent.
		if err := db.Model(&ws).Updates(map[string]any{"auto_apply": !tc.autoApply, "auto_apply_run_trigger": tc.autoApply}).Error; err != nil {
			t.Fatal(err)
		}
		if tc.source != "" {
			cv := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, Source: tc.source}
			if err := db.Create(&cv).Error; err != nil {
				t.Fatal(err)
			}
			versions[ws.ID] = cv.ID
			if tc.newerStatus != "" {
				newer := models.ConfigurationVersion{
					WorkspaceID: ws.ID, Status: tc.newerStatus, Source: tc.source, Speculative: tc.speculative,
					CreatedAt: cv.CreatedAt.Add(time.Second),
				}
				if err := db.Create(&newer).Error; err != nil {
					t.Fatal(err)
				}
			}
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
		t.Run(tc.name, func(t *testing.T) {
			wantCount := int64(1)
			if tc.source == "" || tc.newerStatus != "" {
				wantCount = 0
			}
			var count int64
			if err := db.Model(&models.Run{}).Where("workspace_id = ?", id).Count(&count).Error; err != nil || count != wantCount {
				t.Fatalf("queued %d triggered runs, want %d, error %v", count, wantCount, err)
			}
			if wantCount == 0 {
				return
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
			if run.ConfigurationVersionID == nil || *run.ConfigurationVersionID != versions[id] {
				t.Errorf("triggered run uses configuration %v, want %s", run.ConfigurationVersionID, versions[id])
			}
			// A directly uploaded configuration stays confirmable: nothing shows that its
			// uploader may apply.
			wantAuto := tc.autoApply && tc.source == "tfe-vcs"
			if run.AutoApply != wantAuto {
				t.Errorf("stored auto-apply = %t, want %t", run.AutoApply, wantAuto)
			}
			if !run.AutoApplyAfterPlan {
				t.Errorf("triggered run in %s has no apply phase", tc.name)
			}
			if run.AutoApplyExplicit {
				t.Errorf("triggered run in %s stored an explicit approval", tc.name)
			}
			if err := db.Model(&models.Workspace{}).Where("id = ?", id).
				Updates(map[string]any{"auto_apply": tc.autoApply, "auto_apply_run_trigger": !tc.autoApply}).Error; err != nil {
				t.Fatal(err)
			}
			got := completeTriggeredPlan(t, db, &runner, run.ID, tc.destroys)
			wantStatus := models.RunStatusPlanned
			if wantAuto && !tc.destroys {
				wantStatus = models.RunStatusApplying
			}
			if got.Status != wantStatus || got.AutoApply != wantAuto {
				t.Errorf("after editing the settings, completed plan = %s with auto-apply %t, want %s with auto-apply %t",
					got.Status, got.AutoApply, wantStatus, wantAuto)
			}
			if tc.destroys && !strings.Contains(got.StatusDetail, "destroys 1") {
				t.Errorf("held plan reason = %q, want its deletion count", got.StatusDetail)
			}
		})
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
		held := completeTriggeredPlan(t, db, &runner, run.ID, true)
		if held.Status != models.RunStatusPlanned || !held.AutoApply || held.AutoApplyExplicit ||
			held.DispatchedAt != nil || !strings.Contains(held.StatusDetail, "destroys 1") {
			t.Errorf("push run = %s, %q, auto-apply %t, explicit %t, dispatch %v; want a held plan",
				held.Status, held.StatusDetail, held.AutoApply, held.AutoApplyExplicit, held.DispatchedAt)
		}
	})
}

func completeTriggeredPlan(t *testing.T, db *gorm.DB, runner *models.Runner, id string, destroys bool) models.Run {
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

	fixture := "create"
	if destroys {
		fixture = "destroy"
	}
	plan, err := os.ReadFile("../../internal/services/autoapply/testdata/" + fixture + ".json")
	if err != nil {
		t.Fatal(err)
	}
	completion := runnercontract.JobCompleteRequest{
		RunnerID: runner.ID.String(), Status: "completed", Attempt: 1, Phase: "plan",
		HasChanges: true, ResourceAdditions: 1, PlanJSON: string(plan),
	}
	if destroys {
		completion.ResourceAdditions, completion.ResourceDestructions = 0, 1
	}
	body, err := json.Marshal(completion)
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
	return run
}

// A capture that commits while the trigger waits for the target is the version the trigger judges:
// it is still fetching, so the trigger queues nothing on the older version (#1297).
func TestRunTriggerSeesACaptureCommittedWhileItWaits(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_run_trigger_capture_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "run-trigger-capture"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	conn := models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub, AccountName: "capture"}
	source := models.Workspace{ProjectID: project.ID, Name: "source"}
	for _, row := range []any{&org, &project, &conn, &source} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	target := models.Workspace{
		ProjectID: project.ID, Name: "target", VCSConnectionID: &conn.ID, VCSRepository: "acme/target",
		AutoApplyRunTrigger: true,
	}
	if err := db.Create(&target).Error; err != nil {
		t.Fatal(err)
	}
	completed := time.Now()
	older := models.ConfigurationVersion{
		WorkspaceID: target.ID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs",
		CreatedAt: completed.Add(-time.Minute),
	}
	applied := models.Run{WorkspaceID: source.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply, CompletedAt: &completed}
	for _, row := range []any{&older, &models.RunTrigger{WorkspaceID: target.ID, SourceableID: source.ID}, &applied} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	capture := db.Begin()
	if capture.Error != nil {
		t.Fatal(capture.Error)
	}
	t.Cleanup(func() { capture.Rollback() })
	newer := models.ConfigurationVersion{WorkspaceID: target.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs"}
	if _, err := repository.AdmitFetchingVersion(capture, &newer, nil, nil); err != nil {
		t.Fatal(err)
	}

	done := startWaitingRunTriggers(t, db)
	if err := capture.Commit().Error; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var queued int64
	if err := db.Model(&models.Run{}).Where("workspace_id = ?", target.ID).Count(&queued).Error; err != nil || queued != 0 {
		t.Fatalf("queued %d runs on the superseded version, want 0, error %v", queued, err)
	}
	var fired models.Run
	if err := db.Take(&fired, "id = ?", applied.ID).Error; err != nil || fired.RunTriggersFiredAt == nil {
		t.Fatalf("the source's triggers are not marked fired: %v", err)
	}
}

// startWaitingRunTriggers processes the run triggers in the background and returns once they wait for
// a workspace lock that the test holds.
func startWaitingRunTriggers(t *testing.T, db *gorm.DB) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- processRunTriggers(t.Context(), repository.NewRunRepository(db)) }()
	deadline := time.Now().Add(10 * time.Second)
	for waiting := int64(0); waiting == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the trigger never waited for the capture")
		}
		select {
		case err := <-done:
			t.Fatalf("the trigger finished while the capture held the workspace: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
		if err := db.Raw("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'advisory'").
			Scan(&waiting).Error; err != nil {
			t.Fatal(err)
		}
	}
	return done
}

// Turning the setting off while the trigger waits for the workspace holds for the run it then queues.
func TestRunTriggerSeesAutoApplyTurnedOffWhileItWaits(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_run_trigger_setting_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "run-trigger-setting"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	source := models.Workspace{ProjectID: project.ID, Name: "source"}
	target := models.Workspace{ProjectID: project.ID, Name: "target", AutoApplyRunTrigger: true}
	for _, row := range []any{&org, &project, &source, &target} {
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

	change := db.Begin()
	if change.Error != nil {
		t.Fatal(change.Error)
	}
	t.Cleanup(func() { change.Rollback() })
	if err := repository.LockRunCreation(change, target.ID, project.ID); err != nil {
		t.Fatal(err)
	}
	done := startWaitingRunTriggers(t, db)
	if err := change.Model(&models.Workspace{}).Where("id = ?", target.ID).Update("auto_apply_run_trigger", false).Error; err != nil {
		t.Fatal(err)
	}
	if err := change.Commit().Error; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var queued models.Run
	if err := db.Take(&queued, "workspace_id = ?", target.ID).Error; err != nil {
		t.Fatal(err)
	}
	if queued.AutoApply {
		t.Error("the triggered run applies by itself after the setting was turned off")
	}
}

// A triggered run waits for both the workspace lock and the run already holding the turn.
func TestRunTriggerRunWaitsForALockedTargetAndTheCurrentRun(t *testing.T) {
	db := testschema.Throwaway(t, "sw_run_trigger_locked_", &gorm.Config{})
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
	current := models.ConfigurationVersion{
		WorkspaceID: target.ID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs",
		CreatedAt: completed.Add(-time.Minute),
	}
	head := &models.Run{WorkspaceID: target.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply}
	for _, row := range []any{
		&current,
		&models.ConfigurationVersion{
			WorkspaceID: target.ID, Status: models.ConfigurationVersionStatusUploaded, Provisional: true, CreatedAt: completed,
		},
		&models.RunTrigger{WorkspaceID: target.ID, SourceableID: source.ID},
		head,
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
	scoped := db.Scopes(func(query *gorm.DB) *gorm.DB {
		if _, selectingRuns := query.Statement.Dest.(*[]models.Run); selectingRuns {
			return query.Where("workspace_id = ?", source.ID)
		}
		return query
	}).Session(&gorm.Session{})
	if err := processRunTriggers(t.Context(), repository.NewRunRepository(scoped)); err != nil {
		t.Fatal(err)
	}
	var run models.Run
	if err := db.First(&run, "workspace_id = ? AND id <> ?", target.ID, head.ID).Error; err != nil {
		t.Fatalf("the triggered run: %v", err)
	}
	if run.ConfigurationVersionID == nil || *run.ConfigurationVersionID != current.ID {
		t.Fatalf("triggered run's configuration = %v, want %s", run.ConfigurationVersionID, current.ID)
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
	if got := reserve(); len(got) != 0 {
		t.Fatalf("a launcher reserved %d runs while the current run was planned", len(got))
	}
	if ok, err := repository.NewRunRepository(db).Discard(head.ID, []models.RunStatus{models.RunStatusPlanned}); err != nil || !ok {
		t.Fatalf("discarding the current run: %t, %v", ok, err)
	}
	if got := reserve(); len(got) != 1 || got[0].Run == nil || got[0].Run.ID != run.ID {
		t.Errorf("after the current run ended reserved %d runs, want the triggered one", len(got))
	}
}
