// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the run and workspace endpoints answer on a locked workspace (#1450).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package terraform

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/placement"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type runLockFixture struct {
	db            *gorm.DB
	router        *gin.Engine
	workspace     string
	admin, writer *models.User // writer may run and lock, and is no workspace admin
}

func setupRunLockFixture(t *testing.T) *runLockFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "runlock-" + sfx}
	user := func(name string) *models.User {
		return &models.User{ID: uuid.New(), ZitadelSubject: name + sfx, Email: name + sfx + "@test.local"}
	}
	admin, writer := user("runlock-admin-"), user("runlock-writer-")
	adminTeam := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "admins-" + sfx}
	writeTeam := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "writers-" + sfx}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "runlock-" + sfx}
	ws := &models.Workspace{ID: "ws-" + sfx + "lock0000", ProjectID: proj.ID, Name: "runlock-" + sfx, AllowDestroyPlan: true}
	adminAccess, writeAccess := "admin", "write"
	for _, obj := range []any{
		org, admin, writer, adminTeam, writeTeam, proj, ws,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: admin.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: writer.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: adminTeam.ID, UserID: admin.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: writeTeam.ID, UserID: writer.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: adminTeam.ID, ProjectID: proj.ID, Access: &adminAccess},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: writeTeam.ID, ProjectID: proj.ID, Access: &writeAccess},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	t.Cleanup(func() {
		teams := []uuid.UUID{adminTeam.ID, writeTeam.ID}
		db.Where("workspace_id = ?", ws.ID).Delete(&models.StateLock{})
		db.Where("workspace_id = ?", ws.ID).Delete(&models.Run{})
		db.Where("workspace_id = ?", ws.ID).Delete(&models.ConfigurationVersion{})
		db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamProjectAccess{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationMember{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{admin.ID, writer.ID}).Delete(&models.User{})
	})

	orgRepo, workspaceRepo := repository.NewOrganizationRepository(db), repository.NewWorkspaceRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	h := NewRunHandlerV2(
		repository.NewRunRepository(db), workspaceRepo, orgRepo, authService,
		nil, repository.NewConfigurationVersionRepository(db), nil, nil, nil, nil, rbacService, nil, nil, nil,
		repository.NewTaskStageRepository(db), nil, middleware.NewDBOrgResolver(db),
	)
	w := &WorkspaceHandlerV2{db: db, orgRepo: orgRepo, workspaceRepo: workspaceRepo, runRepo: repository.NewRunRepository(db), authService: authService, rbacService: rbacService}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
		c.Next()
	})
	router.POST("/runs", h.Create)
	router.GET("/runs/:id/placement", h.GetPlacement)
	router.GET("/runs/:id", h.Get)
	router.GET("/workspaces/:id", w.GetByID)
	router.GET("/workspaces/:id/runs", h.ListByWorkspace)
	router.GET("/organizations/:name/workspaces", w.ListByOrganization)
	router.POST("/runs/:id/actions/apply", h.Apply)
	router.POST("/runs/:id/actions/cancel", h.Cancel)
	router.POST("/runs/:id/actions/force-cancel", h.ForceCancel)
	router.POST("/runs/:id/actions/force-execute", h.ForceExecute)
	router.POST("/workspaces/:id/actions/lock", w.Lock)
	return &runLockFixture{db: db, router: router, workspace: ws.ID, admin: admin, writer: writer}
}

func (f *runLockFixture) do(t *testing.T, as *models.User, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("X-Test-User", as.ID.String())
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *runLockFixture) lockBy(t *testing.T, by *models.User) {
	t.Helper()
	if ok, err := repository.NewWorkspaceRepository(f.db).Lock(f.workspace, repository.LockHolder{UserID: by.ID}, "freeze", time.Now()); err != nil || !ok {
		t.Fatalf("lock: %v, %v", ok, err)
	}
}

func (f *runLockFixture) seedRun(t *testing.T, columns map[string]any) string {
	t.Helper()
	run := &models.Run{WorkspaceID: f.workspace, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply}
	if err := f.db.Create(run).Error; err != nil {
		t.Fatal(err)
	}
	if len(columns) > 0 {
		if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(columns).Error; err != nil {
			t.Fatal(err)
		}
	}
	return run.ID
}

func (f *runLockFixture) status(t *testing.T, run string) models.RunStatus {
	t.Helper()
	var got models.Run
	if err := f.db.First(&got, "id = ?", run).Error; err != nil {
		t.Fatal(err)
	}
	return got.Status
}

func (f *runLockFixture) locked(t *testing.T) bool {
	t.Helper()
	ws, err := repository.NewWorkspaceRepository(f.db).GetByID(f.workspace)
	if err != nil {
		t.Fatal(err)
	}
	return ws.Locked
}

func TestRunCreate_QueuesOnALockedWorkspace(t *testing.T) {
	for name, attrs := range map[string]string{"plan-and-apply": `{}`, "destroy": `{"is-destroy":true}`, "plan-only": `{"plan-only":true}`} {
		t.Run(name, func(t *testing.T) {
			f := setupRunLockFixture(t)
			// A run needs a configuration version it can use.
			if err := f.db.Create(&models.ConfigurationVersion{WorkspaceID: f.workspace, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-api"}).Error; err != nil {
				t.Fatal(err)
			}
			f.lockBy(t, f.admin)
			rec := f.do(t, f.writer, http.MethodPost, "/runs", `{"data":{"type":"runs","attributes":`+attrs+`,"relationships":{"workspace":{"data":{"type":"workspaces","id":"`+f.workspace+`"}}}}}`)
			if rec.Code != http.StatusCreated {
				t.Fatalf("create on a locked workspace: %d %s, want 201", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data struct {
					ID         string `json:"id"`
					Attributes struct {
						Status string `json:"status"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Data.Attributes.Status != "pending" {
				t.Errorf("status = %q, want pending", doc.Data.Attributes.Status)
			}
			reason := f.do(t, f.writer, http.MethodGet, "/runs/"+doc.Data.ID+"/placement", "").Body.String()
			if waits := strings.Contains(reason, `"queue-reason":"workspace_locked"`); waits != (name != "plan-only") {
				t.Errorf("queue reason names the lock = %t (%s)", waits, reason)
			}
		})
	}
}

func TestRunApply_RefusedOnALockedWorkspace(t *testing.T) {
	for name, columns := range map[string]map[string]any{
		"a plan that waits for its confirmation": {"status": models.RunStatusPlanned},
		"an apply lost with its launcher":        {"status": models.RunStatusErrored, "error_message": repository.LostDuringApply},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupRunLockFixture(t)
			run := f.seedRun(t, columns)
			f.lockBy(t, f.admin)
			apply := func() *httptest.ResponseRecorder {
				return f.do(t, f.writer, http.MethodPost, "/runs/"+run+"/actions/apply", "")
			}
			if rec := apply(); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "locked") {
				t.Fatalf("apply on a locked workspace: %d %s, want 409 naming the lock", rec.Code, rec.Body.String())
			}
			if got := f.status(t, run); got != columns["status"] {
				t.Errorf("the refused run is %s, want it still %s", got, columns["status"])
			}
			if ok, err := repository.NewWorkspaceRepository(f.db).Unlock(f.workspace, nil); err != nil || !ok {
				t.Fatalf("unlock: %v, %v", ok, err)
			}
			if rec := apply(); rec.Code != http.StatusAccepted || f.status(t, run) != models.RunStatusApplying {
				t.Errorf("apply after the unlock: %d %s, run %s; want it queued to apply", rec.Code, rec.Body.String(), f.status(t, run))
			}
		})
	}
}

func TestWorkspaceLock_RefusedWhileARunApplies(t *testing.T) {
	f := setupRunLockFixture(t)
	runner := &models.Runner{ID: uuid.New(), Name: "runlock-" + uuid.NewString()[:8], Status: models.RunnerStatusOnline}
	if err := f.db.Create(runner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", runner.ID).Delete(&models.Runner{}) })
	applying := map[string]any{"status": models.RunStatusApplying, "claimed_phase": "apply", "dispatched_at": time.Now(), "runner_id": runner.ID, "holds_state": true, "apply_deadline": time.Now().Add(time.Hour)}
	hold := func(run string) {
		t.Helper()
		if err := repository.NewStateLockRepository(f.db).AcquireLock(&models.StateLock{
			WorkspaceID: f.workspace, LockID: repository.RunStateLockID(run), Operation: "plan-and-apply", LockedBy: &run, ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	lock := func() *httptest.ResponseRecorder {
		return f.do(t, f.admin, http.MethodPost, "/workspaces/"+f.workspace+"/actions/lock", `{}`)
	}

	run := f.seedRun(t, applying)
	hold(run)
	if rec := lock(); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already locked by a run") {
		t.Fatalf("lock during an apply: %d %s, want 409 naming the run", rec.Code, rec.Body.String())
	}
	// Cancelling interrupts the apply; its state is still to come, so the lock stays refused.
	if rec := f.do(t, f.writer, http.MethodPost, "/runs/"+run+"/actions/cancel", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body.String())
	}
	if rec := lock(); rec.Code != http.StatusConflict {
		t.Fatalf("lock before the canceled apply reported: %d, want 409", rec.Code)
	}
	// The cancel can be forced, which gives the state up.
	if rec := f.do(t, f.admin, http.MethodPost, "/runs/"+run+"/actions/force-cancel", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("force-cancel of the canceled apply: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := repository.NewStateLockRepository(f.db).GetByWorkspace(f.workspace); err == nil {
		t.Fatal("the canceled run still holds the state lock after its force-cancel")
	}
	if rec := f.do(t, f.admin, http.MethodPost, "/runs/"+run+"/actions/force-cancel", ""); rec.Code != http.StatusConflict {
		t.Errorf("a second force-cancel: %d, want 409", rec.Code)
	}

	// Force-cancel gives the run up and frees the workspace at once.
	run = f.seedRun(t, applying)
	hold(run)
	if rec := f.do(t, f.admin, http.MethodPost, "/runs/"+run+"/actions/force-cancel", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("force-cancel: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := repository.NewStateLockRepository(f.db).GetByWorkspace(f.workspace); err == nil {
		t.Error("the force-canceled run still holds the state lock")
	}
	var holding int64
	if err := f.db.Model(&models.Run{}).Where("workspace_id = ? AND holds_state", f.workspace).Count(&holding).Error; err != nil || holding != 0 {
		t.Errorf("%d force-canceled runs still hold the state (%v)", holding, err)
	}
}

func TestForceExecute_NeedsTheRightToRemoveTheLock(t *testing.T) {
	cases := []struct {
		name string
		by   func(*runLockFixture) *models.User // who holds the lock
		as   func(*runLockFixture) *models.User // who force-executes
		want int
	}{
		{"another user's lock without admin access", (*runLockFixture).adminUser, (*runLockFixture).writerUser, http.StatusForbidden},
		{"the caller's own lock", (*runLockFixture).writerUser, (*runLockFixture).writerUser, http.StatusAccepted},
		{"another user's lock with admin access", (*runLockFixture).writerUser, (*runLockFixture).adminUser, http.StatusAccepted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setupRunLockFixture(t)
			run := f.seedRun(t, nil)
			f.lockBy(t, tc.by(f))
			if rec := f.do(t, tc.as(f), http.MethodPost, "/runs/"+run+"/actions/force-execute", ""); rec.Code != tc.want {
				t.Errorf("force-execute: %d %s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			if locked := f.locked(t); locked != (tc.want == http.StatusForbidden) {
				t.Errorf("workspace locked afterwards = %t", locked)
			}
		})
	}
}

func (f *runLockFixture) adminUser() *models.User  { return f.admin }
func (f *runLockFixture) writerUser() *models.User { return f.writer }

// The re-queue of a lost apply answers at once when its saved plan can no longer be applied, and
// names a code the run page tells it by.
func TestRunApply_RefusesALostApplyWhosePlanIsStale(t *testing.T) {
	f := setupRunLockFixture(t)
	run := f.seedRun(t, map[string]any{"status": models.RunStatusErrored, "error_message": repository.LostDuringApply, "attempt": 1})
	var workspace models.Workspace
	if err := f.db.Take(&workspace, "id = ?", f.workspace).Error; err != nil {
		t.Fatal(err)
	}
	input := models.RunnerPlanInput{RunID: run, Attempt: 1, WorkspaceID: f.workspace, Generation: workspace.StateGeneration}
	if err := f.db.Create(&input).Error; err != nil {
		t.Fatal(err)
	}
	artifact := models.RunnerPlanArtifact{ID: uuid.New(), RunID: run, Attempt: 1, InputID: input.ID, Digest: make([]byte, 32), SizeBytes: 1}
	if err := f.db.Create(&artifact).Error; err != nil {
		t.Fatal(err)
	}
	version := models.StateVersion{WorkspaceID: f.workspace, Version: 1}
	if err := f.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&version) })

	rec := f.do(t, f.writer, http.MethodPost, "/runs/"+run+"/actions/apply", "")
	var body struct {
		Errors []struct{ Code, Detail string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusConflict || len(body.Errors) != 1 || body.Errors[0].Code != "saved_plan_stale" ||
		body.Errors[0].Detail != "The workspace state changed after planning. Start a new plan before applying." {
		t.Fatalf("re-queue = %d %s, want 409 saved_plan_stale asking for a new plan", rec.Code, rec.Body.String())
	}
	if got := f.status(t, run); got != models.RunStatusErrored {
		t.Errorf("the refused run is %s, want errored", got)
	}
}

func TestRunCreate_KeepsExistingRuns(t *testing.T) {
	for name, attrs := range map[string]string{"plan-and-apply": `{}`, "destroy": `{"is-destroy":true}`, "plan-only": `{"plan-only":true}`} {
		t.Run(name, func(t *testing.T) {
			f := setupRunLockFixture(t)
			if err := f.db.Create(&models.ConfigurationVersion{WorkspaceID: f.workspace, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-api"}).Error; err != nil {
				t.Fatal(err)
			}
			body := `{"data":{"type":"runs","attributes":` + attrs + `,"relationships":{"workspace":{"data":{"type":"workspaces","id":"` + f.workspace + `"}}}}}`
			create := func() string {
				rec := f.do(t, f.admin, http.MethodPost, "/runs", body)
				if rec.Code != http.StatusCreated {
					t.Fatalf("creating run: %d %s", rec.Code, rec.Body.String())
				}
				var doc struct {
					Data struct{ ID string } `json:"data"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc.Data.ID == "" {
					t.Fatalf("reading created run: %v, %s", err, rec.Body.String())
				}
				return doc.Data.ID
			}
			first, second := create(), create()
			if first == second {
				t.Errorf("both creates returned %s", first)
			}
			if got := f.status(t, first); got != models.RunStatusPending {
				t.Errorf("first run status = %s, want pending", got)
			}
		})
	}
}

func TestRunApply_LostApplyTakesTurnAheadOfPending(t *testing.T) {
	f := setupRunLockFixture(t)
	lost := f.seedRun(t, map[string]any{"status": models.RunStatusErrored, "error_message": repository.LostDuringApply})
	waiting := f.seedRun(t, nil)
	rec := f.do(t, f.writer, http.MethodPost, "/runs/"+lost+"/actions/apply", "")
	if rec.Code != http.StatusAccepted || f.status(t, lost) != models.RunStatusApplying {
		t.Fatalf("re-queue with only a pending run: %d %s, want 202 and applying", rec.Code, rec.Body)
	}
	if got := f.status(t, waiting); got != models.RunStatusPending {
		t.Errorf("re-queue changed the pending run to %s", got)
	}
}

func TestForceExecute_RefusesUnmetPrerequisites(t *testing.T) {
	f := setupRunLockFixture(t)
	planOnly := f.seedRun(t, map[string]any{"operation": models.RunOperationPlanOnly})
	rec := f.do(t, f.writer, http.MethodPost, "/runs/"+planOnly+"/actions/force-execute", "")
	if rec.Code != http.StatusForbidden {
		t.Errorf("force-execute a plan-only run: %d %s, want 403", rec.Code, rec.Body)
	}

	target := f.seedRun(t, nil)
	path := "/runs/" + target + "/actions/force-execute"
	rec = f.do(t, f.writer, http.MethodPost, path, "")
	if rec.Code != http.StatusForbidden {
		t.Errorf("force-execute without a blocker: %d %s, want 403", rec.Code, rec.Body)
	}
	f.lockBy(t, f.admin)
	view := f.do(t, f.writer, http.MethodGet, "/runs/"+target, "")
	if view.Code != http.StatusOK || !strings.Contains(view.Body.String(), `"can-force-execute":false`) {
		t.Errorf("run read under another person's lock: %d %s", view.Code, view.Body)
	}
	rec = f.do(t, f.writer, http.MethodPost, path, "")
	if rec.Code != http.StatusForbidden {
		t.Errorf("force-execute under another person's lock: %d %s, want 403", rec.Code, rec.Body)
	}
	started := f.seedRun(t, map[string]any{"status": models.RunStatusPlanning})
	rec = f.do(t, f.admin, http.MethodPost, "/runs/"+started+"/actions/force-execute", "")
	if rec.Code != http.StatusForbidden {
		t.Errorf("force-execute on a started run: %d %s, want 403", rec.Code, rec.Body)
	}
}

func TestForceExecute_DiscardsOnlyRunsAhead(t *testing.T) {
	f := setupRunLockFixture(t)
	head := f.seedRun(t, map[string]any{"status": models.RunStatusPlanned})
	before := f.seedRun(t, nil)
	target := f.seedRun(t, nil)
	after := f.seedRun(t, nil)
	stage := &models.TaskStage{RunID: before, Stage: models.TaskStagePrePlan, Status: models.TaskStageStatusPending}
	if err := f.db.Create(stage).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&models.TaskStage{}, "id = ?", stage.ID).Error; err != nil {
			t.Error(err)
		}
	})
	rec := f.do(t, f.writer, http.MethodPost, "/runs/"+target+"/actions/force-execute", "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("force-execute: %d %s, want 202", rec.Code, rec.Body.String())
	}
	for id, want := range map[string]models.RunStatus{
		head: models.RunStatusDiscarded, before: models.RunStatusDiscarded,
		target: models.RunStatusPending, after: models.RunStatusPending,
	} {
		if got := f.status(t, id); got != want {
			t.Errorf("run %s = %s, want %s", id, got, want)
		}
	}
	if err := f.db.Take(stage, "id = ?", stage.ID).Error; err != nil || stage.Status != models.TaskStageStatusCanceled {
		t.Errorf("predecessor task stage = %s, %v, want canceled", stage.Status, err)
	}
	if ok, err := repository.NewRunRepository(f.db).ClaimForDispatch(target); err != nil || !ok {
		t.Errorf("claiming the force-executed run: %t, %v", ok, err)
	}
	if ok, err := repository.NewRunRepository(f.db).ClaimForDispatch(after); err != nil || ok {
		t.Errorf("claiming the run after the force-executed run: %t, %v, want refused", ok, err)
	}
}

func TestForceExecute_LeavesEverythingWhenBlocked(t *testing.T) {
	for name, status := range map[string]models.RunStatus{
		"planning": models.RunStatusPlanning, "applying": models.RunStatusApplying, "tasks": models.RunStatusPostPlanRunning,
		"retained hold": models.RunStatusCancelled,
	} {
		t.Run(name, func(t *testing.T) {
			f := setupRunLockFixture(t)
			f.lockBy(t, f.admin)
			ahead := f.seedRun(t, nil)
			stage := &models.TaskStage{RunID: ahead, Stage: models.TaskStagePrePlan, Status: models.TaskStageStatusPending}
			if err := f.db.Create(stage).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(stage).Error; err != nil {
					t.Error(err)
				}
			})
			result := &models.TaskResult{TaskStageID: stage.ID, TaskName: "queue task", Status: models.TaskResultStatusPending}
			if err := f.db.Create(result).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(result).Error; err != nil {
					t.Error(err)
				}
			})
			blocker := f.seedRun(t, map[string]any{"status": status, "holds_state": status == models.RunStatusCancelled})
			target := f.seedRun(t, nil)
			rec := f.do(t, f.admin, http.MethodPost, "/runs/"+target+"/actions/force-execute", "")
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), blocker) {
				t.Fatalf("force-execute: %d %s, want 409 naming %s", rec.Code, rec.Body.String(), blocker)
			}
			if !f.locked(t) || f.status(t, ahead) != models.RunStatusPending || f.status(t, blocker) != status || f.status(t, target) != models.RunStatusPending {
				t.Error("force-execute changed the lock or a run on refusal")
			}
			var storedStage models.TaskStage
			if err := f.db.Take(&storedStage, "id = ?", stage.ID).Error; err != nil ||
				storedStage.Status != stage.Status || !storedStage.UpdatedAt.Equal(stage.UpdatedAt.Truncate(time.Microsecond)) {
				t.Errorf("force-execute changed the stage on refusal: status %s, updated %v, %v", storedStage.Status, storedStage.UpdatedAt, err)
			}
			var storedResult models.TaskResult
			if err := f.db.Take(&storedResult, "id = ?", result.ID).Error; err != nil ||
				storedResult.Status != result.Status || storedResult.CanceledAt != nil {
				t.Errorf("force-execute changed the task result on refusal: status %s, canceled at %v, %v", storedResult.Status, storedResult.CanceledAt, err)
			}
		})
	}
}

func TestRunQueue_ReadsNameTheSameCurrentRun(t *testing.T) {
	f := setupRunLockFixture(t)
	head := f.seedRun(t, map[string]any{"status": models.RunStatusPlanned})
	followers := []string{f.seedRun(t, nil), f.seedRun(t, nil), f.seedRun(t, nil)}
	latest := f.seedRun(t, map[string]any{"operation": models.RunOperationPlanOnly})
	find := func(path string) []byte {
		t.Helper()
		rec := f.do(t, f.admin, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}
	for i, id := range followers {
		var run struct {
			Data struct{ Attributes RunAttributes }
		}
		if err := json.Unmarshal(find("/runs/"+id), &run); err != nil || run.Data.Attributes.PositionInQueue != i+1 {
			t.Errorf("run %s position = %d (%v), want %d", id, run.Data.Attributes.PositionInQueue, err, i+1)
		}
		if body := string(find("/runs/" + id + "/placement")); !strings.Contains(body, `"queue-reason":"workspace_queue"`) ||
			!strings.Contains(body, `"blocked-by-run":"`+head+`"`) {
			t.Errorf("placement = %s, want workspace_queue and blocker %s", body, head)
		}
	}
	var listing struct {
		Data []struct {
			ID         string
			Attributes RunAttributes
		}
	}
	if err := json.Unmarshal(find("/workspaces/"+f.workspace+"/runs"), &listing); err != nil {
		t.Fatal(err)
	}
	for i, id := range followers {
		found := false
		for _, row := range listing.Data {
			if row.ID == id {
				found = true
				if row.Attributes.PositionInQueue != i+1 {
					t.Errorf("listed run %s position = %d, want %d", id, row.Attributes.PositionInQueue, i+1)
				}
			}
		}
		if !found {
			t.Errorf("run %s missing from workspace run list", id)
		}
	}

	var org models.Organization
	if err := f.db.Joins("JOIN projects ON projects.organization_id = organizations.id").
		Joins("JOIN workspaces ON workspaces.project_id = projects.id").Take(&org, "workspaces.id = ?", f.workspace).Error; err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/workspaces/" + f.workspace, "/organizations/" + org.Name + "/workspaces"} {
		if body := string(find(path)); !strings.Contains(body, `"current-run":{"data":{"id":"`+head+`"`) {
			t.Errorf("current run on %s does not name %s, newest is %s: %s", path, head, latest, body)
		}
	}
	f.lockBy(t, f.admin)
	if body := string(find("/runs/" + followers[0] + "/placement")); !strings.Contains(body, `"queue-reason":"workspace_locked"`) ||
		strings.Contains(body, `"blocked-by-run"`) {
		t.Errorf("placement with a person's lock = %s, want lock reason", body)
	}
	if err := f.db.Model(&models.Run{}).Where("workspace_id = ? AND id <> ?", f.workspace, latest).
		Update("status", models.RunStatusApplied).Error; err != nil {
		t.Fatal(err)
	}
	if body := string(find("/workspaces/" + f.workspace)); !strings.Contains(body, `"current-run":{"data":{"id":"`+latest+`"`) {
		t.Errorf("empty queue did not return latest run %s: %s", latest, body)
	}
}

func TestRunCreate_RefusedInsertKeepsTheExistingRun(t *testing.T) {
	f := setupRunLockFixture(t)
	existing := f.seedRun(t, map[string]any{"status": models.RunStatusPlanned})
	if err := f.db.Create(&models.ConfigurationVersion{WorkspaceID: f.workspace, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-api"}).Error; err != nil {
		t.Fatal(err)
	}
	callback := f.db.Callback().Create()
	const name = "test:refuse-run-insert"
	if err := callback.Before("gorm:create").Register(name, func(tx *gorm.DB) {
		if run, ok := tx.Statement.Dest.(*models.Run); ok && run.WorkspaceID == f.workspace {
			_ = tx.AddError(errors.New("refusing the test run insert"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := callback.Remove(name); err != nil {
			t.Error(err)
		}
	})
	body := `{"data":{"type":"runs","attributes":{},"relationships":{"workspace":{"data":{"type":"workspaces","id":"` + f.workspace + `"}}}}}`
	rec := f.do(t, f.admin, http.MethodPost, "/runs", body)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("creating with a refused insert: %d %s, want 500", rec.Code, rec.Body.String())
	}
	if got := f.status(t, existing); got != models.RunStatusPlanned {
		t.Errorf("the existing run became %s, want planned", got)
	}
	var count int64
	if err := f.db.Model(&models.Run{}).Where("workspace_id = ?", f.workspace).Count(&count).Error; err != nil || count != 1 {
		t.Errorf("workspace run count = %d, %v, want one", count, err)
	}
}

// A workspace lock does not hold an unconfirmed saved plan, so its placement does not name the lock; a
// pending ordinary run's does.
func TestRunPlacement_LockReasonLeavesOutSavedPlans(t *testing.T) {
	f := setupRunLockFixture(t)
	f.lockBy(t, f.admin)
	for name, tc := range map[string]struct {
		columns map[string]any
		want    string
	}{
		"ordinary run":           {nil, placement.QueueReasonWorkspaceLocked},
		"unconfirmed saved plan": {map[string]any{"save_plan": true}, ""},
		"confirmed saved plan": {map[string]any{
			"save_plan": true, "status": models.RunStatusApplying, "saved_plan_confirmed_at": time.Now(),
		}, placement.QueueReasonWorkspaceLocked},
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.do(t, f.admin, http.MethodGet, "/runs/"+f.seedRun(t, tc.columns)+"/placement", "")
			var doc struct {
				Data struct {
					Attributes struct {
						QueueReason string `json:"queue-reason"`
					}
				}
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("placement = %d %s, %v", rec.Code, rec.Body, err)
			}
			if got := doc.Data.Attributes.QueueReason; (got == placement.QueueReasonWorkspaceLocked) != (tc.want != "") {
				t.Errorf("queue reason = %q, want %q", got, tc.want)
			}
		})
	}
}

// While a lost apply keeps the workspace, the workspace, the ended run and the run that waits name it, its
// re-queue is refused, and a workspace admin, and nobody below, can end it.
func TestEndedApply_IsExplainedUntilAnAdminForcesIt(t *testing.T) {
	f := setupRunLockFixture(t)
	gone := &models.Runner{ID: uuid.New(), Name: "gone-" + uuid.NewString()[:8], Status: models.RunnerStatusOffline, LastHeartbeatAt: new(time.Now().Add(-5 * time.Minute))}
	if err := f.db.Create(gone).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(gone) })
	ended := f.seedRun(t, map[string]any{
		"status": models.RunStatusErrored, "error_message": repository.LostDuringApply, "holds_state": true, "runner_id": gone.ID,
		"claimed_phase": "apply", "started_at": time.Now(), "apply_started_at": time.Now(), "completed_at": time.Now(), "apply_deadline": time.Now().Add(time.Hour),
	})
	waiting := f.seedRun(t, nil)
	planOnly := f.seedRun(t, map[string]any{"operation": models.RunOperationPlanOnly})
	says := func(path string) bool {
		t.Helper()
		rec := f.do(t, f.writer, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
		body := rec.Body.String()
		named := strings.Contains(body, `"queue-reason":"workspace_apply_ending"`) && strings.Contains(body, `"blocked-by-run":"`+ended+`"`) ||
			strings.Contains(body, `"ending-apply":{"run-id":"`+ended+`"`)
		if named && strings.Contains(body, `"recovery-required"`) {
			t.Errorf("GET %s asks for a recovery of an apply without protection: %s", path, body)
		}
		if named && (!strings.Contains(body, `"launcher-silent-since":"`) || !strings.Contains(body, `"blocked-until":"`)) {
			t.Errorf("GET %s names the run without its times: %s", path, body)
		}
		return named
	}
	paths := []string{"/workspaces/" + f.workspace, "/runs/" + ended + "/placement", "/runs/" + waiting + "/placement"}
	for _, path := range paths {
		if !says(path) {
			t.Errorf("GET %s does not name the ended run", path)
		}
	}
	if says("/runs/" + planOnly + "/placement") {
		t.Error("a plan-only run says that it waits for the ended run")
	}
	if rec := f.do(t, f.admin, http.MethodPost, "/runs/"+ended+"/actions/apply", ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "may still be running") {
		t.Errorf("re-queue: %d %s, want 409 that says why", rec.Code, rec.Body)
	}
	if rec := f.do(t, f.writer, http.MethodPost, "/runs/"+ended+"/actions/force-cancel", ""); rec.Code != http.StatusForbidden {
		t.Errorf("force-cancel without admin access: %d, want 403", rec.Code)
	}
	if rec := f.do(t, f.admin, http.MethodPost, "/runs/"+ended+"/actions/force-cancel", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("force-cancel: %d %s", rec.Code, rec.Body)
	}
	for _, path := range paths {
		if says(path) {
			t.Errorf("GET %s still names the ended run after the force-cancel", path)
		}
	}
}

// A delete that lands between the lock and its answer leaves no workspace to describe.
func TestWorkspaceLock_DeletedBeforeTheAnswer(t *testing.T) {
	f := setupRunLockFixture(t)
	const hook = "test:delete-after-lock"
	deleted := false
	if err := f.db.Callback().Query().Before("gorm:query").Register(hook, func(tx *gorm.DB) {
		if deleted || tx.Statement.Table != "workspaces" {
			return
		}
		if _, inTransaction := tx.Statement.ConnPool.(gorm.TxCommitter); inTransaction {
			return
		}
		result := tx.Session(&gorm.Session{NewDB: true}).Exec("UPDATE workspaces SET deleted_at = now() WHERE id = ? AND locked", f.workspace)
		if result.Error != nil {
			t.Error(result.Error)
		}
		deleted = result.RowsAffected > 0
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Callback().Query().Remove(hook); err != nil {
			t.Error(err)
		}
	})
	if rec := f.do(t, f.admin, http.MethodPost, "/workspaces/"+f.workspace+"/actions/lock", `{}`); rec.Code != http.StatusNotFound {
		t.Errorf("lock of a workspace deleted meanwhile: %d %s, want 404", rec.Code, rec.Body.String())
	}
	if !deleted {
		t.Error("the workspace was not deleted during the request")
	}
}
