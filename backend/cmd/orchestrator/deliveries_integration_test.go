// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	terraformHandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/notification"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"gorm.io/gorm"
)

// passLimit is how long a pass may take that waits for no receiver.
const passLimit = 5 * time.Second

// deliveryFixture has a database of its own, because the loops under test act on every organization.
type deliveryFixture struct {
	db *gorm.DB
}

// tenant is an organization with a workspace.
type tenant struct {
	org       *models.Organization
	workspace *models.Workspace
}

func newDeliveryFixture(t *testing.T) *deliveryFixture {
	t.Helper()
	db := dbtest.Throwaway(t, "sw_deliveries_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	return &deliveryFixture{db: db}
}

func (f *deliveryFixture) create(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
}

func (f *deliveryFixture) tenant(t *testing.T, name string) tenant {
	t.Helper()
	org := &models.Organization{ID: uuid.New(), Name: name}
	project := &models.Project{ID: uuid.New(), Name: name, OrganizationID: org.ID}
	workspace := &models.Workspace{ProjectID: project.ID, Name: name}
	f.create(t, org, project, workspace)
	return tenant{org: org, workspace: workspace}
}

// receiver counts the requests it gets. A silent one answers none of them until answer is called.
type receiver struct {
	url    string
	got    atomic.Int32
	answer func()
}

func newReceiver(t *testing.T, silent bool) *receiver {
	t.Helper()
	r := &receiver{}
	open := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.got.Add(1)
		<-open
		w.WriteHeader(http.StatusOK)
	}))
	r.url = srv.URL
	var answered atomic.Bool
	r.answer = func() {
		if answered.CompareAndSwap(false, true) {
			close(open)
		}
	}
	t.Cleanup(func() {
		r.answer()
		srv.Close()
	})
	if !silent {
		r.answer()
	}
	return r
}

func returnsWithoutWaiting(t *testing.T, what string, pass func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pass()
	}()
	select {
	case <-done:
	case <-time.After(passLimit):
		t.Fatalf("%s waited for a receiver that does not answer", what)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting until %s", what)
}

// stage seeds a run of the tenant with a pending stage that has one task at url.
func (f *deliveryFixture) stage(t *testing.T, who tenant, stage string, status models.RunStatus, url string) (*models.Run, *models.TaskStage) {
	t.Helper()
	run := &models.Run{WorkspaceID: who.workspace.ID, Operation: models.RunOperationPlanAndApply, Status: status}
	if stage != models.TaskStagePrePlan {
		run.PlanOutput = models.PlanOutput{"format_version": "1.2"}
	}
	f.create(t, run)
	ts := &models.TaskStage{RunID: run.ID, Stage: stage, Status: models.TaskStageStatusPending}
	f.create(t, ts)
	f.create(t, &models.TaskResult{TaskStageID: ts.ID, TaskName: "check", TaskURL: url, Status: models.TaskResultStatusPending, EnforcementLevel: models.TaskEnforcementMandatory})
	return run, ts
}

func (f *deliveryFixture) stageDeps() *taskStageDeps {
	runs, stages := repository.NewRunRepository(f.db), repository.NewTaskStageRepository(f.db)
	return &taskStageDeps{
		runRepo: runs, stageRepo: stages, resultRepo: repository.NewTaskResultRepository(f.db),
		configVerRepo: repository.NewConfigurationVersionRepository(f.db), orgRepo: repository.NewOrganizationRepository(f.db),
		userRepo: repository.NewUserRepository(f.db), taskRepo: repository.NewRunTaskRepository(f.db),
		taskSvc: runtask.NewService(nil), engine: runtask.NewEngine(runs, stages),
		progressTimeout: 10 * time.Minute, maxDuration: time.Hour, lanes: newDeliveryLanes(),
	}
}

// A task server that never answers holds up the stages of the organization that named it. Every other
// organization's gates open, its tasks are called and its overdue stages are settled.
func TestTaskStages_ASilentTaskServerDelaysOnlyItsOrganization(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "")
	terraformHandlers.SetTaskTokenSecret([]byte("0123456789abcdef0123456789abcdef"))
	t.Cleanup(func() { terraformHandlers.SetTaskTokenSecret(nil) })
	f := newDeliveryFixture(t)
	slow, other := f.tenant(t, "slow"), f.tenant(t, "other")
	silent, answering := newReceiver(t, true), newReceiver(t, false)
	for range 3 {
		f.stage(t, slow, models.TaskStagePostPlan, models.RunStatusPostPlanRunning, silent.url)
	}
	gated, _ := f.stage(t, other, models.TaskStagePrePlan, models.RunStatusPending, answering.url)
	overdueRun, overdue := f.stage(t, other, models.TaskStagePostPlan, models.RunStatusPostPlanRunning, answering.url)
	hourAgo := time.Now().Add(-time.Hour)
	if err := f.db.Model(overdue).Updates(map[string]any{"status": models.TaskStageStatusRunning, "running_at": hourAgo, "last_progress_at": hourAgo}).Error; err != nil {
		t.Fatal(err)
	}

	deps := f.stageDeps()
	returnsWithoutWaiting(t, "the task stage pass", func() { processTaskStages(t.Context(), deps) })
	eventually(t, "the silent server is called", func() bool { return silent.got.Load() > 0 })
	returnsWithoutWaiting(t, "the next task stage pass", func() { processTaskStages(t.Context(), deps) })

	eventually(t, "the other organization's task is called", func() bool { return answering.got.Load() == 1 })
	status := func(id string) models.RunStatus {
		var run models.Run
		if err := f.db.Select("status").First(&run, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return run.Status
	}
	if got := status(gated.ID); got != models.RunStatusPrePlanRunning {
		t.Errorf("the other organization's gated run is %s, want %s", got, models.RunStatusPrePlanRunning)
	}
	if got := status(overdueRun.ID); got != models.RunStatusErrored {
		t.Errorf("the other organization's run with an overdue mandatory task is %s, want %s", got, models.RunStatusErrored)
	}
	if got := silent.got.Load(); got != 1 {
		t.Errorf("%d stages of the slow organization in progress, want 1", got)
	}
}

// A stage whose run or organization cannot be read is not claimed, so the next pass starts it.
func TestTaskStages_AFailedReadLeavesTheStage(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "")
	terraformHandlers.SetTaskTokenSecret([]byte("0123456789abcdef0123456789abcdef"))
	t.Cleanup(func() { terraformHandlers.SetTaskTokenSecret(nil) })
	f := newDeliveryFixture(t)
	answering := newReceiver(t, false)
	_, stage := f.stage(t, f.tenant(t, "reads"), models.TaskStagePostPlan, models.RunStatusPostPlanRunning, answering.url)
	deps := f.stageDeps()
	const name = "test:fail-organizations"
	if err := f.db.Callback().Query().Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "organizations" {
			_ = tx.AddError(errors.New("read interrupted"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	processTaskStages(t.Context(), deps)
	deps.lanes.Wait(t.Context())
	if err := f.db.Callback().Query().Remove(name); err != nil {
		t.Fatal(err)
	}
	stored, err := deps.stageRepo.GetByID(stage.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != models.TaskStageStatusPending || answering.got.Load() != 0 {
		t.Fatalf("after a failed read the stage is %s with %d requests sent, want pending and none", stored.Status, answering.got.Load())
	}
	processTaskStages(t.Context(), deps)
	deps.lanes.Wait(t.Context())
	if n := answering.got.Load(); n != 1 {
		t.Errorf("%d requests sent by the pass after the failed read, want 1", n)
	}
}

// Stages that wait for their results take no place on the list of stages to settle.
func TestListRunningToSettle_LeavesOutWaitingStages(t *testing.T) {
	f := newDeliveryFixture(t)
	who := f.tenant(t, "settle")
	now := time.Now()
	running := func(progress time.Time, result string) string {
		t.Helper()
		_, ts := f.stage(t, who, models.TaskStagePostPlan, models.RunStatusPostPlanRunning, "https://example.com")
		if err := f.db.Model(ts).Updates(map[string]any{"status": models.TaskStageStatusRunning, "running_at": progress, "last_progress_at": progress}).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.TaskResult{}).Where("task_stage_id = ?", ts.ID).Update("status", result).Error; err != nil {
			t.Fatal(err)
		}
		return ts.ID
	}
	for range 3 {
		running(now, models.TaskResultStatusRunning)
	}
	want := []string{running(now, models.TaskResultStatusPassed), running(now.Add(-time.Hour), models.TaskResultStatusRunning)}
	got, err := repository.NewTaskStageRepository(f.db).ListRunningToSettle(now.Add(-2*time.Hour), now.Add(-time.Minute), len(want))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != want[0] || got[1].ID != want[1] || len(got[0].TaskResults) != 1 {
		t.Errorf("listed %+v, want the finished and the overdue stage %v with their results", got, want)
	}
}

// A receiver that never answers holds up the run notifications of the organization that named it. Every
// run status is notified once, also when two orchestrators list it.
func TestRunNotifications_ASilentReceiverDelaysOnlyItsOrganization(t *testing.T) {
	t.Setenv("STACKWEAVER_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	f := newDeliveryFixture(t)
	slow, other := f.tenant(t, "slow"), f.tenant(t, "other")
	silent, answering := newReceiver(t, true), newReceiver(t, false)
	const each = 4
	for who, r := range map[tenant]*receiver{slow: silent, other: answering} {
		f.create(t, &models.NotificationConfiguration{
			WorkspaceID: &who.workspace.ID, Name: "hook", Destination: models.NotificationDestinationGeneric, URL: r.url,
			Triggers: models.StringArray{models.NotificationTriggerCompleted}, Enabled: true,
		})
		for range each {
			f.create(t, &models.Run{WorkspaceID: who.workspace.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusApplied})
		}
	}
	notifier := func() *runNotifier {
		return &runNotifier{
			runs: repository.NewRunRepository(f.db), lanes: newDeliveryLanes(),
			notifier: notification.NewService(repository.NewNotificationConfigurationRepository(f.db), nil, ""),
		}
	}
	replicas := []*runNotifier{notifier(), notifier()}
	returnsWithoutWaiting(t, "the notification pass", func() {
		for range 2 {
			for _, n := range replicas {
				n.process(t.Context())
			}
		}
	})
	eventually(t, "the other organization's runs are notified", func() bool { return answering.got.Load() == each })
	if got := int(silent.got.Load()); got > len(replicas) {
		t.Errorf("%d notifications of the slow organization in progress, want at most one per replica", got)
	}
	silent.answer()
	for range 2 {
		for _, n := range replicas {
			n.lanes.Wait(t.Context())
			n.process(t.Context())
		}
	}
	for _, n := range replicas {
		n.lanes.Wait(t.Context())
	}
	if s, a := silent.got.Load(), answering.got.Load(); s != each || a != each {
		t.Errorf("%d and %d notifications sent, want one for each of %d runs", s, a, each)
	}
}

func TestRetainedResourcesCannotStartDeliveries(t *testing.T) {
	f := newDeliveryFixture(t)
	for _, table := range []string{"workspaces", "projects", "organizations"} {
		t.Run(table, func(t *testing.T) {
			ctx := t.Context()
			who := f.tenant(t, table)
			runs := repository.NewRunRepository(f.db)
			stages := repository.NewTaskStageRepository(f.db)
			requests := repository.NewChangeRequestRepository(f.db)
			request := &models.ChangeRequest{WorkspaceID: who.workspace.ID, Subject: "Review", Message: "Check the plan", CreatedBy: uuid.New()}
			f.create(t, request)
			run := &models.Run{WorkspaceID: who.workspace.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply}
			f.create(t, run)
			_, stage := f.stage(t, who, models.TaskStagePrePlan, models.RunStatusPrePlanRunning, "https://example.com")
			var id any
			switch table {
			case "workspaces":
				id = who.workspace.ID
			case "projects":
				id = who.workspace.ProjectID
			case "organizations":
				id = who.org.ID
			}
			if err := f.db.Table(table).Where("id = ?", id).Update("deleted_at", time.Now()).Error; err != nil {
				t.Fatal(err)
			}
			waiting, err := runs.ListRunsNeedingNotification(ctx, 10)
			if err != nil || len(waiting[who.org.ID]) != 0 {
				t.Errorf("pending notifications after delete = %v, %v", waiting[who.org.ID], err)
			}
			if _, claimed, err := runs.ClaimNotification(ctx, run.ID); err != nil || claimed {
				t.Errorf("notification claim after delete = %t, %v", claimed, err)
			}
			changes, err := requests.ListNeedingNotification(ctx, 10)
			if err != nil || len(changes[who.org.ID]) != 0 {
				t.Errorf("pending change requests after delete = %v, %v", changes[who.org.ID], err)
			}
			if claimed, err := requests.ClaimNotification(ctx, request.ID, who.workspace.ProjectID); err != nil || claimed {
				t.Errorf("change request claim after delete = %t, %v", claimed, err)
			}
			startable, err := stages.ListStartable(ctx, 10)
			if err != nil || len(startable[who.org.ID]) != 0 {
				t.Errorf("startable stages after delete = %v, %v", startable[who.org.ID], err)
			}
			if claimed, err := stages.ClaimStart(stage.ID); err != nil || claimed {
				t.Errorf("stage claim after delete = %t, %v", claimed, err)
			}
		})
	}
}

func TestTaskStages_DeletionDuringDeliveryStopsTheRemainingTasks(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "")
	terraformHandlers.SetTaskTokenSecret([]byte("0123456789abcdef0123456789abcdef"))
	t.Cleanup(func() { terraformHandlers.SetTaskTokenSecret(nil) })
	f := newDeliveryFixture(t)
	who := f.tenant(t, "retiring")
	receiver := newReceiver(t, true)
	_, stage := f.stage(t, who, models.TaskStagePrePlan, models.RunStatusPrePlanRunning, receiver.url)
	f.create(t, &models.TaskResult{
		TaskStageID: stage.ID, TaskName: "second check", TaskURL: receiver.url,
		Status: models.TaskResultStatusPending, EnforcementLevel: models.TaskEnforcementMandatory,
	})
	deps := f.stageDeps()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	processTaskStages(ctx, deps)
	eventually(t, "the first task reaches its receiver", func() bool { return receiver.got.Load() == 1 })
	if err := f.db.Model(who.org).Update("deleted_at", time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	receiver.answer()
	if !deps.lanes.Wait(ctx) {
		t.Fatal("the deleted organization's stage lane did not finish")
	}
	if got := receiver.got.Load(); got != 1 {
		t.Errorf("received %d task requests, want only the one started before deletion", got)
	}
}

func TestTaskStages_InterruptedDeliveryRecordsUnreachable(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "")
	terraformHandlers.SetTaskTokenSecret([]byte("0123456789abcdef0123456789abcdef"))
	t.Cleanup(func() { terraformHandlers.SetTaskTokenSecret(nil) })

	for _, cause := range []string{"second liveness read fails", "item deadline expires"} {
		t.Run(cause, func(t *testing.T) {
			f := newDeliveryFixture(t)
			who := f.tenant(t, "interrupted")
			ctx := t.Context()
			deadline := make(chan struct{})
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				if cause == "item deadline expires" {
					<-deadline
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer srv.Close()
			run, stage := f.stage(t, who, models.TaskStagePrePlan, models.RunStatusPrePlanRunning, srv.URL)
			for _, name := range []string{"second check", "third check"} {
				f.create(t, &models.TaskResult{
					TaskStageID: stage.ID, TaskName: name, TaskURL: srv.URL,
					Status: models.TaskResultStatusPending, EnforcementLevel: models.TaskEnforcementMandatory,
				})
			}
			deps := f.stageDeps()
			var err error
			stage, err = deps.stageRepo.GetByID(stage.ID)
			if err != nil {
				t.Fatal(err)
			}
			if claimed, err := deps.stageRepo.ClaimStart(stage.ID); err != nil || !claimed {
				t.Fatalf("claim = %t, %v, want true, nil", claimed, err)
			}
			if cause == "second liveness read fails" {
				var reads int
				if err := f.db.Callback().Query().Before("gorm:query").Register("test:stage-liveness", func(tx *gorm.DB) {
					if _, count := tx.Statement.Dest.(*int64); tx.Statement.Table == "task_stages" && count {
						reads++
						if reads == 2 {
							_ = tx.AddError(errors.New("liveness read interrupted"))
						}
					}
				}); err != nil {
					t.Fatal(err)
				}
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Second)
				defer cancel()
				context.AfterFunc(ctx, func() { close(deadline) })
			}
			run.Workspace = *who.workspace
			deps.fireStageWebhooks(ctx, stage, run, who.org)
			if got := calls.Load(); got != 1 {
				t.Errorf("received %d task requests, want one", got)
			}
			stored, err := deps.stageRepo.GetByID(stage.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, result := range stored.TaskResults {
				if result.Status != models.TaskResultStatusUnreachable {
					t.Errorf("task %q = %s, want unreachable", result.TaskName, result.Status)
				}
			}
			if stored.Status != models.TaskStageStatusErrored {
				t.Errorf("stage = %s, want errored without the timeout sweep", stored.Status)
			}
			var storedRun models.Run
			if err := f.db.Select("status").First(&storedRun, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if storedRun.Status != models.RunStatusErrored {
				t.Errorf("run = %s, want errored", storedRun.Status)
			}
		})
	}
}

func TestChangeRequestNotificationRechecksItsProject(t *testing.T) {
	f := newDeliveryFixture(t)
	who := f.tenant(t, "moving")
	destination := models.Project{OrganizationID: who.org.ID, Name: "destination"}
	request := models.ChangeRequest{WorkspaceID: who.workspace.ID, Subject: "Review", Message: "Check the plan", CreatedBy: uuid.New()}
	f.create(t, &destination, &request)
	repo := repository.NewChangeRequestRepository(f.db)
	old, err := repo.GetForNotification(t.Context(), request.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(who.workspace).Update("project_id", destination.ID).Error; err != nil {
		t.Fatal(err)
	}
	// The teams resolved before the move belonged to the old project.
	if claimed, err := repo.ClaimNotification(t.Context(), old.ID, old.Workspace.ProjectID); err != nil || claimed {
		t.Errorf("claim with the old project's audience = %t, %v", claimed, err)
	}
	if claimed, err := repo.ClaimNotification(t.Context(), old.ID, destination.ID); err != nil || !claimed {
		t.Errorf("claim with the new project's audience = %t, %v", claimed, err)
	}
}

func TestRunNotifications_RemainingWorkspaceDestinations(t *testing.T) {
	t.Setenv("STACKWEAVER_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	for _, interruption := range []string{"workspace moves", "first liveness read fails"} {
		t.Run(interruption, func(t *testing.T) {
			f := newDeliveryFixture(t)
			who := f.tenant(t, "moving")
			oldProject := who.workspace.ProjectID
			newProject := models.Project{OrganizationID: who.org.ID, Name: "destination"}
			f.create(t, &newProject)

			var workspaceCalls, projectCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/project" {
					projectCalls.Add(1)
				} else if workspaceCalls.Add(1) == 1 && interruption == "workspace moves" {
					if err := f.db.Model(who.workspace).Update("project_id", newProject.ID).Error; err != nil {
						t.Errorf("moving the workspace: %v", err)
					}
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			for _, cfg := range []*models.NotificationConfiguration{
				{WorkspaceID: &who.workspace.ID, Name: "first workspace hook", URL: srv.URL + "/workspace"},
				{WorkspaceID: &who.workspace.ID, Name: "second workspace hook", URL: srv.URL + "/workspace"},
				{ProjectID: &oldProject, Name: "old project hook", URL: srv.URL + "/project"},
			} {
				cfg.Destination = models.NotificationDestinationGeneric
				cfg.Triggers = models.StringArray{models.NotificationTriggerCompleted}
				cfg.Enabled = true
				f.create(t, cfg)
			}
			wantWorkspace, wantProject := int32(2), int32(0)
			if interruption == "first liveness read fails" {
				wantWorkspace, wantProject = 1, 1
				var reads int
				if err := f.db.Callback().Query().Before("gorm:query").Register("test:notification-liveness", func(tx *gorm.DB) {
					if _, count := tx.Statement.Dest.(*int64); tx.Statement.Table == "workspaces" && count {
						reads++
						if reads == 1 {
							_ = tx.AddError(errors.New("liveness read interrupted"))
						}
					}
				}); err != nil {
					t.Fatal(err)
				}
			}
			svc := notification.NewService(repository.NewNotificationConfigurationRepository(f.db), nil, "")
			svc.NotifyRun(t.Context(), notification.RunContext{
				WorkspaceID: who.workspace.ID, ProjectID: oldProject, Status: models.RunStatusApplied,
			})
			if w, p := workspaceCalls.Load(), projectCalls.Load(); w != wantWorkspace || p != wantProject {
				t.Errorf("received %d workspace and %d project notifications, want %d and %d", w, p, wantWorkspace, wantProject)
			}
		})
	}
}

func TestRunNotifications_DeletionStopsTheRemainingDestinations(t *testing.T) {
	t.Setenv("STACKWEAVER_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	f := newDeliveryFixture(t)
	who := f.tenant(t, "retiring")
	receiver := newReceiver(t, true)
	for _, config := range []*models.NotificationConfiguration{
		{WorkspaceID: &who.workspace.ID, Name: "workspace hook"},
		{ProjectID: &who.workspace.ProjectID, Name: "project hook"},
	} {
		config.Destination = models.NotificationDestinationGeneric
		config.URL = receiver.url
		config.Triggers = models.StringArray{models.NotificationTriggerCompleted}
		config.Enabled = true
		f.create(t, config)
	}
	f.create(t, &models.Run{
		WorkspaceID: who.workspace.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply,
	})
	n := &runNotifier{
		runs: repository.NewRunRepository(f.db), lanes: newDeliveryLanes(),
		notifier: notification.NewService(repository.NewNotificationConfigurationRepository(f.db), nil, ""),
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	n.process(ctx)
	eventually(t, "the first notification reaches its receiver", func() bool { return receiver.got.Load() == 1 })
	if err := f.db.Model(who.workspace).Update("deleted_at", time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	receiver.answer()
	if !n.lanes.Wait(ctx) {
		t.Fatal("the deleted workspace's notification lane did not finish")
	}
	if got := receiver.got.Load(); got != 1 {
		t.Errorf("received %d notifications, want only the one started before deletion", got)
	}
}

func TestRunNotificationCarriesTheRunMessage(t *testing.T) {
	t.Setenv("STACKWEAVER_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	f := newDeliveryFixture(t)
	who := f.tenant(t, "run-message")
	received := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- string(body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	repo := repository.NewNotificationConfigurationRepository(f.db)
	f.create(t, &models.NotificationConfiguration{
		WorkspaceID: &who.workspace.ID, Name: "run message", Destination: models.NotificationDestinationGeneric, URL: server.URL,
		Triggers: models.StringArray{models.NotificationTriggerErrored}, Enabled: true,
	})
	run := &models.Run{
		WorkspaceID: who.workspace.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusErrored,
		Message: "fixture run message", ErrorMessage: "fixture engine output",
	}
	f.create(t, run)
	n := &runNotifier{runs: repository.NewRunRepository(f.db), notifier: notification.NewService(repo, nil, "")}
	n.notify(t.Context(), run.ID)
	select {
	case body := <-received:
		if !strings.Contains(body, "fixture run message") || strings.Contains(body, "fixture engine output") {
			t.Error("the notification should carry the run message without engine output")
		}
	default:
		t.Fatal("no notification received")
	}
}
