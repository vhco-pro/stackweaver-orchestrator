// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/notification"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"gorm.io/gorm"
	gormlog "gorm.io/gorm/logger"
)

func runDelayedPass(t *testing.T, fixture *deliveryFixture, name string, delay time.Duration, pass func(context.Context, *gorm.DB) error) {
	t.Helper()
	var database string
	if err := fixture.db.Raw("SELECT current_database()").Scan(&database).Error; err != nil {
		t.Fatalf("reading test database name: %v", err)
	}
	dsn, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil || dsn.Hostname() == "" {
		t.Fatal("TEST_DATABASE_URL must name the test PostgreSQL database")
	}
	port := dsn.Port()
	if port == "" {
		port = "5432"
	}
	addr, control := startFaultProxy(t, "pass", net.JoinHostPort(dsn.Hostname(), port))
	dsn.Host, dsn.Path = addr, "/"+database
	params := dsn.Query()
	params.Set("sslmode", "disable")
	dsn.RawQuery = params.Encode()
	db, err := dbtest.Open(t, dsn.String(), &gorm.Config{Logger: gormlog.Default.LogMode(gormlog.Silent)})
	if err != nil {
		t.Fatalf("opening the database through the fault proxy: %v", err)
	}
	setFaultMode(t, control, "delay "+delay.String())

	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	watch := watchdog.New(testStallLimit)
	diagnostic := make(chan string, 1)
	exited := make(chan int, 1)
	done := make(chan error, 1)
	var passErr error
	run := watchedPass(watch, name, time.Minute, nil, func(ctx context.Context, _ time.Time) {
		passErr = pass(ctx, db.WithContext(ctx))
	})
	watch.Start()
	go watch.Run(ctx, func(line string) { diagnostic <- line }, func(status int) { exited <- status })
	started := time.Now()
	go func() {
		run(ctx, started)
		done <- passErr
	}()
	select {
	case status := <-exited:
		cancel()
		<-done
		t.Fatalf("watchdog exited with status %d during the pass: %s", status, <-diagnostic)
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		<-done
		t.Fatalf("waiting for %s: %v", name, ctx.Err())
	}
	elapsed := time.Since(started)
	if elapsed <= 2*testStallLimit || !watch.Live() {
		t.Fatalf("%s finished after %v with live=%t, want over two minutes and live", name, elapsed, watch.Live())
	}
	t.Logf("%s completed in %v with the watchdog still running", name, elapsed.Round(time.Second))
}

func TestOrchestratorLongPass(t *testing.T) {
	realTimeOnly(t)
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("TEST_DATABASE_URL must name the test PostgreSQL database")
	}
	t.Setenv("STACKWEAVER_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	t.Run("change-request-notification", testLongPassChangeRequestNotification)
	t.Run("run-triggers", testLongPassRunTriggers)
	t.Run("cleanup", testLongPassStuckRuns)
	t.Run("cleanup-ansible-skips", testLongPassFinishedAnsibleJobs)
}

func testLongPassChangeRequestNotification(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	who := f.tenant(t, "notification")
	request := &models.ChangeRequest{WorkspaceID: who.workspace.ID, Subject: "Review", CreatedBy: uuid.New()}
	f.create(t, request)
	receiver := newReceiver(t, false)
	// At three seconds per statement, even just the project grant or config lookup
	// for each of these teams takes over a minute.
	const teams, subscribed = 22, 2
	for i := range teams {
		team := &models.Team{OrganizationID: who.org.ID, Name: fmt.Sprintf("team-%d", i)}
		f.create(t, team)
		f.create(t, &models.TeamProjectAccess{
			TeamID: team.ID, ProjectID: who.workspace.ProjectID, Access: new("read"),
		})
		trigger := models.NotificationTriggerCompleted
		if i < subscribed {
			trigger = models.NotificationTriggerChangeRequestCreated
		}
		f.create(t, &models.NotificationConfiguration{
			TeamID: &team.ID, Name: "webhook", Destination: models.NotificationDestinationGeneric,
			URL: receiver.url, Enabled: true,
			Triggers: models.StringArray{trigger},
		})
	}

	// The production poller hands this work to a lane. Watch the same notify
	// traversal directly to exercise the reports without counting lane work
	// as poller progress.
	runDelayedPass(t, f, "change-request-notification", 3*time.Second, func(ctx context.Context, db *gorm.DB) error {
		n := changeRequestNotifier{
			changeRequests: repository.NewChangeRequestRepository(db),
			rbac: rbac.NewServiceWithTeams(repository.NewOrganizationRepository(db),
				repository.NewTeamRepository(db), repository.NewProjectRepository(db)),
			users:    repository.NewUserRepository(db),
			notifier: notification.NewService(repository.NewNotificationConfigurationRepository(db), nil, ""),
		}
		n.notify(ctx, request.ID)
		if got := receiver.got.Load(); got != subscribed {
			return fmt.Errorf("delivered %d notifications, want %d", got, subscribed)
		}
		return nil
	})
}

func testLongPassRunTriggers(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	who := f.tenant(t, "triggers")
	now := time.Now()
	source := &models.Run{
		WorkspaceID: who.workspace.ID, Operation: models.RunOperationPlanAndApply,
		Status: models.RunStatusApplied, CompletedAt: &now,
	}
	f.create(t, source)
	const skips = 27
	for i := range skips + 1 {
		target := &models.Workspace{
			ProjectID: who.workspace.ProjectID, Name: fmt.Sprintf("target-%d", i),
			AutoApplyRunTrigger: i >= skips,
		}
		f.create(t, target)
		// The repository reads newest first. Put the rejected insert after the skips.
		f.create(t, &models.RunTrigger{
			SourceableID: who.workspace.ID, WorkspaceID: target.ID,
			CreatedAt: now.Add(-time.Duration(i) * time.Second),
		})
		if i >= skips {
			f.create(t, &models.ConfigurationVersion{
				WorkspaceID: target.ID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs",
			})
		}

	}
	// PostgreSQL rejects the INSERT for the target with trigger auto-apply enabled.
	if err := f.db.Exec("ALTER TABLE runs ADD CONSTRAINT test_reject_auto_apply CHECK (NOT auto_apply)").Error; err != nil {
		t.Fatalf("adding the test constraint: %v", err)
	}

	runDelayedPass(t, f, "run-triggers", time.Second, func(ctx context.Context, db *gorm.DB) error {
		return processRunTriggers(ctx, repository.NewRunRepository(db))
	})
	assertRunTriggerResult(t, f.db, source, false, 0)
}

func testLongPassStuckRuns(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	who := f.tenant(t, "cleanup")
	const runs = 20
	started := time.Now().Add(-48 * time.Hour)
	for range runs {
		f.create(t, &models.Run{
			WorkspaceID: who.workspace.ID, Operation: models.RunOperationPlanOnly,
			Status: models.RunStatusPlanning, StartedAt: &started,
		})
	}

	runDelayedPass(t, f, "cleanup", time.Second, func(ctx context.Context, db *gorm.DB) error {
		return cleanupStuckRuns(ctx, repository.NewRunRepository(db))
	})
	var errored int64
	if err := f.db.Model(&models.Run{}).Where("workspace_id = ? AND status = ?", who.workspace.ID, models.RunStatusErrored).
		Count(&errored).Error; err != nil || errored != runs {
		t.Fatalf("cleanup marked %d of %d runs as errored: %v", errored, runs, err)
	}
}

func testLongPassFinishedAnsibleJobs(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	who := f.tenant(t, "cleanup-ansible")
	inventory := &models.AnsibleInventory{OrganizationID: who.org.ID, Name: "inventory", Type: models.InventoryTypeStatic}
	f.create(t, inventory)
	const jobs = 24
	started := time.Now().Add(-time.Hour)
	for range jobs {
		f.create(t, &models.AnsibleJob{
			ProjectID: who.workspace.ProjectID, InventoryID: inventory.ID,
			Status: models.AnsibleJobStatusRunning, StartedAt: &started, TimeoutSeconds: 60,
		})
	}
	runDelayedPass(t, f, "cleanup-ansible-skips", 3*time.Second, func(ctx context.Context, db *gorm.DB) error {
		// The launcher finishes these jobs after the sweep reads them and before it tries to fail them.
		const callback = "test:finish_stuck_jobs"
		query := db.Callback().Query()
		if err := query.After("gorm:query").Register(callback, func(q *gorm.DB) {
			if _, ok := q.Statement.Dest.(*[]models.AnsibleJob); ok && q.Error == nil {
				result := f.db.Model(&models.AnsibleJob{}).Where("project_id = ?", who.workspace.ProjectID).
					Update("status", models.AnsibleJobStatusSuccessful)
				_ = q.AddError(result.Error)
			}
		}); err != nil {
			return err
		}
		defer func() {
			if err := query.Remove(callback); err != nil {
				t.Error(err)
			}
		}()
		return cleanupStuckAnsibleJobs(ctx, repository.NewAnsibleJobRepository(db))
	})
	var successful int64
	if err := f.db.Model(&models.AnsibleJob{}).Where("project_id = ? AND status = ?", who.workspace.ProjectID, models.AnsibleJobStatusSuccessful).
		Count(&successful).Error; err != nil || successful != jobs {
		t.Fatalf("cleanup preserved %d of %d finished jobs: %v", successful, jobs, err)
	}
}

func TestOrchestratorRunTaskDeliveryReportsProgress(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	receiver := newReceiver(t, false)
	var deliveries int32
	ctx := progress.WithReporter(t.Context(), func() { deliveries = receiver.got.Load() })
	if err := runtask.NewService(nil).Deliver(ctx, receiver.url, "", runtask.Request{}); err != nil {
		t.Fatalf("delivering the task: %v", err)
	}
	if deliveries != 1 {
		t.Fatalf("progress reported after %d deliveries, want 1", deliveries)
	}
}
