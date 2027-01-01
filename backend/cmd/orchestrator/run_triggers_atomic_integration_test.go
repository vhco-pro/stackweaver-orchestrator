// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func seedRunTriggerSource(t *testing.T, f *deliveryFixture, targets int) (*models.Run, []*models.Workspace) {
	t.Helper()
	who := f.tenant(t, "trigger-source")
	f.create(t, models.NewHostedPool(who.org.ID))
	now := time.Now()
	source := &models.Run{
		WorkspaceID: who.workspace.ID, Status: models.RunStatusApplied,
		Operation: models.RunOperationPlanAndApply, CompletedAt: &now,
	}
	f.create(t, source)
	var workspaces []*models.Workspace
	for i := range targets {
		target := &models.Workspace{ProjectID: who.workspace.ProjectID, Name: fmt.Sprintf("target-%d", i)}
		f.create(t, target)
		f.create(t, &models.ConfigurationVersion{
			WorkspaceID: target.ID, Status: models.ConfigurationVersionStatusUploaded,
		}, &models.RunTrigger{
			SourceableID: who.workspace.ID, WorkspaceID: target.ID,
			CreatedAt: now.Add(-time.Duration(i) * time.Second),
		})
		workspaces = append(workspaces, target)
	}
	return source, workspaces
}

func assertRunTriggerResult(t *testing.T, db *gorm.DB, source *models.Run, committed bool, downstream int64) {
	t.Helper()
	var stored models.Run
	require.NoError(t, db.Take(&stored, "id = ?", source.ID).Error)
	require.Equal(t, committed, stored.RunTriggersFiredAt != nil, "source fired mark")
	var count int64
	require.NoError(t, db.Model(&models.Run{}).Where("id <> ?", source.ID).Count(&count).Error)
	require.Equal(t, downstream, count, "downstream runs")
}

func TestRunTriggersAtomic(t *testing.T) {
	for _, fault := range []string{"trigger read", "configuration read", "second insert", "commit", "missing configuration", "missing workspace", "success", "storage at quota"} {
		t.Run(fault, func(t *testing.T) {
			f := newDeliveryFixture(t)
			source, targets := seedRunTriggerSource(t, f, 2)
			db := f.db
			callbacks := db.Callback().Query()
			var clearFault func()
			switch fault {
			case "trigger read":
				require.NoError(t, callbacks.Before("gorm:query").Register("test:trigger_read", func(query *gorm.DB) {
					if query.Statement.Table == "run_triggers" {
						_ = query.AddError(errors.New("test trigger read error"))
					}
				}))
				clearFault = func() { require.NoError(t, callbacks.Remove("test:trigger_read")) }
			case "configuration read":
				var read bool
				var inserted int64
				var countErr error
				require.NoError(t, callbacks.Before("gorm:query").Register("test:configuration_read", func(query *gorm.DB) {
					if query.Statement.Table != "configuration_versions" {
						return
					}
					where, ok := query.Statement.Clauses["WHERE"].Expression.(clause.Where)
					if !ok || len(where.Exprs) != 1 {
						return
					}
					expr, ok := where.Exprs[0].(clause.Expr)
					if !ok || len(expr.Vars) == 0 || expr.Vars[0] != targets[1].ID {
						return
					}
					read = true
					countErr = query.Session(&gorm.Session{NewDB: true}).Model(&models.Run{}).
						Where("workspace_id = ?", targets[0].ID).Count(&inserted).Error
					_ = query.AddError(errors.New("test second configuration read error"))
				}))
				clearFault = func() {
					require.True(t, read, "read the second target's configuration")
					require.NoError(t, countErr)
					require.EqualValues(t, 1, inserted, "first target inserted before the second configuration read")
					require.NoError(t, callbacks.Remove("test:configuration_read"))
				}
			case "second insert":
				require.NoError(t, db.Exec("ALTER TABLE runs ADD CONSTRAINT test_reject_target CHECK (workspace_id <> '"+targets[1].ID+"')").Error)
				clearFault = func() {
					require.NoError(t, db.Exec("ALTER TABLE runs DROP CONSTRAINT test_reject_target").Error)
				}
			case "commit":
				// PostgreSQL accepts the inserts and rejects the transaction at commit.
				require.NoError(t, db.Exec(`CREATE TABLE test_allowed_runs (id text PRIMARY KEY)`).Error)
				require.NoError(t, db.Exec("INSERT INTO test_allowed_runs VALUES (?)", source.ID).Error)
				require.NoError(t, db.Exec(`ALTER TABLE runs ADD CONSTRAINT test_run_commit FOREIGN KEY (id)
					REFERENCES test_allowed_runs(id) DEFERRABLE INITIALLY DEFERRED`).Error)
				clearFault = func() {
					require.NoError(t, db.Exec("ALTER TABLE runs DROP CONSTRAINT test_run_commit").Error)
				}
			case "missing configuration":
				require.NoError(t, db.Where("workspace_id = ?", targets[1].ID).Delete(&models.ConfigurationVersion{}).Error)
			case "missing workspace":
				require.NoError(t, db.Delete(targets[1]).Error)
			case "storage at quota":
				var project models.Project
				require.NoError(t, db.Take(&project, "id = ?", targets[0].ProjectID).Error)
				require.NoError(t, db.Model(&models.Organization{}).
					Where("id = ?", project.OrganizationID).UpdateColumn("storage_quota", 1024).Error)
				f.create(t, &models.OrganizationStorageSnapshot{
					OrganizationID: project.OrganizationID, TotalBytes: 1024, MeasuredAt: source.CompletedAt,
				})
			}

			wanted := int64(2)
			if fault == "missing configuration" || fault == "missing workspace" {
				wanted = 1
			}
			var wakeCount int64
			repository.SetRunWaker(func(_ uuid.UUID, hosted bool) {
				require.True(t, hosted)
				assertRunTriggerResult(t, db, source, true, wanted)
				wakeCount++
			})
			t.Cleanup(func() { repository.SetRunWaker(nil) })
			runs := repository.NewRunRepository(db)
			if clearFault != nil {
				require.NoError(t, processRunTriggers(t.Context(), runs))
				assertRunTriggerResult(t, db, source, false, 0)
				require.Zero(t, wakeCount, "wakeups after rollback")
				clearFault()
			}
			for range 2 {
				require.NoError(t, processRunTriggers(t.Context(), runs))
			}
			assertRunTriggerResult(t, db, source, true, wanted)
			assertOneRunPerTarget(t, db, targets[:wanted])
			require.Equal(t, wanted, wakeCount, "wakeups after commit")
		})
	}
}

func assertOneRunPerTarget(t *testing.T, db *gorm.DB, targets []*models.Workspace) {
	t.Helper()
	for _, target := range targets {
		var count int64
		require.NoError(t, db.Model(&models.Run{}).Where("workspace_id = ?", target.ID).Count(&count).Error)
		require.EqualValues(t, 1, count, "runs for target %s", target.ID)
	}
}

func TestRunTriggersRetryOrder(t *testing.T) {
	f := newDeliveryFixture(t)
	failing, failingTargets := seedRunTriggerSource(t, f, 1)
	oldest := failing.CompletedAt.Add(-time.Hour)
	require.NoError(t, f.db.Model(failing).UpdateColumn("completed_at", oldest).Error)
	for i := 1; i < 50; i++ {
		completed := oldest.Add(time.Duration(i) * time.Second)
		f.create(t, &models.Run{
			WorkspaceID: failing.WorkspaceID, Status: models.RunStatusApplied,
			Operation: models.RunOperationPlanAndApply, CompletedAt: &completed,
		})
	}
	healthyWorkspace := &models.Workspace{ProjectID: failingTargets[0].ProjectID, Name: "healthy-source"}
	healthyTarget := &models.Workspace{ProjectID: failingTargets[0].ProjectID, Name: "healthy-target"}
	f.create(t, healthyWorkspace, healthyTarget)
	now := time.Now()
	healthy := &models.Run{
		WorkspaceID: healthyWorkspace.ID, Status: models.RunStatusApplied,
		Operation: models.RunOperationPlanAndApply, CompletedAt: &now,
	}
	f.create(t, healthy,
		&models.ConfigurationVersion{WorkspaceID: healthyTarget.ID, Status: models.ConfigurationVersionStatusUploaded},
		&models.RunTrigger{SourceableID: healthyWorkspace.ID, WorkspaceID: healthyTarget.ID})
	require.NoError(t, f.db.Exec("ALTER TABLE runs ADD CONSTRAINT test_reject_target CHECK (workspace_id <> '"+failingTargets[0].ID+"')").Error)

	runs := repository.NewRunRepository(f.db)
	require.NoError(t, processRunTriggers(t.Context(), runs))
	var stored models.Run
	require.NoError(t, f.db.Take(&stored, "id = ?", healthy.ID).Error)
	require.Nil(t, stored.RunTriggersFiredAt, "first pass should only reach the 50 older sources")

	require.NoError(t, processRunTriggers(t.Context(), runs))
	require.NoError(t, f.db.Take(&stored, "id = ?", healthy.ID).Error)
	require.NotNil(t, stored.RunTriggersFiredAt, "the 51st source should fire by the second pass")
	assertOneRunPerTarget(t, f.db, []*models.Workspace{healthyTarget})
	var unfired int64
	require.NoError(t, f.db.Model(&models.Run{}).
		Where("workspace_id = ? AND run_triggers_fired_at IS NULL", failing.WorkspaceID).Count(&unfired).Error)
	require.EqualValues(t, 50, unfired, "all failing sources should remain eligible")
}

func TestRunTriggersOverlappingPasses(t *testing.T) {
	f := newDeliveryFixture(t)
	source, targets := seedRunTriggerSource(t, f, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	var passes sync.WaitGroup
	defer func() {
		cancel()
		passes.Wait()
	}()
	held := make(chan int, 1)
	release := make(chan struct{})
	var first atomic.Bool
	require.NoError(t, f.db.Callback().Query().Before("gorm:query").Register("test:hold_trigger_claim", func(query *gorm.DB) {
		if query.Statement.Table != "run_triggers" || !first.CompareAndSwap(false, true) {
			return
		}
		var pid int
		if err := query.Session(&gorm.Session{NewDB: true}).Raw("SELECT pg_backend_pid()").Scan(&pid).Error; err != nil {
			_ = query.AddError(err)
			return
		}
		held <- pid
		select {
		case <-release:
		case <-ctx.Done():
		}
	}))

	var wakeCount atomic.Int64
	repository.SetRunWaker(func(uuid.UUID, bool) { wakeCount.Add(1) })
	t.Cleanup(func() { repository.SetRunWaker(nil) })
	runs := repository.NewRunRepository(f.db)
	firstPass := make(chan error, 1)
	passes.Go(func() { firstPass <- processRunTriggers(ctx, runs) })
	var pid int
	select {
	case pid = <-held:
	case err := <-firstPass:
		t.Fatalf("the first pass returned before claiming the source: %v", err)
	case <-ctx.Done():
		t.Fatal("the first pass did not claim the source")
	}

	secondDone := make(chan struct{})
	var secondErr error
	passes.Go(func() {
		defer close(secondDone)
		secondErr = processRunTriggers(ctx, runs)
	})
	dbtest.WaitUntilBlocked(t, f.db, pid, secondDone)
	close(release)
	require.NoError(t, <-firstPass)
	<-secondDone
	require.NoError(t, secondErr)
	assertRunTriggerResult(t, f.db, source, true, 2)
	assertOneRunPerTarget(t, f.db, targets)
	require.EqualValues(t, 2, wakeCount.Load())
}
