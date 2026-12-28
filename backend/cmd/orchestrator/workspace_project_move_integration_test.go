// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestRunTriggerOrdersWithWorkspaceProjectMove(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	for _, targetMoves := range []bool{false, true} {
		name := "after upstream move"
		if targetMoves {
			name = "during downstream move"
		}
		t.Run(name, func(t *testing.T) {
			testRunTriggerAfterProjectMove(t, db, targetMoves)
		})
	}
}

func testRunTriggerAfterProjectMove(t *testing.T, db *gorm.DB, targetMoves bool) {
	t.Helper()
	ctx := t.Context()
	seed := func(row any) {
		t.Helper()
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	org := models.Organization{Name: "move-trigger-" + uuid.NewString()[:8]}
	seed(&org)
	beforePool := models.AgentPool{OrganizationID: org.ID, Name: "source", OrganizationScoped: true}
	afterPool := models.NewHostedPool(org.ID)
	seed(&beforePool)
	seed(afterPool)
	source := models.Project{
		OrganizationID: org.ID, Name: "source", SettingsOverwritten: true,
		DefaultExecutionMode: "agent", DefaultAgentPoolID: &beforePool.ID,
	}
	destination := models.Project{OrganizationID: org.ID, Name: "destination"}
	seed(&source)
	seed(&destination)
	upstream := models.Workspace{ProjectID: source.ID, Name: "upstream"}
	target := models.Workspace{ProjectID: source.ID, Name: "downstream"}
	seed(&upstream)
	seed(&target)
	cv := models.ConfigurationVersion{WorkspaceID: target.ID, Status: models.ConfigurationVersionStatusUploaded}
	seed(&cv)
	seed(&models.RunTrigger{WorkspaceID: target.ID, SourceableID: upstream.ID})
	completed := time.Now()
	applied := models.Run{WorkspaceID: upstream.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply, CompletedAt: &completed}
	seed(&applied)
	t.Cleanup(func() {
		if err := db.Where("workspace_id = ?", target.ID).Delete(&models.Run{}).Error; err != nil {
			t.Error(err)
		}
	})

	// Limit the trigger worker's scan to this test's applied run. The downstream insert and
	// the claim use the normal repository methods.
	ownRuns := db.WithContext(ctx).Scopes(func(query *gorm.DB) *gorm.DB {
		if _, listing := query.Statement.Dest.(*[]models.Run); listing {
			return query.Where("runs.id = ?", applied.ID)
		}
		return query
	}).Session(&gorm.Session{})
	workspaces := repository.NewWorkspaceRepository(db.WithContext(ctx))
	fire := func() error {
		return processRunTriggers(ctx, repository.NewRunRepository(ownRuns),
			repository.NewRunTriggerRepository(db), workspaces, repository.NewConfigurationVersionRepository(db))
	}
	wantProject, wantPool := source.ID, beforePool.ID
	if targetMoves {
		// The locks a real move takes, committed once the trigger waits for them.
		move := db.Begin()
		require.NoError(t, move.Error)
		t.Cleanup(func() { move.Rollback() })
		repo := repository.NewWorkspaceRepository(move)
		require.NoError(t, repo.LockForProjectMove(target.ID))
		require.NoError(t, repo.MoveProject(target.ID, source.ID, destination.ID))
		done := make(chan struct{})
		var fireErr error
		go func() {
			defer close(done)
			fireErr = fire()
		}()
		dbtest.WaitUntilBlocked(t, db, dbtest.BackendPID(t, move), done)
		require.NoError(t, move.Commit().Error)
		<-done
		require.NoError(t, fireErr)
		wantProject, wantPool = destination.ID, afterPool.ID
	} else {
		require.NoError(t, db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			repo := repository.NewWorkspaceRepository(tx)
			if err := repo.LockForProjectMove(upstream.ID); err != nil {
				return err
			}
			return repo.MoveProject(upstream.ID, source.ID, destination.ID)
		}))
		require.NoError(t, fire())
	}
	var stored models.Run
	require.NoError(t, db.Take(&stored, "id = ?", applied.ID).Error)
	require.NotNil(t, stored.RunTriggersFiredAt)
	var downstream []models.Run
	require.NoError(t, db.Preload("Workspace").Find(&downstream, "workspace_id = ?", target.ID).Error)
	require.Len(t, downstream, 1)
	require.Equal(t, models.RunStatusPending, downstream[0].Status)
	require.Equal(t, &cv.ID, downstream[0].ConfigurationVersionID)
	require.Equal(t, wantProject, downstream[0].Workspace.ProjectID)
	require.Equal(t, &wantPool, downstream[0].AgentPoolID)
	require.Nil(t, downstream[0].RunnerID)

	proposed := downstream[0].Workspace
	next := destination
	if targetMoves {
		next = source
	}
	proposed.Project, proposed.ProjectID = next, next.ID
	blockers, err := terraform.ProjectMoveBlockers(db, &proposed, nil)
	require.NoError(t, err)
	require.Len(t, blockers, 1)
	require.Equal(t, "unfinished-run", blockers[0].Code)
	counts, err := repository.HostedQueue(db, afterPool.ID, 0)
	require.NoError(t, err)
	require.Zero(t, counts.InFlight)
	if targetMoves {
		require.Equal(t, 1, counts.Queued)
	} else {
		require.Zero(t, counts.Queued)
	}
}
