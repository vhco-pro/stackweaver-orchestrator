// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestDriftCheckRetriesAfterWorkspaceProjectMove(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	seed := func(row any) {
		t.Helper()
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	org := models.Organization{Name: "move-drift-" + uuid.NewString()[:8]}
	seed(&org)
	hosted := models.NewHostedPool(org.ID)
	seed(hosted)
	pool := models.AgentPool{OrganizationID: org.ID, Name: "move-drift-pool", OrganizationScoped: true}
	seed(&pool)
	source := models.Project{OrganizationID: org.ID, Name: "source"}
	destination := models.Project{
		OrganizationID: org.ID, Name: "destination", SettingsOverwritten: true,
		DefaultExecutionMode: "agent", DefaultAgentPoolID: &pool.ID,
	}
	seed(&source)
	seed(&destination)
	row := models.Workspace{ProjectID: source.ID, Name: "drift", DriftDetectionEnabled: true, DriftDetectionSchedule: "0 0 * * *"}
	seed(&row)
	cv := models.ConfigurationVersion{WorkspaceID: row.ID, Status: models.ConfigurationVersionStatusUploaded}
	seed(&cv)
	t.Cleanup(func() {
		if err := db.Where("workspace_id = ?", row.ID).Delete(&models.Run{}).Error; err != nil {
			t.Error(err)
		}
	})
	workspaces := repository.NewWorkspaceRepository(db)
	stale, err := workspaces.GetByID(row.ID)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	service := NewDriftDetectionService(workspaces, repository.NewRunRepository(db.WithContext(ctx)), repository.NewConfigurationVersionRepository(db))
	tx := db.WithContext(ctx).Begin()
	require.NoError(t, tx.Error)
	defer tx.Rollback()
	// Take the real move lock. Updating project_id alone can coexist with the
	// run creation's key-share lock.
	move := repository.NewWorkspaceRepository(tx)
	require.NoError(t, move.LockForProjectMove(row.ID))
	require.NoError(t, move.MoveProject(row.ID, source.ID, destination.ID))
	done := make(chan struct{})
	var checkErr error
	go func() {
		defer close(done)
		checkErr = service.executeDriftCheck(ctx, stale)
	}()
	dbtest.WaitUntilBlocked(t, db, dbtest.BackendPID(t, tx), done)
	require.NoError(t, tx.Commit().Error)
	select {
	case <-done:
		require.NoError(t, checkErr)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	var stored []models.Run
	require.NoError(t, db.Preload("Workspace").Find(&stored, "workspace_id = ?", row.ID).Error)
	require.Len(t, stored, 1)
	require.True(t, stored[0].Assessment)
	require.Equal(t, destination.ID, stored[0].Workspace.ProjectID)
	require.Equal(t, &cv.ID, stored[0].ConfigurationVersionID)
	require.Equal(t, &pool.ID, stored[0].AgentPoolID)
	require.Nil(t, stored[0].RunnerID)

	proposed := stored[0].Workspace
	proposed.Project, proposed.ProjectID = source, source.ID
	blockers, err := ProjectMoveBlockers(db, &proposed, nil)
	require.NoError(t, err)
	require.Len(t, blockers, 1)
	require.Equal(t, "unfinished-run", blockers[0].Code)
	counts, err := repository.HostedQueue(db, hosted.ID, 0)
	require.NoError(t, err)
	require.Zero(t, counts.Queued)
	require.Zero(t, counts.InFlight)
}
