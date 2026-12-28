// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestGitHubPushRetriesAfterWorkspaceProjectMove(t *testing.T) {
	f := setupCapture(t)
	pool := models.AgentPool{OrganizationID: f.org.ID, OrganizationScoped: true, Name: "move-push-pool"}
	require.NoError(t, f.db.Create(&pool).Error)
	destination := models.Project{
		OrganizationID: f.org.ID, Name: "move-push-destination", SettingsOverwritten: true,
		DefaultExecutionMode: "agent", DefaultAgentPoolID: &pool.ID,
	}
	require.NoError(t, f.db.Create(&destination).Error)
	t.Cleanup(func() {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.wsApp.ID).Update("project_id", f.wsApp.ProjectID).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Delete(&destination).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Delete(&pool).Error; err != nil {
			t.Error(err)
		}
	})

	holder := dbtest.HoldTransaction(t, f.db, func(tx *gorm.DB) error {
		locked := repository.NewWorkspaceRepository(tx)
		if err := locked.LockForProjectMove(f.wsApp.ID); err != nil {
			return err
		}
		return locked.MoveProject(f.wsApp.ID, f.wsApp.ProjectID, destination.ID)
	})
	const commit = "9191919191919191919191919191919191919191"
	holder.CommitBehind(t, f.db, func() { f.github(t, "push", f.githubPush(commit)) })
	pairs := f.pairs(t, f.wsApp)
	require.Len(t, pairs, 1)
	require.Equal(t, commit, pairs[0].cv.CommitHash)
	run := pairs[0].run
	require.Equal(t, &pool.ID, run.AgentPoolID)
	require.Nil(t, run.RunnerID)
	workspace, err := repository.NewWorkspaceRepository(f.db).GetByID(f.wsApp.ID)
	require.NoError(t, err)
	require.Equal(t, destination.ID, workspace.ProjectID)

	// With the push now committed first, the same workspace cannot move back while its run is pending.
	source, err := repository.NewProjectRepository(f.db).GetByID(f.wsApp.ProjectID)
	require.NoError(t, err)
	workspace.Project, workspace.ProjectID = *source, source.ID
	blockers, err := terraform.ProjectMoveBlockers(f.db, workspace, nil)
	require.NoError(t, err)
	require.NotEmpty(t, blockers)
	require.Equal(t, "unfinished-run", blockers[0].Code)
	var hosted models.AgentPool
	require.NoError(t, f.db.Take(&hosted, "organization_id = ? AND kind = ?", f.org.ID, models.AgentPoolKindHosted).Error)
	counts, err := repository.HostedQueue(f.db, hosted.ID, 0)
	require.NoError(t, err)
	var capture models.WorkItem
	require.NoError(t, f.db.Take(&capture, "run_id = ? AND kind = ?", run.ID, models.WorkItemConfigurationSnapshot).Error)
	require.Equal(t, &destination.ID, capture.ProjectID)
	require.Equal(t, &hosted.ID, capture.AgentPoolID)
	require.Equal(t, 1, counts.Queued)
	require.Zero(t, counts.InFlight)
}
