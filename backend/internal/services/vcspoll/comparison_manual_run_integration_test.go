// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

// On a workspace that applies by itself, a commit is deployed without a person. A run that a person started
// at the commit and that waits for a confirmation must not take the place of the commit's own run (#1217).
func TestGenericGitCommitKeepsItsOwnRunBesideAManualOne(t *testing.T) {
	db := testDB(t)
	for _, tc := range []struct {
		name                         string
		workspaceApplies, runApplies bool
		byPerson                     bool
		wantOwnRun                   bool
	}{
		{name: "a person's run waits, the workspace applies", workspaceApplies: true, byPerson: true, wantOwnRun: true},
		{name: "a person's run applies too", workspaceApplies: true, runApplies: true, byPerson: true},
		{name: "every run waits", byPerson: true},
		{name: "the commit's own run from before the setting", workspaceApplies: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTenant(t, db, repoName())
			f.conn.Provider = models.VCSProviderGit
			require.NoError(t, db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error)
			require.NoError(t, db.Model(&f.workspace).Update("auto_apply", tc.workspaceApplies).Error)
			g := newRig(t, db, newRemote(), f)
			require.NoError(t, g.polls.Reconcile(t.Context()))
			row := seedDecidedComparison(t, f, time.Now())

			var stored models.Workspace
			require.NoError(t, db.Take(&stored, "id = ?", f.workspace.ID).Error)
			version := &models.ConfigurationVersion{
				WorkspaceID: stored.ID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs",
				CommitHash: row.HeadCommit, VCSLinkGeneration: &stored.VCSLinkGeneration,
			}
			create(t, db, version)
			present := &models.Run{
				WorkspaceID: stored.ID, ConfigurationVersionID: &version.ID, Status: models.RunStatusPlanned,
				Operation: models.RunOperationPlanAndApply, AutoApplyAfterPlan: true, AutoApply: tc.runApplies,
			}
			if tc.byPerson {
				person := &models.User{ZitadelSubject: "manual-" + version.ID, Email: version.ID + "@test.local"}
				create(t, db, person)
				present.CreatedBy = &person.ID
			}
			create(t, db, present)

			effect := models.VCSComparisonEffect{ComparisonID: row.ID, ResourceType: "workspace", ResourceID: stored.ID}
			create(t, db, &effect)
			require.NoError(t, g.comparisonPass(t.Context()))
			require.NoError(t, db.Take(&effect, "comparison_id = ? AND resource_id = ?", row.ID, stored.ID).Error)
			if !tc.wantOwnRun {
				require.Equal(t, models.VCSComparisonEffectExisting, effect.Outcome)
				require.Equal(t, present.ID, effect.EffectID)
				return
			}
			require.Equal(t, models.VCSComparisonEffectStarted, effect.Outcome)
			var own models.Run
			require.NoError(t, db.Take(&own, "id = ?", effect.EffectID).Error)
			require.NotEqual(t, present.ID, own.ID)
			require.True(t, own.AutoApply)
			require.Nil(t, own.CreatedBy)
		})
	}
}
