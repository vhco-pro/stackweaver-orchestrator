// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// A push on a Generic Git connection syncs every playbook and inventory of its branch, whatever files it
// changed, as on the other providers: an inventory reads the group_vars and host_vars beside its file, and
// a play the roles of its repository. Only workspaces are left out by their paths.
func TestGenericGitPushSyncsAnsibleWhateverFilesChanged(t *testing.T) {
	for _, path := range []string{"group_vars/web.yml", "host_vars/web-1.yml", "roles/nginx/tasks/main.yml"} {
		t.Run(path, func(t *testing.T) {
			db := testDB(t)
			f := newTenant(t, db, repoName())
			f.conn.Provider = models.VCSProviderGit
			if err := db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error; err != nil {
				t.Fatal(err)
			}
			g := newRig(t, db, newRemote(), f)
			ctx := t.Context()
			if err := g.polls.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			target := f.target(t)
			cps, err := g.polls.Checkpoints(ctx, target.ID)
			if err != nil || len(cps) != 1 {
				t.Fatalf("checkpoints = %v, %v", cps, err)
			}
			cp := cps[0]
			cp.Commit = sha("ansible-base")
			if _, err := g.polls.RecordBaseline(ctx, cp.ID, cp.Commit, ""); err != nil {
				t.Fatal(err)
			}
			if err := g.pollBranch(ctx, &repo{conn: &f.conn, target: target}, &cp, vcs.BranchState{Commit: sha("ansible-head")}); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			if err := db.Model(&models.VCSComparison{}).Where("checkpoint_id = ?", cp.ID).Select("status", "result", "paths", "decided_at").
				Updates(&models.VCSComparison{
					Status: models.VCSComparisonDecided, Result: models.VCSComparisonComplete, Paths: []string{path}, DecidedAt: &now,
				}).Error; err != nil {
				t.Fatal(err)
			}
			g.claim = func(context.Context, int, time.Duration, []uuid.UUID) ([]models.VCSPollTarget, error) {
				return nil, nil
			}
			if err := g.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			if got := f.did(t); got != (did{snapshots: 1, syncs: 1, jobs: 1}) {
				t.Errorf("a push of %s made %+v, want a snapshot, a sync and a launch, and no run of the infra workspace", path, got)
			}
		})
	}
}
