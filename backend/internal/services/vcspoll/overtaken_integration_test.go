// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
)

// A webhook's dispatch that a poll overtakes, and a poll's that a webhook overtakes, stop: the newer
// commit's run stays, and it covers what both commits changed (AC-05, AC-06).
func TestAnOvertakenDispatchStops(t *testing.T) {
	for _, pollIsOlder := range []bool{true, false} {
		name := "a poll overtakes a webhook"
		if pollIsOlder {
			name = "a webhook overtakes a poll"
		}
		t.Run(name, func(t *testing.T) {
			onEachProvider(t, func(t *testing.T, remote *remote) {
				db, slowDB, repo := testDB(t), testDB(t), repoName()
				f := newTenant(t, db, repo)
				g := newRig(t, db, remote, f)
				slow := newRig(t, slowDB, remote, f)
				base, older, newer := sha(repo+"1"), sha(repo+"2"), sha(repo+"3")
				remote.push(repo, "main", base, "ahead")
				g.tick(t)
				remote.push(repo, "main", older, "ahead", "infra/main.tf", "ansible/site.yml")
				deliver := func(g *rig, before, after string, files ...string) {
					if _, err := g.dispatcher.DeliverPush(t.Context(), vcsdispatch.PushChange{
						Targets: []vcsdispatch.Target{{Connection: f.conn}}, Provider: f.conn.Provider, Repository: repo, Branch: "main",
						PreviousCommit: before, Commit: after, Source: models.VCSChangeSourceWebhook,
						Files: vcsdispatch.Files{Paths: files, Complete: true},
					}); err != nil {
						t.Errorf("delivering %s: %v", after, err)
					}
				}

				held, release := dbtest.HoldFirstQuery(t, slowDB, "workspaces")
				var wg sync.WaitGroup
				wg.Go(func() {
					if pollIsOlder {
						slow.tick(t)
					} else {
						deliver(slow, base, older, "infra/main.tf", "ansible/site.yml")
					}
				})
				<-held
				remote.push(repo, "main", newer, "ahead", "README.md")
				remote.set(func() {
					remote.changes[base+"..."+newer] = map[string]any{"status": "ahead", "files": []map[string]any{
						{"filename": "infra/main.tf"}, {"filename": "ansible/site.yml"}, {"filename": "README.md"},
					}}
				})
				if pollIsOlder {
					deliver(g, older, newer, "README.md")
				} else {
					g.tick(t)
				}
				release()
				wg.Wait()

				f.expect(t, "after both", did{1, 1, 1, 1})
				var run models.Run
				if err := db.Preload("ConfigurationVersion").First(&run, "workspace_id = ?", f.workspace.ID).Error; err != nil {
					t.Fatal(err)
				}
				if run.ConfigurationVersion.CommitHash != newer || run.Status != models.RunStatusPending {
					t.Errorf("the run is %s at %s, want pending at the newer commit", run.Status, run.ConfigurationVersion.CommitHash)
				}
				if cp := f.checkpoint(t, "main"); cp.Commit != newer || !cp.Dispatched {
					t.Errorf("checkpoint at %s, dispatched %t; want the newer commit, finished", cp.Commit, cp.Dispatched)
				}
			})
		})
	}
}
