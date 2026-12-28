// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// deliver hands the dispatcher what the webhook handler makes of a push delivery.
func (g *rig) deliver(t *testing.T, f *tenant, before, after string) {
	t.Helper()
	if _, err := g.dispatcher.DeliverPush(context.Background(), f.pushOf(before, after)); err != nil {
		t.Errorf("delivering %s: %v", after, err)
	}
}

// pushOf is a push delivery that moved main, as the webhook handler makes it.
func (f *tenant) pushOf(before, after string) vcsdispatch.PushChange {
	return vcsdispatch.PushChange{
		Targets: []vcsdispatch.Target{{Connection: f.conn}}, Provider: f.conn.Provider, Repository: f.repo, Branch: "main",
		PreviousCommit: before, Commit: after, Source: models.VCSChangeSourceWebhook,
		FilesInRepository: f.conn.Provider == models.VCSProviderAzureDevOps, // as the handlers do
	}
}

// reserveSnapshot marks the playbook's waiting snapshot as taken by a launcher, after which a second
// request would queue another.
func (f *tenant) reserveSnapshot(t *testing.T) {
	t.Helper()
	runner := &models.Runner{ID: uuid.New(), Name: "poll-" + uuid.NewString()[:8], Kind: models.RunnerKindHosted, Status: models.RunnerStatusOnline, LastHeartbeatAt: new(time.Now())}
	create(t, f.db, runner)
	t.Cleanup(func() { f.db.Delete(runner) })
	res := f.db.Model(&models.WorkItem{}).Where("playbook_id = ?", f.playbook.ID).Update("runner_id", runner.ID)
	if res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("reserving the snapshot: %d rows, %v", res.RowsAffected, res.Error)
	}
}

// A webhook and a poll that see one commit do its work once, in either order and at once, also when
// a launcher took the snapshot in between (AC-05).
func TestWebhookAndPollOfOneCommit(t *testing.T) {
	once := did{1, 1, 1, 1}
	for name, observe := range map[string]func(t *testing.T, g *rig, f *tenant, before, after string){
		"webhook first": func(t *testing.T, g *rig, f *tenant, before, after string) {
			g.deliver(t, f, before, after)
			f.reserveSnapshot(t)
			g.tick(t)
		},
		"poll first": func(t *testing.T, g *rig, f *tenant, before, after string) {
			g.tick(t)
			f.reserveSnapshot(t)
			g.deliver(t, f, before, after)
		},
		"at once": func(t *testing.T, g *rig, f *tenant, before, after string) {
			var wg sync.WaitGroup
			for range 3 {
				wg.Go(func() { g.deliver(t, f, before, after) })
			}
			g.tick(t)
			wg.Wait()
		},
	} {
		t.Run(name, func(t *testing.T) {
			onEachProvider(t, func(t *testing.T, remote *remote) {
				db, repo := testDB(t), repoName()
				f := newTenant(t, db, repo)
				g := newRig(t, db, remote, f)
				before, after := sha(repo+"1"), sha(repo+"2")
				remote.push(repo, "main", before, "ahead")
				g.tick(t)
				remote.push(repo, "main", after, "ahead", "infra/main.tf", "ansible/site.yml", "hosts.yml")
				observe(t, g, f, before, after)
				g.tick(t)
				f.expect(t, name, once)
				var versions int64
				if err := db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ?", f.workspace.ID).Count(&versions).Error; err != nil || versions != 1 {
					t.Errorf("%d configuration versions, %v; want one", versions, err)
				}
				if cp := f.checkpoint(t, "main"); cp.Commit != after || !cp.Dispatched {
					t.Errorf("checkpoint %+v, want it at the commit and dispatched", cp)
				}
			})
		})
	}
}

// A webhook's dispatch that breaks off at the template launch is completed by a later poll, with one
// job for the template (AC-05).
func TestPollCompletesABrokenLaunch(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	before, after := sha(repo+"1"), sha(repo+"2")
	remote.push(repo, "main", before, "ahead")
	g.tick(t)
	remote.push(repo, "main", after, "ahead", "ansible/site.yml")

	fail, name := true, "vcspoll:fail-"+repo
	if err := db.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*models.AnsibleJob); ok && fail {
			_ = tx.AddError(context.DeadlineExceeded)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Callback().Create().Remove(name) })
	if _, err := g.dispatcher.DeliverPush(t.Context(), vcsdispatch.PushChange{
		Targets: []vcsdispatch.Target{{Connection: f.conn}}, Provider: models.VCSProviderGitHub, Repository: repo, Branch: "main",
		PreviousCommit: before, Commit: after, Source: models.VCSChangeSourceWebhook,
		Files: vcsdispatch.Files{Paths: []string{"ansible/site.yml"}, Complete: true},
	}); err == nil {
		t.Fatal("the failed launch was not reported")
	}
	fail = false
	cp := f.checkpoint(t, "main")
	if cp.Dispatched || cp.Commit != after {
		t.Fatalf("checkpoint %+v, want its work owed", cp)
	}
	f.expect(t, "broken off", did{snapshots: 1, syncs: 1})
	started := time.Now()
	g.tick(t)
	f.expect(t, "completed by the next poll", did{snapshots: 1, syncs: 1, jobs: 1})
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("the poll waited %s for a dispatch that had failed", took)
	}
	g.tick(t)
	f.expect(t, "afterwards", did{snapshots: 1, syncs: 1, jobs: 1})
	if cp := f.checkpoint(t, "main"); !cp.Dispatched {
		t.Error("the checkpoint still owes its work")
	}
}
