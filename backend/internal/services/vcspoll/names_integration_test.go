// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// Resources that write one GitHub repository's name in different capitals share its target, and a
// delivery that spells it as GitHub does is the same change as the one a poll finds.
func TestPollSharesARepositoryWrittenInOtherCapitals(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	stored, delivered := strings.ToUpper(repo), "Acme/"+strings.TrimPrefix(repo, "acme/")
	f := newTenant(t, db, stored)
	t.Cleanup(func() { db.Delete(&models.WebhookEvent{}, "repository IN ?", []string{repo, delivered}) })
	if err := db.Model(&f.playbook).Update("vcs_repository", delivered).Error; err != nil {
		t.Fatal(err)
	}
	f.repo = repo // the name it is polled under
	g := newRig(t, db, remote, f)
	before, after, last := sha(repo+"1"), sha(repo+"2"), sha(repo+"3")
	remote.push(repo, "main", before, "ahead")
	g.tick(t)
	var targets int64
	if err := db.Model(&models.VCSPollTarget{}).Where("vcs_connection_id = ?", f.conn.ID).Count(&targets).Error; err != nil || targets != 1 {
		t.Fatalf("%d targets, %v; want one for the repository", targets, err)
	}

	remote.push(repo, "main", after, "ahead", "infra/main.tf", "ansible/site.yml", "hosts.yml")
	if _, err := g.dispatcher.DeliverPush(t.Context(), vcsdispatch.PushChange{
		Targets: []vcsdispatch.Target{{Connection: f.conn}}, Provider: models.VCSProviderGitHub, Repository: delivered, Branch: "main",
		PreviousCommit: before, Commit: after, Source: models.VCSChangeSourceWebhook,
	}); err != nil {
		t.Fatal(err)
	}
	f.expect(t, "delivered", did{1, 1, 1, 1})
	f.reserveSnapshot(t)
	g.tick(t)
	f.expect(t, "polled after the delivery", did{1, 1, 1, 1})

	remote.push(repo, "main", last, "ahead", "infra/main.tf")
	g.tick(t)
	f.expect(t, "polled", did{2, 2, 1, 2}) // the first snapshot is a launcher's already
}

// A workspace whose pushes queue no runs still plans pull requests, as it does for a webhook.
func TestPollPlansPullRequestsWithoutQueuedRuns(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		if err := db.Model(&f.workspace).Update("auto_queue_runs", false).Error; err != nil {
			t.Fatal(err)
		}
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf")
		remote.pull(repo, 1, "main", sha(repo+"pr1"), "infra/main.tf")
		g.tick(t)
		if runs := f.plans(t); len(runs) != 1 {
			t.Errorf("%d plans, want one for the pull request", len(runs))
		}
		f.expect(t, "a push and a pull request", did{1, 1, 1, 1})
	})
}

// A run that cannot be queued in time is recorded as failed, and the next poll queues it.
func TestPollRepeatsARunItCouldNotQueue(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	g.dispatcher.CaptureTimeout = time.Second
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	g.tick(t)
	remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf")

	// The workspace's capture lock, held the way CreateCapturedContext holds it.
	holder := db.Begin()
	t.Cleanup(func() { holder.Rollback() })
	if err := holder.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "capture:"+f.workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	f.expect(t, "while the workspace is locked", did{snapshots: 1, syncs: 1, jobs: 1})
	if target := f.target(t); target.ConsecutiveFailures != 1 || target.LastErrorClass != repository.VCSPollErrorDispatch {
		t.Errorf("poll recorded %d failures with class %q, want one visible failure", target.ConsecutiveFailures, target.LastErrorClass)
	}
	var events []models.WebhookEvent
	if err := db.Order("created_at").Find(&events, "organization_id = ?", f.org.ID).Error; err != nil {
		t.Fatal(err)
	}
	if want := "1 workspace(s) failed to queue: " + f.workspace.Name + "; "; len(events) != 1 || events[0].Status != "failed" || !strings.HasPrefix(events[0].Message, want) {
		t.Errorf("events %+v, want one failed with %q", events, want)
	}
	holder.Rollback()
	g.tick(t)
	f.expect(t, "after the lock is gone", did{1, 1, 1, 1})
	if target := f.target(t); target.ConsecutiveFailures != 0 {
		t.Errorf("poll recorded %d consecutive failures after recovery, want 0", target.ConsecutiveFailures)
	}
}
