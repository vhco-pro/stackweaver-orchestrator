// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// The first poll records where branches are and queues nothing (AC-07). After that a push queues the
// run of the workspaces whose paths it touches, once, and refreshes the branch's playbook and inventory
// whatever it touches (AC-01, AC-03).
func TestPollDispatchesWhatMoved(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		f.expect(t, "baseline", did{})
		if cp := f.checkpoint(t, "main"); cp.Commit != sha(repo+"1") || !cp.Dispatched {
			t.Errorf("baseline checkpoint %+v", cp)
		}
		g.tick(t)
		f.expect(t, "unchanged", did{})

		remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf")
		g.tick(t)
		f.expect(t, "a push to the workspace's directory", did{1, 1, 1, 1})
		var run models.Run
		if err := db.Preload("ConfigurationVersion").First(&run, "workspace_id = ?", f.workspace.ID).Error; err != nil {
			t.Fatal(err)
		}
		if run.Operation != models.RunOperationPlanAndApply || run.ConfigurationVersion == nil || run.ConfigurationVersion.CommitHash != sha(repo+"2") {
			t.Errorf("run %+v, want a plan and apply at the pushed commit", run)
		}

		remote.push(repo, "main", sha(repo+"3"), "ahead", "ansible/site.yml")
		g.tick(t)
		f.expect(t, "a push to the playbook", did{1, 1, 1, 2})
		remote.push(repo, "main", sha(repo+"4"), "ahead", "hosts.yml")
		g.tick(t)
		f.expect(t, "a push to the inventory", did{1, 1, 1, 3})
		remote.push(repo, "main", sha(repo+"5"), "ahead", "README.md")
		g.tick(t)
		g.tick(t)
		f.expect(t, "a push to another file", did{1, 1, 1, 4})

		var events []models.WebhookEvent
		if err := db.Order("created_at").Find(&events, "organization_id = ?", f.org.ID).Error; err != nil {
			t.Fatal(err)
		}
		if len(events) != 4 || events[0].Source != models.VCSChangeSourcePoll || events[0].Status != "success" || !strings.Contains(events[3].Message, "0 workspace(s) triggered") {
			t.Errorf("%d events %+v, want one per push and none per unchanged poll", len(events), events)
		}
		target := f.target(t)
		if target.LastPolledAt == nil || target.LastErrorClass != "" || target.NextPollAt.Before(time.Now()) {
			t.Errorf("target %+v, want it polled and scheduled", target)
		}
		if h, err := repository.NewVCSConnectionHealthRepository(db).Get(t.Context(), f.conn.ID); err != nil || h == nil || h.LastPollAt == nil || h.LastSuccessAt == nil {
			t.Errorf("health %+v, %v; want the poll and its success recorded", h, err)
		}
	})
}

// A force push and a truncated file list trigger everything on the branch (AC-08).
func TestPollDispatchesEverythingWhenFilesAreUnknown(t *testing.T) {
	many := func(n int) []string {
		files := make([]string, n)
		for i := range files {
			files[i] = fmt.Sprintf("docs/%d.md", i)
		}
		return files
	}
	for _, tc := range []struct {
		name, status string
		files        []string
		gone, azure  bool
	}{
		{name: "force push", status: "diverged", files: []string{"README.md"}},
		{name: "reset", status: "behind"},
		{name: "300 files", status: "ahead", files: many(300)},
		{name: "old commit gone", gone: true},
		{name: "Azure DevOps force push", status: "diverged", files: []string{"README.md"}, azure: true},
		{name: "Azure DevOps 3000 files", status: "ahead", files: many(3000), azure: true},
		{name: "Azure DevOps old commit gone", gone: true, azure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, remote, repo := testDB(t), newRemote(), repoName()
			remote.azure = tc.azure
			f := newTenant(t, db, repo)
			g := newRig(t, db, remote, f)
			remote.push(repo, "main", sha(repo+"1"), "ahead")
			g.tick(t)
			remote.push(repo, "main", sha(repo+"2"), tc.status, tc.files...)
			if tc.gone {
				remote.set(func() { clear(remote.changes) })
			}
			g.tick(t)
			f.expect(t, tc.name, did{1, 1, 1, 1})
		})
	}
}

// A poll of one organization's connection leaves another's resources alone, both on their own
// connection to the same installation and naming the polled one (AC-10).
func TestPollStaysInItsOrganization(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		polled, other, foreign := newTenant(t, db, repo), newTenant(t, db, repo), newTenant(t, db, repo)
		remote.connect(t, polled, other)
		for _, row := range []any{&foreign.workspace, &foreign.playbook, &foreign.inventory} {
			if err := db.Model(row).Update("vcs_connection_id", polled.conn.ID).Error; err != nil {
				t.Fatal(err)
			}
		}
		g := newRig(t, db, remote, polled)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.push(repo, "main", sha(repo+"2"), "diverged")
		g.tick(t)
		polled.expect(t, "the polled organization", did{1, 1, 1, 1})
		other.expect(t, "another organization on the installation", did{})
		foreign.expect(t, "an organization naming the connection", did{})
		if cp := other.checkpoint(t, "main"); cp.Commit != "" {
			t.Errorf("the other organization's checkpoint moved to %q", cp.Commit)
		}
		var n int64
		if err := db.Model(&models.VCSPollTarget{}).Where("organization_id = ?", foreign.org.ID).Count(&n).Error; err != nil || n != 0 {
			t.Errorf("%d targets for resources naming another organization's connection, %v; want none", n, err)
		}
	})
}

// A dispatch whose caller died is completed by the next poll, without a second job afterwards (AC-05).
func TestPollCompletesAnUnfinishedDispatch(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf", "ansible/site.yml")
		cp := f.checkpoint(t, "main")
		if moved, err := g.polls.MoveCheckpoint(t.Context(), cp.ID, repository.CheckpointMove{
			From: cp.Commit, Previous: cp.Commit, To: sha(repo + "2"), Source: models.VCSChangeSourceWebhook,
		}); err != nil || !moved {
			t.Fatal(moved, err)
		}
		g.tick(t)
		f.expect(t, "the next poll", did{1, 1, 1, 1})
		if cp := f.checkpoint(t, "main"); !cp.Dispatched {
			t.Error("the checkpoint still owes its dispatch")
		}
		g.tick(t)
		f.expect(t, "afterwards", did{1, 1, 1, 1})
	})
}

// A dispatch that takes longer than a dead one's hold is left to its caller (AC-05).
func TestPollLeavesADispatchAtWorkAlone(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	g.tick(t)
	after := sha(repo + "2")
	remote.push(repo, "main", after, "ahead", "infra/main.tf", "ansible/site.yml")
	cp := f.checkpoint(t, "main")
	claim := g.dispatcher.Claim(t.Context())
	defer claim.Release()
	if moved, err := g.polls.MoveCheckpoint(t.Context(), cp.ID, repository.CheckpointMove{
		From: cp.Commit, Previous: cp.Commit, To: after, Source: models.VCSChangeSourceWebhook,
	}); err != nil || !moved {
		t.Fatal(moved, err)
	}
	claim.Hold(cp.ID, after)
	g.tick(t) // waits longer than a hold lasts without its caller
	f.expect(t, "while the webhook is at work", did{})
	// The provider's API may answer with the commit before for a moment after a push.
	remote.set(func() { remote.branches[repo+"@main"] = cp.Commit })
	g.tick(t)
	f.expect(t, "while the provider lags behind the webhook", did{})
	if now := f.checkpoint(t, "main"); now.Commit != after {
		t.Errorf("the checkpoint went back to %s", now.Commit)
	}
	remote.set(func() { remote.branches[repo+"@main"] = after })
	if err := claim.Finish(); err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	f.expect(t, "after it finished", did{})
	if cp := f.checkpoint(t, "main"); !cp.Dispatched {
		t.Error("the finished dispatch is still owed")
	}
}

// Polling follows the resources: a branch nothing tracks any longer is not read again, and a deleted
// connection leaves nothing behind (AC-16).
func TestPollFollowsTheResources(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	if err := db.Model(&f.workspace).Update("vcs_branch", "release").Error; err != nil {
		t.Fatal(err)
	}
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	remote.push(repo, "release", sha(repo+"r"), "ahead")
	g.tick(t)
	if n := remote.count("branches/release"); n != 1 {
		t.Fatalf("read the release branch %d times, want once", n)
	}
	if err := db.Model(&f.workspace).Update("vcs_branch", "main").Error; err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	if n := remote.count("branches/release"); n != 1 {
		t.Errorf("read the untracked branch %d times, want no more", n)
	}
	if err := db.Delete(&f.conn).Error; err != nil {
		t.Fatal(err)
	}
	for _, model := range []any{&models.VCSPollTarget{}, &models.VCSConnectionHealth{}} {
		var n int64
		if err := db.Model(model).Where("vcs_connection_id = ?", f.conn.ID).Count(&n).Error; err != nil || n != 0 {
			t.Errorf("%T: %d rows after the connection was deleted, %v", model, n, err)
		}
	}
}

// One missing branch is recorded on the target, leaves the other branches polled, and says nothing
// against the connection.
func TestPollRecordsAMissingBranch(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		if err := db.Model(&f.playbook).Update("vcs_branch", "gone").Error; err != nil {
			t.Fatal(err)
		}
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf")
		g.tick(t)
		f.expect(t, "the branch that exists", did{runs: 1, syncs: 1})
		if target := f.target(t); target.LastErrorClass != models.VCSErrorNotFound || target.ConsecutiveFailures != 2 {
			t.Errorf("target %+v, want two not_found polls", target)
		}
		if h, err := g.health.Get(t.Context(), f.conn.ID); err != nil || h.LastErrorClass != "" || h.ConsecutiveFailures != 0 {
			t.Errorf("health %+v, %v; want no error", h, err)
		}
	})
}
