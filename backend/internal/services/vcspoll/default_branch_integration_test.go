// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// follows makes the tenant's workspace follow the repository's default branch, which is branch.
func (f *tenant) follows(t *testing.T, r *remote, branch string) {
	t.Helper()
	r.set(func() { r.defaults[f.repo] = branch })
	if err := f.db.Model(&f.workspace).Update("vcs_branch", "").Error; err != nil {
		t.Fatal(err)
	}
}

// A workspace without a branch is polled on the repository's default branch, and on the new one once the
// default changes.
func TestPollFollowsTheDefaultBranch(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		f.follows(t, remote, "trunk")
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"m1"), "ahead")
		remote.push(repo, "trunk", sha(repo+"t1"), "ahead")
		g.tick(t)
		f.expect(t, "the baseline", did{})

		remote.push(repo, "trunk", sha(repo+"t2"), "ahead", "infra/main.tf")
		g.tick(t)
		f.expect(t, "a push to the default branch", did{runs: 1})
		var run models.Run
		if err := db.Preload("ConfigurationVersion").First(&run, "workspace_id = ?", f.workspace.ID).Error; err != nil {
			t.Fatal(err)
		}
		if cv := run.ConfigurationVersion; cv == nil || cv.CommitHash != sha(repo+"t2") {
			t.Errorf("configuration version %+v, want the pushed commit", cv)
		}
		remote.push(repo, "main", sha(repo+"m2"), "ahead", "infra/main.tf")
		g.tick(t)
		others := did{runs: 1, snapshots: 1, syncs: 1, jobs: 1}
		f.expect(t, "a push to another branch, which only the playbook and the inventory track", others)

		remote.set(func() { remote.defaults[repo] = "next" })
		remote.push(repo, "next", sha(repo+"n1"), "ahead")
		g.tick(t)
		f.expect(t, "a new default branch", others)
		if target := f.target(t); target.DefaultBranch != "next" || target.LastErrorClass != "" {
			t.Errorf("target %+v, want it on next without an error", target)
		}
		remote.push(repo, "trunk", sha(repo+"t3"), "ahead", "infra/main.tf")
		g.tick(t)
		f.expect(t, "a push to the former default branch", others)
		remote.push(repo, "next", sha(repo+"n2"), "ahead", "infra/main.tf")
		g.tick(t)
		others.runs = 2
		f.expect(t, "a push to the new default branch", others)
	})
}

// A pull request into the default branch plans a workspace without a branch.
func TestPollPlansPullRequestsIntoTheDefaultBranch(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		f.follows(t, remote, "trunk")
		g := newRig(t, db, remote, f)
		remote.push(repo, "trunk", sha(repo+"t1"), "ahead")
		remote.push(repo, "main", sha(repo+"m1"), "ahead")
		g.tick(t)
		remote.pull(repo, 1, "trunk", sha(repo+"pr1"), "infra/main.tf")
		remote.pull(repo, 2, "main", sha(repo+"pr2"), "infra/main.tf")
		g.tick(t)
		if runs := f.plans(t); len(runs) != 1 || runs[0].ConfigurationVersion.CommitHash != sha(repo+"pr1") {
			t.Errorf("%d plans, want one for the pull request into the default branch", len(runs))
		}
	})
}

// While the default branch cannot be read nothing is judged against an old one, and the next poll makes
// up for it.
func TestPollWaitsForTheDefaultBranch(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	f.follows(t, remote, "trunk")
	g := newRig(t, db, remote, f)
	remote.push(repo, "trunk", sha(repo+"t1"), "ahead")
	remote.push(repo, "main", sha(repo+"m1"), "ahead")
	g.tick(t)
	remote.push(repo, "trunk", sha(repo+"t2"), "ahead", "infra/main.tf")
	remote.pull(repo, 1, "trunk", sha(repo+"pr1"), "infra/main.tf")
	remote.set(func() { remote.status = http.StatusBadGateway })
	g.tick(t)
	f.expect(t, "an outage", did{})
	if target := f.target(t); target.LastErrorClass != models.VCSErrorServer {
		t.Errorf("error class %q, want server", target.LastErrorClass)
	}
	remote.set(func() { remote.status = 0 })
	g.tick(t)
	f.expect(t, "the poll after it", did{runs: 2})
}

// Only a repository that a workspace follows by its default branch is asked for it.
func TestPollAsksForTheDefaultBranchOnlyWhenFollowed(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	f.follows(t, remote, "main")
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	g.tick(t)
	target := f.target(t)
	if !target.PollDefault || target.DefaultBranch != "main" || target.DefaultETag == "" {
		t.Fatalf("target %+v, want it to follow main with an ETag", target)
	}
	g.tick(t) // answered as not modified
	if now := f.target(t); now.DefaultBranch != "main" || now.DefaultETag != target.DefaultETag || now.LastErrorClass != "" {
		t.Errorf("target %+v after an unchanged answer, want main still", now)
	}
	if err := db.Model(&f.workspace).Update("vcs_branch", "main").Error; err != nil {
		t.Fatal(err)
	}
	remote.set(func() { remote.defaults[repo] = "trunk" })
	g.tick(t)
	if target := f.target(t); target.PollDefault || target.DefaultBranch != "" {
		t.Errorf("target %+v, want no default branch once no workspace follows it", target)
	}
}
