// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// pull opens a pull request against base, or moves it to another head.
func (r *remote) pull(repo string, number int, base, head string, files ...string) {
	r.pullFrom(1, repo, number, base, head, files...)
}

// pullFrom is pull with the head in the repository with the given id; the pulled one has id 1.
func (r *remote) pullFrom(source int, repo string, number int, base, head string, files ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := []map[string]any{}
	for _, f := range files {
		list = append(list, map[string]any{"filename": f})
	}
	// The base branch usually moved on since the pull request left it.
	r.changes[sha("base")+"..."+head] = map[string]any{"status": "diverged", "files": list}
	pr := map[string]any{
		"number": number, "user": map[string]any{"login": "octocat"},
		"head": map[string]any{"ref": fmt.Sprintf("feature-%d", number), "sha": head, "repo": map[string]any{"id": source}},
		"base": map[string]any{"ref": base, "sha": sha("base"), "repo": map[string]any{"id": 1}},
	}
	for i, open := range r.pulls[repo] {
		if open["number"] == number {
			r.pulls[repo][i] = pr
			return
		}
	}
	r.pulls[repo] = append(r.pulls[repo], pr)
}

// plans are the workspace's speculative runs, oldest first.
func (f *tenant) plans(t *testing.T) []models.Run {
	t.Helper()
	var runs []models.Run
	if err := f.db.Preload("ConfigurationVersion").Order("created_at").
		Find(&runs, "workspace_id = ? AND operation = ?", f.workspace.ID, models.RunOperationPlanOnly).Error; err != nil {
		t.Fatal(err)
	}
	return runs
}

// Pull requests that were open when polling began plan nothing (AC-07). One opened or updated after
// that plans once per head (AC-04).
func TestPollPlansPullRequestHeads(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		remote.pull(repo, 1, "main", sha(repo+"pr1"), "infra/main.tf")
		remote.pull(repo, 2, "main", sha(repo+"pr2"), "infra/main.tf")
		g.tick(t)
		g.tick(t)
		if runs := f.plans(t); len(runs) != 0 {
			t.Fatalf("%d plans for pull requests open at the baseline, want none", len(runs))
		}

		remote.pull(repo, 3, "main", sha(repo+"pr3"), "infra/main.tf")
		g.tick(t)
		g.tick(t)
		runs := f.plans(t)
		if len(runs) != 1 {
			t.Fatalf("%d plans after opening a pull request, want one", len(runs))
		}
		cv := runs[0].ConfigurationVersion
		if cv == nil || cv.CommitHash != sha(repo+"pr3") || cv.PRNumber != 3 || cv.FetchRef != map[bool]string{false: "refs/pull/3/head", true: "refs/heads/feature-3"}[remote.azure] || !cv.Speculative {
			t.Errorf("configuration version %+v, want the head of pull request 3", cv)
		}

		remote.pull(repo, 1, "main", sha(repo+"pr1b"), "infra/main.tf")
		g.tick(t)
		if runs := f.plans(t); len(runs) != 2 || runs[1].ConfigurationVersion.CommitHash != sha(repo+"pr1b") {
			t.Errorf("%d plans after updating a pull request, want a second at its new head", len(runs))
		}
		remote.pull(repo, 4, "main", sha(repo+"pr4"), "README.md")
		remote.pull(repo, 5, "other", sha(repo+"pr5"), "infra/main.tf")
		g.tick(t)
		if runs := f.plans(t); len(runs) != 2 {
			t.Errorf("%d plans after pull requests elsewhere, want still 2", len(runs))
		}
		remote.closePull(repo, 1)
		g.tick(t)
		if heads := f.target(t).PullHeads; len(heads) != 4 || heads[1] != "" || heads[5] != models.PullHeadRevision(sha(repo+"pr5"), "other") {
			t.Errorf("heads %v, want the closed pull request dropped and the rest kept", heads)
		}
		f.expect(t, "pull requests", did{runs: 2})
	})
}

func TestPollRetriesAnUnpostedPassingStatus(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	require.NoError(t, db.Model(&f.org).Update("send_passing_statuses_for_untriggered_speculative_plans", true).Error)
	head := sha(repo + "pr")
	var accept atomic.Bool
	var posted atomic.Int32
	remote.githubStatus = func(w http.ResponseWriter, req *http.Request) {
		var status struct {
			State   string
			Context string
		}
		if err := json.NewDecoder(req.Body).Decode(&status); err != nil || status.State != "success" ||
			status.Context != "terraform-plan/"+f.workspace.Name || req.PathValue("commit") != head {
			http.Error(w, "unexpected status", http.StatusBadRequest)
			return
		}
		if !accept.Load() {
			http.Error(w, "status unavailable", http.StatusServiceUnavailable)
			return
		}
		posted.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{}`)
	}
	g := newRig(t, db, remote, f)
	g.dispatcher.GitHubStatus = vcs.NewGitHubStatusService(remote.github(t).GetService())
	remote.push(repo, "main", sha(repo+"base"), "ahead")
	g.tick(t)
	remote.pull(repo, 1, "main", head, "README.md")
	g.tick(t)
	require.Empty(t, f.target(t).PullHeads[1], "the revision was saved before its passing status was posted")

	accept.Store(true)
	g.tick(t)
	require.EqualValues(t, 1, posted.Load())
	require.Equal(t, models.PullHeadRevision(head, "main"), f.target(t).PullHeads[1])
	g.tick(t)
	require.EqualValues(t, 1, posted.Load())
	require.Empty(t, f.plans(t))
}

func TestPollKeepsItsIntervalWhenPassingStatusIsForbidden(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	require.NoError(t, db.Model(&f.org).Update("send_passing_statuses_for_untriggered_speculative_plans", true).Error)
	var posts atomic.Int32
	remote.githubStatus = func(w http.ResponseWriter, _ *http.Request) {
		posts.Add(1)
		http.Error(w, "Resource not accessible by integration", http.StatusForbidden)
	}
	g := newRig(t, db, remote, f)
	g.jitter = func() float64 { return 0.5 }
	g.dispatcher.GitHubStatus = vcs.NewGitHubStatusService(remote.github(t).GetService())
	remote.push(repo, "main", sha(repo+"base"), "ahead")
	g.tick(t)
	remote.pull(repo, 1, "main", sha(repo+"pr"), "README.md")

	for attempt := 1; attempt <= 7; attempt++ {
		g.tick(t)
		target := f.target(t)
		require.EqualValues(t, attempt, posts.Load())
		require.Empty(t, target.PullHeads[1])
		require.Equal(t, attempt, target.ConsecutiveFailures)
		require.Equal(t, repository.VCSPollErrorDispatch, target.LastErrorClass)
		require.NotNil(t, target.LastPolledAt)
		delay := target.NextPollAt.Sub(*target.LastPolledAt)
		if !near(delay, time.Minute, time.Second) {
			t.Errorf("status failure %d: scheduled after %s, want 1m", attempt, delay)
		}
	}

	remote.set(func() { remote.status = http.StatusServiceUnavailable })
	g.tick(t)
	target := f.target(t)
	require.Equal(t, models.VCSErrorServer, target.LastErrorClass)
	require.Equal(t, 1, target.ConsecutiveFailures)
	require.NotNil(t, target.LastPolledAt)
	if delay := target.NextPollAt.Sub(*target.LastPolledAt); !near(delay, time.Minute, time.Second) {
		t.Errorf("first provider failure after seven status failures: scheduled after %s, want 1m", delay)
	}
}

func TestPollRecordsUntriggeredPullOnGitHubTokenConnection(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	require.NoError(t, db.Model(&f.org).Update("send_passing_statuses_for_untriggered_speculative_plans", true).Error)
	f.conn.InstallationID, f.conn.AccessToken = "", "poll-token"
	require.NoError(t, db.Save(&f.conn).Error)
	remote.githubStatus = func(w http.ResponseWriter, _ *http.Request) {
		t.Error("attempted to post a status for a token connection")
		w.WriteHeader(http.StatusForbidden)
	}
	g := newRig(t, db, remote, f)
	g.dispatcher.GitHubStatus = vcs.NewGitHubStatusService(remote.github(t).GetService())
	remote.push(repo, "main", sha(repo+"base"), "ahead")
	g.tick(t)
	head := sha(repo + "pr")
	remote.pull(repo, 1, "main", head, "README.md")
	g.tick(t)

	target := f.target(t)
	assert.Equal(t, models.PullHeadRevision(head, "main"), target.PullHeads[1])
	assert.Zero(t, target.ConsecutiveFailures)
	assert.Empty(t, f.plans(t))
}

func TestPollKeepsCompletedPullRevisionWhenLeaseExpires(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	require.NoError(t, db.Model(&f.org).Update("send_passing_statuses_for_untriggered_speculative_plans", true).Error)
	first, second := sha(repo+"pr1"), sha(repo+"pr2")
	var firstPosts, secondAttempts, secondPosts atomic.Int32
	var stall atomic.Bool
	stall.Store(true)
	remote.githubStatus = func(w http.ResponseWriter, req *http.Request) {
		var status struct{ State string }
		if err := json.NewDecoder(req.Body).Decode(&status); err != nil || status.State != "success" {
			http.Error(w, "unexpected status", http.StatusBadRequest)
			return
		}
		switch req.PathValue("commit") {
		case first:
			firstPosts.Add(1)
		case second:
			secondAttempts.Add(1)
			if stall.Load() {
				select {
				case <-req.Context().Done():
				case <-time.After(5 * time.Second):
					t.Error("the passing status request outlived its poll lease")
				}
				return
			}
			secondPosts.Add(1)
		default:
			http.Error(w, "unexpected commit", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{}`)
	}
	g := newRig(t, db, remote, f)
	g.dispatcher.GitHubStatus = vcs.NewGitHubStatusService(remote.github(t).GetService())
	remote.push(repo, "main", sha(repo+"base"), "ahead")
	g.tick(t)
	remote.pull(repo, 1, "main", first, "README.md")
	remote.pull(repo, 2, "main", second, "README.md")
	require.NoError(t, db.Model(&models.VCSPollTarget{}).Where("id = ?", f.target(t).ID).
		UpdateColumn("next_poll_at", time.Now()).Error)
	targets, err := g.claim(t.Context(), 1, 2*time.Second, nil)
	require.NoError(t, err)
	require.Len(t, targets, 1)
	g.now = func() time.Time { return time.Now().Add(-leaseMargin) }
	g.pollTarget(t.Context(), targets[0])

	require.EqualValues(t, 1, firstPosts.Load())
	require.EqualValues(t, 1, secondAttempts.Load())
	require.Zero(t, secondPosts.Load())
	heads := f.target(t).PullHeads
	assert.Equal(t, models.PullHeadRevision(first, "main"), heads[1], "the first revision must survive the expired lease")
	require.Empty(t, heads[2])

	stall.Store(false)
	g.now = time.Now
	g.tick(t)
	assert.EqualValues(t, 1, firstPosts.Load(), "the retry must skip the completed revision")
	require.EqualValues(t, 1, secondPosts.Load())
	require.Equal(t, models.PullHeadRevision(second, "main"), f.target(t).PullHeads[2])
}

// A pull request from a fork plans nothing, when it opens and when it is updated, beside one from the
// repository itself that does.
func TestPollIgnoresPullRequestsFromForks(t *testing.T) {
	pollForks(t, models.Workspace{})
}

// The same holds for a workspace whose configuration a tool generates, which matches by its prepare
// directory.
func TestPollIgnoresPullRequestsFromForksForAPreparedWorkspace(t *testing.T) {
	pollForks(t, models.Workspace{
		PreparationTool: "cdk-terrain", PreparationDirectory: "infra", WorkingDirectory: "infra/cdktf.out/stacks/network",
	})
}

func pollForks(t *testing.T, settings models.Workspace) {
	t.Helper()
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		if settings.PreparationTool != "" {
			if err := db.Model(&f.workspace).Updates(settings).Error; err != nil {
				t.Fatal(err)
			}
		}
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.pullFrom(2, repo, 8, "main", sha(repo+"fork"), "infra/main.tf")
		g.tick(t)
		remote.pullFrom(2, repo, 8, "main", sha(repo+"fork2"), "infra/main.tf")
		remote.pull(repo, 9, "main", sha(repo+"own"), "infra/main.tf")
		g.tick(t)
		runs := f.plans(t)
		if len(runs) != 1 || runs[0].ConfigurationVersion.PRNumber != 9 {
			t.Errorf("%d plans, want one for the repository's own pull request", len(runs))
		}
		f.expect(t, "forks", did{runs: 1})
	})
}

// A head that a webhook delivered is not planned again, and one that a webhook recorded while the
// poll was reading is left to it, even when the poll's list is older.
func TestPollLeavesDeliveredPullRequestsAlone(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.pull(repo, 7, "main", sha(repo+"old"), "infra/main.tf")
		if _, err := g.polls.StagePullHead(t.Context(), g.connections(), repo, 7, sha(repo+"old")); err != nil {
			t.Fatal(err)
		}
		g.tick(t)
		if runs := f.plans(t); len(runs) != 0 {
			t.Errorf("%d plans for a delivered head, want none", len(runs))
		}

		stale := f.target(t)
		remote.pull(repo, 7, "main", sha(repo+"listed"), "infra/main.tf")
		if _, err := g.polls.StagePullHead(t.Context(), g.connections(), repo, 7, sha(repo+"newer")); err != nil {
			t.Fatal(err)
		}
		pollErr, dispatchErr := g.poll(t.Context(), &f.conn, stale)
		if err := errors.Join(pollErr, dispatchErr); err != nil {
			t.Fatal(err)
		}
		if runs, heads := f.plans(t), f.target(t).PullHeads; len(runs) != 0 || heads[7] != sha(repo+"newer") {
			t.Errorf("%d plans and heads %v, want the webhook's head kept", len(runs), heads)
		}
	})
}

// A pull request whose plan could not be queued is planned by the next poll.
func TestPollRepeatsAFailedPullRequest(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		module := f.publishes(t, f.conn.ID, true)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.pull(repo, 7, "main", sha(repo+"pr"), "infra/main.tf")
		remote.tag(repo, "v1.0.0")
		fail := true
		name := "vcspoll:fail-" + repo
		if err := db.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) {
			if _, ok := tx.Statement.Dest.(*models.ConfigurationVersion); ok && fail {
				_ = tx.AddError(context.DeadlineExceeded)
			}
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Callback().Create().Remove(name) })
		g.tick(t)
		fail = false
		if runs, target := f.plans(t), f.target(t); len(runs) != 0 || target.PullHeads[7] != "" || target.PullsETag != "" {
			t.Fatalf("%d plans, target %+v; want nothing recorded", len(runs), target)
		}
		if target := f.target(t); target.ConsecutiveFailures != 1 || target.LastErrorClass != repository.VCSPollErrorDispatch {
			t.Errorf("poll recorded %d failures with class %q, want 1 dispatch failure", target.ConsecutiveFailures, target.LastErrorClass)
		}
		if got := f.captures(t, module); len(got) != 1 || got[0] != "v1.0.0" {
			t.Errorf("captured %v despite the pull request error, want [v1.0.0]", got)
		}
		g.tick(t)
		if runs := f.plans(t); len(runs) != 1 {
			t.Errorf("%d plans after the failure passed, want one", len(runs))
		}
		if target := f.target(t); target.ConsecutiveFailures != 0 {
			t.Errorf("poll recorded %d consecutive failures after recovery, want 0", target.ConsecutiveFailures)
		}
	})
}

func TestPollReportsPullDispatchFailureAlongsideProviderHold(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"base"), "ahead")
	g.tick(t)

	first, second := sha(repo+"pr1"), sha(repo+"pr2")
	remote.pull(repo, 1, "main", first, "infra/main.tf")
	remote.pull(repo, 2, "main", second, "infra/main.tf")
	remote.set(func() {
		remote.headers = map[string]string{"Retry-After": "900"}
		remote.headersAt = first
	})
	inserts := 0
	name := "vcspoll:fail-" + repo
	require.NoError(t, db.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*models.ConfigurationVersion); ok {
			inserts++
			_ = tx.AddError(context.DeadlineExceeded)
		}
	}))
	t.Cleanup(func() { require.NoError(t, db.Callback().Create().Remove(name)) })
	g.tick(t)

	require.Equal(t, 1, inserts, "only the first pull request should reach dispatch")
	require.Zero(t, remote.count("/compare/", second), "the second file read should be held")
	target := f.target(t)
	assert.Empty(t, target.PullHeads, "both revisions should remain eligible for retry")
	assert.Empty(t, target.PullsETag)
	assert.Equal(t, repository.VCSPollErrorDispatch, target.LastErrorClass)
	assert.Equal(t, 1, target.ConsecutiveFailures)
	require.NotNil(t, target.LastPolledAt)
	assert.InDelta(t, (15 * time.Minute).Seconds(), target.NextPollAt.Sub(*target.LastPolledAt).Seconds(), 1)
}

func TestPollRetargetsAndClosesPullRequests(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		if remote.azure { // followed by its ID, as after its first check; on GitHub by its name alone
			remote.repositoryIDs[repo] = "1"
			if err := db.Model(&f.workspace).UpdateColumn("vcs_repository_id", "1").Error; err != nil {
				t.Fatal(err)
			}
		}
		next := f.workspace
		next.ID, next.Name, next.VCSBranch = "", "release-"+next.Name, "release"
		create(t, db, &next)
		retargeted := *f
		retargeted.workspace = next
		remote.push(repo, "main", sha(repo+"main"), "ahead")
		remote.push(repo, "release", sha(repo+"release"), "ahead")
		g.tick(t)
		head := sha(repo + "pr")
		remote.pull(repo, 7, "main", head, "infra/main.tf")
		remote.pull(repo, 8, "main", head, "infra/main.tf")
		g.tick(t)

		remote.pull(repo, 7, "release", head, "infra/main.tf")
		g.tick(t)
		if runs := retargeted.plans(t); len(runs) != 1 || runs[0].ConfigurationVersion.CommitHash != head {
			t.Errorf("got %d plans on the new base, want one at the unchanged head", len(runs))
		}
		for _, run := range f.plans(t) {
			if run.ConfigurationVersion.PRNumber == 7 && run.Status != models.RunStatusCancelled {
				t.Errorf("old base run is %s, want canceled", run.Status)
			}
		}
		if remote.azure { // renamed before the close: only the ID still finds its workspaces
			renamed := repo + "-renamed"
			remote.set(func() {
				remote.repositoryIDs = map[string]string{renamed: "1"}
				remote.pulls[renamed], remote.branches[renamed+"@main"], remote.branches[renamed+"@release"] = remote.pulls[repo], remote.branches[repo+"@main"], remote.branches[repo+"@release"]
			})
			repo = renamed
		}
		remote.closePull(repo, 7)
		g.tick(t)
		g.tick(t)
		for _, tenant := range []*tenant{f, &retargeted} {
			for _, run := range tenant.plans(t) {
				want := models.RunStatusCancelled
				if run.ConfigurationVersion.PRNumber == 8 {
					want = models.RunStatusPending
				}
				if run.Status != want {
					t.Errorf("PR %d run is %s, want %s", run.ConfigurationVersion.PRNumber, run.Status, want)
				}
			}
		}
	})
}

func TestPollKeepsWaitingPlanWhenAnOpenPullRequestIsOmitted(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"main"), "ahead")
		g.tick(t)
		head := sha(repo + "pr")
		remote.pull(repo, 7, "main", head, "infra/main.tf")
		g.tick(t)
		if remote.azure {
			remote.pull(repo, 7, "main", "")
		} else {
			remote.set(func() { remote.omitPull = 7 })
		}
		g.tick(t)
		if runs := f.plans(t); len(runs) != 1 {
			t.Fatalf("got %d plans, want one", len(runs))
		} else if runs[0].Status != models.RunStatusPending {
			t.Errorf("omitted PR's plan is %s, want it still waiting", runs[0].Status)
		}
		if got := f.target(t).PullHeads[7]; got != models.PullHeadRevision(head, "main") {
			t.Errorf("checkpoint = %q, want the existing revision", got)
		}
	})
}

func TestPollCancelsPlanQueuedAfterCloseWebhook(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"main"), "ahead")
		g.tick(t)
		head := sha(repo + "pr")
		remote.pull(repo, 7, "main", head, "infra/main.tf")
		if _, err := g.polls.StagePullHead(t.Context(), g.connections(), repo, 7, models.PullHeadRevision(head, "main")); err != nil {
			t.Fatal(err)
		}
		change := vcsdispatch.PullRequestChange{
			Targets: []vcsdispatch.Target{{Connection: f.conn}}, Provider: f.conn.Provider, Repository: repo,
			BaseBranch: "main", HeadBranch: "feature-7", HeadCommit: head, Number: 7,
			Source: models.VCSChangeSourceWebhook,
		}
		change.Files = func(ctx context.Context) vcsdispatch.Files {
			remote.closePull(repo, 7)
			if _, err := g.polls.StagePullHead(ctx, g.connections(), repo, 7, models.ClosedPullHead); err != nil {
				t.Fatal(err)
			}
			if err := g.dispatcher.CancelPullRequestPlans(ctx, change); err != nil {
				t.Fatal(err)
			}
			return vcsdispatch.Files{Paths: []string{"infra/main.tf"}, Complete: true}
		}
		if _, ignored, err := g.dispatcher.PullRequest(t.Context(), change); err != nil || ignored != "" {
			t.Fatalf("dispatching the delayed webhook: ignored = %q, err = %v", ignored, err)
		}
		if runs := f.plans(t); len(runs) != 1 {
			t.Fatalf("got %d runs after the delayed webhook, want one plan", len(runs))
		} else if runs[0].Status != models.RunStatusPending {
			t.Fatalf("late plan status = %s, want pending before polling", runs[0].Status)
		}
		g.tick(t)
		if runs := f.plans(t); len(runs) != 1 {
			t.Errorf("got %d runs after polling, want one plan", len(runs))
		} else if runs[0].Status != models.RunStatusCancelled {
			t.Errorf("late plan status = %s, want canceled after polling", runs[0].Status)
		}
		if heads := f.target(t).PullHeads; heads[7] != "" {
			t.Errorf("checkpoint = %v, want the closed marker removed after cancellation", heads)
		}
		var event models.WebhookEvent
		if err := db.First(&event, "organization_id = ? AND repository = ? AND event_type = ? AND source = ?",
			f.org.ID, repo, "pull_request", models.VCSChangeSourcePoll).Error; err != nil {
			t.Fatal(err)
		}
		if event.Status != "success" || event.Message != "PR #7 closed" {
			t.Errorf("poll event = %s, %q, want a successful close after canceling the late plan", event.Status, event.Message)
		}
	})
}

func TestPollDoesNotRepeatCloseWebhookEvent(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"main"), "ahead")
		head := sha(repo + "pr")
		remote.pull(repo, 7, "main", head, "infra/main.tf")
		g.tick(t)

		remote.closePull(repo, 7)
		if _, err := g.polls.StagePullHead(t.Context(), g.connections(), repo, 7, models.ClosedPullHead); err != nil {
			t.Fatal(err)
		}
		if err := g.dispatcher.CancelPullRequestPlans(t.Context(), vcsdispatch.PullRequestChange{
			Targets: []vcsdispatch.Target{{Connection: f.conn}}, Provider: f.conn.Provider, Repository: repo,
			BaseBranch: "main", HeadCommit: head, Number: 7, Source: models.VCSChangeSourceWebhook,
		}); err != nil {
			t.Fatal(err)
		}
		g.tick(t)
		if heads := f.target(t).PullHeads; heads[7] != "" {
			t.Errorf("checkpoint = %v, want the closed marker removed after polling", heads)
		}
		var sources []string
		if err := db.Model(&models.WebhookEvent{}).Where("organization_id = ? AND repository = ? AND event_type = ?",
			f.org.ID, repo, "pull_request").Order("delivered_at").Pluck("source", &sources).Error; err != nil {
			t.Fatal(err)
		}
		if len(sources) != 1 || sources[0] != models.VCSChangeSourceWebhook {
			t.Errorf("close event sources = %v, want only the webhook event", sources)
		}
	})
}

func TestPollSkipsRevisionOvertakenWhileReadingChangedFiles(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"main"), "ahead")
		remote.pull(repo, 7, "main", sha(repo+"baseline"), "infra/main.tf")
		g.tick(t)
		remote.pull(repo, 7, "main", sha(repo+"older"), "infra/main.tf")
		newer := models.PullHeadRevision(sha(repo+"newer"), "main")
		remote.set(func() {
			remote.before = func(req *http.Request) {
				if strings.Contains(req.URL.Path, "/compare/") || strings.HasSuffix(req.URL.Path, "/diffs/commits") {
					if _, err := g.polls.StagePullHead(req.Context(), g.connections(), repo, 7, newer); err != nil {
						t.Error(err)
					}
				}
			}
		})
		g.tick(t)
		if runs := f.plans(t); len(runs) != 0 {
			t.Errorf("got %d plans, want none for the overtaken revision", len(runs))
		}
		if got := f.target(t).PullHeads[7]; got != newer {
			t.Errorf("checkpoint = %q, want the webhook revision %q", got, newer)
		}
	})
}

func TestPollRetargetRespectsPlanManagementSetting(t *testing.T) {
	db, repo := testDB(t), repoName()
	f, remote := newTenant(t, db, repo), newRemote()
	if err := db.Model(&f.org).Update("speculative_plan_management_enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"main"), "ahead")
	g.tick(t)
	head := sha(repo + "pr")
	remote.pull(repo, 7, "main", head, "infra/main.tf")
	g.tick(t)
	remote.pull(repo, 7, "release", head, "infra/main.tf")
	g.tick(t)
	if runs := f.plans(t); len(runs) != 1 {
		t.Fatalf("got %d plans, want one", len(runs))
	} else if runs[0].Status != models.RunStatusPending {
		t.Errorf("old base plan is %s with plan management disabled, want pending", runs[0].Status)
	}
}

func TestPollRecordsCancellationFailures(t *testing.T) {
	db, repo := testDB(t), repoName()
	f, remote := newTenant(t, db, repo), newRemote()
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"main"), "ahead")
	g.tick(t)
	head := sha(repo + "pr")
	remote.pull(repo, 7, "main", head, "infra/main.tf")
	g.tick(t)
	name := "vcspoll:cancel-" + repo
	if err := db.Callback().Update().Before("gorm:update").Register(name, func(tx *gorm.DB) {
		if fields, ok := tx.Statement.Dest.(map[string]any); ok && fields["status"] == models.RunStatusCancelled {
			_ = tx.AddError(context.DeadlineExceeded)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Callback().Update().Remove(name); err != nil {
			t.Error(err)
		}
	})
	check := func(action string) {
		t.Helper()
		var event models.WebhookEvent
		if err := db.Where("repository = ? AND event_type = ?", repo, "pull_request").
			Order("delivered_at DESC").First(&event).Error; err != nil {
			t.Fatal(err)
		}
		if event.Status != "failed" || !strings.Contains(event.Message, "canceling plans") || !strings.Contains(event.Message, f.workspace.Name) {
			t.Errorf("%s event = %s, %q, want a cancellation failure naming the workspace", action, event.Status, event.Message)
		}
	}
	remote.pull(repo, 7, "release", head, "infra/main.tf")
	g.tick(t)
	check("retarget")
	remote.closePull(repo, 7)
	g.tick(t)
	check("close")
	if target := f.target(t); target.ConsecutiveFailures != 2 || target.LastErrorClass != repository.VCSPollErrorDispatch {
		t.Errorf("poll recorded %d failures with class %q, want 2 dispatch failures", target.ConsecutiveFailures, target.LastErrorClass)
	}
}
