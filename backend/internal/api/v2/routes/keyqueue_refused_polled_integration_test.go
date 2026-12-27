// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/backend/internal/services/vcspoll"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// TestKeyQueue_RefusedDeliveryIsPolled proves that a refused delivery leaves no mark for the poller: the next
// poll starts the run of the branch's latest commit and the plan of the pull request, and a refused delivery
// that is sent again after that starts nothing twice.
func TestKeyQueue_RefusedDeliveryIsPolled(t *testing.T) {
	const room = 100 << 10
	queues := v2routes.NewKeyQueues()
	queues.WaitingDeliveries = keyqueue.NewBudget(room, 1<<30)
	f := newCaptureRoutesFixture(t, queues)
	ws := f.workspace(t, "github", "polled", "polled")
	const repo = "/repos/infra/polled"
	base, older, latest, pull := commitID(0), commitID(1), commitID(2), commitID(3)
	head := func(commit string) {
		f.answers.Store(repo+"/branches/main", fmt.Sprintf(`{"name":"main","commit":{"sha":%q}}`, commit))
	}
	for from, to := range map[string]string{base: latest, older: latest} {
		f.answers.Store(repo+"/compare/"+from+"..."+to, `{"status":"ahead","files":[{"filename":"main.tf"}]}`)
	}
	f.answers.Store(repo+"/compare/"+latest+"..."+older, `{"status":"behind","files":[]}`)
	head(base)
	f.answers.Store(repo+"/pulls", `[]`)

	runs := repository.NewRunRepository(f.db)
	polls := repository.NewVCSPollRepository(f.db)
	poller := vcspoll.New(&vcsdispatch.Dispatcher{
		Connections: repository.NewVCSConnectionRepository(f.db), Workspaces: repository.NewWorkspaceRepository(f.db), Runs: runs,
		Events: repository.NewWebhookEventRepository(f.db), Polls: polls, Providers: vcs.NewProviderRegistry(f.github, nil, nil, nil),
	}, repository.NewVCSConnectionHealthRepository(f.db), vcspoll.Settings{Enabled: true, Interval: time.Minute})
	poll := func() {
		t.Helper()
		if err := f.db.Exec("UPDATE vcs_poll_targets SET next_poll_at = now() - interval '1 minute'").Error; err != nil {
			t.Fatal(err)
		}
		if err := poller.Tick(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	marks := func() (string, models.PullHeads) {
		t.Helper()
		var target models.VCSPollTarget
		var cp models.VCSRefCheckpoint
		if err := f.db.Take(&target, "repository = ?", "infra/polled").Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Take(&cp, "target_id = ? AND branch = 'main'", target.ID).Error; err != nil {
			t.Fatal(err)
		}
		return cp.Commit, target.PullHeads
	}
	poll()
	if commit, heads := marks(); commit != base || len(heads) != 0 {
		t.Fatalf("the first poll recorded %s and pull requests %v, want the branch's commit and none", commit, heads)
	}

	release, ok := queues.WaitingDeliveries.Take(room, f.org.ID.String())
	if !ok {
		t.Fatal("the budget has no room at the start")
	}
	head(latest)
	f.answers.Store(repo+"/pulls", fmt.Sprintf(`[{"number":7,"user":{"login":"author"},"head":{"ref":"feature","sha":%q,"repo":{"id":1}},"base":{"ref":"main","sha":%q,"repo":{"id":1}}}]`, pull, base))
	for _, req := range []*http.Request{f.push("github", "polled", older), f.push("github", "polled", latest), f.pullRequest("github", "polled", pull, 7)} {
		wantRefusal(t, "a delivery without room", f.serve(req), http.StatusServiceUnavailable)
	}
	if commit, heads := marks(); commit != base || len(heads) != 0 {
		t.Errorf("the refused deliveries recorded %s and pull requests %v, want nothing", commit, heads)
	}
	if got := f.runs(t, ws); len(got) != 0 {
		t.Errorf("the refused deliveries created runs of %v", got)
	}

	poll()
	want := []string{latest, pull}
	if got := f.runs(t, ws); !slices.Equal(got, want) {
		t.Errorf("after the poll the workspace has runs of %v, want %v", got, want)
	}
	release()
	for _, req := range []*http.Request{f.push("github", "polled", older), f.push("github", "polled", latest), f.pullRequest("github", "polled", pull, 7)} {
		if w := f.serve(req); w.Code != http.StatusOK {
			t.Errorf("sent again, a delivery answered %d: %s", w.Code, w.Body)
		}
	}
	poll()
	if got := f.runs(t, ws); !slices.Equal(got, want) {
		t.Errorf("after the repeated deliveries the workspace has runs of %v, want %v", got, want)
	}
}
