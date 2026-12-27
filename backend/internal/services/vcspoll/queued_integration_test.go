// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	"github.com/michielvha/stackweaver/core/models"
)

// queued makes the rig's captures wait in a queue of its own.
func (g *rig) queued(options keyqueue.Options) *rig {
	g.dispatcher.Captures = keyqueue.New("test capture", options)
	return g
}

// holdTurn takes the workspace's turn in the rig's queue until release runs or the test ends.
func (g *rig) holdTurn(t *testing.T, f *tenant) (release func()) {
	t.Helper()
	taken, ended := make(chan struct{}), make(chan struct{})
	release = sync.OnceFunc(func() { close(ended) })
	t.Cleanup(release)
	go func() {
		_ = g.dispatcher.Captures.Do(context.Background(), f.workspace.ID, func() { close(taken); <-ended })
	}()
	<-taken
	return release
}

// waiting waits until n captures of the workspace are in the rig's queue.
func (g *rig) waiting(t *testing.T, f *tenant, n int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); g.dispatcher.Captures.WaitingFor(f.workspace.ID) != n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d captures wait, want %d", g.dispatcher.Captures.WaitingFor(f.workspace.ID), n)
		}
	}
}

// onlyRun asserts that the workspace has one run, waiting at commit.
func (f *tenant) onlyRun(t *testing.T, commit string) {
	t.Helper()
	var runs []models.Run
	if err := f.db.Preload("ConfigurationVersion").Find(&runs, "workspace_id = ?", f.workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].ConfigurationVersion.CommitHash != commit || runs[0].Status != models.RunStatusPending {
		t.Errorf("the workspace has %d runs (%+v), want one pending at %s", len(runs), runs, commit)
	}
}

// A delivery and a poll of one branch start its work once when one waits for the other's capture, in
// either order. The later of two commits is the one that runs.
func TestDeliveryAndPollWaitForOneCapture(t *testing.T) {
	for _, newer := range []bool{false, true} {
		for _, pollFirst := range []bool{false, true} {
			name := "the poll follows the delivery"
			if pollFirst {
				name = "the delivery follows the poll"
			}
			if newer {
				name += " with a newer commit"
			}
			t.Run(name, func(t *testing.T) {
				onEachProvider(t, func(t *testing.T, remote *remote) {
					db, repo := testDB(t), repoName()
					f := newTenant(t, db, repo)
					g := newRig(t, db, remote, f).queued(keyqueue.Options{})
					base, first, second := sha(repo+"1"), sha(repo+"2"), sha(repo+"3")
					remote.push(repo, "main", base, "ahead")
					g.tick(t)

					files := []string{"infra/main.tf", "ansible/site.yml", "hosts.yml"}
					remote.push(repo, "main", first, "ahead", files...)
					release := g.holdTurn(t, f)
					var wg sync.WaitGroup
					defer wg.Wait()
					observe := func(poll bool, before, after string) {
						wg.Go(func() {
							if poll {
								g.tick(t)
							} else {
								g.deliver(t, f, before, after)
							}
						})
					}
					observe(pollFirst, base, first)
					g.waiting(t, f, 1)
					latest := first
					if newer {
						remote.push(repo, "main", second, "ahead", files...)
						remote.set(func() { remote.changes[base+"..."+second] = remote.changes[first+"..."+second] })
						latest = second
						observe(!pollFirst, first, second)
						g.waiting(t, f, 2)
					} else {
						observe(!pollFirst, base, first)
						if pollFirst {
							g.waiting(t, f, 2)
						} else {
							time.Sleep(takeOverRetry) // the poll waits for the delivery, not in the queue
							g.waiting(t, f, 1)
						}
					}
					f.expect(t, "while both wait", did{})
					release()
					wg.Wait()
					f.expect(t, "after both", did{1, 1, 1, 1})
					f.onlyRun(t, latest)
					if cp := f.checkpoint(t, "main"); cp.Commit != latest || !cp.Dispatched {
						t.Errorf("checkpoint %+v, want it at the latest commit and dispatched", cp)
					}
					g.tick(t)
					f.expect(t, "after another poll", did{1, 1, 1, 1})
				})
			})
		}
	}
}

// A change whose capture gets no turn, because it waited too long or too many wait, stays owed, whether a
// poll or a delivery brought it. The next poll starts its run, and nothing that was started before twice.
func TestChangeWithoutATurnStaysOwed(t *testing.T) {
	for name, options := range map[string]keyqueue.Options{
		"it waited too long": {},
		"the queue is full":  {MaxWaiters: 1},
	} {
		for _, delivered := range []bool{false, true} {
			by := " (poll)"
			if delivered {
				by = " (delivery)"
			}
			t.Run(name+by, func(t *testing.T) {
				onEachProvider(t, func(t *testing.T, remote *remote) {
					db, repo := testDB(t), repoName()
					f := newTenant(t, db, repo)
					g := newRig(t, db, remote, f).queued(options)
					base, head := sha(repo+"1"), sha(repo+"2")
					remote.push(repo, "main", base, "ahead")
					g.tick(t)
					remote.push(repo, "main", head, "ahead", "infra/main.tf", "ansible/site.yml", "hosts.yml")
					release := g.holdTurn(t, f)
					var other sync.WaitGroup
					if options.MaxWaiters > 0 {
						other.Go(func() { _ = g.dispatcher.Captures.Do(t.Context(), f.workspace.ID, func() {}) })
						g.waiting(t, f, options.MaxWaiters)
					} else {
						g.dispatcher.CaptureTimeout = 200 * time.Millisecond
					}
					if delivered {
						if _, err := g.dispatcher.DeliverPush(t.Context(), f.pushOf(base, head)); err == nil {
							t.Error("a delivery without its run reported no error")
						}
					} else {
						g.tick(t)
					}
					f.expect(t, "without a turn", did{0, 1, 1, 1})
					if cp := f.checkpoint(t, "main"); cp.Commit != head || cp.Dispatched {
						t.Fatalf("checkpoint %+v, want it at the commit and owed", cp)
					}
					release()
					other.Wait()
					g.dispatcher.CaptureTimeout = 0
					g.tick(t)
					f.expect(t, "after the next poll", did{1, 1, 1, 1})
					f.onlyRun(t, head)
					if cp := f.checkpoint(t, "main"); !cp.Dispatched {
						t.Error("the checkpoint still owes its work")
					}
				})
			})
		}
	}
}

// A polled pull request whose plan gets no turn is planned by the next poll.
func TestPullRequestWithoutATurnStaysDue(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f).queued(keyqueue.Options{})
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.pull(repo, 1, "main", sha(repo+"pr1"), "infra/main.tf")
		release := g.holdTurn(t, f)
		g.dispatcher.CaptureTimeout = 200 * time.Millisecond
		g.tick(t)
		if heads := f.target(t).PullHeads; len(f.plans(t)) != 0 || heads[1] != "" {
			t.Fatalf("%d plans and heads %v without a turn, want none of the pull request", len(f.plans(t)), heads)
		}
		release()
		g.dispatcher.CaptureTimeout = 0
		g.tick(t)
		g.tick(t)
		if plans := f.plans(t); len(plans) != 1 || plans[0].ConfigurationVersion.CommitHash != sha(repo+"pr1") {
			t.Errorf("%d plans (%+v) after the next polls, want one of the head", len(plans), plans)
		}
	})
}

// A poll that waited acts on the workspace as it is when its run is created, as a delivery does.
func TestPollMeetsAChangedWorkspace(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pull      bool
		change    map[string]any
		runs      int
		autoApply bool
	}{
		{"on another branch", false, map[string]any{"vcs_branch": "release"}, 0, false},
		{"of another repository", false, map[string]any{"vcs_repository": "acme/other"}, 0, false},
		{"without a connection", false, map[string]any{"vcs_connection_id": nil}, 0, false},
		{"that no longer queues runs", false, map[string]any{"auto_queue_runs": false}, 0, false},
		{"that applies by itself by now", false, map[string]any{"auto_apply": true}, 1, true},
		{"that no longer plans pull requests", true, map[string]any{"speculative_enabled": false}, 0, false},
		{"that applies by itself, for a pull request", true, map[string]any{"auto_apply": true}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, remote, repo := testDB(t), newRemote(), repoName()
			f := newTenant(t, db, repo)
			g := newRig(t, db, remote, f).queued(keyqueue.Options{})
			remote.push(repo, "main", sha(repo+"1"), "ahead")
			g.tick(t)
			if tc.pull {
				remote.pull(repo, 1, "main", sha(repo+"2"), "infra/main.tf")
			} else {
				remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf")
			}
			release := g.holdTurn(t, f)
			var wg sync.WaitGroup
			wg.Go(func() { g.tick(t) })
			g.waiting(t, f, 1)
			if err := db.Model(&models.Workspace{}).Where("id = ?", f.workspace.ID).UpdateColumns(tc.change).Error; err != nil {
				t.Fatal(err)
			}
			release()
			wg.Wait()
			var runs []models.Run
			if err := db.Find(&runs, "workspace_id = ?", f.workspace.ID).Error; err != nil {
				t.Fatal(err)
			}
			if len(runs) != tc.runs || (len(runs) == 1 && runs[0].AutoApply != tc.autoApply) {
				t.Errorf("runs %+v, want %d with auto-apply %t", runs, tc.runs, tc.autoApply)
			}
			var events []models.WebhookEvent
			if err := db.Find(&events, "repository = ? AND commit = ?", repo, sha(repo+"2")).Error; err != nil {
				t.Fatal(err)
			}
			for _, e := range events {
				if e.Status == "failed" {
					t.Errorf("the poll is recorded as failed: %s", e.Message)
				}
			}
			if !tc.pull {
				if cp := f.checkpoint(t, "main"); !cp.Dispatched {
					t.Error("the checkpoint owes a run that the workspace does not want")
				}
			}
		})
	}
}

// The run of a Generic Git comparison starts under the workspace's row lock, so it never waits in the queue
// of captures: one of those may wait for that row.
func TestComparisonRunTakesNoTurn(t *testing.T) {
	db := testDB(t)
	f := newTenant(t, db, repoName())
	f.conn.Provider = models.VCSProviderGit
	if err := db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error; err != nil {
		t.Fatal(err)
	}
	g := newRig(t, db, newRemote(), f).queued(keyqueue.Options{})
	if err := g.polls.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	target := f.target(t)
	cp := f.checkpoint(t, "main")
	base, head := sha(f.repo+"1"), sha(f.repo+"2")
	if _, err := g.polls.RecordBaseline(t.Context(), cp.ID, base, ""); err != nil {
		t.Fatal(err)
	}
	cp.Commit = base
	if err := g.admitComparison(t.Context(), &repo{conn: &f.conn, target: target}, cp, head); err != nil {
		t.Fatal(err)
	}
	// Past its time a comparison is decided without its result.
	g.claim = func(context.Context, int, time.Duration, []uuid.UUID) ([]models.VCSPollTarget, error) {
		return nil, nil
	}
	g.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	g.holdTurn(t, f)
	g.dispatcher.CaptureTimeout = 2 * time.Second
	if err := g.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.expect(t, "while the workspace's turn is taken", did{1, 1, 1, 1})
	f.onlyRun(t, head)
}
