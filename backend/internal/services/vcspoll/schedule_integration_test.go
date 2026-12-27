// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"fmt"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

// due is how long after now the tenant's target is polled again.
func (f *tenant) due(t *testing.T) time.Duration {
	t.Helper()
	return time.Until(f.target(t).NextPollAt)
}

func near(got, want, tolerance time.Duration) bool {
	return got > want-tolerance && got < want+tolerance
}

// A connection with a tenth of its budget left, or told to wait, gets no request until then (AC-09).
func TestPollHonoursTheProvidersLimits(t *testing.T) {
	reset := time.Now().Add(40 * time.Minute)
	for _, tc := range []struct {
		name    string
		status  int
		headers map[string]string
		want    time.Duration
		class   string
		azure   bool
	}{
		{"a tenth left", 0, map[string]string{
			"X-RateLimit-Limit": "5000", "X-RateLimit-Remaining": "500", "X-RateLimit-Reset": fmt.Sprint(reset.Unix()),
		}, 40 * time.Minute, "", false},
		{"asked to wait on success", 0, map[string]string{"Retry-After": "900"}, 15 * time.Minute, "", false},
		{"Azure DevOps delays while it answers", 0, map[string]string{"Retry-After": "900"}, 15 * time.Minute, "", true},
		{"too many requests", 429, map[string]string{"Retry-After": "1200"}, 20 * time.Minute, models.VCSErrorRateLimited, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, remote, repo := testDB(t), newRemote(), repoName()
			remote.azure = tc.azure
			f := newTenant(t, db, repo)
			g := newRig(t, db, remote, f)
			remote.push(repo, "main", sha(repo+"1"), "ahead")
			remote.set(func() { remote.status, remote.headers = tc.status, tc.headers })
			g.tick(t)
			if got := f.due(t); !near(got, tc.want, 5*time.Second) {
				t.Errorf("polled again in %s, want %s", got, tc.want)
			}
			if target := f.target(t); target.LastErrorClass != tc.class {
				t.Errorf("recorded class %q, want %q", target.LastErrorClass, tc.class)
			}
			// Made due early, as a new target of the same connection would be, it still waits.
			before := remote.count(repo)
			failures := f.target(t).ConsecutiveFailures
			g.tick(t)
			if after := remote.count(repo); after != before {
				t.Errorf("made %d requests while told to wait", after-before)
			}
			if got := f.due(t); !near(got, tc.want, 5*time.Second) || f.target(t).ConsecutiveFailures != failures {
				t.Errorf("held target is due in %s with %d failures, want %s and %d", got, f.target(t).ConsecutiveFailures, tc.want, failures)
			}
		})
	}
}

// A poll stops at the answer that asks it to wait or leaves a tenth of the budget. What it did not read
// is found by the poll after the wait, and dispatched once (AC-09).
func TestPollStopsWhenToldToWait(t *testing.T) {
	reset := time.Now().Add(40 * time.Minute)
	for name, headers := range map[string]map[string]string{
		"asked to wait": {"Retry-After": "900"},
		"a tenth left":  {"X-RateLimit-Limit": "5000", "X-RateLimit-Remaining": "500", "X-RateLimit-Reset": fmt.Sprint(reset.Unix())},
	} {
		t.Run(name, func(t *testing.T) {
			onEachProvider(t, func(t *testing.T, remote *remote) {
				db, repo := testDB(t), repoName()
				f := newTenant(t, db, repo)
				remote.connect(t, f)
				module := f.publishes(t, f.conn.ID, true)
				g := newRig(t, db, remote, f)
				remote.push(repo, "main", sha(repo+"1"), "ahead")
				g.tick(t)
				remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf", "ansible/site.yml")
				remote.pull(repo, 1, "main", sha(repo+"pr1"), "docs/a.md")
				remote.pull(repo, 2, "main", sha(repo+"pr2"), "infra/main.tf")
				remote.tag(repo, "v1.0.0")

				waited := func() {
					t.Helper()
					remote.set(func() { remote.headers = nil })
					if err := db.Model(&models.VCSConnectionHealth{}).Where("vcs_connection_id = ?", f.conn.ID).
						Updates(map[string]any{"poll_hold_until": nil, "rate_remaining": 5000}).Error; err != nil {
						t.Fatal(err)
					}
				}
				remote.set(func() { remote.headers = headers })
				before := remote.count()
				g.tick(t)
				if n := remote.count() - before; n != 1 {
					t.Errorf("made %d requests, want only the one that was told to wait", n)
				}
				f.expect(t, "while told to wait", did{})
				if target := f.target(t); target.ConsecutiveFailures != 0 || target.LastErrorClass != "" {
					t.Errorf("counted as %d failures of class %q, want none", target.ConsecutiveFailures, target.LastErrorClass)
				}

				// Told to wait again by the comparison of the first pull request, the poll leaves the
				// second as it was, and does not take its unread files for a change of everything.
				waited()
				remote.set(func() { remote.headersAt = "..." + sha(repo+"pr1") })
				if remote.azure {
					remote.set(func() { remote.headersAt = "targetVersion=" + sha(repo+"pr1") })
				}
				remote.set(func() { remote.headers = headers })
				g.tick(t)
				if plans := f.plans(t); len(plans) != 0 {
					t.Errorf("%d plans, want none until the files are read", len(plans))
				}
				f.expect(t, "the branch, read before the wait", did{1, 1, 1, 1})

				waited()
				remote.set(func() { remote.headersAt = "" })
				g.tick(t)
				g.tick(t)
				f.expect(t, "after the wait", did{2, 1, 1, 1})
				if plans := f.plans(t); len(plans) != 1 || plans[0].ConfigurationVersion.PRNumber != 2 {
					t.Errorf("%d plans, want one of pull request 2", len(plans))
				}
				if tags := f.captures(t, module); len(tags) != 1 {
					t.Errorf("captured %v, want the new tag once", tags)
				}
			})
		})
	}
}

// A wait the provider asked one poller for holds every target of the connection, on every replica and
// after a restart (AC-09).
func TestPollersShareTheProvidersWait(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo, second := testDB(t), repoName(), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		remote.push(second, "main", sha(second+"1"), "ahead")
		remote.set(func() { remote.headers = map[string]string{"Retry-After": "900"} })
		g.tick(t)
		remote.set(func() { remote.headers = nil })
		if err := db.Model(&f.playbook).Update("vcs_repository", second).Error; err != nil {
			t.Fatal(err)
		}
		replica := newRig(t, db, remote, f)
		before := remote.count()
		replica.tick(t)
		if after := remote.count(); after != before {
			t.Errorf("another poller made %d requests while the connection was told to wait", after-before)
		}
		var targets []models.VCSPollTarget
		if err := db.Find(&targets, "vcs_connection_id = ?", f.conn.ID).Error; err != nil || len(targets) != 2 {
			t.Fatalf("%d targets, %v; want both repositories", len(targets), err)
		}
		for _, target := range targets {
			if got := time.Until(target.NextPollAt); !near(got, 15*time.Minute, 5*time.Second) {
				t.Errorf("%s is due in %s, want the 15 minutes asked for", target.Repository, got)
			}
		}
	})
}

// An outage doubles a target's wait and one success ends that (AC-09).
func TestPollBacksOffDuringAnOutage(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		remote.set(func() { remote.status = 500 })
		for i, want := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
			g.tick(t)
			want *= time.Minute
			if got := f.due(t); !near(got, want, want/10+5*time.Second) {
				t.Errorf("failure %d: polled again in %s, want about %s", i+1, got, want)
			}
		}
		if h, err := g.health.Get(t.Context(), f.conn.ID); err != nil || h.LastErrorClass != models.VCSErrorServer || h.LastErrorStatus != 500 {
			t.Errorf("health %+v, %v; want the outage recorded", h, err)
		}
		// What was pushed during the outage is one change.
		remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf")
		remote.set(func() { remote.status = 0 })
		g.tick(t)
		f.expect(t, "after the outage", did{1, 1, 1, 1})
		if got := f.due(t); !near(got, time.Minute, 5*time.Second) || f.target(t).ConsecutiveFailures != 0 {
			t.Errorf("polled again in %s, want the interval", got)
		}
	})
}
