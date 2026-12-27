// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Two pollers on one database read each due branch once between them and dispatch each change once
// (AC-15). They claim as in production, which takes any due target, so the test has a database of its
// own.
func TestTwoPollersShareTheTargets(t *testing.T) {
	db, remote := dbtest.Throwaway(t, "vcspoll_", &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}), newRemote()
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("schema: %v", err)
	}
	var tenants []*tenant
	for range 20 {
		f := newTenant(t, db, repoName())
		remote.push(f.repo, "main", sha(f.repo+"1"), "ahead")
		tenants = append(tenants, f)
	}
	first, second := newRig(t, db, remote, tenants...), newRig(t, db, remote, tenants...)
	first.claim, second.claim = first.polls.ReconcileAndClaim, second.polls.ReconcileAndClaim
	round := func() {
		t.Helper()
		ids := first.connections()
		if err := db.Model(&models.VCSPollTarget{}).Where("vcs_connection_id IN ?", ids).Update("next_poll_at", time.Now().Add(-time.Hour)).Error; err != nil {
			t.Fatal(err)
		}
		remote.set(func() { remote.requests = nil })
		var wg sync.WaitGroup
		for _, g := range []*rig{first, second} {
			wg.Go(func() {
				if err := g.Tick(t.Context()); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		for _, f := range tenants {
			if n := remote.count(f.repo, "/branches/main"); n != 1 {
				t.Errorf("read %s %d times in one round, want once", f.repo, n)
			}
		}
	}
	round()
	for _, f := range tenants {
		remote.push(f.repo, "main", sha(f.repo+"2"), "diverged")
	}
	round()
	for _, f := range tenants {
		f.expect(t, f.repo, did{1, 1, 1, 1})
	}
}

// With polling disabled the provider gets no request, and webhooks still move checkpoints (AC-14).
func TestDisabledPollerMakesNoRequest(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	g.settings.Enabled = false
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	g.tick(t)
	if f.checkpoint(t, "main").Commit != "" {
		t.Error("a disabled poller recorded a commit")
	}
	if _, err := g.dispatcher.DeliverPush(t.Context(), vcsdispatch.PushChange{
		Targets: []vcsdispatch.Target{{Connection: f.conn}}, Provider: models.VCSProviderGitHub, Repository: repo, Branch: "main",
		Commit: sha(repo + "1"), Source: models.VCSChangeSourceWebhook,
	}); err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	if cp := f.checkpoint(t, "main"); cp.Commit != sha(repo+"1") || !cp.Dispatched {
		t.Errorf("checkpoint %+v, want it moved by the webhook", cp)
	}
	if n := remote.count(); n != 0 {
		t.Errorf("made %d requests, want none", n)
	}
}
