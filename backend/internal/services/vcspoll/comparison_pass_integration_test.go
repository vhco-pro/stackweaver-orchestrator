// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

func TestGenericGitComparisonPassResumesAndSerializesEffects(t *testing.T) {
	db := testDB(t)
	f := newTenant(t, db, repoName())
	f.conn.Provider = models.VCSProviderGit
	if err := db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error; err != nil {
		t.Fatal(err)
	}
	g := newRig(t, db, newRemote(), f)
	ctx := t.Context()
	if err := g.polls.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	target := f.target(t)
	cps, err := g.polls.Checkpoints(ctx, target.ID)
	if err != nil || len(cps) != 1 {
		t.Fatalf("checkpoints = %v, %v", cps, err)
	}
	cp := cps[0]
	base, head := sha("comparison-pass-base"), sha("comparison-pass-head")
	if _, err := g.polls.RecordBaseline(ctx, cp.ID, base, ""); err != nil {
		t.Fatal(err)
	}
	cp.Commit = base
	if err := g.pollBranch(ctx, &repo{conn: &f.conn, target: target}, &cp, vcs.BranchState{Commit: head}); err != nil {
		t.Fatal(err)
	}
	var row models.VCSComparison
	if err := db.Where("checkpoint_id = ?", cp.ID).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	// The pass has no polling lease and never reads the provider.
	g.claim = func(context.Context, int, time.Duration, []uuid.UUID) ([]models.VCSPollTarget, error) {
		return nil, nil
	}
	g.now = func() time.Time { return row.RequestedAt.Add(11 * time.Minute) }
	held := db.Begin()
	defer held.Rollback()
	if err := held.Exec("SELECT id FROM workspaces WHERE id = ? FOR NO KEY UPDATE", f.workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	passCtx, stop := context.WithCancel(ctx)
	defer stop()
	ended := make(chan struct{})
	go func() { defer close(ended); _ = g.Tick(passCtx) }()
	for deadline := time.Now().Add(4 * time.Second); ; {
		var settled int64
		if err := db.Model(&models.VCSComparisonEffect{}).
			Where("comparison_id = ? AND outcome = ?", row.ID, models.VCSComparisonEffectStarted).Count(&settled).Error; err != nil {
			t.Fatal(err)
		}
		if settled == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pass settled %d effects before the workspace lock, want 3", settled)
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-ended
	if current, err := g.polls.Checkpoint(ctx, cp.ID); err != nil || current.Commit != base {
		t.Fatalf("interrupted dispatch advanced checkpoint: %+v, %v", current, err)
	}
	if err := held.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	other := New(g.dispatcher, g.health, g.settings)
	other.claim, other.now = g.claim, g.now
	var wg sync.WaitGroup
	for _, p := range []*Poller{g.Poller, other} {
		wg.Go(func() {
			if err := p.Tick(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := db.Take(&row, "id = ?", row.ID).Error; err != nil || row.Status != models.VCSComparisonDispatched ||
		row.Result != models.VCSComparisonUnknown || row.Reason != "timeout" {
		t.Fatalf("completed pass = %+v, %v", row, err)
	}
	if current, err := g.polls.Checkpoint(ctx, cp.ID); err != nil || current.Commit != head {
		t.Fatalf("completed dispatch left checkpoint: %+v, %v", current, err)
	}
	if got := f.did(t); got != (did{runs: 1, snapshots: 1, syncs: 1, jobs: 1}) {
		t.Fatalf("resumed and overlapping passes made %+v, want one of each", got)
	}

	checkEvent := func(commit, status, message string) {
		t.Helper()
		var events []models.WebhookEvent
		if err := db.Where("organization_id = ? AND repository = ? AND commit = ?", f.org.ID, f.repo, commit).Find(&events).Error; err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Status != status || !strings.Contains(events[0].Message, message) {
			t.Fatalf("events for %s = %+v, want one %s event with %q", commit, events, status, message)
		}
	}
	checkEvent(head, "success", f.workspace.Name)
	cp.Commit = head

	// Complete comparisons with no matching files have one distinct ignored event.
	complete := func(next string) models.VCSComparison {
		t.Helper()
		if err := g.pollBranch(ctx, &repo{conn: &f.conn, target: target}, &cp, vcs.BranchState{Commit: next}); err != nil {
			t.Fatal(err)
		}
		var decision models.VCSComparison
		if err := db.Where("checkpoint_id = ? AND head_commit = ?", cp.ID, next).Take(&decision).Error; err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if err := db.Model(&decision).Select("status", "result", "paths", "decided_at").Updates(&models.VCSComparison{
			Status: models.VCSComparisonDecided, Result: models.VCSComparisonComplete, Paths: []string{"unrelated.txt"}, DecidedAt: &now,
		}).Error; err != nil {
			t.Fatal(err)
		}
		cp.Commit = next
		return decision
	}
	// A push reaches every playbook and inventory of its branch, so these leave it first.
	for _, resource := range []any{&f.playbook, &f.inventory} {
		if err := db.Model(resource).Update("vcs_branch", "untracked").Error; err != nil {
			t.Fatal(err)
		}
	}
	next := sha("no-matching-files")
	complete(next)
	if err := g.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	checkEvent(next, "ignored", "No workspace, playbook or inventory tracks the changed files")

	// A failure confined to the event cannot keep the checkpoint behind the settled effects.
	last := sha("no-event")
	decision := complete(last)
	const failEvent = "test:refuse_comparison_event"
	if err := db.Callback().Create().Before("gorm:create").Register(failEvent, func(tx *gorm.DB) {
		if event, ok := tx.Statement.Dest.(*models.WebhookEvent); ok && event.Commit == last {
			_ = tx.AddError(context.DeadlineExceeded)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Callback().Create().Remove(failEvent) })
	if err := g.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Take(&decision, "id = ?", decision.ID).Error; err != nil || decision.Status != models.VCSComparisonDispatched || decision.FinishError == "" {
		t.Fatalf("dispatch with a refused event = %+v, %v", decision, err)
	}
	if current, err := g.polls.Checkpoint(ctx, cp.ID); err != nil || current.Commit != last {
		t.Fatalf("refused event held the checkpoint: %+v, %v", current, err)
	}
	if got := f.did(t); got != (did{runs: 1, snapshots: 1, syncs: 1, jobs: 1}) {
		t.Fatalf("ignored comparisons started work: %+v", got)
	}
}

func TestGenericGitComparisonEffectBudgetsAndRotation(t *testing.T) {
	db := testDB(t)
	tenants := make([]*tenant, 9)
	for i := range tenants {
		tenants[i] = newTenant(t, db, repoName())
		if err := db.Model(&tenants[i].conn).Update("provider", models.VCSProviderGit).Error; err != nil {
			t.Fatal(err)
		}
	}
	slices.SortFunc(tenants, func(a, b *tenant) int { return strings.Compare(a.org.ID.String(), b.org.ID.String()) })
	g := newRig(t, db, newRemote(), tenants...)
	if err := g.polls.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	decided := time.Now()
	rows := make([]models.VCSComparison, len(tenants))
	for i, f := range tenants {
		rows[i] = seedDecidedComparison(t, f, decided)
		effects := make([]models.VCSComparisonEffect, 51)
		for j := range effects {
			// A workspace deleted since admission settles as ineligible.
			effects[j] = models.VCSComparisonEffect{ComparisonID: rows[i].ID, ResourceType: "workspace", ResourceID: uuid.NewString()}
		}
		create(t, db, &effects)
	}
	owed := func(i int) int64 {
		t.Helper()
		var n int64
		if err := db.Model(&models.VCSComparisonEffect{}).
			Where("comparison_id = ? AND outcome = ?", rows[i].ID, models.VCSComparisonEffectOwed).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := g.comparisonEffects(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		if got := owed(i); got != 26 {
			t.Errorf("organization %d has %d owed effects after one pass, want 26", i, got)
		}
	}
	if got := owed(8); got != 51 {
		t.Errorf("ninth organization has %d owed effects after 200 attempts, want 51", got)
	}
	if err := g.comparisonEffects(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := owed(8); got != 26 {
		t.Errorf("ninth organization has %d owed effects after the next pass, want 26", got)
	}
	if got := owed(7); got != 26 {
		t.Errorf("eighth organization has %d owed effects after the next pass, want 26", got)
	}
}

func TestGenericGitComparisonEffectFailureExpiresAfterRetry(t *testing.T) {
	db := testDB(t)
	f := newTenant(t, db, repoName())
	f.conn.Provider = models.VCSProviderGit
	if err := db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error; err != nil {
		t.Fatal(err)
	}
	g := newRig(t, db, newRemote(), f)
	if err := g.polls.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	decided := time.Now()
	row := seedDecidedComparison(t, f, decided)
	effect := models.VCSComparisonEffect{ComparisonID: row.ID, ResourceType: "workspace", ResourceID: f.workspace.ID}
	create(t, db, &effect)
	const failRun = "test:refuse_comparison_run"
	attempts := 0
	if err := db.Callback().Create().Before("gorm:create").Register(failRun, func(tx *gorm.DB) {
		if run, ok := tx.Statement.Dest.(*models.Run); ok && run.WorkspaceID == f.workspace.ID {
			attempts++
			_ = tx.AddError(errors.New("fixture refuses run creation"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Callback().Create().Remove(failRun); err != nil {
			t.Error(err)
		}
	})
	for i, elapsed := range []time.Duration{0, 9 * time.Minute, 10 * time.Minute} {
		g.now = func() time.Time { return decided.Add(elapsed) }
		if err := g.comparisonPass(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := db.Take(&effect, "comparison_id = ? AND resource_id = ?", row.ID, f.workspace.ID).Error; err != nil {
			t.Fatal(err)
		}
		want, commit := models.VCSComparisonEffectOwed, row.BaseCommit
		if i == 2 {
			want, commit = models.VCSComparisonEffectFailed, row.HeadCommit
		}
		wantAttempts := min(i+1, 2)
		if attempts != wantAttempts || effect.Outcome != want || effect.Detail != "Queueing this resource's work did not succeed." {
			t.Errorf("after %v: %d attempts, outcome %q, detail %q. Want %d attempts and %q with a safe detail",
				elapsed, attempts, effect.Outcome, effect.Detail, wantAttempts, want)
		}
		if got := f.checkpoint(t, "main").Commit; got != commit {
			t.Errorf("after %v: checkpoint = %q, want %q", elapsed, got, commit)
		}
	}
	f.expect(t, "after failed effects", did{})
}

func seedDecidedComparison(t *testing.T, f *tenant, decided time.Time) models.VCSComparison {
	t.Helper()
	cp := f.checkpoint(t, "main")
	row := models.VCSComparison{
		OrganizationID: f.org.ID, CheckpointID: cp.ID, BaseCommit: cp.Commit, HeadCommit: sha("decided-head"),
		Status: models.VCSComparisonDecided, Result: models.VCSComparisonUnknown, Reason: "timeout",
		RequestedAt: decided.Add(-time.Minute), DecidedAt: &decided,
	}
	create(t, f.db, &row)
	return row
}
