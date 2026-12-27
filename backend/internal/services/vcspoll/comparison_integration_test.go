// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
	"gorm.io/gorm"
)

func TestPollGenericGitComparisonAdmission(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	db := testDB(t)
	path := repoName()
	f, foreign := newTenant(t, db, path), newTenant(t, db, path)
	server := gitfixture.NewHTTPS(t)
	git := gitfixture.NewRepo(t, server.Root, path)
	base := git.Commit(nil)
	f.conn.Provider = models.VCSProviderGit
	if err := db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error; err != nil {
		t.Fatal(err)
	}
	create(t, db, &models.VCSConnectionGitRemote{
		VCSConnectionID: f.conn.ID, OrganizationID: f.org.ID, URL: server.Address,
		AuthMethod: models.GitAuthNone, CACertificate: server.CA,
	})
	if err := db.Model(&foreign.workspace).Update("vcs_connection_id", f.conn.ID).Error; err != nil {
		t.Fatal(err)
	}
	g := newRig(t, db, newRemote(), f)
	if err := g.dispatcher.Providers.ConfigureGit(repository.NewGitRemoteRepository(db, nil), nil); err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	checkpoints, err := g.polls.Checkpoints(t.Context(), f.target(t).ID)
	if err != nil || len(checkpoints) != 1 || checkpoints[0].Commit != base {
		t.Fatalf("baseline = %+v, %v, want %s", checkpoints, err, base)
	}
	cp := checkpoints[0]
	rows := func() (out []models.VCSComparison) {
		t.Helper()
		if err := db.Where("checkpoint_id = ?", cp.ID).Order("requested_at, id").Find(&out).Error; err != nil {
			t.Fatal(err)
		}
		return out
	}
	if len(rows()) != 0 {
		t.Fatal("baseline admitted a comparison")
	}
	head := git.Commit(nil)
	// Interrupt the last insert. There must be no partial comparison or work item.
	const callback = "test:refuse_comparison_work_item"
	if err := db.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
		if item, ok := tx.Statement.Dest.(*models.WorkItem); ok && item.Kind == models.WorkItemRepositoryComparison && item.OrganizationID == f.org.ID {
			_ = tx.AddError(context.DeadlineExceeded)
		}
	}); err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	if err := db.Callback().Create().Remove(callback); err != nil {
		t.Fatal(err)
	}
	if len(rows()) != 0 {
		t.Fatal("partial admission survived rollback")
	}
	target := f.target(t)
	provider, err := g.dispatcher.Providers.GetProvider(&f.conn)
	if err != nil {
		t.Fatal(err)
	}
	r := &repo{conn: &f.conn, target: target, provider: provider.(vcs.RepositoryPoller), name: path}
	other := New(g.dispatcher, g.health, g.settings)
	var wg sync.WaitGroup
	for _, p := range []*Poller{g.Poller, other} {
		wg.Go(func() {
			if err := p.pollBranch(t.Context(), r, &cp, vcs.BranchState{Commit: head}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got := rows()
	if len(got) != 1 || got[0].Status != models.VCSComparisonPending || got[0].WorkItemID == nil ||
		got[0].BaseCommit != base || got[0].HeadCommit != head {
		t.Fatalf("overlapping polls admitted %+v, want one pending comparison from %s to %s", got, base, head)
	}
	cmp := got[0]
	var effects []models.VCSComparisonEffect
	if err := db.Where("comparison_id = ?", cmp.ID).Find(&effects).Error; err != nil {
		t.Fatal(err)
	}
	if len(effects) != 4 {
		t.Fatalf("effects = %+v, want the four resources of the connection's organization", effects)
	}
	for _, effect := range effects {
		if effect.ResourceID == foreign.workspace.ID {
			t.Fatal("a foreign workspace received an effect")
		}
	}
	stored, err := g.polls.Checkpoint(t.Context(), cp.ID)
	if err != nil || stored.Commit != base {
		t.Fatalf("checkpoint moved before dispatch: %+v, %v", stored, err)
	}

	// A temporary edit that untracks every resource keeps a comparison whose result is still owed.
	for _, resource := range []any{&f.workspace, &f.playbook, &f.inventory} {
		if err := db.Model(resource).Update("vcs_branch", "untracked").Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := g.polls.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(rows()) != 1 {
		t.Fatal("reconciliation removed a checkpoint with an open comparison")
	}
	for _, resource := range []any{&f.workspace, &f.playbook, &f.inventory} {
		if err := db.Model(resource).Update("vcs_branch", "main").Error; err != nil {
			t.Fatal(err)
		}
	}

	git.Git("--git-dir", git.Bare, "update-ref", "-d", "refs/heads/main")
	g.tick(t)
	got = rows()
	if len(got) != 1 || got[0].Status != models.VCSComparisonVoid || got[0].Reason != "branch_deleted" {
		t.Fatalf("deleting the branch left %+v, want one void comparison", got)
	}
	var item models.WorkItem
	if err := db.Take(&item, "id = ?", *cmp.WorkItemID).Error; err != nil || item.Status != models.WorkItemStatusCanceled {
		t.Fatalf("deleted branch's capture = %s, %v", item.Status, err)
	}
	g.tick(t)
	if len(rows()) != 1 {
		t.Fatal("an already observed branch deletion created another comparison")
	}
	git.Git("push", "origin", base+":refs/heads/main")
	g.tick(t)
	got = rows()
	last := got[len(got)-1]
	if last.Status != models.VCSComparisonDecided || last.Reason != "branch_recreated" || last.HeadCommit != base || last.WorkItemID != nil {
		t.Fatalf("recreated branch yielded %+v", got)
	}

	// Admit five moved branches in the same organization. One more branch has no path filter.
	for i := range 6 {
		branch := fmt.Sprintf("topic-%d", i)
		ws := models.Workspace{
			ProjectID: f.project.ID, Name: branch, VCSConnectionID: &f.conn.ID,
			VCSRepository: path, VCSBranch: branch, AutoQueueRuns: true, WorkingDirectory: "infra", FileTriggersEnabled: i < 5,
		}
		create(t, db, &ws)
		git.Git("push", "origin", base+":refs/heads/"+branch)
	}
	g.tick(t)
	for i := range 6 {
		git.Git("push", "origin", head+":refs/heads/"+fmt.Sprintf("topic-%d", i))
	}
	g.tick(t)
	var budget []models.VCSComparison
	if err := db.Joins("JOIN vcs_ref_checkpoints k ON k.id = vcs_comparisons.checkpoint_id").
		Where("vcs_comparisons.organization_id = ? AND k.branch LIKE 'topic-%'", f.org.ID).Find(&budget).Error; err != nil {
		t.Fatal(err)
	}
	pending, busy, unfiltered := 0, 0, 0
	for _, row := range budget {
		switch {
		case row.Status == models.VCSComparisonPending && row.WorkItemID != nil:
			pending++
		case row.Status == models.VCSComparisonDecided && row.Reason == "busy" && row.WorkItemID == nil:
			busy++
		case row.Status == models.VCSComparisonDecided && row.Result == models.VCSComparisonNotNeeded && row.WorkItemID == nil:
			unfiltered++
		}
	}
	if pending != 4 || busy != 1 || unfiltered != 1 {
		t.Fatalf("admission queued %d jobs, found %d busy and %d without filters, want 4, 1, 1", pending, busy, unfiltered)
	}
}
