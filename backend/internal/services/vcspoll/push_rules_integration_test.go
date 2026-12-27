// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// finish ends the tenant's runs and jobs, so that a new push neither cancels nor joins them.
func (f *tenant) finish(t *testing.T) {
	t.Helper()
	for _, end := range []*gorm.DB{
		f.db.Model(&models.Run{}).Where("workspace_id = ?", f.workspace.ID).Update("status", models.RunStatusApplied),
		f.db.Model(&models.AnsibleJob{}).Where("template_id = ?", f.template.ID).Update("status", models.AnsibleJobStatusSuccessful),
	} {
		if end.Error != nil {
			t.Fatal(end.Error)
		}
	}
}

// launched lists the commits the template's jobs were launched for, oldest first.
func (f *tenant) launched(t *testing.T) string {
	t.Helper()
	var commits []string
	if err := f.db.Model(&models.AnsibleJob{}).Where("template_id = ?", f.template.ID).Order("created_at").Pluck("push_commit", &commits).Error; err != nil {
		t.Fatal(err)
	}
	return strings.Join(commits, " ")
}

// ran lists the commits of the workspace's runs, oldest first.
func (f *tenant) ran(t *testing.T) string {
	t.Helper()
	var commits []string
	if err := f.db.Model(&models.Run{}).Joins("JOIN configuration_versions cv ON cv.id = runs.configuration_version_id").
		Where("runs.workspace_id = ?", f.workspace.ID).Order("runs.created_at").Pluck("cv.commit_hash", &commits).Error; err != nil {
		t.Fatal(err)
	}
	return strings.Join(commits, " ")
}

// A branch that is moved back to an earlier commit runs and launches that commit again, once, when only the
// poll sees it (AC-05). A webhook of the first push of that commit, or of the rewind itself, adds nothing.
func TestPollRunsACommitTheBranchWentBackTo(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		base, a, b := sha(repo+"1"), sha(repo+"2"), sha(repo+"3")
		remote.push(repo, "main", base, "ahead")
		g.tick(t)
		for _, commit := range []string{a, b} {
			remote.push(repo, "main", commit, "ahead", "infra/main.tf")
			g.tick(t)
			f.finish(t)
		}
		remote.push(repo, "main", a, "behind")
		want := strings.Join([]string{a, b, a}, " ")
		for _, step := range []struct {
			name string
			do   func()
		}{
			{"the rewind", func() { g.tick(t) }},
			{"an unchanged poll", func() { g.tick(t) }},
			{"the webhook of the rewind", func() { g.deliver(t, f, b, a) }},
			{"the first webhook of the commit again", func() { g.deliver(t, f, base, a) }},
			{"the last poll", func() { g.tick(t) }},
		} {
			step.do()
			f.finish(t)
			if got := f.launched(t); got != want {
				t.Errorf("after %s: launched for %q, want %q", step.name, got, want)
			}
			if got := f.ran(t); got != want {
				t.Errorf("after %s: ran %q, want %q", step.name, got, want)
			}
		}
	})
}

// A webhook of a push the branch has passed starts nothing, whichever of the two saw the later one.
func TestAnOldWebhookAfterThePollStartsNothing(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		base, a, b := sha(repo+"1"), sha(repo+"2"), sha(repo+"3")
		remote.push(repo, "main", base, "ahead")
		g.tick(t)
		for _, commit := range []string{a, b} {
			remote.push(repo, "main", commit, "ahead", "infra/main.tf")
			g.tick(t)
			f.finish(t)
		}
		remote.compare(b, a, "behind")
		g.deliver(t, f, base, a)
		if got, want := f.launched(t), a+" "+b; got != want {
			t.Errorf("launched for %q, want %q", got, want)
		}
		if got, want := f.ran(t), a+" "+b; got != want {
			t.Errorf("ran %q, want %q", got, want)
		}
		if cp := f.checkpoint(t, "main"); cp.Commit != b {
			t.Errorf("the checkpoint went back to %s", cp.Commit)
		}
	})
}

// Just after a webhook the provider's API can still name the commit before. A poll that reads it runs
// nothing; the branch counts as moved back when a later poll reads the same.
func TestPollDoesNotTakeALaggingAnswerForARewind(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		a, b := sha(repo+"1"), sha(repo+"2")
		remote.push(repo, "main", a, "ahead")
		g.tick(t)
		g.deliver(t, f, a, b)
		f.finish(t)
		remote.compare(b, a, "behind")
		g.tick(t) // the API still says a
		if got := f.ran(t); got != b {
			t.Errorf("ran %q after a lagging answer, want %q", got, b)
		}
		g.now = func() time.Time { return time.Now().Add(apiLag) }
		g.tick(t)
		if got, want := f.ran(t), b+" "+a; got != want {
			t.Errorf("ran %q once the branch stayed there, want %q", got, want)
		}
	})
}

// A template that no longer launches on a push starts no job for a change that a poll finds.
func TestPollRespectsTheTemplatesOptIn(t *testing.T) {
	db, remote, repo := testDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	g.tick(t)
	remote.push(repo, "main", sha(repo+"2"), "ahead", "README.md")
	// Turned off after the push was matched to the template, before its launch reads it.
	name, off := "vcspoll:opt-out-"+repo, false
	if err := db.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		if _, listed := tx.Statement.Dest.(*[]models.AnsibleJobTemplate); listed && !off {
			off = true
			if err := db.Exec("UPDATE ansible_job_templates SET launch_on_webhook = false WHERE id = ?", f.template.ID).Error; err != nil {
				t.Error(err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Callback().Query().Remove(name) })
	g.tick(t)
	if !off {
		t.Fatal("the templates were never listed")
	}
	f.expect(t, "a push after the opt-out", did{snapshots: 1, syncs: 1})
}

// The loop starts new polls while the provider of one connection does not answer, and looks again for the
// targets of the others.
func TestAHangingConnectionHoldsUpNoOther(t *testing.T) {
	db, remote, repo, slowRepo := testDB(t), newRemote(), repoName(), repoName()
	slow, f := newTenant(t, db, slowRepo), newTenant(t, db, repo)
	g := newRig(t, db, remote, slow, f)
	asked, answer := make(chan struct{}, 8), make(chan struct{})
	remote.set(func() {
		remote.before = func(r *http.Request) {
			if strings.Contains(r.URL.Path, slowRepo) {
				asked <- struct{}{}
				<-answer
			}
		}
	})
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	remote.push(slowRepo, "main", sha(slowRepo+"1"), "ahead")
	due := func(f *tenant) {
		t.Helper()
		if err := db.Model(&models.VCSPollTarget{}).Where("vcs_connection_id = ?", f.conn.ID).Update("next_poll_at", time.Now().Add(-time.Minute)).Error; err != nil {
			t.Fatal(err)
		}
	}
	reached := func(commit string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); f.checkpoint(t, "main").Commit != commit; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the other connection was not polled while one hangs")
			}
		}
	}
	if err := g.start(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-asked
	reached(sha(repo + "1"))
	for ; g.isBusy(f); time.Sleep(10 * time.Millisecond) { // its poll ends on its own
	}
	remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf")
	due(f)
	if err := g.start(t.Context()); err != nil {
		t.Fatal(err)
	}
	reached(sha(repo + "2"))
	if !g.isBusy(slow) {
		t.Error("the hanging connection was given up")
	}
	close(answer)
	g.polling.Wait()
	f.expect(t, "polled beside a hanging connection", did{1, 1, 1, 1})
}

func (g *rig) isBusy(f *tenant) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.busy[f.conn.ID]
}

// While one organization is being deleted, a look for due targets returns and polls the others.
func TestADeletedOrganizationHoldsUpNoPoll(t *testing.T) {
	db, remote, repo, goneRepo := testDB(t), newRemote(), repoName(), repoName()
	gone, f := newTenant(t, db, goneRepo), newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	g.tick(t)
	tx := db.Begin()
	t.Cleanup(func() { tx.Rollback() })
	if err := tx.Exec("SELECT 1 FROM organizations WHERE id = ? FOR UPDATE", gone.org.ID).Error; err != nil {
		t.Fatal(err)
	}
	remote.push(repo, "main", sha(repo+"2"), "ahead", "infra/main.tf")
	if err := db.Model(&models.VCSPollTarget{}).Where("vcs_connection_id = ?", f.conn.ID).Update("next_poll_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := g.Tick(ctx); err != nil {
		t.Fatalf("a look for due targets waited for the delete: %v", err)
	}
	f.expect(t, "polled beside a delete", did{1, 1, 1, 1})
}
