// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// publishes adds a module of the tenant that publishes the repository's tags through conn.
func (f *tenant) publishes(t *testing.T, conn uuid.UUID, auto bool) *models.Module {
	t.Helper()
	m := &models.Module{
		ID: uuid.New(), OrganizationID: f.org.ID, Name: "net-" + uuid.NewString()[:8], Provider: "aws",
		VCSConnectionID: &conn, VCSRepository: f.repo, AutoPublishTags: auto,
	}
	create(t, f.db, m)
	t.Cleanup(func() {
		f.db.Delete(&models.WorkItem{}, "module_id = ?", m.ID)
		f.db.Delete(&models.ModuleVersion{}, "module_id = ?", m.ID)
		f.db.Delete(&models.Module{}, "id = ?", m.ID)
	})
	return m
}

func (f *tenant) captures(t *testing.T, m *models.Module) (tags []string) {
	t.Helper()
	if err := f.db.Model(&models.WorkItem{}).Where("module_id = ? AND kind = ?", m.ID, models.WorkItemModuleTagSnapshot).
		Order("created_at").Pluck("requested_ref", &tags).Error; err != nil {
		t.Fatal(err)
	}
	return tags
}

func (r *remote) tag(repo string, names ...string) {
	r.set(func() { r.tags[repo] = append(r.tags[repo], names...) })
}

// The tags a repository has when polling starts publish nothing (AC-07). A new version tag is captured
// once, by the modules that publish the repository's tags through the polled connection (AC-19).
func TestPollPublishesNewTags(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f, other := newTenant(t, db, repo), newTenant(t, db, repo)
		remote.connect(t, f, other)
		module, manual := f.publishes(t, f.conn.ID, true), f.publishes(t, f.conn.ID, false)
		own, foreign := other.publishes(t, other.conn.ID, true), other.publishes(t, f.conn.ID, true)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		remote.tag(repo, "v0.1.0", "v0.2.0", "v0.3.0")
		g.tick(t)
		g.tick(t)
		if got := f.captures(t, module); len(got) != 0 {
			t.Fatalf("captured %v at the baseline, want nothing", got)
		}

		remote.tag(repo, "v1.0.0", "nightly")
		g.tick(t)
		g.tick(t)
		if got := f.captures(t, module); len(got) != 1 || got[0] != "v1.0.0" {
			t.Errorf("captured %v, want v1.0.0 once", got)
		}
		for name, m := range map[string]*models.Module{
			"auto-publish off": manual, "another organization on the installation": own, "another organization naming the connection": foreign,
		} {
			if got := f.captures(t, m); len(got) != 0 {
				t.Errorf("%s: captured %v, want nothing", name, got)
			}
		}
		if got := f.target(t).KnownTags; len(got) != 5 {
			t.Errorf("known tags %v, want all five, the one that is no version included", got)
		}

		// Once the version exists the tag is spent, even when it is deleted and made again.
		db.Delete(&models.WorkItem{}, "module_id = ?", module.ID)
		create(t, db, &models.ModuleVersion{ID: uuid.New(), ModuleID: module.ID, Version: "1.0.0", PublishedAt: time.Now()})
		remote.set(func() { remote.tags[repo] = remote.tags[repo][:3] })
		g.tick(t)
		remote.tag(repo, "v1.0.0")
		g.tick(t)
		if got := f.captures(t, module); len(got) != 0 {
			t.Errorf("captured %v for a version that exists", got)
		}

		// Without a publishing module the list is dropped, so a later module starts from a new baseline.
		if err := db.Model(module).Update("auto_publish_tags", false).Error; err != nil {
			t.Fatal(err)
		}
		g.tick(t)
		if target := f.target(t); target.PollTags || target.KnownTags != nil || target.TagsETag != "" {
			t.Errorf("target %+v still keeps tags nothing publishes", target)
		}
	})
}

func TestPollPublishesAzureDevOpsTagsWithSpacesInRepositoryPath(t *testing.T) {
	db, remote := testDB(t), newRemote()
	remote.azure = true
	repo := "My Project/infra " + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	module := f.publishes(t, f.conn.ID, true)
	g := newRig(t, db, remote, f)
	remote.push(repo, "main", sha(repo+"1"), "ahead")
	g.tick(t)

	remote.tag(repo, "v1.0.0", "nightly")
	g.tick(t)
	g.tick(t)

	if got := f.captures(t, module); len(got) != 1 || got[0] != "v1.0.0" {
		t.Errorf("captured %v, want v1.0.0 once", got)
	}
	target := f.target(t)
	if len(target.KnownTags) != 2 || target.ConsecutiveFailures != 0 {
		t.Errorf("known tags %v and %d consecutive failures, want both tags known and zero failures",
			target.KnownTags, target.ConsecutiveFailures)
	}
}

// A webhook that delivers the same tag before, after or while it is polled adds no second capture.
func TestPollAndWebhookPublishATagOnce(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		module := f.publishes(t, f.conn.ID, true)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		webhook := func(tag string) {
			if _, err := g.dispatcher.Tag(context.Background(), vcsdispatch.TagChange{
				Targets: []vcsdispatch.Target{{Connection: f.conn}}, Repository: repo, Tag: tag,
			}); err != nil {
				t.Error(err)
			}
		}
		remote.tag(repo, "v1.0.0")
		webhook("v1.0.0")
		g.tick(t)
		remote.tag(repo, "v1.1.0")
		g.tick(t)
		webhook("v1.1.0")
		remote.tag(repo, "v1.2.0")
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() { webhook("v1.2.0") })
		}
		g.tick(t)
		wg.Wait()
		if got := f.captures(t, module); len(got) != 3 {
			t.Errorf("captured %v, want each of the three tags once", got)
		}
	})
}

// A tag whose capture could not be queued is published by the next poll.
func TestPollRepeatsAFailedTag(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		module := f.publishes(t, f.conn.ID, true)
		g := newRig(t, db, remote, f)
		remote.push(repo, "main", sha(repo+"1"), "ahead")
		g.tick(t)
		fail, name := true, "vcspoll:fail-"+repo
		if err := db.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) {
			if _, ok := tx.Statement.Dest.(*models.WorkItem); ok && fail {
				_ = tx.AddError(context.DeadlineExceeded)
			}
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Callback().Create().Remove(name) })
		remote.tag(repo, "v1.0.0")
		g.tick(t)
		fail = false
		if got, target := f.captures(t, module), f.target(t); len(got) != 0 || len(target.KnownTags) != 0 || target.TagsETag != "" {
			t.Fatalf("captured %v, known %v; want the tag still unknown", got, target.KnownTags)
		}
		if target := f.target(t); target.ConsecutiveFailures != 1 || target.LastErrorClass != repository.VCSPollErrorDispatch {
			t.Errorf("poll recorded %d failures with class %q, want 1 dispatch failure", target.ConsecutiveFailures, target.LastErrorClass)
		}
		g.tick(t)
		if got := f.captures(t, module); len(got) != 1 {
			t.Errorf("captured %v after the failure passed, want the tag", got)
		}
		if target := f.target(t); target.ConsecutiveFailures != 0 {
			t.Errorf("poll recorded %d consecutive failures after recovery, want 0", target.ConsecutiveFailures)
		}
	})
}
