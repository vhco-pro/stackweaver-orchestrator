// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
)

func TestPollAndWebhookHonorVCSProjectScope(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		g := newRig(t, db, remote, f)
		allowed := models.Project{OrganizationID: f.org.ID, Name: "allowed"}
		create(t, db, &allowed)
		t.Cleanup(func() { db.Delete(&allowed, "id = ?", allowed.ID) })
		if err := db.Model(&f.conn).Update("organization_scoped", false).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", f.conn.ID, allowed.ID).Error; err != nil {
			t.Fatal(err)
		}

		deniedModule := f.publishes(t, f.conn.ID, true)
		before := sha(repo + "base")
		remote.push(repo, "main", before, "ahead")
		g.tick(t)
		if got := remote.count(repo); got != 0 {
			t.Errorf("poll for unavailable connection called the provider %d time(s)", got)
		}
		g.deliver(t, f, before, sha(repo+"push"))
		f.expect(t, "a webhook for a disallowed project", did{})
		if got := remote.count(repo); got != 0 {
			t.Errorf("webhook for unavailable connection called the provider %d time(s)", got)
		}
		if _, err := g.dispatcher.Tag(t.Context(), vcsdispatch.TagChange{
			Targets:  vcsdispatch.TargetsOf([]models.VCSConnection{f.conn}),
			Provider: f.conn.Provider, Repository: repo, Tag: "v1.0.0",
		}); err != nil {
			t.Fatal(err)
		}
		if tags := f.captures(t, deniedModule); len(tags) > 0 {
			t.Errorf("module on limited connection captured tags %v", tags)
		}

		if err := db.Model(&f.workspace).Update("project_id", allowed.ID).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Model(&f.workspace).Update("project_id", f.project.ID) })
		g.deliver(t, f, sha(repo+"push"), sha(repo+"allowed"))
		f.expect(t, "a webhook with one allowed workspace", did{1, 0, 0, 0})
		if err := db.Model(&f.conn).Update("organization_scoped", true).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := g.dispatcher.Tag(t.Context(), vcsdispatch.TagChange{
			Targets:  vcsdispatch.TargetsOf([]models.VCSConnection{f.conn}),
			Provider: f.conn.Provider, Repository: repo, Tag: "v1.1.0",
		}); err != nil {
			t.Fatal(err)
		}
		if tags := f.captures(t, deniedModule); len(tags) != 1 || tags[0] != "v1.1.0" {
			t.Errorf("organization-scoped connection captured tags %v, want v1.1.0", tags)
		}
	})
}

func TestWebhookDefaultBranchOnLimitedConnection(t *testing.T) {
	onEachProvider(t, func(t *testing.T, remote *remote) {
		db, repo := testDB(t), repoName()
		f := newTenant(t, db, repo)
		f.follows(t, remote, "trunk")
		g := newRig(t, db, remote, f)
		if err := db.Model(&f.conn).UpdateColumn("organization_scoped", false).Error; err != nil {
			t.Fatal(err)
		}
		f.conn.OrganizationScoped = new(false)
		deliver := func(branch string) {
			t.Helper()
			_, err := g.dispatcher.DeliverPush(t.Context(), vcsdispatch.PushChange{
				Targets:  vcsdispatch.TargetsOf([]models.VCSConnection{f.conn}),
				Provider: f.conn.Provider, Repository: repo, Branch: branch, DefaultBranch: "trunk",
				PreviousCommit: sha(repo + "before"), Commit: sha(repo + branch), Source: models.VCSChangeSourceWebhook,
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		deliver("trunk")
		f.expect(t, "a default branch outside the connection's scope", did{})
		if err := db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", f.conn.ID, f.project.ID).Error; err != nil {
			t.Fatal(err)
		}
		deliver("trunk")
		f.expect(t, "the default branch of an allowed workspace", did{runs: 1})
	})
}
