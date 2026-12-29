// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestWebhookStagesPullHeadAcrossRepositoryRename(t *testing.T) {
	db, old := testDB(t), repoName()
	f := newTenant(t, db, old)
	g := newRig(t, db, newRemote(), f)
	const id, otherID = "42", "43"
	require.NoError(t, g.polls.Reconcile(t.Context()))
	original := f.target(t)
	require.NoError(t, db.Model(original).Updates(map[string]any{
		"repository_id": id, "pull_heads": models.PullHeads{7: "previous"},
	}).Error)
	replacement := models.VCSPollTarget{
		OrganizationID: f.org.ID, VCSConnectionID: f.conn.ID, Repository: old + "-renamed", RepositoryID: new(otherID), PullHeads: models.PullHeads{7: "replacement"},
	}
	create(t, db, &replacement)
	stage, err := g.polls.StageRepositoryPullHead(t.Context(), g.connections(), replacement.Repository, id, 7, "delivered")
	require.NoError(t, err)
	readHead := func(target models.VCSPollTarget) string {
		t.Helper()
		heads, err := g.polls.PullHeads(t.Context(), target.ID)
		require.NoError(t, err)
		return heads[7]
	}
	require.Equal(t, "delivered", readHead(*original))
	require.Equal(t, "replacement", readHead(replacement))
	require.NoError(t, stage())
	require.Equal(t, "previous", readHead(*original))
	_, err = g.polls.StageRepositoryPullHead(t.Context(), g.connections(), replacement.Repository, id, 7, models.ClosedPullHead)
	require.NoError(t, err)
	require.NoError(t, stage())
	require.Equal(t, models.ClosedPullHead, readHead(*original), "an earlier rollback must leave a newer close intact")
}

func TestPollFollowsRepositoryIdentity(t *testing.T) {
	db, old := testDB(t), repoName()
	renamed := old + "-renamed"
	const originalID = "7f02dd6a-33ee-441f-8fd5-d76da526be32"
	const replacementID = "7f02dd6a-33ee-441f-8fd5-d76da526be33"
	remote := newRemote()
	remote.azure = true
	remote.repositoryIDs[old] = originalID
	f := newTenant(t, db, old)
	t.Cleanup(func() {
		require.NoError(t, db.Delete(&models.WebhookEvent{}, "organization_id = ?", f.org.ID).Error)
	})
	module := f.publishes(t, f.conn.ID, true)
	for _, resource := range []any{&f.workspace, &f.playbook, &f.inventory, module} {
		require.NoError(t, db.Model(resource).UpdateColumn("vcs_repository_id", originalID).Error)
	}
	g := newRig(t, db, remote, f)
	initial := sha(old + "initial")
	remote.push(old, "main", initial, "ahead")
	remote.tag(old, "v1.0.0")
	g.tick(t)
	target, checkpoint := f.target(t), f.checkpoint(t, "main")
	require.Equal(t, initial, checkpoint.Commit)
	require.Equal(t, models.TagNames{"v1.0.0"}, target.KnownTags)

	// A replacement delivery cannot take over the original checkpoint at the old path.
	_, err := g.polls.EnsureRepositoryCheckpoint(t.Context(), f.conn.ID, old, replacementID, "main")
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
	same, err := g.polls.EnsureRepositoryCheckpoint(t.Context(), f.conn.ID, renamed, originalID, "main")
	require.NoError(t, err)
	require.Equal(t, checkpoint.ID, same.ID)

	remote.set(func() {
		remote.repositoryIDs[old] = replacementID
		remote.repositoryIDs[renamed] = originalID
	})
	remote.push(old, "main", sha(old+"replacement"), "ahead", "infra/main.tf")
	remote.push(renamed, "main", initial, "ahead")
	remote.tag(old, "v9.0.0")
	remote.tag(renamed, "v1.0.0")
	previousOldReads := remote.count(old+"/", "/refs")
	g.tick(t)

	var after models.VCSPollTarget
	require.NoError(t, db.First(&after, "id = ?", target.ID).Error)
	require.Equal(t, renamed, after.Repository)
	require.NotNil(t, after.RepositoryID)
	require.Equal(t, originalID, *after.RepositoryID)
	require.Equal(t, target.KnownTags, after.KnownTags)
	require.Equal(t, previousOldReads, remote.count(old+"/", "/refs"))
	cp, err := g.polls.Checkpoint(t.Context(), checkpoint.ID)
	require.NoError(t, err)
	require.Equal(t, initial, cp.Commit)
	require.Empty(t, f.captures(t, module))
	f.expect(t, "after the rename alone", did{})

	remote.push(renamed, "main", sha(renamed+"next"), "ahead", "infra/main.tf", "ansible/site.yml", "hosts.yml")
	remote.tag(renamed, "v1.1.0")
	g.tick(t)
	g.tick(t)
	f.expect(t, "after the new commit", did{runs: 1, snapshots: 1, syncs: 1, jobs: 1})
	require.Equal(t, []string{"v1.1.0"}, f.captures(t, module))
	require.NoError(t, db.First(&after, "id = ?", target.ID).Error)
	require.Equal(t, models.TagNames{"v1.0.0", "v1.1.0"}, after.KnownTags)

	var capture models.WorkItem
	require.NoError(t, db.First(&capture, "module_id = ? AND kind = ?", module.ID, models.WorkItemModuleTagSnapshot).Error)
	archive := new(bytes.Buffer)
	gzipWriter := gzip.NewWriter(archive)
	tarWriter := tar.NewWriter(gzipWriter)
	const config = "variable \"renamed\" {}\n"
	require.NoError(t, tarWriter.WriteHeader(&tar.Header{Name: "main.tf", Size: int64(len(config)), Mode: 0o644}))
	_, err = tarWriter.Write([]byte(config))
	require.NoError(t, err)
	require.NoError(t, tarWriter.Close())
	require.NoError(t, gzipWriter.Close())

	store := storagetest.NewMemory()
	publisher := registry.NewModulePublisher(g.dispatcher.Modules, g.dispatcher.ModuleVersions,
		repository.NewOrganizationRepository(db), g.dispatcher.Connections, store)
	version, err := publisher.PublishCapturedVersion(t.Context(), *capture.ModuleID, capture.RequestedRef, sha("v1.1.0"), archive, nil)
	require.NoError(t, err)
	require.Equal(t, "1.1.0", version.Version)
	require.Equal(t, models.ModuleTagSource("v1.1.0", sha("v1.1.0")), version.Source)
	require.True(t, g.dispatcher.ModuleVersions.Exists(module.ID, "1.1.0"))
	_, err = store.Get(t.Context(), version.TarballPath)
	require.NoError(t, err)
}

func TestPollUsesConfirmedNameWhenAnotherTargetStillHasIt(t *testing.T) {
	db, old := testDB(t), repoName()
	renamed := old + "-renamed"
	remote := newRemote()
	remote.azure = true
	remote.repositoryIDs[old] = "7f02dd6a-33ee-441f-8fd5-d76da526be32"
	remote.repositoryIDs[renamed] = "7f02dd6a-33ee-441f-8fd5-d76da526be33"
	f := newTenant(t, db, old)
	t.Cleanup(func() {
		require.NoError(t, db.Delete(&models.WebhookEvent{}, "organization_id = ?", f.org.ID).Error)
	})
	require.NoError(t, db.Model(&f.workspace).Update("vcs_repository_id", remote.repositoryIDs[old]).Error)
	other := f.publishes(t, f.conn.ID, true)
	require.NoError(t, db.Model(other).Updates(map[string]any{
		"vcs_repository": renamed, "vcs_repository_id": remote.repositoryIDs[renamed],
	}).Error)
	g := newRig(t, db, remote, f)
	initial := sha(old + "initial")
	remote.push(old, "main", initial, "ahead")
	g.tick(t)
	cp := f.checkpoint(t, "main")

	// The module's repository disappeared and the workspace repository took its path.
	remote.set(func() {
		remote.repositoryIDs[renamed] = remote.repositoryIDs[old]
		delete(remote.repositoryIDs, old)
	})
	remote.push(renamed, "main", initial, "ahead")
	next := sha(renamed + "next")
	remote.push(renamed, "main", next, "ahead", "infra/main.tf")
	g.tick(t)

	advanced, err := g.polls.Checkpoint(t.Context(), cp.ID)
	require.NoError(t, err)
	require.Equal(t, next, advanced.Commit)
	require.EqualValues(t, 1, f.did(t).runs)
	require.Empty(t, f.captures(t, other))

	require.NoError(t, db.Model(other).Update("auto_publish_tags", false).Error)
	g.tick(t)
	var target models.VCSPollTarget
	require.NoError(t, db.First(&target, "id = ?", cp.TargetID).Error)
	require.Equal(t, renamed, target.Repository)
}
