// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestStalledPollTargetReleasesConnection(t *testing.T) {
	db, remote, repo := deadlineTestDB(t), newRemote(), repoName()
	f := newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	commit := sha(repo + "new")
	remote.push(repo, "main", commit, "ahead")
	targets, err := g.claim(t.Context(), 1, 2*time.Second, nil)
	require.NoError(t, err)
	require.Len(t, targets, 1)

	lock := holdPollLock(t, db, "LOCK TABLE vcs_connections IN ACCESS EXCLUSIVE MODE")
	assertStalledPollReleasesSlot(t, g, targets, lock)
	require.NoError(t, lock.Rollback().Error)

	g.now = time.Now
	g.tick(t)
	require.Equal(t, commit, f.checkpoint(t, "main").Commit)
}

func TestStalledAzureTokenWriteReleasesConnection(t *testing.T) {
	db, remote, repo := deadlineTestDB(t), newRemote(), repoName()
	remote.azure = true
	f := newTenant(t, db, repo)
	g := newRig(t, db, remote, f)
	t.Setenv("AZURE_DEVOPS_CLIENT_ID", "test-client")
	t.Setenv("AZURE_DEVOPS_CLIENT_SECRET", "test-secret")
	t.Setenv("AZURE_DEVOPS_TENANT_ID", "common")
	manager, err := vcs.NewAzureDevOpsManagerWithHTTPClient(http.Client{Transport: refreshTransport{}})
	require.NoError(t, err)
	require.True(t, manager.IsEnabled())
	tokens := repository.NewVCSConnectionRepository(db)
	g.dispatcher.Providers = vcs.NewProviderRegistry(nil, manager, tokens.UpdateTokensWithContext, nil)
	require.NoError(t, db.Model(&f.conn).Updates(map[string]any{
		"refresh_token": "old-refresh", "token_expires_at": time.Now().Add(-time.Hour),
	}).Error)
	targets, err := g.claim(t.Context(), 1, 2*time.Second, nil)
	require.NoError(t, err)
	require.Len(t, targets, 1)

	// Leave reads of the connection available but block the refreshed token UPDATE.
	lock := holdPollLock(t, db, "SELECT id FROM vcs_connections WHERE id = ? FOR NO KEY UPDATE", f.conn.ID)
	assertStalledPollReleasesSlot(t, g, targets, lock)
	require.NoError(t, lock.Rollback().Error)
	var current models.VCSConnection
	require.NoError(t, db.First(&current, "id = ?", f.conn.ID).Error)
	require.Equal(t, "old-refresh", current.RefreshToken)
	reclaimed, err := g.claim(t.Context(), 1, 2*time.Second, g.busyConnections())
	require.NoError(t, err)
	require.Len(t, reclaimed, 1)
	require.Equal(t, targets[0].ID, reclaimed[0].ID)
}

type refreshTransport struct{}

func (refreshTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if req.URL.Host != "login.microsoftonline.com" || req.Method != http.MethodPost || req.FormValue("grant_type") != "refresh_token" {
		return nil, fmt.Errorf("unexpected Azure DevOps request: %s %s", req.Method, req.URL)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
		`{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`,
	))}, nil
}

func TestStalledCheckpointWriteReleasesConnection(t *testing.T) {
	for _, step := range []string{"finish", "release"} {
		t.Run(step, func(t *testing.T) {
			db, remote, repo := deadlineTestDB(t), newRemote(), repoName()
			f := newTenant(t, db, repo)
			g := newRig(t, db, remote, f)
			remote.push(repo, "main", sha(repo+"base"), "ahead")
			g.tick(t)
			require.NoError(t, db.Model(&models.VCSPollTarget{}).Where("id = ?", f.target(t).ID).
				UpdateColumn("next_poll_at", time.Now()).Error)
			commit := sha(repo + "new")
			remote.push(repo, "main", commit, "identical")
			targets, err := g.claim(t.Context(), 1, 2*time.Second, nil)
			require.NoError(t, err)
			require.Len(t, targets, 1)

			// Pause the exact checkpoint statement in PostgreSQL. In the release case,
			// make completion return an error so the caller still owes the checkpoint.
			body := "IF NEW.dispatched THEN PERFORM pg_advisory_xact_lock(1175); END IF;"
			if step == "release" {
				body = `IF NEW.dispatched THEN RAISE EXCEPTION 'test checkpoint completion error'; END IF;
					IF NEW.observed_at < OLD.observed_at THEN PERFORM pg_advisory_xact_lock(1175); END IF;`
			}
			require.NoError(t, db.Exec(fmt.Sprintf(`CREATE FUNCTION test_checkpoint_write() RETURNS trigger
				LANGUAGE plpgsql AS $$ BEGIN %s RETURN NEW; END $$`, body)).Error)
			require.NoError(t, db.Exec(`CREATE TRIGGER test_checkpoint_write BEFORE UPDATE ON vcs_ref_checkpoints
				FOR EACH ROW EXECUTE FUNCTION test_checkpoint_write()`).Error)
			lock := holdPollLock(t, db, "SELECT pg_advisory_xact_lock(1175)")
			assertStalledPollReleasesSlot(t, g, targets, lock)
			require.NoError(t, lock.Rollback().Error)

			checkpoint := f.checkpoint(t, "main")
			require.Equal(t, commit, checkpoint.Commit)
			require.False(t, checkpoint.Dispatched)
			reclaimed, err := g.claim(t.Context(), 1, 2*time.Second, g.busyConnections())
			require.NoError(t, err)
			require.Len(t, reclaimed, 1)
			require.Equal(t, targets[0].ID, reclaimed[0].ID)
		})
	}
}

func TestStalledPushReleasesConnection(t *testing.T) {
	for _, step := range []struct {
		name string
		lock string
	}{
		{"inventory lookup", "SELECT pg_advisory_xact_lock(1175)"},
		{"template credentials", "SELECT pg_advisory_xact_lock(1175)"},
		{"event insert", "LOCK TABLE webhook_events IN ACCESS EXCLUSIVE MODE"},
	} {
		t.Run(step.name, func(t *testing.T) {
			db, remote, repo := deadlineTestDB(t), newRemote(), repoName()
			f := newTenant(t, db, repo)
			g := newRig(t, db, remote, f)
			remote.push(repo, "main", sha(repo+"base"), "ahead")
			g.tick(t)
			require.NoError(t, db.Model(&models.VCSPollTarget{}).Where("id = ?", f.target(t).ID).
				UpdateColumn("next_poll_at", time.Now()).Error)
			commit := sha(repo + "new")
			remote.push(repo, "main", commit, "ahead", "infra/main.tf")
			targets, err := g.claim(t.Context(), 1, 2*time.Second, nil)
			require.NoError(t, err)
			require.Len(t, targets, 1)

			stall := func(query *gorm.DB) {
				if err := query.Session(&gorm.Session{NewDB: true}).Exec(step.lock).Error; err != nil {
					_ = query.AddError(err)
				}
			}
			switch step.name {
			case "inventory lookup":
				// The initial target lookup also reads inventories. Stall only the
				// dispatcher's inventory query, once the checkpoint has moved.
				require.NoError(t, db.Callback().Query().Before("gorm:query").Register("test:hold_inventory_lookup", func(query *gorm.DB) {
					if query.Statement.Table == "ansible_inventories" {
						stall(query)
					}
				}))
			case "template credentials":
				require.NoError(t, db.Callback().Row().Before("gorm:row").Register("test:hold_template_credentials", func(query *gorm.DB) {
					if strings.Contains(query.Statement.SQL.String(), "FROM ansible_job_template_credentials") {
						stall(query)
					}
				}))
			}
			lock := holdPollLock(t, db, step.lock)
			assertStalledPollReleasesSlot(t, g, targets, lock)
			require.NoError(t, lock.Rollback().Error)

			checkpoint := f.checkpoint(t, "main")
			require.Equal(t, commit, checkpoint.Commit)
			require.False(t, checkpoint.Dispatched)
			reclaimed, err := g.claim(t.Context(), 1, 2*time.Second, g.busyConnections())
			require.NoError(t, err)
			require.Len(t, reclaimed, 1)
			require.Equal(t, targets[0].ID, reclaimed[0].ID)
		})
	}
}

func TestStalledDispatchReleasesConnection(t *testing.T) {
	tests := []struct {
		name   string
		change string
		lookup int
	}{
		{name: "tracked branch lookup", change: "open", lookup: 1},
		{name: "plan workspace lookup", change: "open", lookup: 2},
		{name: "cancel workspace lookup", change: "close", lookup: 1},
		{name: "module lookup", change: "tag", lookup: 1},
		{name: "comparison workspace lookup", change: "comparison", lookup: 1},
		{name: "plan event", change: "open"},
		{name: "ignored plan event", change: "ignored"},
		{name: "close event", change: "close"},
	}
	db := deadlineTestDB(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			remote, repo := newRemote(), repoName()
			f := newTenant(t, db, repo)
			g := newRig(t, db, remote, f)
			if tt.change == "tag" {
				f.publishes(t, f.conn.ID, true)
			}
			remote.push(repo, "main", sha(repo+"base"), "ahead")
			if tt.change == "close" {
				remote.pull(repo, 1, "main", sha(repo+"pr"), "infra/main.tf")
			}
			var gitRepo *gitfixture.Repo
			if tt.change == "comparison" {
				t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
				server := gitfixture.NewHTTPS(t)
				gitRepo = gitfixture.NewRepo(t, server.Root, repo)
				gitRepo.Commit(nil)
				require.NoError(t, db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error)
				create(t, db, &models.VCSConnectionGitRemote{
					VCSConnectionID: f.conn.ID, OrganizationID: f.org.ID, URL: server.Address,
					AuthMethod: models.GitAuthNone, CACertificate: server.CA,
				})
				require.NoError(t, g.dispatcher.Providers.ConfigureGit(repository.NewGitRemoteRepository(db, nil), nil))
			}
			g.tick(t)
			switch tt.change {
			case "open":
				remote.pull(repo, 1, "main", sha(repo+"pr"), "infra/main.tf")
			case "ignored":
				remote.pull(repo, 1, "main", sha(repo+"pr"), "README.md")
			case "close":
				remote.closePull(repo, 1)
			case "tag":
				remote.tag(repo, "v1.0.0")
			case "comparison":
				gitRepo.Commit(nil)
			}
			require.NoError(t, db.Model(&models.VCSPollTarget{}).Where("id = ?", f.target(t).ID).
				UpdateColumn("next_poll_at", time.Now()).Error)
			targets, err := g.claim(t.Context(), 1, 2*time.Second, nil)
			require.NoError(t, err)
			require.Len(t, targets, 1)

			statement := "LOCK TABLE webhook_events IN ACCESS EXCLUSIVE MODE"
			if tt.lookup != 0 {
				// Let the initial target connection load. Stall the requested dispatch
				// lookup on a real PostgreSQL lock using that lookup's context.
				statement = "SELECT pg_advisory_xact_lock(1175)"
				lookups := 0
				const name = "test:hold_dispatch_connection_lookup"
				require.NoError(t, db.Callback().Query().After("gorm:query").Before("gorm:preload").Register(name, func(query *gorm.DB) {
					if query.Statement.Table != "vcs_connections" {
						return
					}
					lookups++
					if lookups == tt.lookup+1 {
						if err := query.Session(&gorm.Session{NewDB: true}).Exec(statement).Error; err != nil {
							_ = query.AddError(err)
						}
					}
				}))
				t.Cleanup(func() { require.NoError(t, db.Callback().Query().Remove(name)) })
			}
			lock := holdPollLock(t, db, statement)
			assertStalledPollReleasesSlot(t, g, targets, lock)
			require.NoError(t, lock.Rollback().Error)
		})
	}
}

func deadlineTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := dbtest.Throwaway(t, "sw_poll_deadline_", &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, testschema.Ensure(db))
	return db
}

func holdPollLock(t *testing.T, db *gorm.DB, statement string, args ...any) *gorm.DB {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	lock := db.WithContext(ctx).Begin()
	require.NoError(t, lock.Error)
	t.Cleanup(func() { _ = lock.Rollback().Error })
	require.NoError(t, lock.Exec(statement, args...).Error)
	return lock
}

func assertStalledPollReleasesSlot(t *testing.T, g *rig, targets []models.VCSPollTarget, lock *gorm.DB) {
	t.Helper()
	// Admit these targets with short leases so the deadline proof takes seconds.
	g.now = func() time.Time { return time.Now().Add(-leaseMargin) }
	g.pollAll(t.Context(), targets)
	done := make(chan struct{})
	go func() {
		g.polling.Wait()
		close(done)
	}()
	dbtest.WaitUntilBlocked(t, g.db, dbtest.BackendPID(t, lock), done)
	select {
	case <-done:
	case <-time.After(time.Until(targets[0].NextPollAt) + 2*time.Second):
		_ = lock.Rollback().Error
		<-done
		t.Fatal("the stalled connection kept its poll slot after the target lease expired")
	}
	require.Empty(t, g.busyConnections())
	require.Empty(t, g.slots)
}
