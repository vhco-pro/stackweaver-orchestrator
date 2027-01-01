// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcspoll

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
)

func TestGenericGitPollsSeveralRepositoriesInOneTick(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	db := testDB(t)
	f := newTenant(t, db, repoName())
	server := gitfixture.NewHTTPS(t)
	f.conn.Provider = models.VCSProviderGit
	if err := db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error; err != nil {
		t.Fatal(err)
	}
	create(t, db, &models.VCSConnectionGitRemote{
		VCSConnectionID: f.conn.ID, OrganizationID: f.org.ID, URL: server.Address,
		AuthMethod: models.GitAuthNone, CACertificate: server.CA,
	})
	heads := map[string]string{
		f.repo: gitfixture.NewRepo(t, server.Root, f.repo).Commit(nil),
	}
	for i := range 2 {
		path := fmt.Sprintf("%s-extra-%d", f.repo, i)
		create(t, db, &models.Workspace{
			ProjectID: f.project.ID, Name: fmt.Sprintf("extra-%d", i), VCSConnectionID: &f.conn.ID,
			VCSRepository: path, VCSBranch: "main", ExecutionMode: "remote",
		})
		heads[path] = gitfixture.NewRepo(t, server.Root, path).Commit(map[string]*string{"repo.txt": &path})
	}
	g := newRig(t, db, newRemote(), f)
	if err := g.dispatcher.Providers.ConfigureGit(repository.NewGitRemoteRepository(db, nil), nil); err != nil {
		t.Fatal(err)
	}
	g.claim = g.polls.ReconcileAndClaim
	if err := g.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	for path, head := range heads {
		var target models.VCSPollTarget
		if err := db.First(&target, "vcs_connection_id = ? AND repository = ?", f.conn.ID, path).Error; err != nil {
			t.Fatal(err)
		}
		var checkpoint models.VCSRefCheckpoint
		if err := db.First(&checkpoint, "target_id = ? AND branch = ?", target.ID, "main").Error; err != nil {
			t.Fatal(err)
		}
		if checkpoint.Commit != head {
			t.Errorf("%s checkpoint after one tick = %q, want %q", path, checkpoint.Commit, head)
		}
	}
}

func TestGenericGitPollAdmissionLeavesRoomForAnotherOrganization(t *testing.T) {
	t.Setenv("STACKWEAVER_VCS_PRIVATE_HOSTS", "127.0.0.1")
	db := testDB(t)
	slow, fast := newTenant(t, db, repoName()), newTenant(t, db, repoName())
	stalledServer, fastServer := gitfixture.NewHTTPS(t), gitfixture.NewHTTPS(t)
	head := gitfixture.NewRepo(t, fastServer.Root, fast.repo).Commit(nil)
	for _, f := range []*tenant{slow, fast} {
		f.conn.Provider = models.VCSProviderGit
		if err := db.Model(&f.conn).Update("provider", models.VCSProviderGit).Error; err != nil {
			t.Fatal(err)
		}
	}
	addRemote := func(conn models.VCSConnection, server *gitfixture.HTTPS) {
		t.Helper()
		create(t, db, &models.VCSConnectionGitRemote{
			VCSConnectionID: conn.ID, OrganizationID: conn.OrganizationID, URL: server.Address,
			AuthMethod: models.GitAuthNone, CACertificate: server.CA,
		})
	}
	addRemote(slow.conn, stalledServer)
	addRemote(fast.conn, fastServer)
	for i := range 4 {
		conn := models.VCSConnection{ID: uuid.New(), OrganizationID: slow.org.ID, Provider: models.VCSProviderGit, AccountName: fmt.Sprintf("Stalled %d", i)}
		ws := models.Workspace{
			ProjectID: slow.project.ID, Name: fmt.Sprintf("stalled-%d", i), VCSConnectionID: &conn.ID,
			VCSRepository: slow.repo, VCSBranch: "main", ExecutionMode: "remote",
		}
		create(t, db, &conn, &ws)
		addRemote(conn, stalledServer)
	}

	g := newRig(t, db, newRemote(), slow, fast)
	if err := g.dispatcher.Providers.ConfigureGit(repository.NewGitRemoteRepository(db, nil), nil); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := g.polls.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&models.VCSPollTarget{}).Where("organization_id = ?", slow.org.ID).
		Update("next_poll_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	g.claim = func(ctx context.Context, _ int, lease time.Duration, busy []uuid.UUID) ([]models.VCSPollTarget, error) {
		// If the fifth stalled target took a place in the claim batch, the other
		// organization would miss this tick.
		return g.polls.ReconcileAndClaim(ctx, 5, lease, busy)
	}
	arrived := make(chan struct{}, 5)
	stallsReady := make(chan struct{})
	markStallsReady := sync.OnceFunc(func() { close(stallsReady) })
	stallEnded := make(chan struct{})
	markStallEnded := sync.OnceFunc(func() { close(stallEnded) })
	release := make(chan struct{})
	releasePolls := sync.OnceFunc(func() { close(release) })
	stalledServer.Before(func(w http.ResponseWriter, r *http.Request) bool {
		arrived <- struct{}{}
		if len(arrived) >= 4 {
			markStallsReady()
		}
		select {
		case <-release:
			w.WriteHeader(http.StatusBadGateway)
		case <-r.Context().Done():
			markStallEnded()
		}
		return true
	})
	fastServer.Before(func(_ http.ResponseWriter, r *http.Request) bool {
		// Hold the response until all four stalled requests are in flight.
		select {
		case <-stallsReady:
			return false
		case <-release:
			return true
		case <-r.Context().Done():
			return true
		}
	})
	defer func() {
		releasePolls()
		g.polling.Wait()
	}()
	if err := g.start(ctx); err != nil {
		t.Fatal(err)
	}

	// Observe the worker leaving the busy set before checking its result.
	check := time.NewTicker(10 * time.Millisecond)
	defer check.Stop()
	for {
		busy := g.busyConnections()
		fastBusy := slices.Contains(busy, fast.conn.ID)
		stalled := len(busy)
		if fastBusy {
			stalled--
		}
		if stalled != 4 {
			t.Fatalf("the stalled organization has %d busy connections, want 4", stalled)
		}
		if !fastBusy {
			break
		}
		select {
		case <-stallEnded:
			t.Fatal("a stalled request ended before the second organization's poll finished")
		case <-check.C:
		}
	}
	if got := len(arrived); got != 4 {
		t.Fatalf("%d stalled requests reached the server, want 4", got)
	}
	for range 4 {
		<-arrived
	}
	if got := fast.checkpoint(t, "main").Commit; got != head {
		t.Fatalf("the second organization's checkpoint = %q, want %q", got, head)
	}

	// The fifth target stays due, even when the poller looks for more work on the next tick.
	assertDue := func() {
		t.Helper()
		var due int64
		if err := db.Model(&models.VCSPollTarget{}).
			Where("organization_id = ? AND next_poll_at <= now()", slow.org.ID).Count(&due).Error; err != nil {
			t.Fatal(err)
		}
		if due != 1 {
			t.Fatalf("stalled organization has %d due targets, want its unclaimed fifth target", due)
		}
	}
	assertDue()
	if err := g.start(ctx); err != nil {
		t.Fatal(err)
	}
	assertDue()
	select {
	case <-stallEnded:
		t.Fatal("a stalled request ended before the test released it")
	default:
	}
	releasePolls()
	g.polling.Wait()
	if err := g.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-arrived:
	default:
		t.Fatal("the fifth poll did not run after a place freed up")
	}
}
