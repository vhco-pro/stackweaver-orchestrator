// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

func (f *workItemRunnerFixture) genericGitConnection(t *testing.T, orgID uuid.UUID, method, secret string) *models.VCSConnection {
	t.Helper()
	cipher, err := crypto.NewCryptoService(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := repository.NewGitRemoteRepository(f.db, cipher)
	if err := f.h.vcsRegistry.ConfigureGit(store, nil); err != nil {
		t.Fatal(err)
	}
	conn := &models.VCSConnection{OrganizationID: orgID, AccountName: "Git " + uuid.NewString()}
	remote := &models.VCSConnectionGitRemote{URL: "https://git.example.test/prefix", AuthMethod: method}
	if err := store.Create(t.Context(), conn, remote, secret); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}).Error; err != nil {
			t.Error(err)
		}
	})
	return conn
}

func TestGenericGitWorkItemHandout(t *testing.T) {
	f := setupWorkItemRunner(t)
	const secret = "capture-only-test-credential"
	other := f.seedOtherConnection(t)
	for _, tc := range []struct {
		name, method, credential string
		orgID                    uuid.UUID
		allow                    bool
		want                     int
	}{
		{"allowed", models.GitAuthToken, secret, f.orgA, true, http.StatusOK},
		{"stored credential refused", models.GitAuthToken, secret, f.orgA, false, http.StatusForbidden},
		{"credentialless", models.GitAuthNone, "", f.orgA, false, http.StatusOK},
		{"another organization", models.GitAuthToken, secret, other.OrganizationID, true, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.allowStoredOnOrgA(t, tc.allow)
			conn := f.genericGitConnection(t, tc.orgID, tc.method, tc.credential)
			pb := f.storedPlaybookNaming(t, playbookSpec{}, conn)
			pb.VCSRepository, pb.VCSBranch = "group/team/infra.git", "main"
			if err := f.db.Model(pb).Updates(map[string]any{"vcs_repository": pb.VCSRepository, "vcs_branch": pb.VCSBranch}).Error; err != nil {
				t.Fatal(err)
			}
			item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
			if err != nil {
				t.Fatal(err)
			}
			f.onPool(t, item)
			key := uuid.NewString()
			f.claim(t, "a1", item.ID, key)
			rec, art := f.artifacts(t, key, item.ID)
			if rec.Code != tc.want {
				t.Fatalf("handout = %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusOK {
				if art.Clone == nil || !art.Clone.CheckAddress || art.Clone.Submodules ||
					art.Clone.URL != "https://git.example.test/prefix/group/team/infra.git" || art.Clone.Token != tc.credential {
					t.Fatal("handout did not carry the guarded clone source")
				}
			} else if art.Clone != nil || strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "git.example.test") {
				t.Fatal("the refusal carried clone inputs")
			}
		})
	}
}

func TestGenericGitHostedCaptureAndStaleClaim(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowStoredOnOrgA(t, false)
	conn := f.genericGitConnection(t, f.orgA, models.GitAuthNone, "")
	runner := f.hostedRunner(t)
	for kind, capture := range f.captures(t, conn.ID) {
		t.Run(kind, func(t *testing.T) {
			// A Generic Git tag is queued with its observed commit.
			if kind == "module tag" {
				capture.item.RequestedCommit = strings.Repeat("a", 40)
				if err := f.db.Model(capture.item).Update("requested_commit", capture.item.RequestedCommit).Error; err != nil {
					t.Fatal(err)
				}
			}
			key := uuid.NewString()
			f.claimHosted(t, runner, capture.item, key)
			rec, art := f.artifacts(t, key, capture.item.ID)
			if rec.Code != http.StatusOK || art.Clone == nil || !art.Clone.CheckAddress || art.Clone.Submodules ||
				art.Clone.Token != "" || !strings.HasSuffix(art.Clone.URL, "/"+capture.repository) {
				t.Fatalf("hosted credentialless %s handout = %d", kind, rec.Code)
			}
			if kind == "module tag" && (art.Clone.Commit != capture.item.RequestedCommit || art.Clone.FetchRef != "refs/tags/v1.0.0") {
				t.Fatal("the module handout did not pin the observed tag")
			}
			if err := f.db.Model(capture.item).Update("attempt", 2).Error; err != nil {
				t.Fatal(err)
			}
			rec, art = f.artifacts(t, key, capture.item.ID)
			if rec.Code != http.StatusForbidden || art.Clone != nil || strings.Contains(rec.Body.String(), "git.example.test") {
				t.Fatalf("stale claim handout = %d, want 403 without the clone", rec.Code)
			}
		})
	}
}

func TestGenericGitHandoutRechecksStoredCredentialPermission(t *testing.T) {
	f := setupWorkItemRunner(t)
	const secret = "capture-only-revocation-test-credential"
	conn := f.genericGitConnection(t, f.orgA, models.GitAuthToken, secret)
	inv, item := f.syncOnPoolA(t, conn.ID, "git-revocation")
	var changed atomic.Bool
	const callback = "test:generic-git-handout-revocation"
	if err := f.db.Callback().Query().After("gorm:query").Register(callback, func(q *gorm.DB) {
		if q.Statement.Table != "vcs_connection_git_remotes" || len(q.Statement.Selects) != 0 ||
			!changed.CompareAndSwap(false, true) {
			return
		}
		if err := f.db.Session(&gorm.Session{NewDB: true}).Model(&models.Organization{}).
			Where("id = ?", inv.OrganizationID).Update("allow_stored_vcs_credentials_on_agent_pools", false).Error; err != nil {
			t.Error(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(callback) })
	rec, art := f.artifacts(t, "git-revocation", item.ID)
	if !changed.Load() || rec.Code != http.StatusForbidden || art.Clone != nil || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("handout after policy change = %d, want 403 without the clone", rec.Code)
	}
}

func TestGenericGitCredentialStaysOutOfRunJobAndBroker(t *testing.T) {
	const secret = "capture-only-run-and-job-test-credential"
	broker := setupBrokerFixture(t)
	broker.handler.vcsRegistry = vcs.NewProviderRegistry(nil, nil, nil, nil)
	broker.handler.cryptoService = artifactTestKeyring(t)
	fixture := &workItemRunnerFixture{agentPrepFixture: broker.agentPrepFixture, h: broker.handler}
	conn := fixture.genericGitConnection(t, fixture.orgA, models.GitAuthToken, secret)
	if err := fixture.db.Model(broker.runWS).Updates(map[string]any{
		"vcs_connection_id": conn.ID, "vcs_repository": "team/infra.git", "vcs_branch": "main",
	}).Error; err != nil {
		t.Fatal(err)
	}
	// The broker fixture's cipher has no variable repository. This run declares no variables.
	broker.handler.variableService = nil
	rec := runnerDo(t, broker.router, "job", http.MethodGet, "/api/v2/runner/jobs/"+broker.run.ID+"/artifacts", nil)
	broker.handler.variableService = broker.cipher
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "git.example.test") {
		t.Fatalf("run artifacts = %d, want configuration artifacts without the Git clone", rec.Code)
	}
	if code, answer := broker.ask(t, "https", "git.example.test", "/prefix/team/infra.git"); code != http.StatusNotFound ||
		answer.Reason != runnercontract.GitCredentialNoGrant || answer.Password != "" {
		t.Errorf("module broker = %d, want no grant", code)
	}

	captured := time.Now()
	playbook := fixture.storedPlaybookNaming(t, playbookSpec{
		mode: models.PlaybookSourceModeCached, cachedAt: &captured,
		commit: "0123456789abcdef0123456789abcdef01234567", size: 8,
	}, conn)
	store := newSnapshotStore()
	fixture.publishFixtureSnapshot(t, playbook, store, []byte("snapshot"))
	job := fixture.seedSnapshotJob(t, playbook, nil)
	router := fixture.artifactsRouter(store)
	rec = runnerGet(t, router, "a1", "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "git.example.test") {
		t.Fatalf("Ansible job artifacts = %d, want the snapshot without the Git clone", rec.Code)
	}
}
