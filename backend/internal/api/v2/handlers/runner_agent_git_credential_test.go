// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/variable"
)

// fakeMinter stands in for GitHub: it records each one-repository mint and refuses repositories
// outside its installation.
type fakeMinter struct {
	allowed map[string]bool
	calls   []string
}

func (m *fakeMinter) RepositoryToken(_ context.Context, conn *models.VCSConnection, repoPath string) (string, error) {
	m.calls = append(m.calls, conn.InstallationID+":"+repoPath)
	if !m.allowed[repoPath] {
		return "", errors.New("repository token refused")
	}
	return "ghs_minted_for_" + strings.ReplaceAll(repoPath, "/", "_"), nil
}

type brokerFixture struct {
	*agentPrepFixture
	handler *RunnerAgentHandler
	router  *gin.Engine
	svc     *apikey.Service
	repo    *repository.GitCredentialRepository
	cipher  *variable.Service
	minter  *fakeMinter
	run     *models.Run
	runWS   *models.Workspace
	otherWS *models.Workspace
}

func setupBrokerFixture(t *testing.T) *brokerFixture {
	t.Helper()
	f := setupAgentPrepFixture(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	cipher := variable.NewServiceWithVariableSetsAndWorkspace(nil, nil, nil, key)
	minter := &fakeMinter{allowed: map[string]bool{"acme/modules": true}}
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db:              f.db,
		runnerRepo:      repository.NewRunnerRepository(f.db),
		jobExecRepo:     repository.NewRunnerJobExecutionRepository(f.db),
		apiKeyService:   svc,
		variableService: cipher,
		tokenMinter:     minter,
	}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.POST("/jobs/:id/git-credential", middleware.JobData(), h.GitCredential)
		authed.DELETE("/jobs/:id/git-credential", middleware.JobData(), h.CloseGitCredentialWindow)
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
	})
	run := f.seedRun(t, f.runnerA1)
	var ws models.Workspace
	if err := f.db.First(&ws, "id = ?", run.WorkspaceID).Error; err != nil {
		t.Fatal(err)
	}
	other := &models.Workspace{ProjectID: f.projectA, Name: "broker-other-" + uuid.NewString()[:8]}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM git_credential_windows WHERE job_id = ?", run.ID)
		f.db.Where("id = ?", other.ID).Delete(&models.Workspace{})
	})
	// The launcher isolates its jobs unless a test says otherwise (the placement rule, AC-18).
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).
		Updates(map[string]any{"driver": runnercontract.DriverContainer, "max_concurrent_jobs": 4}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("minting the job token: %d", code)
	}
	return &brokerFixture{agentPrepFixture: f, handler: h, router: r, svc: svc, repo: repository.NewGitCredentialRepository(f.db), cipher: cipher, minter: minter, run: run, runWS: &ws, otherWS: other}
}

func (b *brokerFixture) credential(t *testing.T, orgID uuid.UUID, kind, host, prefix, secret string) *models.GitCredential {
	t.Helper()
	enc := ""
	if secret != "" {
		var err error
		if enc, err = b.cipher.Encrypt(secret); err != nil {
			t.Fatal(err)
		}
	}
	c := &models.GitCredential{OrganizationID: orgID, Name: "broker-" + uuid.NewString()[:8], Kind: kind, Host: host, PathPrefix: prefix, EncryptedSecret: enc, Username: "git"}
	if kind == models.GitCredentialKindGitHubApp {
		c.Username = ""
		conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: orgID, Provider: models.VCSProviderGitHub, InstallationID: "777", AccountName: "acme", AccountType: "organization"}
		if err := b.db.Create(conn).Error; err != nil {
			t.Fatal(err)
		}
		c.VCSConnectionID = &conn.ID
		t.Cleanup(func() { b.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}) })
	}
	if kind == models.GitCredentialKindSSHKey {
		c.Username = ""
		c.KnownHosts = "git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	}
	if err := b.repo.Create(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b.db.Exec("DELETE FROM git_credential_workspaces WHERE git_credential_id = ?", c.ID)
		b.db.Exec("DELETE FROM git_credential_projects WHERE git_credential_id = ?", c.ID)
		b.db.Exec("DELETE FROM git_credentials WHERE id = ?", c.ID)
	})
	return c
}

func (b *brokerFixture) ask(t *testing.T, protocol, host, path string) (int, runnercontract.GitCredentialAnswer) {
	t.Helper()
	rec := runnerDo(t, b.router, "job", http.MethodPost, "/api/v2/runner/jobs/"+b.run.ID+"/git-credential",
		map[string]string{"protocol": protocol, "host": host, "path": path})
	var a runnercontract.GitCredentialAnswer
	_ = json.Unmarshal(rec.Body.Bytes(), &a)
	return rec.Code, a
}

// AC-03, AC-06: a granted https-token credential is served for its host; another workspace's grant,
// another organization's global credential and an ungranted host are not.
func TestBrokerServesOnlyTheWorkspacesGrants(t *testing.T) {
	b := setupBrokerFixture(t)
	mine := b.credential(t, b.orgA, models.GitCredentialKindHTTPSToken, "git.example.com", "acme", "tok-mine")
	if err := b.repo.GrantWorkspaces(t.Context(), mine.ID, []string{b.runWS.ID}); err != nil {
		t.Fatal(err)
	}
	elsewhere := b.credential(t, b.orgA, models.GitCredentialKindHTTPSToken, "other.example.com", "", "tok-elsewhere")
	if err := b.repo.GrantWorkspaces(t.Context(), elsewhere.ID, []string{b.otherWS.ID}); err != nil {
		t.Fatal(err)
	}
	otherOrg := &models.Organization{ID: uuid.New(), Name: "broker-foreign-" + uuid.NewString()[:8]}
	if err := b.db.Create(otherOrg).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.db.Where("id = ?", otherOrg.ID).Delete(&models.Organization{}) })
	foreign := b.credential(t, otherOrg.ID, models.GitCredentialKindHTTPSToken, "foreign.example.com", "", "tok-foreign")
	loaded := *foreign
	foreign.Global = true
	if err := b.repo.Update(t.Context(), &loaded, foreign, b.cipher.Decrypt); err != nil {
		t.Fatal(err)
	}

	code, a := b.ask(t, "https", "git.example.com", "/acme/modules/vpc.git")
	if code != http.StatusOK || a.Password != "tok-mine" || a.Username != "git" || a.Name != mine.Name {
		t.Fatalf("granted host = %d %+v", code, a)
	}
	for _, tc := range []struct{ host, path string }{
		{"git.example.com", "evil/modules"},       // outside the prefix
		{"other.example.com", "acme/repo"},        // granted only to another workspace
		{"foreign.example.com", "acme/repo"},      // another organization's global credential
		{"ungranted.example.com", "acme/modules"}, // no credential at all
	} {
		if code, a := b.ask(t, "https", tc.host, tc.path); code != http.StatusNotFound || a.Reason != runnercontract.GitCredentialNoGrant || a.Password != "" {
			t.Errorf("%s/%s = %d %+v, want 404 no-grant", tc.host, tc.path, code, a)
		}
	}
}

// AC-05: a github-app credential mints for exactly the requested repository and never falls back.
func TestBrokerMintsOneRepositoryToken(t *testing.T) {
	b := setupBrokerFixture(t)
	app := b.credential(t, b.orgA, models.GitCredentialKindGitHubApp, "github.com", "acme", "")
	loaded := *app
	app.Global = true
	if err := b.repo.Update(t.Context(), &loaded, app, b.cipher.Decrypt); err != nil {
		t.Fatal(err)
	}
	code, a := b.ask(t, "https", "github.com", "acme/modules.git")
	if code != http.StatusOK || a.Password != "ghs_minted_for_acme_modules" || a.Username != "x-access-token" {
		t.Fatalf("mint = %d %+v", code, a)
	}
	if code, a := b.ask(t, "https", "github.com", "acme/not-installed"); code != http.StatusNotFound || a.Password != "" || a.Detail == "" {
		t.Errorf("refused mint = %d %+v, want 404 with a reason", code, a)
	}
	if code, _ := b.ask(t, "https", "github.com", "other-owner/modules"); code != http.StatusNotFound {
		t.Errorf("outside the prefix = %d, want 404", code)
	}
	want := []string{"777:acme/modules", "777:acme/not-installed"}
	if strings.Join(b.minter.calls, ",") != strings.Join(want, ",") {
		t.Errorf("mint calls %v, want %v (nothing minted outside the prefix)", b.minter.calls, want)
	}
	// A connection that a credential mints from is not deleted, but GitHub can remove the App. The removal
	// goes by installation, so this connection gets one that no other row has.
	installation := uuid.NewString()
	if err := b.db.Model(&models.VCSConnection{}).Where("id = ?", *app.VCSConnectionID).UpdateColumn("installation_id", installation).Error; err != nil {
		t.Fatal(err)
	}
	if ids, err := repository.NewVCSConnectionRepository(b.db).WithContext(t.Context()).DeleteByInstallationID(installation); err != nil || len(ids) != 1 {
		t.Fatalf("removing the App's connection = %v, %v", ids, err)
	}
	if code, a := b.ask(t, "https", "github.com", "acme/modules.git"); code != http.StatusNotFound ||
		a.Reason != runnercontract.GitCredentialNoGrant || a.Password != "" || !strings.Contains(a.Detail, "names no VCS connection") {
		t.Errorf("detached credential handout = %d %+v, want 404 with no credential", code, a)
	}
	if len(b.minter.calls) != len(want) {
		t.Error("the broker called the minter after the connection was removed")
	}
}

// AC-09: deleting or ungranting a credential makes the next request answer no-grant.
func TestBrokerRevocationAppliesToTheNextRequest(t *testing.T) {
	b := setupBrokerFixture(t)
	c := b.credential(t, b.orgA, models.GitCredentialKindSSHKey, "git.example.com", "", "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n")
	if err := b.repo.GrantProjects(t.Context(), c.ID, []uuid.UUID{b.projectA}); err != nil {
		t.Fatal(err)
	}
	if code, a := b.ask(t, "ssh", "git.example.com", "acme/repo"); code != http.StatusOK || !strings.Contains(a.PrivateKey, "OPENSSH") || a.KnownHosts == "" {
		t.Fatalf("granted ssh key = %d %+v", code, a)
	}
	if err := b.repo.RevokeProjects(t.Context(), c.ID, []uuid.UUID{b.projectA}); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.ask(t, "ssh", "git.example.com", "acme/repo"); code != http.StatusNotFound {
		t.Fatalf("after ungrant = %d, want 404", code)
	}
	if err := b.repo.GrantWorkspaces(t.Context(), c.ID, []string{b.runWS.ID}); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.ask(t, "ssh", "git.example.com", "acme/repo"); code != http.StatusOK {
		t.Fatalf("regranted = %d", code)
	}
	if err := b.repo.Delete(t.Context(), b.orgA, c.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.ask(t, "ssh", "git.example.com", "acme/repo"); code != http.StatusNotFound {
		t.Fatalf("after delete = %d, want 404", code)
	}
}

// AC-15: once the window closes, the attempt's valid job token gets nothing on a live run; a new
// attempt has an open window.
func TestBrokerWindowClosesPerAttempt(t *testing.T) {
	b := setupBrokerFixture(t)
	c := b.credential(t, b.orgA, models.GitCredentialKindHTTPSToken, "git.example.com", "", "tok")
	loaded := *c
	c.Global = true
	if err := b.repo.Update(t.Context(), &loaded, c, b.cipher.Decrypt); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.ask(t, "https", "git.example.com", "acme/repo"); code != http.StatusOK {
		t.Fatalf("open window = %d", code)
	}
	for range 2 {
		if rec := runnerDo(t, b.router, "job", http.MethodDelete, "/api/v2/runner/jobs/"+b.run.ID+"/git-credential", nil); rec.Code != http.StatusNoContent {
			t.Fatalf("close = %d %s", rec.Code, rec.Body.String())
		}
	}
	if code, a := b.ask(t, "https", "git.example.com", "acme/repo"); code != http.StatusConflict || a.Reason != runnercontract.GitCredentialWindowClosed || a.Password != "" {
		t.Fatalf("closed window = %d %+v, want 409 window-closed", code, a)
	}
	var run models.Run
	if err := b.db.First(&run, "id = ?", b.run.ID).Error; err != nil || run.Status == models.RunStatusErrored {
		t.Fatalf("run is not live: %v %s", err, run.Status)
	}
	if closed, _ := b.repo.WindowClosed(t.Context(), b.run.ID, 2); closed {
		t.Fatal("a new attempt inherits the closed window")
	}
}

// AC-08: the artifacts response carries no git credential.
func TestArtifactsCarryNoGitCredential(t *testing.T) {
	var a runnercontract.TofuArtifacts
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"git", "credential", "private-key", "ssh"} {
		if strings.Contains(strings.ToLower(string(raw)), field) {
			t.Errorf("TofuArtifacts serializes a %q field: %s", field, raw)
		}
	}
}

// AC-18: a credential is served only to a job no other job can reach: an isolating driver, or an
// in-process launcher that runs one job at a time.
func TestBrokerPlacement(t *testing.T) {
	for _, tc := range []struct {
		driver string
		max    int
		served bool
	}{
		{runnercontract.DriverContainer, 4, true},
		{runnercontract.DriverKubernetes, 8, true},
		{runnercontract.DriverInProcess, 1, true},
		{runnercontract.DriverInProcess, 2, false},
		{"", 1, false},
	} {
		t.Run(tc.driver+"/"+strconv.Itoa(tc.max), func(t *testing.T) {
			b := setupBrokerFixture(t)
			if err := b.db.Model(&models.Runner{}).Where("id = ?", b.runnerA1.ID).
				Updates(map[string]any{"driver": tc.driver, "max_concurrent_jobs": tc.max}).Error; err != nil {
				t.Fatal(err)
			}
			c := b.credential(t, b.orgA, models.GitCredentialKindHTTPSToken, "git.example.com", "", "tok")
			loaded := *c
			c.Global = true
			if err := b.repo.Update(t.Context(), &loaded, c, b.cipher.Decrypt); err != nil {
				t.Fatal(err)
			}
			code, a := b.ask(t, "https", "git.example.com", "acme/repo")
			if tc.served && (code != http.StatusOK || a.Password != "tok") {
				t.Fatalf("served launcher got %d %+v", code, a)
			}
			if !tc.served && (code != http.StatusNotFound || a.Reason != runnercontract.GitCredentialLauncherShared || a.Password != "") {
				t.Fatalf("shared launcher got %d %+v, want 404 %s", code, a, runnercontract.GitCredentialLauncherShared)
			}
		})
	}
}

// AC-15: a guarded apply gets no credential at any point.
func TestBrokerRefusesGuardedApply(t *testing.T) {
	b := setupBrokerFixture(t)
	b.handler.SetMutationAdmissionAuthority(refusingAuthority{})
	if err := b.db.Model(&models.Run{}).Where("id = ?", b.run.ID).Update("status", models.RunStatusApplying).Error; err != nil {
		t.Fatal(err)
	}
	c := b.credential(t, b.orgA, models.GitCredentialKindHTTPSToken, "git.example.com", "", "tok")
	loaded := *c
	c.Global = true
	if err := b.repo.Update(t.Context(), &loaded, c, b.cipher.Decrypt); err != nil {
		t.Fatal(err)
	}
	if code, a := b.ask(t, "https", "git.example.com", "acme/repo"); code != http.StatusConflict || a.Reason != runnercontract.GitCredentialWindowClosed || a.Password != "" {
		t.Fatalf("guarded apply got %d %+v, want 409 window-closed", code, a)
	}
}

// refusingAuthority makes the handler run guarded applies; it admits nothing.
type refusingAuthority struct{}

func (refusingAuthority) Key(context.Context, uuid.UUID, uuid.UUID, string, string) ed25519.PublicKey {
	return nil
}

func (refusingAuthority) Ready(context.Context, runnercontract.MutationPreparation) bool {
	return false
}

func TestBrokerRefusesAnUnavailableConnectionWithoutFallback(t *testing.T) {
	b := setupBrokerFixture(t)
	app := b.credential(t, b.orgA, models.GitCredentialKindGitHubApp, "github.com", "acme", "")
	fallback := b.credential(t, b.orgA, models.GitCredentialKindHTTPSToken, "github.com", "", "broader")
	if err := b.db.Model(fallback).Update("global", true).Error; err != nil {
		t.Fatal(err)
	}
	if err := b.repo.GrantWorkspaces(t.Context(), app.ID, []string{b.runWS.ID}); err != nil {
		t.Fatal(err)
	}
	if err := b.db.Exec("UPDATE vcs_connections SET organization_scoped = false WHERE id = ?", app.VCSConnectionID).Error; err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		code, answer := b.ask(t, "https", "github.com", "acme/modules.git")
		if code != http.StatusNotFound || answer.Password != "" || answer.Detail != "The VCS connection is not available to this project." {
			t.Errorf("unavailable connection got %d, secret present %t, detail %q", code, answer.Password != "", answer.Detail)
		}
		if len(b.minter.calls) != 0 {
			t.Errorf("unavailable connection made mint calls %v", b.minter.calls)
		}
	}
	refused()
	if err := b.db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", app.VCSConnectionID, b.runWS.ProjectID).Error; err != nil {
		t.Fatal(err)
	}
	if err := b.db.Model(app).Update("global", true).Error; err != nil {
		t.Fatal(err)
	}
	refused()
	if err := b.db.Model(app).Update("global", false).Error; err != nil {
		t.Fatal(err)
	}
	b.minter.calls = nil
	if code, answer := b.ask(t, "https", "github.com", "acme/modules.git"); code != http.StatusOK || answer.Password == "" || len(b.minter.calls) != 1 {
		t.Errorf("allowed connection got %d, secret present %t, mint calls %v", code, answer.Password != "", b.minter.calls)
	}
}
