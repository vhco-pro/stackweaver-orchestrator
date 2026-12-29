// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestFillRepositoryIdentity(t *testing.T) {
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	create := func(row any) {
		t.Helper()
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
	}
	org := &models.Organization{Name: "identity-fill-" + uuid.NewString()[:8]}
	create(org)
	project := &models.Project{OrganizationID: org.ID, Name: "identity-fill"}
	create(project)
	conn := &models.VCSConnection{OrganizationID: org.ID, AccountName: "acme", AccountType: "organization", Provider: models.VCSProviderGitHub, InstallationID: "77"}
	create(conn)
	workspace := func(name string, id *string) *models.Workspace {
		t.Helper()
		row := &models.Workspace{ProjectID: project.ID, Name: name, VCSConnectionID: &conn.ID, VCSRepository: "acme/" + name, VCSRepositoryID: id}
		create(row)
		return row
	}
	never := workspace("never", nil)
	present := workspace("present", nil)
	deleted := workspace("deleted", new("12345"))
	require.NoError(t, db.Model(deleted).UpdateColumn("deleted_at", time.Now()).Error)
	t.Cleanup(func() {
		require.NoError(t, db.Unscoped().Delete(deleted).Error)
	})
	reused := workspace("reused", nil)
	trackedID := "42"
	tracked := workspace("tracked", &trackedID)
	const sha = "0123456789abcdef0123456789abcdef01234567"
	for _, row := range []*models.Workspace{present, reused} {
		create(&models.ConfigurationVersion{
			WorkspaceID: row.ID, Source: "tfe-vcs", Status: models.ConfigurationVersionStatusUploaded, CommitHash: sha,
		})
	}

	playbook := &models.AnsiblePlaybook{
		ProjectID: project.ID, Name: "present", VCSConnectionID: &conn.ID, VCSRepository: "acme/present",
		LastSyncCommit: sha,
	}
	create(playbook)
	inventory := &models.AnsibleInventory{
		OrganizationID: org.ID, Name: "present", Type: models.InventoryTypeVCS, VCSConnectionID: &conn.ID,
		VCSRepository: "acme/present", AppliedSyncSequence: 1,
	}
	create(inventory)
	create(&models.WorkItem{
		OrganizationID: org.ID, InventoryID: &inventory.ID, Kind: models.WorkItemInventoryFileSync,
		Status: models.WorkItemStatusCompleted, SyncSequence: 1, Commit: sha,
	})
	module := &models.Module{
		OrganizationID: org.ID, Name: "present", Provider: "test", VCSConnectionID: &conn.ID, VCSRepository: "acme/present",
	}
	create(module)
	create(&models.ModuleVersion{ModuleID: module.ID, Version: "1.0.0", Source: models.ModuleTagSource("v1.0.0", sha)})

	var pageThree atomic.Value
	pageThree.Store("")
	var listingCalls atomic.Int32
	var accountRenamed atomic.Bool
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/app/installations/77") && r.Header.Get("Authorization") != "Bearer fixture" {
			switch {
			case r.URL.Path == "/app/installations/77/access_tokens" && r.Method == http.MethodPost:
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprintf(w, `{"token":"fixture","expires_at":%q}`, time.Now().Add(time.Hour).Format(time.RFC3339))
			case r.URL.Path == "/app/installations/77" && r.Method == http.MethodGet:
				account := "acme"
				if accountRenamed.Load() {
					account = "acme-inc"
				}
				_, _ = fmt.Fprintf(w, `{"id":77,"account":{"id":701,"login":%q,"type":"Organization"}}`, account)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/installation/repositories":
			listingCalls.Add(1)
			switch r.URL.Query().Get("page") {
			case "1":
				w.Header().Set("Link", fmt.Sprintf("<http://%s/installation/repositories?page=2>; rel=\"next\"", r.Host))
				_, _ = fmt.Fprint(w, `{"total_count":4,"repositories":[{"id":11,"full_name":"acme/never"},{"id":12,"full_name":"acme/present"}]}`)
			case "2":
				w.Header().Set("Link", fmt.Sprintf("<http://%s/installation/repositories?page=3>; rel=\"next\"", r.Host))
				_, _ = fmt.Fprint(w, `{"total_count":4,"repositories":[{"id":13,"full_name":"acme/reused"}]}`)
			case "3":
				body := pageThree.Load().(string)
				if body == "" {
					w.WriteHeader(http.StatusServiceUnavailable)
				} else {
					_, _ = fmt.Fprintf(w, `{"total_count":4,"repositories":%s}`, body)
				}
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		case "/repositories/12/commits/" + sha:
			_, _ = fmt.Fprint(w, `{"sha":"`+sha+`"}`)
		case "/repositories/13/commits/" + sha:
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = fmt.Fprint(w, `{"message":"No commit found for SHA: `+sha+`"}`)
		case "/repos/acme/never":
			_, _ = fmt.Fprint(w, `{"id":11,"full_name":"acme/never"}`)
		case "/repos/acme/present":
			_, _ = fmt.Fprint(w, `{"id":12,"full_name":"acme/present"}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(fixture.Close)
	providers := repositoryIdentityTestProviders(t, fixture.URL)

	read := func(row *models.Workspace) (string, string) {
		t.Helper()
		var result struct{ RepositoryID, Status string }
		require.NoError(t, db.Unscoped().Model(row).Where("id = ?", row.ID).
			Select("vcs_repository_id AS repository_id, to_jsonb(workspaces)->>'vcs_repository_status' AS status").Scan(&result).Error)
		return result.RepositoryID, result.Status
	}

	// A second replica skips a claim already held by the first.
	tx := db.Begin()
	require.NoError(t, tx.Error)
	t.Cleanup(func() { _ = tx.Rollback().Error })
	require.NoError(t, tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "stackweaver.repository-identity:"+conn.ID.String()).Error)
	require.NoError(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID))
	require.Zero(t, listingCalls.Load())
	require.NoError(t, tx.Rollback().Error)

	require.ErrorContains(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID), "status 503")
	id, status := read(never)
	require.Empty(t, id)
	require.Empty(t, status)
	_, status = read(tracked)
	require.Empty(t, status)
	var storedConn models.VCSConnection
	require.NoError(t, db.Take(&storedConn, "id = ?", conn.ID).Error)
	require.Nil(t, storedConn.AccountID)
	require.NotNil(t, storedConn.IdentityCheckAfter)
	require.NoError(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID))
	require.EqualValues(t, 3, listingCalls.Load(), "the failed listing is retried after backoff")

	require.NoError(t, db.Model(conn).UpdateColumn("identity_check_after", nil).Error)
	pageThree.Store("[]")
	require.NoError(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID))
	for _, expected := range []struct {
		row        *models.Workspace
		id, status string
	}{
		{never, "11", ""},
		{present, "12", ""},
		{reused, "", "confirm-repository"},
		{tracked, "42", "repository-not-found"},
		{deleted, "12345", ""},
	} {
		id, status := read(expected.row)
		require.Equal(t, expected.id, id, expected.row.Name)
		if status != expected.status {
			t.Errorf("%s repository status = %q, want %q", expected.row.Name, status, expected.status)
		}
	}

	require.NoError(t, db.Take(playbook, "id = ?", playbook.ID).Error)
	require.NoError(t, db.Take(inventory, "id = ?", inventory.ID).Error)
	require.NoError(t, db.Take(module, "id = ?", module.ID).Error)
	require.Equal(t, new("12"), playbook.VCSRepositoryID)
	require.Equal(t, new("12"), inventory.VCSRepositoryID)
	require.Equal(t, new("12"), module.VCSRepositoryID)

	require.NoError(t, db.Model(conn).UpdateColumn("identity_check_after", nil).Error)
	require.NoError(t, db.Take(&storedConn, "id = ?", conn.ID).Error)
	require.Equal(t, new("701"), storedConn.AccountID)
	otherProject := &models.Project{OrganizationID: org.ID, Name: "identity-excluded"}
	create(otherProject)
	blocked := &models.Workspace{
		ProjectID: otherProject.ID, Name: "blocked", VCSConnectionID: &conn.ID,
		VCSRepository: "acme/blocked", VCSRepositoryID: new("999"),
	}
	create(blocked)
	require.NoError(t, db.Model(conn).UpdateColumn("organization_scoped", false).Error)
	require.NoError(t, db.Model(conn).Association("AllowedProjects").Append(project))
	accountRenamed.Store(true)
	pageThree.Store(`[{"id":42,"full_name":"acme-inc/renamed"}]`)
	require.NoError(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID))
	id, status = read(tracked)
	require.Equal(t, "42", id)
	require.Empty(t, status)
	id, status = read(blocked)
	require.Equal(t, "999", id)
	require.Empty(t, status, "an unavailable connection cannot mark the repository missing")
}

func repositoryIdentityTestProviders(t *testing.T, endpoint string) *vcs.ProviderRegistry {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	t.Setenv("GITHUB_APP_ID", "1")
	t.Setenv("GITHUB_APP_NAME", "identity-fill-test")
	t.Setenv("GITHUB_APP_PRIVATE_KEY_PATH", "")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
	})))
	manager, err := vcs.NewGitHubAppManager()
	require.NoError(t, err)
	require.True(t, manager.IsEnabled())
	manager.SetEndpoints(endpoint, endpoint)
	return vcs.NewProviderRegistry(manager, nil, nil, nil)
}

func TestRepositoryIdentityPassRetriesReattachment(t *testing.T) {
	_, db := setUpDatabase(t, audittest.New(t), false, true)
	org := &models.Organization{Name: "identity-reattach"}
	require.NoError(t, db.Create(org).Error)
	now := time.Now()
	conn := &models.VCSConnection{
		OrganizationID: org.ID, Provider: models.VCSProviderGitHub, AccountName: "acme", InstallationID: "77",
		AccountID: new("701"), ReattachPendingAt: &now,
	}
	require.NoError(t, db.Create(conn).Error)
	workspace := &models.Workspace{
		Name: "detached", VCSRepository: "acme/original", VCSRepositoryID: new("42"),
		VCSDetachedProvider: new(models.VCSProviderGitHub), VCSDetachedAccountID: conn.AccountID,
		VCSDetachedAccountName: new("acme"),
	}
	project := &models.Project{OrganizationID: org.ID, Name: "detached"}
	require.NoError(t, db.Create(project).Error)
	workspace.ProjectID = project.ID
	require.NoError(t, db.Create(workspace).Error)
	deniedProject := &models.Project{OrganizationID: org.ID, Name: "excluded"}
	require.NoError(t, db.Create(deniedProject).Error)
	excluded := &models.Workspace{
		Name: "excluded", ProjectID: deniedProject.ID, VCSRepository: workspace.VCSRepository, VCSRepositoryID: workspace.VCSRepositoryID,
		VCSDetachedProvider: workspace.VCSDetachedProvider, VCSDetachedAccountID: conn.AccountID,
		VCSDetachedAccountName: workspace.VCSDetachedAccountName,
	}
	require.NoError(t, db.Create(excluded).Error)
	module := &models.Module{
		OrganizationID: org.ID, Name: "detached", Provider: "test",
		VCSRepository: workspace.VCSRepository, VCSRepositoryID: workspace.VCSRepositoryID,
		VCSDetachedProvider: workspace.VCSDetachedProvider, VCSDetachedAccountID: conn.AccountID,
		VCSDetachedAccountName: workspace.VCSDetachedAccountName,
	}
	require.NoError(t, db.Create(module).Error)

	var listingAvailable atomic.Bool
	var listsUntilCheck atomic.Int32
	checking, resumeCheck := make(chan struct{}), make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/77/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":"fixture","expires_at":%q}`, time.Now().Add(time.Hour).Format(time.RFC3339))
	})
	mux.HandleFunc("GET /app/installations/77", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":77,"account":{"id":701,"login":"acme-inc","type":"Organization"}}`)
	})
	mux.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !listingAvailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if listsUntilCheck.Add(-1) == 0 {
			close(checking)
			select {
			case <-resumeCheck:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"total_count":1,"repositories":[{"id":42,"full_name":"acme-inc/renamed"}]}`)
	})
	mux.HandleFunc("GET /repos/acme-inc/renamed", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":42,"full_name":"acme-inc/renamed"}`)
	})
	fixture := httptest.NewServer(mux)
	t.Cleanup(fixture.Close)
	providers := repositoryIdentityTestProviders(t, fixture.URL)

	check := func(attached bool) {
		t.Helper()
		var stored models.VCSConnection
		var ws models.Workspace
		var mod models.Module
		require.NoError(t, db.Take(&stored, "id = ?", conn.ID).Error)
		require.NoError(t, db.Take(&ws, "id = ?", workspace.ID).Error)
		require.NoError(t, db.Take(&mod, "id = ?", module.ID).Error)
		var events []models.WebhookEvent
		var audits []models.AuditLog
		require.NoError(t, db.Where("organization_id = ? AND event_type IN ('renamed', 'reattached')", org.ID).Find(&events).Error)
		require.NoError(t, db.Where("organization_id = ? AND action = 'vcs_connection.reattach'", org.ID).Find(&audits).Error)
		if !attached {
			require.NotNil(t, stored.ReattachPendingAt)
			require.NotNil(t, stored.IdentityCheckAfter)
			require.Nil(t, stored.LastReattach)
			require.Nil(t, ws.VCSConnectionID)
			require.Nil(t, ws.VCSRepositoryCurrent)
			require.Nil(t, mod.VCSConnectionID)
			require.Empty(t, events)
			require.Empty(t, audits)
			return
		}
		require.Nil(t, stored.ReattachPendingAt)
		require.NotNil(t, stored.LastReattach)
		require.NoError(t, db.Take(excluded, "id = ?", excluded.ID).Error)
		require.Nil(t, excluded.VCSConnectionID, "a project-limited connection cannot attach another project's workspace")
		require.EqualValues(t, 1, stored.LastReattach.Counts["workspaces"].Attached)
		require.EqualValues(t, 1, stored.LastReattach.Counts["workspaces"].NotAttached)
		require.EqualValues(t, 1, stored.LastReattach.Counts["modules"].NotAttached)
		require.Equal(t, &conn.ID, ws.VCSConnectionID)
		require.Nil(t, mod.VCSConnectionID)
		require.Equal(t, new("acme-inc/renamed"), ws.VCSRepositoryCurrent)
		require.Len(t, events, 2)
		require.Len(t, audits, 1)
		recorded, err := json.Marshal(audits[0].Details["counts"])
		require.NoError(t, err)
		expected, err := json.Marshal(stored.LastReattach.Counts)
		require.NoError(t, err)
		require.JSONEq(t, string(expected), string(recorded))
	}
	due := func() {
		t.Helper()
		require.NoError(t, db.Model(conn).UpdateColumn("identity_check_after", nil).Error)
	}

	require.ErrorContains(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID), "status 503")
	check(false)

	listingAvailable.Store(true)
	due()
	// Refuse the module update after the workspace update. This database belongs to the test.
	require.NoError(t, db.Exec("ALTER TABLE modules ADD CONSTRAINT refuse_module_attachment CHECK (vcs_connection_id IS NULL)").Error)
	require.ErrorContains(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID), "refuse_module_attachment")
	check(false)

	require.NoError(t, db.Exec("ALTER TABLE modules DROP CONSTRAINT refuse_module_attachment").Error)
	require.NoError(t, db.Model(conn).UpdateColumn("organization_scoped", false).Error)
	require.NoError(t, db.Model(conn).Association("AllowedProjects").Append(project))
	due()
	// Pause the daily check after the listing used for reattachment. Either pass can start it.
	listsUntilCheck.Store(2)
	passCtx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	done := make(chan struct{})
	var passErr error
	go func() {
		defer close(done)
		passErr = fillRepositoryIdentity(passCtx, db, providers, conn.ID)
		if passErr == nil {
			passErr = fillRepositoryIdentity(passCtx, db, providers, conn.ID)
		}
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-checking:
	case <-done:
		t.Fatalf("identity passes returned before checking the provider: %v", passErr)
	case <-passCtx.Done():
		t.Fatal("the provider check did not start")
	}
	createCtx, cancelCreate := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelCreate()
	cv := &models.ConfigurationVersion{WorkspaceID: workspace.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs"}
	run := &models.Run{WorkspaceID: workspace.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	require.NoError(t, repository.NewRunRepository(db).CreateWithVersionContext(createCtx, cv, run), "run creation must finish while the provider check is paused")
	close(resumeCheck)
	<-done
	require.NoError(t, passErr)
	check(true)
	due()
	require.NoError(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID))
	check(true)
}
