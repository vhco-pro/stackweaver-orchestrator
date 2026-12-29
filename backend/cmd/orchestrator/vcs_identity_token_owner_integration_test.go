// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestFillRepositoryIdentityOnTokenConnection holds that a token connection has every repository its token
// can read, whoever owns it, and that this never reaches a project the connection is not available to.
func TestFillRepositoryIdentityOnTokenConnection(t *testing.T) {
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	create := func(row any) {
		t.Helper()
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
	}
	org := &models.Organization{Name: "identity-token-" + uuid.NewString()[:8]}
	create(org)
	project := &models.Project{OrganizationID: org.ID, Name: "allowed"}
	create(project)
	excluded := &models.Project{OrganizationID: org.ID, Name: "excluded"}
	create(excluded)
	conn := &models.VCSConnection{
		OrganizationID: org.ID, AccountName: "acme", AccountType: "user", Provider: models.VCSProviderGitHub, AccessToken: "fixture",
	}
	create(conn)
	require.NoError(t, db.Model(conn).UpdateColumn("organization_scoped", false).Error)
	require.NoError(t, db.Model(conn).Omit("AllowedProjects.*").Association("AllowedProjects").Append(project))
	t.Cleanup(func() { require.NoError(t, db.Model(conn).Association("AllowedProjects").Clear()) })

	const sha = "0123456789abcdef0123456789abcdef01234567"
	workspace := func(owner *models.Project, name, repo string, id *string, captured bool) *models.Workspace {
		t.Helper()
		row := &models.Workspace{ProjectID: owner.ID, Name: name, VCSConnectionID: &conn.ID, VCSRepository: repo, VCSRepositoryID: id}
		create(row)
		if captured {
			create(&models.ConfigurationVersion{
				WorkspaceID: row.ID, Source: "tfe-vcs", Status: models.ConfigurationVersionStatusUploaded, CommitHash: sha,
			})
		}
		return row
	}
	listed := workspace(project, "listed", "other/listed", nil, true)
	public := workspace(project, "public", "stranger/public", nil, true)
	foreignCommit := workspace(project, "foreign-commit", "stranger/reused", nil, true)
	unreadable := workspace(project, "unreadable", "stranger/secret", nil, false)
	trackedPublic := workspace(project, "tracked-public", "stranger/public", new("22"), false)
	moved := workspace(project, "moved", "acme/moved", new("24"), false)
	replaced := workspace(project, "replaced", "stranger/public", new("99"), false)
	lost := workspace(project, "lost", "other/lost", new("25"), false)
	refused := workspace(project, "refused", "other/refused", new("26"), false)
	blockedNew := workspace(excluded, "blocked-new", "other/listed", nil, false)
	blockedTracked := workspace(excluded, "blocked-tracked", "other/lost", new("25"), false)

	var outage atomic.Bool
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		repo := func(id int, name string) { _, _ = fmt.Fprintf(w, `{"id":%d,"full_name":%q}`, id, name) }
		switch path := r.URL.Path; path {
		case "/users/acme/repos":
			_, _ = fmt.Fprint(w, `[]`)
		case "/user/repos":
			_, _ = fmt.Fprint(w, `[{"id":21,"full_name":"other/listed"}]`)
		case "/repos/other/listed":
			repo(21, "other/listed")
		case "/repos/stranger/public":
			if outage.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			repo(22, "stranger/public")
		case "/repos/stranger/reused":
			repo(23, "stranger/reused")
		case "/repos/acme/moved":
			repo(24, "other/moved")
		case "/repos/other/refused":
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"message":"Resource protected by organization SAML enforcement"}`)
		case "/repositories/21/commits/" + sha, "/repositories/22/commits/" + sha:
			_, _ = fmt.Fprint(w, `{"sha":"`+sha+`"}`)
		default:
			if strings.HasPrefix(path, "/repositories/23/commits/") {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fixture.Close)
	providers := repositoryIdentityTestProviders(t, fixture.URL)

	type state struct {
		id, status string
		connection *uuid.UUID
	}
	read := func(row *models.Workspace) state {
		t.Helper()
		var got struct {
			VCSRepositoryID, VCSRepositoryStatus *string
			VCSConnectionID                      *uuid.UUID
		}
		require.NoError(t, db.Model(&models.Workspace{}).Where("id = ?", row.ID).Take(&got).Error)
		text := func(value *string) string {
			if value == nil {
				return ""
			}
			return *value
		}
		return state{text(got.VCSRepositoryID), text(got.VCSRepositoryStatus), got.VCSConnectionID}
	}

	outage.Store(true)
	require.ErrorContains(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID), "status 503")
	require.Equal(t, state{"22", "", &conn.ID}, read(trackedPublic), "an outage marks nothing")
	require.Equal(t, state{"25", "", &conn.ID}, read(lost), "an outage marks nothing")

	outage.Store(false)
	require.NoError(t, db.Model(conn).UpdateColumn("identity_check_after", nil).Error)
	require.NoError(t, fillRepositoryIdentity(t.Context(), db, providers, conn.ID))
	const missing, confirm = "repository-not-found", "confirm-repository"
	for _, want := range []struct {
		row        *models.Workspace
		id, status string
	}{
		{listed, "21", ""},
		{public, "22", ""},
		{foreignCommit, "", confirm},
		{unreadable, "", confirm},
		{trackedPublic, "22", ""},
		{moved, "24", ""},
		{replaced, "99", missing},
		{lost, "25", missing},
		{refused, "26", missing},
		{blockedNew, "", ""},
		{blockedTracked, "25", ""},
	} {
		require.Equal(t, state{want.id, want.status, &conn.ID}, read(want.row), want.row.Name)
	}

	bindingOf := func(row *models.Workspace) vcs.RepositoryBinding {
		return vcs.RepositoryBinding{ID: row.VCSRepositoryID, ConfiguredName: row.VCSRepository}
	}
	current, err := providers.CheckRepositoryIdentity(t.Context(), db, conn, &models.Workspace{}, moved.ID, bindingOf(moved))
	require.NoError(t, err)
	require.Equal(t, "other/moved", current)
	_, err = providers.CheckRepositoryIdentity(t.Context(), db, conn, &models.Workspace{}, blockedTracked.ID, bindingOf(blockedTracked))
	require.ErrorIs(t, err, repository.ErrVCSConnectionUnavailable)
}
