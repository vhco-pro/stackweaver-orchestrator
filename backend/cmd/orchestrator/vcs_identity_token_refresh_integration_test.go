// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsidentity"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// azureRepository answers a token refresh and every read of the one repository of the account.
type azureRepository struct{ id string }

func (a azureRepository) RoundTrip(req *http.Request) (*http.Response, error) {
	repo := fmt.Sprintf(`{"id":%q,"name":"renamed","project":{"id":"p1","name":"infra"}}`, a.id)
	var body string
	switch path := req.URL.Path; {
	case req.URL.Host == "login.microsoftonline.com" && req.Method == http.MethodPost:
		body = `{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}`
	case req.URL.Host == "dev.azure.com" && strings.HasSuffix(path, "/repositories"):
		body = `{"count":1,"value":[` + repo + `]}`
	case req.URL.Host == "dev.azure.com" && strings.Contains(path, "/repositories/"):
		body = repo
	default:
		return nil, fmt.Errorf("unexpected Azure DevOps request: %s %s", req.Method, req.URL)
	}
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: req,
	}, nil
}

// An access token that is refreshed while a repository is looked up does not undo what the lookup found.
func TestRepositoryIdentity_SurvivesATokenRefresh(t *testing.T) {
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	t.Setenv("AZURE_DEVOPS_CLIENT_ID", "test-client")
	t.Setenv("AZURE_DEVOPS_CLIENT_SECRET", "test-secret")
	t.Setenv("AZURE_DEVOPS_TENANT_ID", "common")
	remote := azureRepository{id: uuid.NewString()}
	real := http.DefaultTransport
	http.DefaultTransport = remote // the provider's REST calls
	t.Cleanup(func() { http.DefaultTransport = real })
	manager, err := vcs.NewAzureDevOpsManagerWithHTTPClient(http.Client{Transport: remote})
	require.NoError(t, err)
	providers := vcs.NewProviderRegistry(nil, manager, repository.NewVCSConnectionRepository(db).UpdateTokensWithContext, nil)

	for name, tc := range map[string]struct {
		check func(conn models.VCSConnection) error
		saved func(ws models.Workspace) bool
	}{
		"periodic check": {func(conn models.VCSConnection) error {
			return fillRepositoryIdentity(t.Context(), db, providers, conn.ID)
		}, func(ws models.Workspace) bool { return ws.VCSRepositoryStatus == nil }},
		"delivery": {func(conn models.VCSConnection) error {
			return vcsidentity.CheckDelivery(t.Context(), db, providers, conn, "infra/renamed", remote.id)
		}, func(ws models.Workspace) bool {
			return ws.VCSRepositoryCurrent != nil && *ws.VCSRepositoryCurrent == "infra/renamed"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			create := func(row any) {
				t.Helper()
				require.NoError(t, db.Create(row).Error)
				t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
			}
			org := &models.Organization{Name: "identity-refresh-" + uuid.NewString()[:8]}
			create(org)
			project := &models.Project{OrganizationID: org.ID, Name: "refresh"}
			create(project)
			expired := time.Now().Add(-time.Hour)
			conn := &models.VCSConnection{
				OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: "acme", AccountType: "organization",
				AccessToken: "old-access", RefreshToken: "old-refresh", TokenExpiresAt: &expired,
			}
			create(conn)
			workspace := &models.Workspace{
				ProjectID: project.ID, Name: "tracked", VCSConnectionID: &conn.ID, VCSRepository: "infra/original", VCSRepositoryID: &remote.id,
				VCSRepositoryStatus: new("repository-not-found"),
			}
			create(workspace)
			loaded, err := repository.NewVCSConnectionRepository(db).GetByID(conn.ID)
			require.NoError(t, err)

			require.NoError(t, tc.check(*loaded))
			var stored models.VCSConnection
			require.NoError(t, db.Take(&stored, "id = ?", conn.ID).Error)
			require.Equal(t, "new-refresh", stored.RefreshToken, "the token was not refreshed")
			var current models.Workspace
			require.NoError(t, db.Take(&current, "id = ?", workspace.ID).Error)
			require.True(t, tc.saved(current), "what the lookup found was not saved: name %v, status %v", current.VCSRepositoryCurrent, current.VCSRepositoryStatus)
		})
	}
}
