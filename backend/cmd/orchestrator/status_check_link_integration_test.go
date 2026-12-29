// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"os"
	"strings"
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

type linkStatusTransport struct{ recordingTransport }

func (r *linkStatusTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasPrefix(req.URL.Path, "/app/installations/") {
		token := "original-token"
		if req.URL.Path == "/app/installations/43/access_tokens" {
			token = "replacement-token"
		}
		return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(
			`{"token":"` + token + `","expires_at":"2099-01-01T00:00:00Z"}`))}, nil
	}
	return r.recordingTransport.RoundTrip(req)
}

func TestPRStatusUsesRecordedLink(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, provider := range []models.VCSProvider{models.VCSProviderGitHub, models.VCSProviderAzureDevOps} {
		t.Run(string(provider), func(t *testing.T) {
			t.Setenv("STACKWEAVER_APP_URL", "https://app.example.com/")
			t.Setenv("STACKWEAVER_BASE_URL", "https://api.example.com")
			create := func(row any, id func() any) {
				t.Helper()
				require.NoError(t, db.Create(row).Error)
				t.Cleanup(func() { require.NoError(t, db.Where("id = ?", id()).Delete(row).Error) })
			}
			org := &models.Organization{Name: "status-link-" + uuid.NewString()[:8], AggregatedCommitStatusEnabled: true}
			create(org, func() any { return org.ID })
			t.Cleanup(func() {
				require.NoError(t, db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{}).Error)
			})
			project := &models.Project{OrganizationID: org.ID, Name: "status-link"}
			create(project, func() any { return project.ID })
			original := &models.VCSConnection{OrganizationID: org.ID, Provider: provider, InstallationID: "42", AccountName: "account", AccessToken: "original-token"}
			create(original, func() any { return original.ID })
			replacement := &models.VCSConnection{OrganizationID: org.ID, Provider: provider, InstallationID: "43", AccountName: "other-account", AccessToken: "replacement-token"}
			create(replacement, func() any { return replacement.ID })
			ws := &models.Workspace{ProjectID: project.ID, Name: "status-link", VCSConnectionID: &original.ID, VCSRepository: "infra/first"}
			create(ws, func() any { return ws.ID })
			commit := uuid.NewString()
			generation := int64(1)
			seed := func(workspaceID, repo string, conn *uuid.UUID, state models.RunStatus) *models.Run {
				cv := &models.ConfigurationVersion{
					WorkspaceID: workspaceID, Speculative: true, CommitHash: commit, PRNumber: 7,
					VCSRepository: repo, VCSConnectionID: conn, VCSLinkGeneration: &generation,
				}
				create(cv, func() any { return cv.ID })
				run := &models.Run{WorkspaceID: workspaceID, ConfigurationVersionID: &cv.ID, Status: state, Operation: models.RunOperationPlanOnly}
				create(run, func() any { return run.ID })
				return run
			}
			first := seed(ws.ID, "infra/first", &original.ID, models.RunStatusPending)
			other := seed(ws.ID, "infra/second", &replacement.ID, models.RunStatusErrored)
			legacy := seed(ws.ID, "", nil, models.RunStatusErrored)
			stale := repository.PRStatusRun{Run: *first}

			rec := &linkStatusTransport{}
			saved := http.DefaultTransport
			http.DefaultTransport = rec
			t.Cleanup(func() { http.DefaultTransport = saved })
			github := vcs.NewGitHubStatusService(vcs.NewGitHubAppService("1", key))
			ado := vcs.NewAzureDevOpsStatusService(nil, nil)
			send := func(candidate repository.PRStatusRun) {
				t.Helper()
				require.NoError(t, updatePRStatusCheck(t.Context(), &candidate, repository.NewRunRepository(db),
					repository.NewWorkspaceRepository(db), repository.NewConfigurationVersionRepository(db),
					repository.NewVCSConnectionRepository(db), github, ado, nil))
			}
			wantPath := "api.github.com/repos/infra/first/statuses/" + commit
			wantState := "success"
			if provider == models.VCSProviderAzureDevOps {
				wantPath = "dev.azure.com/account/infra/_apis/git/repositories/first/pullRequests/7/statuses"
				wantState = "succeeded"
			}

			require.NoError(t, db.Model(ws).Updates(map[string]any{"vcs_connection_id": nil, "vcs_repository": ""}).Error)
			require.NoError(t, db.Model(first).Update("status", models.RunStatusPlanned).Error)
			send(repository.PRStatusRun{Run: *first})
			if !assertSingleLinkStatus(t, rec, wantPath, wantState, "All 1 workspace plans passed") {
				return
			}
			wantURL := "https://app.example.com/app/" + org.Name + "/workspaces/" + ws.Name + "/runs/" + first.ID
			if got := rec.posts[0].targetURL; got != wantURL {
				t.Errorf("status target URL = %q, want %q", got, wantURL)
			}

			t.Setenv("STACKWEAVER_APP_URL", "")
			t.Setenv("STACKWEAVER_BASE_URL", "")
			require.NoError(t, db.Model(ws).Updates(map[string]any{"vcs_connection_id": replacement.ID, "vcs_repository": "infra/second"}).Error)
			send(repository.PRStatusRun{Run: *other})
			require.Len(t, rec.posts, 2)
			require.Contains(t, rec.posts[1].path, "/second/")
			require.Equal(t, "1 of 1 workspace plans failed", rec.posts[1].description)
			if rec.posts[1].hasTargetURL {
				t.Errorf("status includes target URL %q without a configured address", rec.posts[1].targetURL)
			}
			require.NoError(t, db.Model(first).Update("last_commit_status_state", "").Error)
			rec.posts = nil
			send(stale)
			require.True(t, assertSingleLinkStatus(t, rec, wantPath, wantState, "All 1 workspace plans passed"))

			excluded := &models.Project{OrganizationID: org.ID, Name: "outside-connection-scope"}
			create(excluded, func() any { return excluded.ID })
			historical := &models.Workspace{ProjectID: excluded.ID, Name: "historical"}
			create(historical, func() any { return historical.ID })
			seed(historical.ID, "infra/first", &original.ID, models.RunStatusErrored)
			require.NoError(t, db.Model(original).UpdateColumn("organization_scoped", false).Error)
			require.NoError(t, db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", original.ID, project.ID).Error)
			require.NoError(t, db.Model(first).Update("last_commit_status_state", "").Error)
			rec.posts = nil
			send(stale)
			require.True(t, assertSingleLinkStatus(t, rec, wantPath, wantState, "All 1 workspace plans passed"))

			require.NoError(t, db.Delete(original).Error)
			require.NoError(t, db.Model(first).Update("last_commit_status_state", "").Error)
			rec.posts = nil
			send(stale)
			send(repository.PRStatusRun{Run: *legacy})
			require.Empty(t, rec.posts)
		})
	}
}

func assertSingleLinkStatus(t *testing.T, rec *linkStatusTransport, path, state, description string) bool {
	t.Helper()
	if len(rec.posts) != 1 {
		t.Errorf("status posts = %+v, want one %s status at %s", rec.posts, state, path)
		return false
	}
	if post := rec.posts[0]; post.path != path || post.state != state || post.description != description || post.auth != "Bearer original-token" {
		t.Errorf("status post = %+v, want %s at %s with %q and original credential", post, state, path, description)
		return false
	}
	return true
}
