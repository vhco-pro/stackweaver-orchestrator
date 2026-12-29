// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type repositoryStatusTransport struct{ recordingTransport }

func (r *repositoryStatusTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		return r.recordingTransport.RoundTrip(req)
	}
	var body string
	switch {
	case strings.HasSuffix(req.URL.Path, "/_apis/git/repositories/old"):
		body = `{"id":"7f02dd6a-33ee-441f-8fd5-d76da526be43","name":"old","project":{"name":"infra"}}`
	case strings.HasSuffix(req.URL.Path, "/_apis/git/repositories/new"):
		body = `{"id":"7f02dd6a-33ee-441f-8fd5-d76da526be42","name":"new","project":{"name":"infra"}}`
	case strings.HasSuffix(req.URL.Path, "/_apis/git/repositories"):
		body = `{"value":[{"id":"7f02dd6a-33ee-441f-8fd5-d76da526be42","name":"new","project":{"name":"infra"}}]}`
	default:
		return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func TestPRStatusFollowsRepositoryIdentity(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	create := func(row any) {
		t.Helper()
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
	}
	org := &models.Organization{Name: "identity-status-" + uuid.NewString()[:8], AggregatedCommitStatusEnabled: true}
	create(org)
	project := &models.Project{OrganizationID: org.ID, Name: "identity-status"}
	create(project)
	conn := &models.VCSConnection{OrganizationID: org.ID, AccountName: "identity-ado", Provider: models.VCSProviderAzureDevOps, AccessToken: "fake"}
	create(conn)
	id := "7f02dd6a-33ee-441f-8fd5-d76da526be42"
	ws := &models.Workspace{ProjectID: project.ID, Name: "identity-status", VCSConnectionID: &conn.ID, VCSRepository: "infra/old", VCSRepositoryID: &id}
	create(ws)
	cv := &models.ConfigurationVersion{
		WorkspaceID: ws.ID, Speculative: true, CommitHash: "abcdefabcdefabcdefabcdefabcdefabcdefabcd", PRNumber: 7,
		VCSRepository: ws.VCSRepository, VCSConnectionID: &conn.ID, VCSLinkGeneration: &ws.VCSLinkGeneration,
	}
	create(cv)
	run := &models.Run{WorkspaceID: ws.ID, ConfigurationVersionID: &cv.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanOnly}
	create(run)

	for _, row := range []struct {
		name, path, repositoryID string
		status                   models.RunStatus
		retained                 bool
	}{
		{"same-repository", "infra/new", id, models.RunStatusPlanned, false},
		{"reused-name", "infra/old", "7f02dd6a-33ee-441f-8fd5-d76da526be43", models.RunStatusErrored, false},
		{"retained-workspace", "infra/old", id, models.RunStatusErrored, true},
	} {
		candidate := &models.Workspace{
			ProjectID: project.ID, Name: row.name, VCSConnectionID: &conn.ID,
			VCSRepository: row.path, VCSRepositoryID: &row.repositoryID,
		}
		create(candidate)
		if row.retained {
			require.NoError(t, db.Model(candidate).UpdateColumn("deleted_at", time.Now()).Error)
			t.Cleanup(func() { require.NoError(t, db.Unscoped().Delete(candidate).Error) })
		}
		version := &models.ConfigurationVersion{
			WorkspaceID: candidate.ID, Speculative: true, CommitHash: cv.CommitHash, PRNumber: cv.PRNumber,
			VCSRepository: row.path, VCSConnectionID: &conn.ID, VCSLinkGeneration: &candidate.VCSLinkGeneration,
		}
		create(version)
		create(&models.Run{WorkspaceID: candidate.ID, ConfigurationVersionID: &version.ID, Status: row.status, Operation: models.RunOperationPlanOnly})
	}

	rec := &repositoryStatusTransport{}
	saved := http.DefaultTransport
	http.DefaultTransport = rec
	t.Cleanup(func() { http.DefaultTransport = saved })
	registry := vcs.NewProviderRegistry(nil, nil, nil, nil)
	ado := vcs.NewAzureDevOpsStatusService(nil, nil)
	require.NoError(t, updatePRStatusCheck(t.Context(), &repository.PRStatusRun{Run: *run}, repository.NewRunRepository(db),
		repository.NewWorkspaceRepository(db), repository.NewConfigurationVersionRepository(db), repository.NewVCSConnectionRepository(db), nil, ado, registry))
	require.Len(t, rec.posts, 1)
	require.Equal(t, "dev.azure.com/identity-ado/infra/_apis/git/repositories/new/pullRequests/7/statuses", rec.posts[0].path)
	require.Equal(t, "All 2 workspace plans passed", rec.posts[0].description)
}
