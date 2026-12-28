// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestRunSourceRepository(t *testing.T) {
	f := setupRunConfigurationVersions(t)
	connection := &models.VCSConnection{OrganizationID: f.orgA, Provider: models.VCSProviderAzureDevOps, AccountName: "original-account"}
	require.NoError(t, f.db.Create(connection).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(connection).Error) })
	replacement := &models.VCSConnection{OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, AccountName: "replacement-account"}
	require.NoError(t, f.db.Create(replacement).Error)
	t.Cleanup(func() {
		require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Update("vcs_connection_id", nil).Error)
		require.NoError(t, f.db.Delete(replacement).Error)
	})
	require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).
		Updates(map[string]any{"vcs_repository": "infra/replacement", "vcs_connection_id": replacement.ID}).Error)
	require.NoError(t, f.db.Model(f.own).Updates(map[string]any{
		"source": "tfe-vcs", "vcs_repository": "infra/original", "vcs_connection_id": connection.ID,
		"vcs_link_generation": 1, "source_branch": "release", "commit_hash": "abc1234",
	}).Error)
	run := &models.Run{WorkspaceID: f.workspace, ConfigurationVersionID: &f.own.ID}
	require.NoError(t, f.db.Create(run).Error)

	read := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runs/"+run.ID, nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var doc struct {
			Data struct{ Attributes map[string]any }
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
		require.Equal(t, "release", doc.Data.Attributes["source-branch"])
		require.Equal(t, "abc1234", doc.Data.Attributes["commit-hash"])
		return doc.Data.Attributes
	}

	attrs := read()
	require.Equal(t, "infra/original", attrs["source-repository"])
	require.Equal(t, "azure_devops", attrs["source-vcs-provider"])
	require.Equal(t, "original-account", attrs["source-vcs-account-name"])

	require.NoError(t, f.db.Delete(connection).Error)
	attrs = read()
	require.Equal(t, "infra/original", attrs["source-repository"])
	require.NotContains(t, attrs, "source-vcs-provider")
	require.NotContains(t, attrs, "source-vcs-account-name")

	require.NoError(t, f.db.Model(f.own).Updates(map[string]any{"vcs_repository": "", "vcs_connection_id": nil, "vcs_link_generation": nil}).Error)
	require.NotContains(t, read(), "source-repository")
}

func TestRunSourceRepository_ListReusesLookups(t *testing.T) {
	f := setupRunConfigurationVersions(t)
	connection := &models.VCSConnection{OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, AccountName: "original-account"}
	require.NoError(t, f.db.Create(connection).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(connection).Error) })
	require.NoError(t, f.db.Model(f.own).Updates(map[string]any{
		"source": "tfe-vcs", "vcs_repository": "acme/original", "vcs_connection_id": connection.ID, "vcs_link_generation": 1,
	}).Error)
	for range 2 {
		run := &models.Run{WorkspaceID: f.workspace, ConfigurationVersionID: &f.own.ID, Operation: models.RunOperationPlanAndApply}
		require.NoError(t, f.db.Create(run).Error)
	}

	var workspace models.Workspace
	require.NoError(t, f.db.Take(&workspace, "id = ?", f.workspace).Error)
	require.NoError(t, f.db.Model(connection).UpdateColumn("organization_scoped", false).Error)
	require.NoError(t, f.db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", connection.ID, workspace.ProjectID).Error)

	var workspaceReads, connectionReads int
	query := f.db.Callback().Query()
	const callback = "test:count_run_source_lookups"
	require.NoError(t, query.After("gorm:query").Register(callback, func(tx *gorm.DB) {
		switch tx.Statement.Table {
		case "workspaces":
			workspaceReads++
		case "vcs_connections":
			connectionReads++
		}
	}))
	t.Cleanup(func() { require.NoError(t, query.Remove(callback)) })

	list := func(size int) int {
		t.Helper()
		workspaceReads, connectionReads = 0, 0
		rec := httptest.NewRecorder()
		path := fmt.Sprintf("/api/v2/workspaces/%s/runs?page[size]=%d", f.workspace, size)
		f.router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var doc struct {
			Data []struct{ Attributes map[string]any }
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
		require.Len(t, doc.Data, size)
		for _, run := range doc.Data {
			require.Equal(t, "acme/original", run.Attributes["source-repository"])
			require.Equal(t, "original-account", run.Attributes["source-vcs-account-name"])
		}
		if connectionReads != 1 {
			t.Errorf("run list with %d runs made %d connection queries, want one", size, connectionReads)
		}
		return workspaceReads
	}
	one, two := list(1), list(2)
	if one != two {
		t.Errorf("run list made %d workspace queries for one run and %d for two runs, want the same count", one, two)
	}
}
