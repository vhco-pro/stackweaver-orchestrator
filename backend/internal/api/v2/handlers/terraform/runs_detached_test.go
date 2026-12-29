// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/michielvha/stackweaver/core/models"
)

func TestRunCreateDetachedWorkspace(t *testing.T) {
	for _, account := range []string{"", "acme"} {
		name := "without a recorded account"
		if account != "" {
			name = "with a recorded account"
		}
		t.Run(name, func(t *testing.T) {
			f := setupRunCreateConfigurationVersions(t)
			cv := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 0)
			columns := map[string]any{"vcs_repository": "acme/infra"}
			if account != "" {
				columns["vcs_detached_provider"] = models.VCSProviderGitHub
				columns["vcs_detached_account_name"] = account
			}
			require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Updates(columns).Error)

			refused := f.postRunDocument(t, map[string]any{"message": "implicit version"}, "")
			require.Equal(t, http.StatusConflict, refused.Code, refused.Body.String())
			require.Contains(t, refused.Body.String(), "VCS connection was removed")
			if account != "" {
				require.Contains(t, refused.Body.String(), account)
			}
			var count int64
			require.NoError(t, f.db.Model(&models.Run{}).Where("workspace_id = ?", f.workspace).Count(&count).Error)
			require.Zero(t, count)

			created := f.postRunDocument(t, map[string]any{"message": "explicit version"}, cv.ID)
			require.Equal(t, http.StatusCreated, created.Code, created.Body.String())
			var run models.Run
			require.NoError(t, f.db.Take(&run, "workspace_id = ?", f.workspace).Error)
			require.Equal(t, &cv.ID, run.ConfigurationVersionID)
		})
	}
}
