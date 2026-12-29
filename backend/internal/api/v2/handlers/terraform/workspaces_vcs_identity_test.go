// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
)

func TestWorkspaceRepositoryIdentityAPI(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ids := map[string]int{"/repos/acme/old": 43, "/repos/acme/new": 42, "/repos/acme/switch": 44, "/repos/other/shared": 45}
		id, ok := ids[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%d,"full_name":%q}`, id, r.URL.Path[len("/repos/"):])
	}))
	t.Cleanup(server.Close)
	manager := &vcs.GitHubAppManager{}
	manager.SetEndpoints(server.URL, server.URL)
	f.h.vcsRegistry = vcs.NewProviderRegistry(manager, nil, nil, nil)

	conn := models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgID, Provider: models.VCSProviderGitHub, AccountName: "acme", AccessToken: "fixture"}
	require.NoError(t, f.db.Create(&conn).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(&conn).Error) })
	id, name, _ := f.create(t, nil)
	seed := func(t *testing.T) {
		t.Helper()
		require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", id).Updates(map[string]any{
			"vcs_connection_id": conn.ID, "vcs_repository": "acme/old", "vcs_repository_id": "42", "vcs_repository_current": "acme/new",
		}).Error)
	}
	for _, path := range []string{
		"/api/v2/workspaces/" + id,
		"/api/v2/organizations/" + f.orgName + "/workspaces/" + name,
	} {
		t.Run(path, func(t *testing.T) {
			seed(t)
			status, _, attrs := f.do(t, http.MethodGet, path, nil)
			require.Equal(t, http.StatusOK, status)
			repo, ok := attrs["vcs-repo"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, "acme/old", repo["identifier"])
			t.Run("read renamed binding", func(t *testing.T) {
				require.Equal(t, "acme/new", repo["display-identifier"])
				require.Equal(t, "acme/new", attrs["vcs-repository-current"])
				require.Equal(t, "42", attrs["vcs-repository-id"])
				require.Equal(t, "connected", attrs["vcs-status"])
			})

			t.Run("read and replace a missing binding", func(t *testing.T) {
				require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", id).
					UpdateColumn("vcs_repository_status", "repository-not-found").Error)
				status, _, attrs := f.do(t, http.MethodGet, path, nil)
				require.Equal(t, http.StatusOK, status)
				require.Equal(t, "repository-not-found", attrs["vcs-status"])

				body := map[string]any{
					"vcs-repo":          map[string]any{"identifier": "acme/old", "oauth-token-id": conn.ID.String()},
					"vcs-repository-id": "43",
				}
				status, _, attrs = f.do(t, http.MethodPatch, path, body)
				require.Equal(t, http.StatusOK, status)
				require.Equal(t, "connected", attrs["vcs-status"])
			})

			for _, step := range []struct {
				label, sentName, sentID, name, id, current string
				status                                     int
			}{
				{"repeat the configured name", "acme/old", "", "acme/old", "42", "acme/new", 200},
				{"pick the replacement explicitly", "acme/old", "43", "acme/old", "43", "", 200},
				{"switch by name", "acme/switch", "", "acme/switch", "44", "", 200},
				{"switch to another owner the token can read", "other/shared", "", "other/shared", "45", "", 200},
				{"reject the wrong ID", "acme/old", "42", "acme/old", "42", "acme/new", 422},
				{"reject a missing repository", "acme/missing", "", "acme/old", "42", "acme/new", 422},
			} {
				t.Run(step.label, func(t *testing.T) {
					seed(t)
					body := map[string]any{"vcs-repo": map[string]any{"identifier": step.sentName, "oauth-token-id": conn.ID.String()}}
					if step.sentID != "" {
						body["vcs-repository-id"] = step.sentID
					}
					status, _, _ := f.do(t, http.MethodPatch, path, body)
					var stored models.Workspace
					require.NoError(t, f.db.Take(&stored, "id = ?", id).Error)
					require.Equal(t, step.status, status)
					require.Equal(t, step.name, stored.VCSRepository)
					require.NotNil(t, stored.VCSRepositoryID)
					require.Equal(t, step.id, *stored.VCSRepositoryID)
					if step.current == "" {
						require.Nil(t, stored.VCSRepositoryCurrent)
					} else {
						require.NotNil(t, stored.VCSRepositoryCurrent)
						require.Equal(t, step.current, *stored.VCSRepositoryCurrent)
					}
				})
			}
		})
	}
	t.Run("a repository edit uses only a connection available to the project", func(t *testing.T) {
		seed(t)
		require.NoError(t, f.db.Model(&conn).UpdateColumn("organization_scoped", false).Error)
		path := "/api/v2/workspaces/" + id
		// What the token can read does not widen the projects the connection is limited to.
		for _, repository := range []string{"acme/switch", "other/shared"} {
			body := map[string]any{"vcs-repo": map[string]any{"identifier": repository}}
			status, _, _ := f.do(t, http.MethodPatch, path, body)
			require.Equal(t, http.StatusBadRequest, status)
		}
		var stored models.Workspace
		require.NoError(t, f.db.Take(&stored, "id = ?", id).Error)
		require.Equal(t, "acme/old", stored.VCSRepository)
		require.Equal(t, new("42"), stored.VCSRepositoryID)
		require.Nil(t, stored.VCSRepositoryStatus)
	})
}
