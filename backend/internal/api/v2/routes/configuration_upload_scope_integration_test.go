// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

// The requests of `stackweaver workspace upload` (#951) stay within the caller's scope: a key of
// another project or organization cannot read the workspace, create a configuration version in it
// or start a run of it, and leaves no version or run behind.
func TestConfigurationUploadStaysInScope(t *testing.T) {
	f := newRunPermissionsFixture(t, nil)
	o, foreign := f.organization(t), f.organization(t)
	ws := o.workspace.ID
	key := func(name, scope string, owner *models.User) runPermissionsCaller {
		return f.credential(t, runPermissionsCaller{name: name}, func() (*models.APIKey, string, error) {
			return f.keys.CreateAPIKey(owner.ID, "upload-"+uuid.NewString()[:8], []string{scope}, nil)
		})
	}
	version := document("configuration-versions", map[string]any{"auto-queue-runs": false, "speculative": true})
	create := "/api/v2/workspaces/" + ws + "/configuration-versions"

	for _, caller := range []runPermissionsCaller{
		key("key of another project", "project:"+o.sibling.ID.String()+":admin", &o.owner),
		key("key of another organization", "org:"+foreign.org.ID.String()+":admin", &foreign.owner),
	} {
		t.Run(caller.name, func(t *testing.T) {
			for _, path := range []string{"/api/v2/workspaces/" + ws, "/api/v2/organizations/" + o.org.Name + "/workspaces/" + o.workspace.Name} {
				w := f.request(t, caller, http.MethodGet, path)
				require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, w.Code, "%s: %s", path, w.Body)
			}
			w := f.postDocument(t, caller, create, version)
			require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, w.Code, "version: %s", w.Body)
			w = f.postDocument(t, caller, "/api/v2/runs", runCreateDocument(ws, "", map[string]any{"plan-only": true}))
			require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, w.Code, "run: %s", w.Body)
			require.Zero(t, f.workspaceRows(t, ws, &models.ConfigurationVersion{}), "a version was left")
			require.Zero(t, f.workspaceRows(t, ws, &models.Run{}), "a run was left")
		})
	}

	// The workspace's own project key can, so the refusals above are about scope.
	own := key("key of the workspace's project", "project:"+o.workspace.ProjectID.String()+":write", &o.owner)
	w := f.postDocument(t, own, create, version)
	require.Equal(t, http.StatusCreated, w.Code, "version: %s", w.Body)
	require.EqualValues(t, 1, f.workspaceRows(t, ws, &models.ConfigurationVersion{}))
}
