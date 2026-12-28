// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
)

const (
	deletedWorkspaceActions    = "/api/v2/deleted-workspaces/:id/actions/"
	deletedProjectActions      = "/api/v2/deleted-projects/:id/actions/"
	deletedOrganizationActions = "/api/v2/deleted-organizations/:id/actions/"
)

// Each action needs a deleted resource, so the case creates one and deletes it first.
func deletedWorkspaceID(t *testing.T, w *writeRun) string {
	t.Helper()
	id := workspaceCreate(t, w, "golden-write-deleted")
	w.mustSend(t, w.jsonRequest(t, http.MethodDelete, "/api/v2/workspaces/"+id, nil))
	return id
}

func deletedProjectID(t *testing.T, w *writeRun) string {
	t.Helper()
	id := platformEmptyProject(t, w).ID.String()
	w.mustSend(t, w.jsonRequest(t, http.MethodDelete, "/api/v2/projects/"+id, nil))
	return id
}

func deletedOrganizationID(t *testing.T, w *writeRun) string {
	t.Helper()
	const name = "golden-write-deleted"
	w.mustSend(t, w.jsonRequest(t, http.MethodPost, "/api/v2/organizations",
		document("organizations", map[string]any{"name": name, "email": "golden-write@example.com"})))
	// The document of an organization carries its name as the ID. The actions take the stored one.
	var id string
	if err := w.db.Table("organizations").Where("name = ?", name).Pluck("id", &id).Error; err != nil || id == "" {
		t.Fatalf("looking up the organization to delete: %q, %v", id, err)
	}
	w.mustSend(t, w.jsonRequest(t, http.MethodDelete, "/api/v2/organizations/"+name, nil))
	return id
}

// deletedResourceWrite records action on a resource that deleted has just deleted.
func deletedResourceWrite(actions, action string, deleted func(*testing.T, *writeRun) string, body map[string]any) writeCase {
	return writeCase{
		route: "POST " + actions + action,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			id := deleted(t, w)
			target := actions[:len(actions)-len(":id/actions/")] + id + "/actions/" + action
			if body == nil {
				return w.jsonRequest(t, http.MethodPost, target, nil)
			}
			return w.jsonRequest(t, http.MethodPost, target, body)
		},
	}
}

func init() {
	registerWriteCases(
		deletedResourceWrite(deletedWorkspaceActions, "restore", deletedWorkspaceID,
			document("deleted-workspaces", map[string]any{"name": "golden-write-restored"})),
		deletedResourceWrite(deletedWorkspaceActions, "purge", deletedWorkspaceID, nil),
		deletedResourceWrite(deletedProjectActions, "restore", deletedProjectID,
			document("deleted-projects", map[string]any{"name": "golden-write-restored"})),
		deletedResourceWrite(deletedProjectActions, "purge", deletedProjectID, nil),
		// An organization is restored under the name it had, so the request takes no body.
		deletedResourceWrite(deletedOrganizationActions, "restore", deletedOrganizationID, nil),
		deletedResourceWrite(deletedOrganizationActions, "purge", deletedOrganizationID, nil),
	)
}
