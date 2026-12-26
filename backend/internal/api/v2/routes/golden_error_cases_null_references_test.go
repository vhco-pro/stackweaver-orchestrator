// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The nulls an update refuses under a condition (#1660). The request schema marks these members
// nullable, because the same null is accepted when the object is in another state, so each summary
// says when the answer applies.

const (
	nullInventoryConnectionSummary = "The inventory is of type vcs, which needs its connection. On any other type a null vcs_connection clears it."
	nullInventoryProjectSummary    = "The inventory belongs to a project, which cannot change. A null project is accepted on an inventory outside a project."
	nullInventoryInputsSummary     = "A null input-inventory-ids is refused on every type of inventory. Leave the member out to keep the inputs."
	nullWorkspaceConnectionSummary = "The workspace has a VCS connection, and an update cannot disconnect it. A null is accepted on a workspace without a connection."
)

// nullData is doc with the relationship sent as null.
func nullData(doc map[string]any, name string) map[string]any {
	doc["data"].(map[string]any)["relationships"] = map[string]any{name: map[string]any{"data": nil}}
	return doc
}

func init() {
	inventory := func(name, summary string, request func(t *testing.T, w *writeRun) (id string, doc map[string]any)) errorCase {
		return errorCase{
			route: "PATCH /api/v2/ansible/inventories/:id", name: name, summary: summary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id, doc := request(t, w)
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id, doc)
			},
		}
	}
	workspace := func(route string) errorCase {
		return errorCase{
			route: "PATCH " + route, name: "null-vcs-connection", summary: nullWorkspaceConnectionSummary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := w.id("workspaces")
				var project models.Project
				if err := w.db.First(&project, "id = (SELECT project_id FROM workspaces WHERE id = ?)", id).Error; err != nil {
					t.Fatalf("read the workspace's project: %v", err)
				}
				conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: project.OrganizationID, Provider: models.VCSProviderGitHub, AccountName: "golden-null", AccountType: "organization", InstallationID: "1660"}
				if err := w.db.Create(conn).Error; err != nil {
					t.Fatalf("create the connection: %v", err)
				}
				if err := w.db.Exec("UPDATE workspaces SET vcs_connection_id = ? WHERE id = ?", conn.ID, id).Error; err != nil {
					t.Fatalf("connect the workspace: %v", err)
				}
				return w.jsonRequest(t, http.MethodPatch, w.path(route), document("workspaces", map[string]any{"vcs-connection-id": nil}))
			},
		}
	}
	registerErrorCases(
		inventory("null-vcs-connection", nullInventoryConnectionSummary, func(t *testing.T, w *writeRun) (string, map[string]any) {
			return newVCSInventory(t, w).id, nullData(document("inventories", map[string]any{}), "vcs_connection")
		}),
		inventory("null-project", nullInventoryProjectSummary, func(t *testing.T, w *writeRun) (string, map[string]any) {
			return newHandWriteInventory(t, w).id, nullData(document("inventories", map[string]any{}), "project")
		}),
		inventory("null-input-inventory-ids", nullInventoryInputsSummary, func(t *testing.T, w *writeRun) (string, map[string]any) {
			return newHandWriteInventory(t, w).id, document("inventories", map[string]any{"input-inventory-ids": nil})
		}),
		workspace("/api/v2/workspaces/:id"),
		workspace("/api/v2/organizations/:name/workspaces/:workspace_name"),
	)
}
