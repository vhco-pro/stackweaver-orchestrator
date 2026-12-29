// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
)

// The nulls an update refuses under a condition (#1660). The request schema marks these members
// nullable, because the same null is accepted when the object is in another state, so each summary
// says when the answer applies.

const (
	nullInventoryConnectionSummary = "The inventory is of type vcs, which needs its connection. On any other type a null vcs-connection clears it."
	nullInventoryProjectSummary    = "The inventory belongs to a project, which cannot change. A null project is accepted on an inventory outside a project."
	nullInventoryInputsSummary     = "A null input-inventory-ids is refused on every type of inventory. Leave the member out to keep the inputs."
)

// nullData is doc with the relationship sent as null.
func nullData(doc map[string]any, name string) map[string]any {
	doc["data"].(map[string]any)["relationships"] = map[string]any{name: map[string]any{"data": nil}}
	return doc
}

func invalidWorkspaceConnection(path string) errorCase {
	return errorCase{
		route: "PATCH " + path, name: "invalid-vcs-connection-id",
		summary: "An empty string is not a connection ID. Send null to disconnect the repository.",
		status:  http.StatusBadRequest,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, w.path(path), document("workspaces", map[string]any{"vcs-connection-id": ""}))
		},
	}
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
	registerErrorCases(
		invalidWorkspaceConnection("/api/v2/workspaces/:id"),
		invalidWorkspaceConnection("/api/v2/organizations/:name/workspaces/:workspace_name"),
		inventory("null-vcs-connection", nullInventoryConnectionSummary, func(t *testing.T, w *writeRun) (string, map[string]any) {
			return newVCSInventory(t, w).id, nullData(document("ansible-inventories", map[string]any{}), "vcs-connection")
		}),
		inventory("null-project", nullInventoryProjectSummary, func(t *testing.T, w *writeRun) (string, map[string]any) {
			return newHandWriteInventory(t, w).id, nullData(document("ansible-inventories", map[string]any{}), "project")
		}),
		inventory("null-input-inventory-ids", nullInventoryInputsSummary, func(t *testing.T, w *writeRun) (string, map[string]any) {
			return newHandWriteInventory(t, w).id, document("ansible-inventories", map[string]any{"input-inventory-ids": nil})
		}),
	)
}

// Record these responses through the same local fixture as the workspace null tests.
func TestWorkspaceInvalidConnectionErrorCases(t *testing.T) {
	f := newNullReferences(t)
	listed := goldenListed(t)
	for _, member := range f.members {
		if member.attr != "vcs-connection-id" || member.table != "workspaces" {
			continue
		}
		path := "/api/v2/workspaces/:id"
		if strings.HasPrefix(member.path, "/api/v2/organizations/") {
			path = "/api/v2/organizations/:name/workspaces/:workspace_name"
		}
		ec := invalidWorkspaceConnection(path)
		t.Run(member.route, func(t *testing.T) {
			rec := f.send(t, http.MethodPatch, member.path, member.body(`""`))
			_, data, err := checkCaseResponse(ec, rec.Code, rec.Body.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			name := errorcases.CaseFileName(http.MethodPatch, path, ec.name)
			if *updateGolden {
				if err := writeGoldenCaseFile(name, data); err != nil {
					t.Fatal(err)
				}
				return
			}
			committed, err := readGoldenCaseFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := compareCase(ec, name, committed, data, listed); err != nil {
				t.Error(err)
			}
		})
	}
}
