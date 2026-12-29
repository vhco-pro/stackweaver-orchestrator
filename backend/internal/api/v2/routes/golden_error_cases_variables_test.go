// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

// The not-storable 422 (#1274, D3): inventory, host and group variables holding a number
// PostgreSQL jsonb cannot store are refused before anything is written.

const variablesNotStorableSummary = "The variables hold a number outside the range the database can store."

// notStorableVariables holds a number jsonb refuses: its exponent is past numeric's range.
var notStorableVariables = map[string]any{"n": json.Number("1e131072")}

func variablesCase(route string, request func(t *testing.T, w *writeRun) *http.Request) errorCase {
	return errorCase{
		route: route, name: "variables-not-storable", summary: variablesNotStorableSummary,
		status: http.StatusUnprocessableEntity, prepare: request,
	}
}

func init() {
	registerErrorCases(
		variablesCase("POST /api/v2/organizations/:name/ansible/inventories", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/organizations/"+w.org()+"/ansible/inventories",
				document("ansible-inventories", map[string]any{"name": "golden-not-storable", "variables": notStorableVariables}))
		}),
		variablesCase("PATCH /api/v2/ansible/inventories/:id", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/inventories/"+w.id("inventories"),
				document("ansible-inventories", map[string]any{"variables": notStorableVariables}))
		}),
		variablesCase("POST /api/v2/ansible/inventories/:id/hosts", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+w.id("inventories")+"/hosts",
				document("ansible-hosts", map[string]any{"name": "golden-not-storable", "hostname": "10.0.1.14", "variables": notStorableVariables}))
		}),
		variablesCase("PATCH /api/v2/ansible/hosts/:id", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/hosts/"+w.id("hosts"),
				document("ansible-hosts", map[string]any{"variables": notStorableVariables}))
		}),
		variablesCase("POST /api/v2/ansible/inventories/:id/groups", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+w.id("inventories")+"/groups",
				document("ansible-groups", map[string]any{"name": "golden-not-storable", "variables": notStorableVariables}))
		}),
		variablesCase("PATCH /api/v2/ansible/groups/:id", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/groups/"+w.id("groups"),
				document("ansible-groups", map[string]any{"variables": notStorableVariables}))
		}),
	)
}
