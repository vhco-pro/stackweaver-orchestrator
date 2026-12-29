// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"
)

// The 422s of update on launch of a VCS inventory (#1321): a cache timeout outside its range, and
// either setting on an inventory of another type.
func init() {
	refused := func(route, name, summary string, attributes map[string]any) errorCase {
		return errorCase{
			route: route, name: name, summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				method, path := http.MethodPatch, "/api/v2/ansible/inventories/:id"
				if route != "PATCH "+path {
					method, path = http.MethodPost, "/api/v2/organizations/:name/ansible/inventories"
					attributes["name"] = "golden-refused"
				}
				return w.jsonRequest(t, method, w.path(path), document("ansible-inventories", attributes))
			},
		}
	}
	for _, route := range []string{"POST /api/v2/organizations/:name/ansible/inventories", "PATCH /api/v2/ansible/inventories/:id"} {
		registerErrorCases(
			refused(route, "cache-timeout-range", "The cache timeout is outside 0 to 2147483647 seconds.", map[string]any{"update-cache-timeout": -1}),
			refused(route, "not-a-vcs-inventory", "Update on launch or a cache timeout above 0 was sent for an inventory that is not a VCS inventory.", map[string]any{"update-on-launch": true}),
		)
	}
}
