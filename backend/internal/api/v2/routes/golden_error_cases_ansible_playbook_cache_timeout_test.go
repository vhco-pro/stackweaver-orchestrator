// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
)

// The 422 of a playbook's cache timeout outside its range (#549).
func init() {
	const summary = "The cache timeout is outside 0 to 2147483647 seconds."
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/playbooks", name: "cache-timeout-range", summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/playbooks"),
					document("ansible-playbooks", map[string]any{"name": "golden-refused", "update-cache-timeout": -1}))
			},
		},
		errorCase{
			route: "PATCH /api/v2/ansible/playbooks/:id", name: "cache-timeout-range", summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/playbooks/:id"),
					document("ansible-playbooks", map[string]any{"update-cache-timeout": -1}))
			},
		},
	)
}
