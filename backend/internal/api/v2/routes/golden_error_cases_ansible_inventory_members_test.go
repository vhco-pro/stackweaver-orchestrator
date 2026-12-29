// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"
)

// The 422 of a document with a member an inventory does not have (#1459).
func init() {
	const summary = "The document holds an attribute or a relationship an inventory does not have. Each one is an error whose source points at it."
	attributes := func() map[string]any {
		return map[string]any{"name": "golden-refused", "vcs_branch": "main"}
	}
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/organizations/:name/ansible/inventories", name: "unknown-member", summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/inventories"), document("ansible-inventories", attributes()))
			},
		},
		errorCase{
			route: "PATCH /api/v2/ansible/inventories/:id", name: "unknown-member", summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/inventories/:id"), document("ansible-inventories", attributes()))
			},
		},
	)
}
