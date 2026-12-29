// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"
)

// The 422 of a cloud credential on an inventory that is not a VCS inventory (#1320).
func init() {
	const collection, single = "/api/v2/organizations/:name/ansible/inventories", "/api/v2/ansible/inventories/:id"
	for _, op := range []struct {
		method, path string
		attributes   map[string]any
	}{
		{http.MethodPost, collection, map[string]any{"name": "golden-refused"}},
		{http.MethodPatch, single, map[string]any{}},
	} {
		registerErrorCases(errorCase{
			route: op.method + " " + op.path, name: "credential-not-a-vcs-inventory", status: http.StatusUnprocessableEntity,
			summary: "A credential was sent for an inventory that is not a VCS inventory.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := document("ansible-inventories", op.attributes)
				if op.method == http.MethodPost {
					related(doc, "project", "projects", ansibleProject(t, w))
				}
				return w.jsonRequest(t, op.method, w.path(op.path), related(doc, "credential", "ansible-credentials", ansibleAWSCredential(t, w)))
			},
		})
	}
}
