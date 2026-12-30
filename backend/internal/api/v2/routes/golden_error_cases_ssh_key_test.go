// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The 422 of an SSH key assignment whose body leaves the key out.
func init() {
	registerErrorCases(errorCase{
		route:   "PATCH /api/v2/workspaces/:id/relationships/ssh-key",
		name:    "missing-key-id",
		summary: "data.attributes.id is missing. Send a key ID to assign the key, or null to unassign it.",
		status:  http.StatusUnprocessableEntity,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			project := platformEmptyProject(t, w)
			ws := &models.Workspace{ProjectID: project.ID, Name: "golden-sshkey-" + uuid.NewString()[:8]}
			if err := w.db.Create(ws).Error; err != nil {
				t.Fatalf("creating a workspace in the project: %v", err)
			}
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/workspaces/"+ws.ID+"/relationships/ssh-key",
				document("workspaces", map[string]any{}))
		},
	})
}
