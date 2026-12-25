// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// The run create 422 for a speculative configuration version asked to apply (#1227).

const speculativeApplySummary = "The configuration version is speculative and the run sent plan-only false: a speculative configuration version only plans."

func init() {
	registerErrorCases(errorCase{
		route: "POST /api/v2/runs", name: "speculative-apply", summary: speculativeApplySummary, status: http.StatusUnprocessableEntity,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			cv := &models.ConfigurationVersion{WorkspaceID: w.id("workspaces"), Status: models.ConfigurationVersionStatusUploaded, Speculative: true}
			if err := w.db.Create(cv).Error; err != nil {
				t.Fatalf("create a speculative configuration version in the case's copy: %v", err)
			}
			return w.jsonRequest(t, http.MethodPost, "/api/v2/runs", related(related(
				document("runs", map[string]any{"plan-only": false}),
				"workspace", "workspaces", w.id("workspaces")),
				"configuration-version", "configuration-versions", cv.ID))
		},
	})
}
