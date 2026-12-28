// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestApplyChecksPlanBeforeAnySweep(t *testing.T) {
	f := setupRunCreateScope(t)
	for _, tc := range []struct {
		name, detail string
		expired      bool
	}{
		{name: "state moves", detail: "Discarded: the workspace state changed after this plan was made."},
		{name: "deadline passes", detail: "Discarded: the plan was not confirmed within 2 hours.", expired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var workspace models.Workspace
			if err := f.db.Take(&workspace, "id = ?", f.workspace).Error; err != nil {
				t.Fatal(err)
			}
			plannedAt := time.Now().Add(-3 * time.Hour)
			run := models.Run{
				WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
				Status: models.RunStatusPlanned, PlanCompletedAt: &plannedAt, Attempt: 1,
				PlanOutput: models.PlanOutput{"AddCount": 1},
			}
			if tc.expired {
				run.PlanExpiresAt = new(plannedAt.Add(2 * time.Hour))
			}
			if err := f.db.Create(&run).Error; err != nil {
				t.Fatal(err)
			}
			if !tc.expired {
				input := models.RunnerPlanInput{RunID: run.ID, Attempt: 1, WorkspaceID: workspace.ID, Generation: workspace.StateGeneration}
				if err := f.db.Create(&input).Error; err != nil {
					t.Fatal(err)
				}
				artifact := models.RunnerPlanArtifact{ID: uuid.New(), RunID: run.ID, Attempt: 1, InputID: input.ID, Digest: make([]byte, 32), SizeBytes: 1}
				if err := f.db.Create(&artifact).Error; err != nil {
					t.Fatal(err)
				}
				version := models.StateVersion{WorkspaceID: workspace.ID, Version: 1}
				if err := f.db.Create(&version).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := f.db.Delete(&version).Error; err != nil {
						t.Error(err)
					}
				})
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs/"+run.ID+"/actions/apply", nil)
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), tc.detail) {
				t.Errorf("confirm = HTTP %d: %s, want 409 with %q", rec.Code, rec.Body.String(), tc.detail)
			}
			var saved models.Run
			if err := f.db.Take(&saved, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if saved.Status != models.RunStatusDiscarded || saved.StatusDetail != tc.detail || saved.CompletedAt == nil || saved.DispatchedAt != nil {
				t.Errorf("confirmed %s with detail %q, completed %v, dispatched %v", saved.Status, saved.StatusDetail, saved.CompletedAt, saved.DispatchedAt)
			}
		})
	}
}
