// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func planDeliveryWriteTarget(t *testing.T, w *writeRun, classified bool) (workspaceID, taskID string) {
	t.Helper()
	workspaceID = w.id("workspaces")
	var workspace models.Workspace
	if err := w.db.Preload("Project").Take(&workspace, "id = ?", workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	task := models.RunTask{
		OrganizationID: workspace.Project.OrganizationID, Name: "private-plan-review", URL: "https://policy.example.test/v1/review",
		Enabled: true, GlobalEnabled: true, GlobalStages: models.StringArray{models.TaskStagePreApply}, GlobalEnforcementLevel: models.TaskEnforcementMandatory,
	}
	if classified {
		task.PlanData = models.TaskPlanFull
	}
	if err := w.db.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	w.publishAs(task.ID, "task-private-plan-review")
	return workspaceID, task.ID
}

func init() {
	registerWriteCases(
		writeCase{
			route: "PATCH /api/v2/tasks/:id/plan-data",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				_, taskID := planDeliveryWriteTarget(t, w, false)
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/tasks/"+taskID+"/plan-data",
					document("task-plan-data", map[string]any{"plan-data": "full"}))
			},
		},
		writeCase{
			route: "PUT /api/v2/workspaces/:id/run-tasks/:task_id/plan-access",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				workspaceID, taskID := planDeliveryWriteTarget(t, w, true)
				path := "/api/v2/workspaces/" + workspaceID + "/run-tasks/" + taskID + "/plan-access?inherit_organization_task=true"
				return w.jsonRequest(t, http.MethodPut, path, document("workspace-task-plan-access", map[string]any{"full-plan-access": true}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/workspaces/:id/run-tasks/:task_id/plan-access",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				workspaceID, taskID := planDeliveryWriteTarget(t, w, true)
				path := "/api/v2/workspaces/" + workspaceID + "/run-tasks/" + taskID + "/plan-access?inherit_organization_task=true"
				w.mustSend(t, w.jsonRequest(t, http.MethodPut, path, document("workspace-task-plan-access", map[string]any{"full-plan-access": true})))
				return w.jsonRequest(t, http.MethodDelete, path, nil)
			},
		},
	)
}
