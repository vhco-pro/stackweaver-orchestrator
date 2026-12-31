// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

func TestRunnerResponses_CountActiveWork(t *testing.T) {
	f := setupRunnerDeleteFixture(t)
	now := time.Now()
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "runner-load-" + f.sfx}
	workspace := &models.Workspace{ID: "ws-load-" + f.sfx, ProjectID: project.ID, Name: f.sfx}
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "runner-load-" + f.sfx, Type: models.InventoryTypeStatic}
	plan := &models.Run{
		ID: "run-plan-" + f.sfx, WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
		Status: models.RunStatusPlanning, RunnerID: &f.runner.ID, AgentPoolID: f.runner.AgentPoolID, DispatchedAt: &now,
	}
	reservedApply := &models.Run{
		ID: "run-held-" + f.sfx, WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
		Status: models.RunStatusApplying, RunnerID: &f.runner.ID, AgentPoolID: f.runner.AgentPoolID,
	}
	plannedApply := &models.Run{
		ID: "run-planned-" + f.sfx, WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
		Status: models.RunStatusApplying, RunnerID: &f.runner.ID, AgentPoolID: f.runner.AgentPoolID,
		DispatchedAt: &now, ClaimedPhase: "plan",
	}
	startedApply := &models.Run{
		ID: "run-apply-" + f.sfx, WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply,
		Status: models.RunStatusApplying, RunnerID: &f.runner.ID, AgentPoolID: f.runner.AgentPoolID,
		DispatchedAt: &now, ClaimedPhase: "apply",
	}
	job := &models.AnsibleJob{
		ProjectID: project.ID, InventoryID: inventory.ID, Status: models.AnsibleJobStatusRunning,
		RunnerID: &f.runner.ID, AgentPoolID: f.runner.AgentPoolID, QueuedAt: &now, StartedAt: &now,
	}
	sync := &models.WorkItem{
		OrganizationID: f.orgA.ID, Kind: models.WorkItemPlaybookSnapshot, Status: models.WorkItemStatusRunning,
		RunnerID: &f.runner.ID, AgentPoolID: f.runner.AgentPoolID, QueuedAt: &now, StartedAt: &now,
	}
	for _, row := range []any{project, workspace, inventory, plan, reservedApply, plannedApply, startedApply, job, sync} {
		require.NoError(t, f.db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, f.db.Unscoped().Delete(row).Error) })
	}
	require.NoError(t, f.db.Model(f.runner).Update("max_concurrent_jobs", 5).Error)

	router := platformAdminRouter()
	router.GET("/api/v2/organizations/:name/runners", f.handler.List)
	router.GET("/api/v2/runners/:id", f.handler.GetByID)
	router.PATCH("/api/v2/runners/:id", f.handler.Update)
	router.POST("/api/v2/runners/:id/actions/drain", f.handler.Drain)
	const startedWorkloads = 4
	t.Run("list", func(t *testing.T) {
		list := platformAdminCall(t, router, http.MethodGet, "/api/v2/organizations/"+f.orgA.Name+"/runners", browserAs(f.owner), "")
		require.Equal(t, http.StatusOK, list.Code, list.Body.String())
		var fleet struct {
			Data []jsonapi.Resource[RunnerAttributes] `json:"data"`
		}
		require.NoError(t, json.Unmarshal(list.Body.Bytes(), &fleet))
		require.Len(t, fleet.Data, 1)
		require.Equal(t, f.runner.ID.String(), fleet.Data[0].ID)
		require.Equal(t, 5, fleet.Data[0].Attributes.MaxConcurrentJobs)
		require.Equal(t, startedWorkloads, fleet.Data[0].Attributes.CurrentJobs, "started workloads in list")
	})

	path := "/api/v2/runners/" + f.runner.ID.String()
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
	}{
		{name: "detail", method: http.MethodGet, path: path, status: http.StatusOK},
		{
			name: "edit", method: http.MethodPatch, path: path, status: http.StatusOK,
			body: `{"data":{"type":"runners","attributes":{"labels":["edge"]}}}`,
		},
		{name: "drain", method: http.MethodPost, path: path + "/actions/drain", status: http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := platformAdminCall(t, router, tc.method, tc.path, browserAs(f.owner), tc.body)
			require.Equal(t, tc.status, res.Code, res.Body.String())
			var launcher struct {
				Data jsonapi.Resource[RunnerAttributes] `json:"data"`
			}
			require.NoError(t, json.Unmarshal(res.Body.Bytes(), &launcher))
			require.Equal(t, f.runner.ID.String(), launcher.Data.ID)
			require.Equal(t, startedWorkloads, launcher.Data.Attributes.CurrentJobs, "started workloads")
		})
	}
}
