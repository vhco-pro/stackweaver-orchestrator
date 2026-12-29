// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"gorm.io/gorm"
)

const (
	taskPlanDataType            = "task-plan-data"
	workspaceTaskPlanAccessType = "workspace-task-plan-access"
)

type taskPlanRequest[A any] struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes A      `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *taskPlanRequest[A]) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

type updateTaskPlanDataRequest struct {
	Data *struct {
		ID         string                 `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string                 `json:"type"`
		Attributes taskPlanDataAttributes `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *updateTaskPlanDataRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

type taskPlanDataAttributes struct {
	PlanData string `json:"plan-data"`
}

func (h *RunTaskHandlerV2) PlanData(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	task, org, ok := h.loadForCaller(c, true)
	if !ok {
		return
	}
	if c.Request.Method == http.MethodPatch {
		var request updateTaskPlanDataRequest
		if !jsonapi.BindDocument(c, &request, taskPlanDataType) {
			return
		}
		if !jsonapi.ValidatePatchID(c, request.Data.ID, task.ID, "resource") {
			return
		}
		req := request.Data.Attributes.PlanData
		if req != models.TaskPlanStructure && req != models.TaskPlanFull {
			taskError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Plan data must be structure or full")
			return
		}
		if err := h.repo.SetPlanData(c.Request.Context(), task.ID, org.ID, req); err != nil {
			writeTaskPlanAccessError(c, err)
			return
		}
		task.PlanData = req
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[taskPlanDataAttributes]{
		ID: task.ID, Type: taskPlanDataType, Attributes: taskPlanDataAttributes{PlanData: runtask.EffectivePlanData(task.PlanData)},
	})
}

type workspaceTaskPlanAttributes struct {
	FullPlanAccess bool `json:"full-plan-access"`
	Inherited      bool `json:"inherit-organization-task"`
}

func (h *WorkspaceRunTaskHandlerV2) PlanAccess(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	workspace, ok := h.authWorkspace(c, c.Param("id"), true, "Workspace not found")
	if !ok {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		taskError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	ctx := c.Request.Context()
	if allowed, err := h.rbacService.CheckWorkspacePermission(ctx, user.ID, workspace.ID, rbac.PermissionFullStateRead, workspace.ProjectID); err != nil || !allowed {
		taskError(c, http.StatusForbidden, "Forbidden", "Full-state access to this workspace is required")
		return
	}
	tid, orgID := c.Param("task_id"), workspace.Project.OrganizationID
	var inherited *bool
	if raw, supplied := c.GetQuery("inherit_organization_task"); supplied {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			taskError(c, http.StatusBadRequest, "Bad Request", "The expected task association must be true or false")
			return
		}
		inherited = &value
	}
	var grant models.TaskPlanGrant
	switch c.Request.Method {
	case http.MethodGet:
		grant, err = h.taskRepo.PlanAccess(ctx, workspace.ID, tid, orgID)
	case http.MethodPut:
		var request taskPlanRequest[struct {
			FullPlanAccess *bool `json:"full-plan-access"`
		}]
		if !jsonapi.BindDocument(c, &request, workspaceTaskPlanAccessType) {
			return
		}
		if request.Data.Attributes.FullPlanAccess == nil {
			taskError(c, http.StatusBadRequest, "Bad Request", "Full plan access must be specified")
			return
		}
		grant, err = h.taskRepo.SetPlanAccessExpected(ctx, workspace.ID, tid, orgID, user.ID, *request.Data.Attributes.FullPlanAccess, inherited, workspace.ProjectID)
	case http.MethodDelete:
		if _, err := h.taskRepo.SetPlanAccessExpected(ctx, workspace.ID, tid, orgID, user.ID, false, inherited, workspace.ProjectID); err != nil {
			writeTaskPlanAccessError(c, err)
			return
		}
		c.Status(http.StatusNoContent)
		return
	default:
		c.Status(http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		writeTaskPlanAccessError(c, err)
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[workspaceTaskPlanAttributes]{
		ID: tid, Type: workspaceTaskPlanAccessType,
		Attributes: workspaceTaskPlanAttributes{FullPlanAccess: grant.Revision != uuid.Nil, Inherited: strings.HasPrefix(grant.Association, "global:")},
	})
}

func writeTaskPlanAccessError(c *gin.Context, err error) {
	if errors.Is(err, repository.ErrWorkspaceProjectChanged) {
		writeWorkspaceProjectChanged(c)
		return
	}
	if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, repository.ErrPrivatePlanUnavailable) {
		taskError(c, http.StatusNotFound, "Not Found", "Private plan access is unavailable for this task association")
		return
	}
	taskError(c, http.StatusInternalServerError, "Internal Server Error", "Task plan access could not be updated")
}
