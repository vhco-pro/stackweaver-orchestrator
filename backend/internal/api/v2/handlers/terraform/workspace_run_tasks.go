// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// WorkspaceRunTaskHandlerV2 serves workspace run-task attachments (tfe_workspace_run_task, JSON:API
// type "workspace-tasks"): an org run task bound to one workspace at one or more stages with an
// enforcement level.
type WorkspaceRunTaskHandlerV2 struct {
	repo          *repository.WorkspaceTaskRepository
	taskRepo      *repository.RunTaskRepository
	workspaceRepo *repository.WorkspaceRepository
	authService   *auth.Service
	rbacService   *rbac.Service
}

func NewWorkspaceRunTaskHandlerV2(
	repo *repository.WorkspaceTaskRepository,
	taskRepo *repository.RunTaskRepository,
	workspaceRepo *repository.WorkspaceRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *WorkspaceRunTaskHandlerV2 {
	return &WorkspaceRunTaskHandlerV2{
		repo:          repo,
		taskRepo:      taskRepo,
		workspaceRepo: workspaceRepo,
		authService:   authService,
		rbacService:   rbacService,
	}
}

// workspaceTaskAttributes on write. `stage` (singular) is deprecated upstream: internally Stages is
// the only source of truth; a request carrying only `stage` is normalized into a one-element Stages
// (wire compat, per the never-implement-deprecated rule).
type workspaceTaskAttributes struct {
	EnforcementLevel *string  `json:"enforcement-level"`
	Stage            *string  `json:"stage"`
	Stages           []string `json:"stages"`
}

type workspaceTaskRequest struct {
	Data workspaceTaskData `json:"data"`
}

type workspaceTaskData struct {
	Type          string                  `json:"type"`
	Attributes    workspaceTaskAttributes `json:"attributes"`
	Relationships struct {
		Task struct {
			Data struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			} `json:"data"`
		} `json:"task"`
	} `json:"relationships"`
}

type updateWorkspaceTaskRequest struct {
	Data struct {
		workspaceTaskData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data"`
}

// formatWorkspaceTask renders an attachment as JSON:API. BOTH `stage` (deprecated, = stages[0]) and
// `stages` are emitted: the provider stores both and go-tfe decodes both.
func formatWorkspaceTask(wt *models.WorkspaceTask) jsonapi.Resource[WorkspaceTaskAttributes] {
	stages := wt.Stages
	if len(stages) == 0 {
		stages = models.StringArray{models.TaskStagePostPlan}
	}
	return jsonapi.Resource[WorkspaceTaskAttributes]{
		ID:   wt.ID,
		Type: "workspace-tasks",
		Attributes: WorkspaceTaskAttributes{
			EnforcementLevel: wt.EnforcementLevel,
			Stage:            stages[0],
			Stages:           stages,
			CreatedAt:        jsonapi.FormatTime(wt.CreatedAt),
			UpdatedAt:        jsonapi.FormatTime(wt.UpdatedAt),
		},
		Relationships: WorkspaceTaskRelationships{
			Task:      jsonapi.ToOne(wt.TaskID, "tasks"),
			Workspace: jsonapi.ToOne(wt.WorkspaceID, "workspaces"),
		},
	}
}

// hasWorkspaceRunTaskAccess is the run-task permission rule of one workspace, shared by the workspace
// task routes and the organization task documents. Org owners pass via the IsOrgOwner fallback
// (CheckWorkspacePermission has no owners bypass).
func hasWorkspaceRunTaskAccess(ctx context.Context, rbacService *rbac.Service, userID uuid.UUID, ws *models.Workspace, organizationID uuid.UUID, perm rbac.Permission) bool {
	ok, err := rbacService.CheckWorkspacePermission(ctx, userID, ws.ID, perm, ws.ProjectID)
	if err == nil && ok {
		return true
	}
	owner, err := rbacService.IsOrgOwner(ctx, userID, organizationID)
	return err == nil && owner
}

// authWorkspace checks run-task access on a workspace: write requires the run_tasks permission
// (granted by workspace admin access, project maintain or admin access, the project WorkspaceRunTasks
// bit, or the workspace RunTasks bit), read requires workspace read.
func (h *WorkspaceRunTaskHandlerV2) authWorkspace(c *gin.Context, workspaceID string, write bool, missing string) (*models.Workspace, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		taskError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	ws, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		taskError(c, http.StatusNotFound, "Not Found", missing)
		return nil, false
	}
	perm := rbac.PermissionWorkspaceRead
	if write {
		perm = rbac.PermissionRunTasks
	}
	if hasWorkspaceRunTaskAccess(c.Request.Context(), h.rbacService, user.ID, ws, ws.Project.OrganizationID, perm) {
		return ws, true
	}
	apierror.RefuseInProject(c, h.rbacService, user.ID, ws.ProjectID, "You do not have permission to manage this workspace's run tasks", missing)
	return nil, false
}

// loadForCaller loads an attachment by :tid, verifies it belongs to the :id workspace, and
// authorizes the caller.
func (h *WorkspaceRunTaskHandlerV2) loadForCaller(c *gin.Context, write bool) (*models.WorkspaceTask, *models.Workspace, bool) {
	wt, err := h.repo.GetByID(c.Param("tid"))
	if err != nil || wt.WorkspaceID != c.Param("id") {
		taskError(c, http.StatusNotFound, "Not Found", "Workspace run task not found")
		return nil, nil, false
	}
	ws, ok := h.authWorkspace(c, wt.WorkspaceID, write, "Workspace run task not found")
	return wt, ws, ok
}

// normalizeStages resolves the stages of a write: explicit `stages` wins, else a singular `stage`
// becomes a one-element list, else the fallback. Returns nil on invalid input.
func normalizeStages(a workspaceTaskAttributes, fallback []string) []string {
	switch {
	case a.Stages != nil:
		if len(a.Stages) == 0 || !validTaskStages(a.Stages) {
			return nil
		}
		return a.Stages
	case a.Stage != nil:
		one := []string{*a.Stage}
		if !validTaskStages(one) {
			return nil
		}
		return one
	default:
		return fallback
	}
}

// Create handles POST /workspaces/:id/tasks.
func (h *WorkspaceRunTaskHandlerV2) Create(c *gin.Context) {
	ws, ok := h.authWorkspace(c, c.Param("id"), true, "Workspace not found")
	if !ok {
		return
	}
	var req workspaceTaskRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		taskError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	a := req.Data.Attributes
	if a.EnforcementLevel == nil || !validEnforcementLevel(*a.EnforcementLevel) {
		taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "enforcement-level must be advisory or mandatory")
		return
	}
	taskID := req.Data.Relationships.Task.Data.ID
	if taskID == "" {
		taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "a task relationship is required")
		return
	}
	task, err := h.taskRepo.GetByID(taskID)
	if err != nil || task.OrganizationID != ws.Project.OrganizationID {
		// Cross-org tasks 404 (not 403) to avoid confirming another tenant's task ids.
		taskError(c, http.StatusNotFound, "Not Found", "Run task not found in this workspace's organization")
		return
	}
	stages := normalizeStages(a, []string{models.TaskStagePostPlan})
	if stages == nil {
		taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "stages must be unique values of pre_plan, post_plan, pre_apply, post_apply")
		return
	}

	wt := &models.WorkspaceTask{
		WorkspaceID:      ws.ID,
		TaskID:           task.ID,
		EnforcementLevel: *a.EnforcementLevel,
		Stages:           stages,
	}
	if err := h.repo.Create(wt, ws.ProjectID); err != nil {
		if errors.Is(err, repository.ErrWorkspaceProjectChanged) {
			writeWorkspaceProjectChanged(c)
			return
		}
		if repository.IsUniqueViolation(err) {
			taskError(c, http.StatusConflict, jsonapi.TitleConflict, "this task is already attached to the workspace")
			return
		}
		taskError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to attach run task")
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, formatWorkspaceTask(wt))
}

// List handles GET /workspaces/:id/tasks.
func (h *WorkspaceRunTaskHandlerV2) List(c *gin.Context) {
	ws, ok := h.authWorkspace(c, c.Param("id"), false, "Workspace not found")
	if !ok {
		return
	}
	page, pageSize, offset := paginate(c)
	wts, total, err := h.repo.ListByWorkspace(ws.ID, pageSize, offset)
	if err != nil {
		taskError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list workspace run tasks")
		return
	}
	data := make([]jsonapi.Resource[WorkspaceTaskAttributes], 0, len(wts))
	for i := range wts {
		data = append(data, formatWorkspaceTask(&wts[i]))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, pageSize, total))
}

// Read handles GET /workspaces/:id/tasks/:tid.
func (h *WorkspaceRunTaskHandlerV2) Read(c *gin.Context) {
	wt, _, ok := h.loadForCaller(c, false)
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatWorkspaceTask(wt))
}

// Update handles PATCH /workspaces/:id/tasks/:tid.
func (h *WorkspaceRunTaskHandlerV2) Update(c *gin.Context) {
	wt, ws, ok := h.loadForCaller(c, true)
	if !ok {
		return
	}
	var req updateWorkspaceTaskRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		taskError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, wt.ID, "resource") {
		return
	}
	a := req.Data.Attributes
	loaded := *wt
	if a.EnforcementLevel != nil {
		if !validEnforcementLevel(*a.EnforcementLevel) {
			taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "enforcement-level must be advisory or mandatory")
			return
		}
		wt.EnforcementLevel = *a.EnforcementLevel
	}
	stages := normalizeStages(a, wt.Stages)
	if stages == nil {
		taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "stages must be unique values of pre_plan, post_plan, pre_apply, post_apply")
		return
	}
	wt.Stages = stages

	if err := h.repo.Update(&loaded, wt, ws.ProjectID); err != nil {
		if errors.Is(err, repository.ErrWorkspaceProjectChanged) {
			writeWorkspaceProjectChanged(c)
			return
		}
		if apierror.StateMutationConflict(c, err) {
			return
		}
		taskError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update workspace run task")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatWorkspaceTask(wt))
}

// Delete handles DELETE /workspaces/:id/tasks/:tid.
func (h *WorkspaceRunTaskHandlerV2) Delete(c *gin.Context) {
	wt, ws, ok := h.loadForCaller(c, true)
	if !ok {
		return
	}
	if err := h.repo.Delete(wt.ID, ws.ProjectID); err != nil {
		if errors.Is(err, repository.ErrWorkspaceProjectChanged) {
			writeWorkspaceProjectChanged(c)
			return
		}
		taskError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to detach run task")
		return
	}
	c.Status(http.StatusNoContent)
}
