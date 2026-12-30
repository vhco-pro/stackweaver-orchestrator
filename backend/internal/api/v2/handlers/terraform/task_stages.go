// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

// Task stages and results (TFE run-tasks read API + the override action). These are RunHandlerV2
// methods: everything here is scoped to a run, authorized through the same authorizeRun/
// CheckRunPermission path as the rest of the run surface. The provider itself never reads these
// endpoints, but go-tfe does (tfe_workspace_run lists a run's task stages to pick its plan-terminal
// status) and the run UI renders them.

// formatTimestamp renders a nullable time for status-timestamps.
func phaseTimestamps(runningAt, passedAt, failedAt, erroredAt, canceledAt *time.Time) TaskPhaseTimestamps {
	fmtT := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return jsonapi.FormatTime(*t)
	}
	return TaskPhaseTimestamps{
		RunningAt:  fmtT(runningAt),
		PassedAt:   fmtT(passedAt),
		FailedAt:   fmtT(failedAt),
		ErroredAt:  fmtT(erroredAt),
		CanceledAt: fmtT(canceledAt),
	}
}

// formatTaskStage renders a task stage as JSON:API (type "task-stages"). permissions/actions
// reflect the CALLER: canOverride is their apply permission on the run's workspace, and
// is-overridable additionally requires the stage to actually await an override.
func formatTaskStage(ts *models.TaskStage, canOverride bool) jsonapi.Resource[TaskStageAttributes] {
	results := make([]jsonapi.ResourceID, 0, len(ts.TaskResults))
	for i := range ts.TaskResults {
		results = append(results, jsonapi.ResourceID{ID: ts.TaskResults[i].ID, Type: "task-results"})
	}
	return jsonapi.Resource[TaskStageAttributes]{
		ID:   ts.ID,
		Type: "task-stages",
		Attributes: TaskStageAttributes{
			Stage:            ts.Stage,
			Status:           ts.Status,
			StatusTimestamps: phaseTimestamps(ts.RunningAt, ts.PassedAt, ts.FailedAt, ts.ErroredAt, ts.CanceledAt),
			CreatedAt:        jsonapi.FormatTime(ts.CreatedAt),
			UpdatedAt:        jsonapi.FormatTime(ts.UpdatedAt),
			Permissions: TaskStagePermissions{
				CanOverrideTasks: canOverride,
				CanOverride:      canOverride,
			},
			Actions: TaskStageActions{IsOverridable: ts.Status == models.TaskStageStatusAwaitingOverride},
		},
		Relationships: TaskStageRelationships{
			Run:         jsonapi.ToOne(ts.RunID, "runs"),
			TaskResults: jsonapi.ManyRelationship{Data: results},
			// Emitted empty: Stackweaver has no policy evaluations (documented divergence).
			PolicyEvaluations: jsonapi.ManyRelationship{Data: []jsonapi.ResourceID{}},
		},
	}
}

// formatTaskResult renders a task result as JSON:API (type "task-results"). The task-stage relation
// key is `task_stage` with an UNDERSCORE: that is what go-tfe v1 decodes (v1.go TaskResult struct),
// even though TFE's v2 OpenAPI spec spells it with a hyphen; we emit both to satisfy either reader.
func formatTaskResult(tr *models.TaskResult) jsonapi.Resource[TaskResultAttributes] {
	return formatTaskResultView(tr, !ProtectedPlanDeliveryEnabled())
}

func formatTaskResultView(tr *models.TaskResult, private bool) jsonapi.Resource[TaskResultAttributes] {
	taskID := ""
	if tr.TaskID != nil {
		taskID = *tr.TaskID
	}
	wstaskID := ""
	if tr.WorkspaceTaskID != nil {
		wstaskID = *tr.WorkspaceTaskID
	}
	stageRel := jsonapi.ToOne(tr.TaskStageID, "task-stages")
	result := jsonapi.Resource[TaskResultAttributes]{
		ID:   tr.ID,
		Type: "task-results",
		Attributes: TaskResultAttributes{
			Status:                        tr.Status,
			Message:                       tr.Message,
			URL:                           tr.URL,
			StatusTimestamps:              phaseTimestamps(tr.RunningAt, tr.PassedAt, tr.FailedAt, tr.ErroredAt, tr.CanceledAt),
			TaskID:                        taskID,
			TaskName:                      tr.TaskName,
			TaskURL:                       tr.TaskURL,
			WorkspaceTaskID:               wstaskID,
			WorkspaceTaskEnforcementLevel: tr.EnforcementLevel,
			CreatedAt:                     jsonapi.FormatTime(tr.CreatedAt),
			UpdatedAt:                     jsonapi.FormatTime(tr.UpdatedAt),
		},
		Relationships: TaskResultRelationships{
			TaskStageUnderscore: stageRel,
			TaskStage:           stageRel,
		},
	}
	if !private {
		result.Attributes.Message = safeTaskResultMessage(tr.Status)
		result.Attributes.URL, result.Attributes.TaskURL = "", ""
	}
	return result
}

func safeTaskResultMessage(status string) string {
	switch status {
	case models.TaskResultStatusPassed:
		return "Task passed"
	case models.TaskResultStatusFailed:
		return "Task failed"
	case models.TaskResultStatusCanceled:
		return "Task canceled"
	case models.TaskResultStatusUnreachable, models.TaskResultStatusErrored:
		return "Task unavailable"
	default:
		return ""
	}
}

// formatTaskResultOutcome renders an outcome (type "task-result-outcomes").
func formatTaskResultOutcome(o *models.TaskResultOutcome, private bool) jsonapi.Resource[TaskResultOutcomeAttributes] {
	outcome := jsonapi.Resource[TaskResultOutcomeAttributes]{
		ID:   o.ID,
		Type: "task-result-outcomes",
		Attributes: TaskResultOutcomeAttributes{
			OutcomeID:   o.OutcomeID,
			Description: o.Description,
			Body:        o.Body,
			URL:         o.URL,
			Tags:        o.Tags,
			CreatedAt:   jsonapi.FormatTime(o.CreatedAt),
			UpdatedAt:   jsonapi.FormatTime(o.UpdatedAt),
		},
		Relationships: TaskResultOutcomeRelationships{TaskResult: jsonapi.ToOne(o.TaskResultID, "task-results")},
	}
	if !private {
		outcome.Attributes.OutcomeID = o.ID
		outcome.Attributes.Description = "Private outcome"
		outcome.Attributes.Body, outcome.Attributes.URL, outcome.Attributes.Tags = "", "", nil
	}
	return outcome
}

// callerCanOverride quietly checks the caller's apply permission on the run (no error responses),
// and that the org wall would let the caller's token write, since override is a write.
func (h *RunHandlerV2) callerCanOverride(c *gin.Context, run *models.Run) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		return false
	}
	ws, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		return false
	}
	if !middleware.TokenMayWriteOrg(c, ws.Project.OrganizationID) {
		return false
	}
	allowed, err := h.rbacService.CheckRunPermission(c.Request.Context(), user.ID, run.WorkspaceID, ws.ProjectID, "apply")
	return err == nil && allowed
}

// ListTaskStages handles GET /runs/:id/task-stages (replaces the pre-run-tasks empty stub).
func (h *RunHandlerV2) ListTaskStages(c *gin.Context) {
	run, ok := h.authorizeRun(c, c.Param("id"), "read")
	if !ok {
		return
	}
	stages, err := h.taskStageRepo.ListByRun(run.ID)
	if err != nil {
		taskError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list task stages")
		return
	}
	canOverride := false
	if len(stages) > 0 {
		canOverride = h.callerCanOverride(c, run)
	}
	page, pageSize, offset := paginate(c)
	start := min(offset, len(stages))
	end := start + min(pageSize, len(stages)-start)
	data := make([]jsonapi.Resource[TaskStageAttributes], 0, end-start)
	for i := start; i < end; i++ {
		data = append(data, formatTaskStage(&stages[i], canOverride))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, pageSize, int64(len(stages))))
}

// GetTaskStage handles GET /task-stages/:id (?include=task_results).
func (h *RunHandlerV2) GetTaskStage(c *gin.Context) {
	ts, err := h.taskStageRepo.GetByID(c.Param("id"))
	if err != nil {
		taskError(c, http.StatusNotFound, "Not Found", "Task stage not found")
		return
	}
	run, ok := h.authorizeRunAs(c, ts.RunID, "read", "Task stage not found")
	if !ok {
		return
	}
	resp := jsonapi.Document{Data: formatTaskStage(ts, h.callerCanOverride(c, run))}
	includes := splitList(c.Query("include"))
	if slices.Contains(includes, "task_results") || slices.Contains(includes, "task-results") {
		private := !ProtectedPlanDeliveryEnabled() || h.canReadRunOutput(c, run)
		included := make([]jsonapi.Resource[TaskResultAttributes], 0, len(ts.TaskResults))
		for i := range ts.TaskResults {
			included = append(included, formatTaskResultView(&ts.TaskResults[i], private))
		}
		resp.Included = included
	}
	jsonapi.WriteDoc(c, http.StatusOK, resp)
}

// OverrideTaskStage handles POST /task-stages/:id/actions/override (plain JSON {"comment"}): a
// human with apply rights passes a failed mandatory stage and the run continues.
func (h *RunHandlerV2) OverrideTaskStage(c *gin.Context) {
	ts, err := h.taskStageRepo.GetByID(c.Param("id"))
	if err != nil {
		taskError(c, http.StatusNotFound, "Not Found", "Task stage not found")
		return
	}
	if _, ok := h.authorizeRunAs(c, ts.RunID, "apply", "Task stage not found"); !ok {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		taskError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	// TFE sends {"comment": "..."} as plain JSON (not JSON:API).
	var body struct {
		Comment string `json:"comment"`
	}
	_ = c.ShouldBindJSON(&body) // body optional

	// The stage passes only together with its run moving on, so a 200 means both happened: a client
	// that reads the run next finds it continued.
	if err := runtask.NewEngine(h.runRepo, h.taskStageRepo).OverrideStage(ts, user.ID, body.Comment); err != nil {
		switch {
		case errors.Is(err, runtask.ErrStageNotOverridable):
			taskError(c, http.StatusConflict, "Conflict", "Task stage is not awaiting an override")
		case apierror.StateMutationConflict(c, err):
		default:
			apierror.Internal(c, "Failed to override task stage", err)
		}
		return
	}

	reloaded, err := h.taskStageRepo.GetByID(ts.ID)
	if err != nil {
		reloaded = ts
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatTaskStage(reloaded, true))
}

// GetTaskResult handles GET /task-results/:id.
func (h *RunHandlerV2) GetTaskResult(c *gin.Context) {
	tr, err := h.taskResultRepo.GetByID(c.Param("id"))
	if err != nil || tr.TaskStage == nil {
		taskError(c, http.StatusNotFound, "Not Found", "Task result not found")
		return
	}
	run, ok := h.authorizeRunAs(c, tr.TaskStage.RunID, "read", "Task result not found")
	if !ok {
		return
	}
	private, ok := h.taskOutcomeView(c, run)
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatTaskResultView(tr, private))
}

// ListTaskResultOutcomes handles GET /task-results/:id/outcomes.
func (h *RunHandlerV2) ListTaskResultOutcomes(c *gin.Context) {
	tr, err := h.taskResultRepo.GetByID(c.Param("id"))
	if err != nil || tr.TaskStage == nil {
		taskError(c, http.StatusNotFound, "Not Found", "Task result not found")
		return
	}
	run, ok := h.authorizeRunAs(c, tr.TaskStage.RunID, "read", "Task result not found")
	if !ok {
		return
	}
	private, ok := h.taskOutcomeView(c, run)
	if !ok {
		return
	}
	outcomes, err := h.taskResultRepo.ListOutcomes(tr.ID)
	if err != nil {
		taskError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list outcomes")
		return
	}
	page, pageSize, offset := paginate(c)
	start := min(offset, len(outcomes))
	end := start + min(pageSize, len(outcomes)-start)
	data := make([]jsonapi.Resource[TaskResultOutcomeAttributes], 0, end-start)
	for i := start; i < end; i++ {
		data = append(data, formatTaskResultOutcome(&outcomes[i], private))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, pageSize, int64(len(outcomes))))
}

// GetTaskResultOutcome handles GET /task-result-outcomes/:id.
func (h *RunHandlerV2) GetTaskResultOutcome(c *gin.Context) {
	o, err := h.taskResultRepo.GetOutcomeByID(c.Param("id"))
	if err != nil {
		taskError(c, http.StatusNotFound, "Not Found", "Outcome not found")
		return
	}
	tr, err := h.taskResultRepo.GetByID(o.TaskResultID)
	if err != nil || tr.TaskStage == nil {
		taskError(c, http.StatusNotFound, "Not Found", "Outcome not found")
		return
	}
	run, ok := h.authorizeRunAs(c, tr.TaskStage.RunID, "read", "Outcome not found")
	if !ok {
		return
	}
	private, ok := h.taskOutcomeView(c, run)
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatTaskResultOutcome(o, private))
}

func (h *RunHandlerV2) taskOutcomeView(c *gin.Context, run *models.Run) (private, ok bool) {
	c.Header("Cache-Control", "private, no-store")
	if !ProtectedPlanDeliveryEnabled() {
		return true, true
	}
	if c.Query("private") == "true" {
		return true, h.authorizeFullPlanRead(c, run)
	}
	return h.canReadRunOutput(c, run), true
}
