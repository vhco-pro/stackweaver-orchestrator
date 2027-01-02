// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"gorm.io/gorm"
)

// TaskResultCallback handles PATCH /task-results/:id/callback - the endpoint an external run-task
// service PATCHes with its verdict, authenticated by the webhook's `access_token` (a stateless
// bearer scoped to the task result and its plan access; see task_result_token.go). Registered on the ROOT router (like the ansible
// provisioning callback) with a body cap, since it is outside the normal auth middleware.
//
// Contract (TFE run-tasks integration API): JSON:API type `task-results` (TFE also accepts the
// escaped spelling `task_results`; so do we), attrs `status` restricted to passed|failed|running,
// optional `message` and `url`, and an optional `outcomes` relationship carrying
// `task-result-outcomes` documents in `data.relationships.outcomes.data`. `running` is a progress heartbeat: it
// refreshes the 10-minute no-progress deadline without finalizing anything.

// maxOutcomeIDLength is the width of task_result_outcomes.outcome_id, in characters.
const maxOutcomeIDLength = 255

// maxOutcomeBodyBytes caps one outcome's markdown body. Documented divergence: TFE allows 5MB per
// outcome; 1MB is plenty for findings and keeps a hostile callback from bloating the DB.
const maxOutcomeBodyBytes = 1 << 20

type taskCallbackDocument struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Status  string `json:"status"`
			Message string `json:"message"`
			URL     string `json:"url"`
		} `json:"attributes"`
		Relationships struct {
			Outcomes struct {
				Data jsonapi.NotNull[[]taskCallbackOutcome] `json:"data" doc:"Replaces the stored outcomes. Send an empty array to clear them. Omit the list to keep them."`
			} `json:"outcomes"`
		} `json:"relationships"`
	} `json:"data"`
	Included []taskCallbackOutcome `json:"included" doc:"Legacy outcome input. Used only when data.relationships.outcomes.data is omitted."`
}

type taskCallbackOutcome struct {
	Type       string `json:"type"`
	Attributes struct {
		OutcomeID   string          `json:"outcome-id" doc:"Required. An identifier from the task integration, at most 255 characters."`
		Description string          `json:"description" doc:"Required. A nonempty one-line description of the finding."`
		Body        string          `json:"body"`
		URL         string          `json:"url"`
		Tags        json.RawMessage `json:"tags" doc:"Each tag group is an array of objects with a string label and an optional level."`
	} `json:"attributes"`
}

func (h *RunHandlerV2) TaskResultCallback(c *gin.Context) {
	// Authenticate: the Bearer must be a valid task token minted for THIS task result.
	tok := taskTokenFromAuthHeader(c.GetHeader("Authorization"))
	if tok == "" {
		taskError(c, http.StatusUnauthorized, "Unauthorized", "A run task access token is required")
		return
	}
	tokenResultID, tokenRunID, ok := verifyTaskResultToken(tok)
	if !ok || tokenResultID != c.Param("id") {
		taskError(c, http.StatusUnauthorized, "Unauthorized", "Invalid, expired, or mismatched run task access token")
		return
	}

	tr, err := h.taskResultRepo.GetByID(tokenResultID)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		taskError(c, http.StatusServiceUnavailable, "Service Unavailable", "The task result could not be loaded")
		return
	}
	if err != nil || tr.TaskStage == nil || tr.TaskStage.RunID != tokenRunID {
		taskError(c, http.StatusNotFound, "Not Found", "Task result not found")
		return
	}
	c.Header("Cache-Control", "private, no-store")

	var doc taskCallbackDocument
	if err := c.ShouldBindJSON(&doc); err != nil {
		taskError(c, http.StatusBadRequest, "Bad Request", "Invalid task result document")
		return
	}
	// TFE accepts both spellings of the type (its own SDKs disagree).
	if t := doc.Data.Type; t != "task-results" && t != "task_results" && t != "" {
		taskError(c, http.StatusUnprocessableEntity, "Invalid Type", "type must be task-results")
		return
	}
	if !jsonapi.ValidatePatchID(c, doc.Data.ID, tokenResultID, "resource") {
		return
	}
	status := doc.Data.Attributes.Status
	if status != models.TaskResultStatusPassed && status != models.TaskResultStatusFailed && status != models.TaskResultStatusRunning {
		taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "status must be one of passed, failed, running")
		return
	}

	for _, attribute := range []struct{ name, value string }{
		{"message", doc.Data.Attributes.Message},
		{"url", doc.Data.Attributes.URL},
	} {
		if hasNUL(attribute.value) {
			refuseNUL(c, attribute.name)
			return
		}
	}

	relationship := doc.Data.Relationships.Outcomes.Data
	if relationship.Null {
		jsonapi.WriteNullRefused(c, "data.relationships.outcomes.data", "send an empty list to clear the outcomes")
		return
	}
	sent := relationship.Value
	var outcomes []*models.TaskResultOutcome
	// Older clients put full outcome documents in included. Use it when the relationship is absent.
	if sent == nil {
		sent = doc.Included
	} else {
		// An explicit empty relationship list clears outcomes.
		outcomes = make([]*models.TaskResultOutcome, 0, len(sent))
	}
	for _, outcome := range sent {
		if outcome.Type != "task-result-outcomes" && outcome.Type != "task_result_outcomes" {
			if relationship.Value != nil {
				taskError(c, http.StatusUnprocessableEntity, "Invalid Type", "outcome type must be task-result-outcomes")
				return
			}
			continue
		}
		attrs := outcome.Attributes
		if strings.TrimSpace(attrs.OutcomeID) == "" {
			taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "outcome-id must be nonempty")
			return
		}
		if utf8.RuneCountInString(attrs.OutcomeID) > maxOutcomeIDLength {
			taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", fmt.Sprintf("outcome-id must be at most %d characters", maxOutcomeIDLength))
			return
		}
		if strings.TrimSpace(attrs.Description) == "" {
			taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "outcome description must be nonempty")
			return
		}
		if len(attrs.Body) > maxOutcomeBodyBytes {
			taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "an outcome body exceeds the 1MB limit")
			return
		}
		tags := models.JSONB{}
		if len(attrs.Tags) > 0 {
			if err := json.Unmarshal(attrs.Tags, &tags); err != nil || !validOutcomeTags(tags) {
				taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "outcome tags must be an object of label arrays")
				return
			}
		}
		for _, attribute := range []struct {
			name  string
			value any
		}{
			{"outcome-id", attrs.OutcomeID},
			{"outcome description", attrs.Description},
			{"outcome body", attrs.Body},
			{"outcome url", attrs.URL},
			{"outcome tags", map[string]any(tags)},
		} {
			if hasNUL(attribute.value) {
				refuseNUL(c, attribute.name)
				return
			}
		}
		outcomes = append(outcomes, &models.TaskResultOutcome{
			OutcomeID:   attrs.OutcomeID,
			Description: attrs.Description,
			Body:        attrs.Body,
			URL:         attrs.URL,
			Tags:        tags,
		})
	}
	h.applyTaskCallback(c, tok, tr, status, doc, outcomes)
}

// hasNUL reports whether a decoded JSON value holds a NUL character, which PostgreSQL stores in no text
// and no JSON.
func hasNUL(value any) bool {
	switch v := value.(type) {
	case string:
		return strings.ContainsRune(v, 0)
	case []any:
		return slices.ContainsFunc(v, hasNUL)
	case map[string]any:
		for name, member := range v {
			if hasNUL(name) || hasNUL(member) {
				return true
			}
		}
	}
	return false
}

func refuseNUL(c *gin.Context, attribute string) {
	taskError(c, http.StatusUnprocessableEntity, "Invalid Attribute", attribute+" must not contain a NUL character")
}

func validOutcomeTags(tags models.JSONB) bool {
	if tags == nil {
		return false
	}
	for _, group := range tags {
		labels, ok := group.([]any)
		if !ok {
			return false
		}
		for _, label := range labels {
			tag, ok := label.(map[string]any)
			if !ok {
				return false
			}
			if _, ok := tag["label"].(string); !ok {
				return false
			}
			if level, present := tag["level"]; present {
				if _, ok := level.(string); !ok {
					return false
				}
			}
		}
	}
	return true
}

// applyTaskCallback stores the verdict and its outcomes in one transaction, which also checks that the
// token still has the plan access the task was sent.
func (h *RunHandlerV2) applyTaskCallback(c *gin.Context, token string, result *models.TaskResult, status string, doc taskCallbackDocument, outcomes []*models.TaskResultOutcome) {
	claims, ok := scopedTaskClaims(token)
	if !ok || claims.ResultID != result.ID || result.TaskStage == nil || claims.StageID != result.TaskStageID || claims.RunID != result.TaskStage.RunID {
		taskError(c, http.StatusForbidden, "Forbidden", "The task result's plan authorization is unavailable")
		return
	}
	available, err := h.taskResultRepo.ApplyProtectedCallback(c.Request.Context(), result.ID, status, doc.Data.Attributes.Message, doc.Data.Attributes.URL, outcomes,
		func(ctx context.Context, tasks *repository.RunTaskRepository, runs *repository.RunRepository, current *models.TaskResult) (bool, error) {
			run, err := runs.GetByID(claims.RunID)
			if err != nil {
				return false, err
			}
			if claims.Purpose == models.TaskPlanFull && current.TaskID != nil {
				err = tasks.LockPlanAccess(ctx, run.WorkspaceID, *current.TaskID, run.Workspace.Project.OrganizationID)
				if errors.Is(err, repository.ErrPrivatePlanUnavailable) || errors.Is(err, gorm.ErrRecordNotFound) {
					return false, nil
				}
				if err != nil {
					return false, err
				}
			}
			_, err = checkScopedTaskPlan(ctx, tasks, token, run, current)
			if errors.Is(err, repository.ErrPrivatePlanUnavailable) {
				return false, nil
			}
			return err == nil, err
		})
	if errors.Is(err, repository.ErrTerminalTaskCallback) {
		taskError(c, http.StatusConflict, "Conflict", "Task result is already in a terminal state")
		return
	}
	if err != nil {
		taskError(c, http.StatusServiceUnavailable, "Service Unavailable", "The task result could not be updated")
		return
	}
	if !available || status != models.TaskResultStatusRunning {
		if stage, err := h.taskStageRepo.GetByID(result.TaskStageID); err == nil {
			if err := runtask.NewEngine(h.runRepo, h.taskStageRepo).FinalizeStage(stage); err != nil {
				logger.Warn("finalizing a run task stage after callback", "stage_id", stage.ID, "error", err)
			}
		}
	}
	if !available {
		taskError(c, http.StatusForbidden, "Forbidden", "The task result's plan authorization is unavailable")
		return
	}
	reloaded, err := h.taskResultRepo.GetByID(result.ID)
	if err != nil {
		taskError(c, http.StatusServiceUnavailable, "Service Unavailable", "The task result could not be loaded")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatTaskResult(reloaded))
}
