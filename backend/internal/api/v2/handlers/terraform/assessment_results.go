// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// An assessment result is a finished scheduled drift-check run, read under TFE's names (#1387).
// Its ID is the run's ID; no log text is ever copied into it.

const (
	assessmentFailedMsg   = "The assessment plan failed."
	assessmentCanceledMsg = "The assessment plan was canceled."
)

// AssessmentResultAttributes is the assessment-results resource.
type AssessmentResultAttributes struct {
	Drifted   bool    `json:"drifted"`
	Succeeded bool    `json:"succeeded"`
	ErrorMsg  *string `json:"error-msg"`
	CreatedAt *string `json:"created-at"`
}

// AssessmentResultRelationships names the run the result was read from, a Stackweaver addition.
type AssessmentResultRelationships struct {
	Run jsonapi.Relationship `json:"run"`
}

// AssessmentResultLinks is the result's self link.
type AssessmentResultLinks struct {
	Self string `json:"self"`
}

func assessmentResource(a *repository.LatestRunSummary) jsonapi.Resource[AssessmentResultAttributes] {
	attrs := AssessmentResultAttributes{CreatedAt: jsonapi.FormatTimePtr(a.CompletedAt)}
	// The repository returns only AssessmentTerminalStatuses: planned_and_finished, errored, and the
	// three canceled ones.
	if a.Status == models.RunStatusPlannedAndFinished {
		attrs.Succeeded = true
		attrs.Drifted = a.PlanIndicatesChanges
	} else {
		msg := assessmentCanceledMsg
		if a.Status == models.RunStatusErrored {
			msg = assessmentFailedMsg
		}
		attrs.ErrorMsg = &msg
	}
	return jsonapi.Resource[AssessmentResultAttributes]{
		ID:            a.ID,
		Type:          "assessment-results",
		Attributes:    attrs,
		Relationships: AssessmentResultRelationships{Run: jsonapi.ToOne(a.ID, "runs")},
		Links:         AssessmentResultLinks{Self: "/api/v2/assessment-results/" + a.ID},
	}
}

// assessmentIncludeRequested reports whether the request asked to embed the current assessment
// result; go-tfe spells include values with underscores, so both spellings are accepted.
func assessmentIncludeRequested(c *gin.Context) bool {
	inc := c.Query("include")
	return strings.Contains(inc, "current_assessment_result") || strings.Contains(inc, "current-assessment-result")
}

// decorateAssessment sets the workspace's current-assessment-result relationship and
// last-assessment-result-at from its latest finished assessment, which may be nil.
func decorateAssessment(res *WorkspaceResource, a *repository.LatestRunSummary) {
	rel := jsonapi.Relationship{}
	if a != nil {
		rel = jsonapi.ToOne(a.ID, "assessment-results")
		res.Attributes.LastAssessmentResultAt = jsonapi.FormatTimePtr(a.CompletedAt)
	}
	res.Relationships.CurrentAssessmentResult = &rel
}

// GetAssessmentResult handles GET /api/v2/assessment-results/:id. Anyone who can read the
// workspace reads its assessment results, as TFE specifies; an ID that is not a finished
// assessment run answers 404.
func (h *WorkspaceHandlerV2) GetAssessmentResult(c *gin.Context) {
	a, err := h.runRepo.GetFinishedAssessment(c.Param("id"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Assessment result not found")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the assessment result")
		return
	}
	workspace, err := h.workspaceRepo.GetByID(a.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Assessment result not found")
		return
	}
	if !h.authorizeWorkspaceReadAs(c, workspace, "Assessment result not found") {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, assessmentResource(a))
}
