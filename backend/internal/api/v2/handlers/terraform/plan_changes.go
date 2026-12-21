// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

// PlanResourceChange is one changed resource in a plan's value-free change list. Address keeps
// numeric instance keys and shows each string key as `[…]` (tofu.PublicResourceAddress).
type PlanResourceChange struct {
	Address      string   `json:"address"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Mode         string   `json:"mode"`
	ProviderName *string  `json:"provider-name"`
	Actions      []string `json:"actions"`
}

// PlanOutputChange is one changed output in a plan's value-free change list.
type PlanOutputChange struct {
	Name    string   `json:"name"`
	Actions []string `json:"actions"`
}

// PlanChangesAttributes is the plan-changes resource: what a plan changes, never a value. The counts
// are the ones Stackweaver stores beside the plan, each null when the stored plan lacks it.
type PlanChangesAttributes struct {
	ResourceChanges   []PlanResourceChange `json:"resource-changes"`
	OutputChanges     []PlanOutputChange   `json:"output-changes"`
	AddCount          *int                 `json:"add-count"`
	ChangeCount       *int                 `json:"change-count"`
	DestroyCount      *int                 `json:"destroy-count"`
	OutputChangeCount *int                 `json:"output-change-count"`
}

// GetPlanChanges handles GET /api/v2/plans/:id/changes (plan ID = run ID, #1387). It serves the
// projection protected plan delivery already gives every run reader (projectPlanStructure), so it
// needs only run read in either delivery mode.
func (h *RunHandlerV2) GetPlanChanges(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	run, ok := h.authorizeRun(c, c.Param("id"), "read")
	if !ok {
		return
	}
	if len(run.PlanOutput) == 0 {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "No plan output is available for this run yet")
		return
	}
	page, pageSize := jsonapi.PageParams(c, planChangesPageSize, planChangesMaxPageSize)
	attrs := planChangesAttributes(projectPlanStructure(run.PlanOutput))
	total := len(attrs.ResourceChanges)
	attrs.ResourceChanges = pageOf(attrs.ResourceChanges, page, pageSize)
	if page > 1 {
		attrs.OutputChanges = []PlanOutputChange{}
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, jsonapi.Resource[PlanChangesAttributes]{
		ID:         run.ID,
		Type:       "plan-changes",
		Attributes: attrs,
	}, jsonapi.NewPaginationMeta(page, pageSize, int64(total)))
}

// planChangesAttributes types the projection. Resource changes keep plan order; outputs are
// sorted by name.
func planChangesAttributes(projected models.PlanOutput) PlanChangesAttributes {
	out := PlanChangesAttributes{ResourceChanges: []PlanResourceChange{}, OutputChanges: []PlanOutputChange{}}
	if rows, ok := projected["resource_changes"].([]map[string]any); ok {
		for _, row := range rows {
			change, _ := row["change"].(map[string]any)
			actions, _ := change["actions"].([]string)
			rc := PlanResourceChange{
				Address: stringField(row, "address"), Name: stringField(row, "name"),
				Type: stringField(row, "type"), Mode: stringField(row, "mode"), Actions: actions,
			}
			if provider, ok := row["provider_name"].(string); ok {
				rc.ProviderName = &provider
			}
			out.ResourceChanges = append(out.ResourceChanges, rc)
		}
	}
	if outputs, ok := projected["output_changes"].(map[string]any); ok {
		for name, payload := range outputs {
			change, _ := payload.(map[string]any)
			actions, _ := change["actions"].([]string)
			out.OutputChanges = append(out.OutputChanges, PlanOutputChange{Name: name, Actions: actions})
		}
		sort.Slice(out.OutputChanges, func(i, j int) bool { return out.OutputChanges[i].Name < out.OutputChanges[j].Name })
	}
	out.AddCount = countField(projected, "AddCount")
	out.ChangeCount = countField(projected, "ChangeCount")
	out.DestroyCount = countField(projected, "DestroyCount")
	out.OutputChangeCount = countField(projected, "OutputChangeCount")
	return out
}

func stringField(row map[string]any, key string) string {
	s, _ := row[key].(string)
	return s
}

// countField reads a count the projection kept; it keeps only non-negative whole numbers.
func countField(projected models.PlanOutput, key string) *int {
	n, ok := projected[key].(float64)
	if !ok {
		return nil
	}
	v := int(n)
	return &v
}

// The resource changes of a plan are paged so a client can read a large plan a page at a time;
// output changes come with page 1 and the counts with every page.
const (
	planChangesPageSize    = 100
	planChangesMaxPageSize = 500
)

// pageOf returns the 1-based page of rows, empty past the end.
func pageOf(rows []PlanResourceChange, page, pageSize int) []PlanResourceChange {
	start := jsonapi.Offset(page, pageSize)
	if start >= len(rows) {
		return []PlanResourceChange{}
	}
	return rows[start:min(start+pageSize, len(rows))]
}
