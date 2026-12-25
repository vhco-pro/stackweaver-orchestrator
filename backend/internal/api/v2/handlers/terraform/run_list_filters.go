// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// The workspace run list's query parameters, as TFE's `GET /workspaces/:id/runs` defines them
// (#1077). See https://developer.hashicorp.com/terraform/enterprise/api-docs/run#list-runs-in-a-workspace.

// runListOperations maps the operations filter[operation] names to TFE's run operations. TFE's
// names are underscored; the run resource reports Stackweaver's hyphenated ones, and a client that
// filters by what it read is accepted too. A run created with allow-empty-apply is an empty_apply.
// TFE operations Stackweaver never runs (refresh_only, save_plan, action_only) match no run.
var runListOperations = map[string]repository.RunListOperation{
	"plan_only":      repository.RunListOperationPlanOnly,
	"plan_and_apply": repository.RunListOperationPlanAndApply,
	"destroy":        repository.RunListOperationDestroy,
	"empty_apply":    repository.RunListOperationEmptyApply,
	"plan-only":      repository.RunListOperationPlanOnly,
	"plan-and-apply": repository.RunListOperationPlanAndApply,
}

// defaultRunListOperations is every operation but plan_only, which TFE's list leaves out unless
// filter[operation] names it.
var defaultRunListOperations = []repository.RunListOperation{
	repository.RunListOperationPlanAndApply,
	repository.RunListOperationDestroy,
	repository.RunListOperationEmptyApply,
}

// discardableRunStatusGroup is TFE's discardable status group (planned, planned_and_saved,
// cost_estimated, policy_checked, policy_override, post_plan_running, post_plan_completed,
// tf_policy_override, tf_policy_checked) narrowed to the statuses a Stackweaver run holds. It is
// not discardableRunStatuses, which also lets a pending run be discarded.
var discardableRunStatusGroup = []models.RunStatus{
	models.RunStatusPlanned,
	models.RunStatusPostPlanRunning,
	models.RunStatusPostPlanCompleted,
}

// finalRunStatuses are TFE's final run states that a Stackweaver run can reach.
var finalRunStatuses = []models.RunStatus{
	models.RunStatusApplied,
	models.RunStatusPlannedAndFinished,
	models.RunStatusDiscarded,
	models.RunStatusErrored,
	models.RunStatusCancelled,
	models.RunStatusForceCanceled,
}

// nonFinalRunStatuses are the statuses a Stackweaver run holds before it is final.
var nonFinalRunStatuses = []models.RunStatus{
	models.RunStatusPending,
	models.RunStatusPlanning,
	models.RunStatusPlanned,
	models.RunStatusApplying,
	models.RunStatusPrePlanRunning,
	models.RunStatusPrePlanCompleted,
	models.RunStatusPostPlanRunning,
	models.RunStatusPostPlanCompleted,
	models.RunStatusPreApplyRunning,
	models.RunStatusPreApplyCompleted,
	models.RunStatusPostApplyRunning,
	models.RunStatusPostApplyCompleted,
}

// runStatusGroups are the groups filter[status_group] names.
var runStatusGroups = map[string][]models.RunStatus{
	"final":       finalRunStatuses,
	"non_final":   nonFinalRunStatuses,
	"discardable": discardableRunStatusGroup,
}

// workspaceRunListFilter reads the run list's filter and search parameters. Without
// filter[operation] the list leaves plan-only runs out, as TFE's does. An unknown status group
// is answered 400 and ok is false.
func workspaceRunListFilter(c *gin.Context) (repository.RunListFilter, bool) {
	var f repository.RunListFilter

	f.Operations = defaultRunListOperations
	if names, ok := c.GetQuery("filter[operation]"); ok {
		f.Operations = []repository.RunListOperation{}
		for _, name := range splitList(names) {
			if op, known := runListOperations[name]; known && !slices.Contains(f.Operations, op) {
				f.Operations = append(f.Operations, op)
			}
		}
	}

	if names, ok := c.GetQuery("filter[status]"); ok {
		f.Statuses = []models.RunStatus{}
		for _, name := range splitList(names) {
			f.Statuses = append(f.Statuses, models.RunStatus(name))
		}
	}

	if group, ok := c.GetQuery("filter[status_group]"); ok && group != "" {
		statuses, known := runStatusGroups[group]
		if !known {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "filter[status_group] must be one of non_final, final or discardable")
			return f, false
		}
		f.StatusGroup = statuses
	}

	if names, ok := c.GetQuery("filter[source]"); ok {
		f.Sources = append([]string{}, splitList(names)...)
	}

	f.SearchUser = strings.TrimSpace(c.Query("search[user]"))
	f.SearchCommit = strings.TrimSpace(c.Query("search[commit]"))
	f.SearchBasic = strings.TrimSpace(c.Query("search[basic]"))
	return f, true
}

// splitList splits a comma-separated query value, dropping blanks.
func splitList(value string) []string {
	var out []string
	for part := range strings.SplitSeq(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
