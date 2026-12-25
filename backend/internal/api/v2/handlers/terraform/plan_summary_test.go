// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// The plan resource's has-changes answers what the run's has-changes and the plan's completion
// answer (models.PlanOutput.IndicatesChanges): a plan that only moves or imports a resource has
// changes, though every action in it is no-op and every count is zero.
func TestSummarizePlan(t *testing.T) {
	rc := func(extra map[string]any, actions ...any) map[string]any {
		change := map[string]any{"actions": actions}
		entry := map[string]any{"address": "aws_s3_bucket.new", "change": change}
		for k, v := range extra {
			if k == "importing" {
				change[k] = v
				continue
			}
			entry[k] = v
		}
		return entry
	}
	zeros := func(changes ...any) models.PlanOutput {
		return models.PlanOutput{
			"format_version": "1.2", "AddCount": float64(0), "ChangeCount": float64(0), "DestroyCount": float64(0),
			"OutputChangeCount": float64(0), "resource_changes": changes,
		}
	}
	for _, tc := range []struct {
		name string
		plan models.PlanOutput
		want planSummary
	}{
		{"nothing to change", zeros(rc(nil, "no-op")), planSummary{}},
		{"a create", zeros(rc(nil, "create")), planSummary{additions: 1, hasChanges: true}},
		{"a replacement", zeros(rc(nil, "delete", "create")), planSummary{additions: 1, destructions: 1, hasChanges: true}},
		{"a move", zeros(rc(map[string]any{"previous_address": "aws_s3_bucket.old"}, "no-op")), planSummary{hasChanges: true}},
		{"an import", zeros(rc(map[string]any{"importing": map[string]any{"id": "bucket"}}, "no-op")), planSummary{imports: 1, hasChanges: true}},
		{"an output change", models.PlanOutput{"output_changes": map[string]any{"o": map[string]any{"actions": []any{"update"}}}}, planSummary{outputChanges: 1, hasChanges: true}},
		{"stored counts only", models.PlanOutput{"AddCount": float64(2)}, planSummary{additions: 2, hasChanges: true}},
		{"no plan", nil, planSummary{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := summarizePlan(tc.plan); got != tc.want {
				t.Errorf("summarizePlan = %+v, want %+v", got, tc.want)
			}
		})
	}
}
