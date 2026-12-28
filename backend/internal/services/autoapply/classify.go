// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package autoapply

import (
	"fmt"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/core/models"
)

const (
	AllChanges        = "all-changes"
	CreatesAndUpdates = "creates-and-updates"
	CreatesOnly       = "creates-only"
)

// Counts records the changes a plan would apply.
type Counts struct {
	Create  int
	Update  int
	Replace int
	Delete  int
	Unknown int
}

// Allows reports whether the policy permits the plan to apply unattended.
func (c Counts) Allows(policy string) bool {
	switch policy {
	case AllChanges:
		return true
	case CreatesAndUpdates:
		return c.Replace == 0 && c.Delete == 0 && c.Unknown == 0
	case CreatesOnly:
		return c.Update == 0 && c.Replace == 0 && c.Delete == 0 && c.Unknown == 0
	default:
		return false
	}
}

// HoldDetail explains which changes need confirmation under the workspace policy.
func (c Counts) HoldDetail(policy string) string {
	var actions []string
	if policy == CreatesOnly && c.Update > 0 {
		actions = append(actions, fmt.Sprintf("updates %d", c.Update))
	}
	if c.Replace > 0 {
		actions = append(actions, fmt.Sprintf("replaces %d", c.Replace))
	}
	if c.Delete > 0 {
		actions = append(actions, fmt.Sprintf("destroys %d", c.Delete))
	}
	if c.Unknown > 0 {
		actions = append(actions, fmt.Sprintf("has %d unrecognized changes", c.Unknown))
	}
	if len(actions) == 0 {
		return "Held for confirmation: the workspace auto-apply policy could not be evaluated."
	}
	return fmt.Sprintf("Held for confirmation: the plan %s under this workspace's %s auto-apply policy.", strings.Join(actions, " and "), policy)
}

// Classify reads the decoded OpenTofu plan the API already stores. An absent plan
// or an unreadable change is unknown so a narrow policy can hold it.
func Classify(plan models.PlanOutput) Counts {
	if len(plan) == 0 {
		return Counts{Unknown: 1}
	}
	outputs, outputsOK := plan["output_changes"].(map[string]any)
	var counts Counts
	if _, present := plan["output_changes"]; present && !outputsOK {
		counts.Unknown++
	}
	for _, output := range outputs {
		change, _ := output.(map[string]any)
		actions, _ := change["actions"].([]any)
		switch {
		case slices.Equal(actions, []any{"no-op"}):
		case slices.Equal(actions, []any{"create"}):
			counts.Create++
		case slices.Equal(actions, []any{"update"}), slices.Equal(actions, []any{"delete"}):
			counts.Update++
		default:
			counts.Unknown++
		}
	}

	if refreshOnly, _ := plan[models.PlanOutputRefreshOnlyKey].(bool); refreshOnly {
		return classifyRefresh(plan, counts)
	}

	resources, resourcesOK := plan["resource_changes"].([]any)
	if _, present := plan["resource_changes"]; present && !resourcesOK {
		counts.Unknown++
	}
	for _, resource := range resources {
		row, _ := resource.(map[string]any)
		counts.addResource(row)
	}
	if destroys, _ := plan["DestroyCount"].(float64); destroys > 0 && counts.Delete == 0 && counts.Replace == 0 && counts.Unknown == 0 {
		counts.Unknown++
	}
	if len(resources) == 0 && len(outputs) == 0 && counts.Unknown == 0 && plan.IndicatesChanges() {
		counts.Unknown++
	}
	return counts
}

func (c *Counts) addResource(row map[string]any) {
	change, _ := row["change"].(map[string]any)
	actions, _ := change["actions"].([]any)
	address, _ := row["address"].(string)
	previous, _ := row["previous_address"].(string)
	moved := previous != "" && previous != address
	importing := change["importing"] != nil

	switch {
	case slices.Equal(actions, []any{"no-op"}):
		switch {
		case importing:
			c.Create++
		case moved:
			c.Update++
		}
	case slices.Equal(actions, []any{"read"}) && !importing && !moved:
	case slices.Equal(actions, []any{"create"}):
		c.Create++
	case slices.Equal(actions, []any{"update"}):
		c.Update++
	case slices.Equal(actions, []any{"delete", "create"}), slices.Equal(actions, []any{"create", "delete"}):
		c.Replace++
	case slices.Equal(actions, []any{"delete"}):
		c.Delete++
	default:
		c.Unknown++
	}
}

func classifyRefresh(plan models.PlanOutput, outputs Counts) Counts {
	drift, driftOK := plan["resource_drift"].([]any)
	result := Counts{Unknown: outputs.Unknown}
	if _, present := plan["resource_drift"]; present && !driftOK {
		result.Unknown++
	}
	if outputs.Create > 0 || outputs.Update > 0 {
		result.Update = 1
	}
	for _, resource := range drift {
		row, _ := resource.(map[string]any)
		change, _ := row["change"].(map[string]any)
		actions, _ := change["actions"].([]any)
		if len(actions) == 0 {
			result.Unknown++
		}
		for _, action := range actions {
			name, ok := action.(string)
			if !ok || name == "" {
				result.Unknown++
			} else if name != "no-op" {
				result.Update = 1
			}
		}
	}
	if result == (Counts{}) && plan.IndicatesChanges() {
		result.Unknown++
	}
	return result
}
