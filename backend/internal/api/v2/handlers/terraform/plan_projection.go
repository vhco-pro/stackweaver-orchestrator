// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"regexp"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/tofu"
)

var (
	planFormatVersion = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}$`)
	planProviderName  = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$`)
)

func projectPlanStructure(raw models.PlanOutput) models.PlanOutput {
	out := make(models.PlanOutput)
	if version, ok := raw["format_version"].(string); ok && planFormatVersion.MatchString(version) {
		out["format_version"] = version
	}
	for _, k := range []string{"AddCount", "ChangeCount", "DestroyCount", "OutputChangeCount"} {
		if n, ok := raw[k].(float64); ok && n >= 0 && n <= 1<<31 && n == float64(int64(n)) {
			out[k] = n
		}
	}
	if changes, ok := raw["resource_changes"].([]any); ok {
		resources := make([]map[string]any, 0, len(changes))
		for i, value := range changes {
			original, _ := value.(map[string]any)
			if row := projectResourceChange(original, i); row != nil {
				resources = append(resources, row)
			}
		}
		out["resource_changes"] = resources
	}
	if changes, ok := raw["output_changes"].(map[string]any); ok {
		outputs := make(map[string]any, len(changes))
		for name, payload := range changes {
			change, _ := payload.(map[string]any)
			if actions := projectPlanActions(change["actions"]); hclsyntax.ValidIdentifier(name) && len(actions) != 0 {
				outputs[name] = map[string]any{"actions": actions}
			}
		}
		out["output_changes"] = outputs
	}
	return out
}

func projectResourceChange(source map[string]any, index int) map[string]any {
	rawAddress, _ := source["address"].(string)
	address := tofu.PublicResourceAddress(rawAddress)
	name, _ := source["name"].(string)
	kind, _ := source["type"].(string)
	mode, _ := source["mode"].(string)
	change, _ := source["change"].(map[string]any)
	actions := projectPlanActions(change["actions"])
	if address == "" || !hclsyntax.ValidIdentifier(name) || !hclsyntax.ValidIdentifier(kind) ||
		(mode != "managed" && mode != "data" && mode != "ephemeral") || len(actions) == 0 {
		return nil
	}
	row := map[string]any{
		"address": address, "name": name, "type": kind, "mode": mode, "resource_index": index,
		"change": map[string]any{"actions": actions},
	}
	if provider, ok := source["provider_name"].(string); ok && len(provider) <= 255 && planProviderName.MatchString(provider) {
		row["provider_name"] = provider
	}
	return row
}

func projectPlanActions(raw any) []string {
	values, ok := raw.([]any)
	if !ok || len(values) < 1 || len(values) > 2 {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		switch action, _ := value.(string); action {
		case "no-op", "create", "read", "update", "delete", "forget":
			out = append(out, action)
		default:
			return nil
		}
	}
	return out
}
