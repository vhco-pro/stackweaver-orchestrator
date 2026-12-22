// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import "strings"

// UnsupportedRunOptions are the go-tfe RunCreateOptions attributes that change what a run plans or
// applies and that the executor does not carry out. A run that sets one is refused: created without
// it, `terraform apply -target=X -auto-approve` would apply every pending change.
type UnsupportedRunOptions struct {
	TargetAddrs           []string      `json:"target-addrs,omitempty"`
	ReplaceAddrs          []string      `json:"replace-addrs,omitempty"`
	InvokeActionAddrs     []string      `json:"invoke-action-addrs,omitempty"`
	RefreshOnly           *bool         `json:"refresh-only,omitempty"`
	Refresh               *bool         `json:"refresh,omitempty"`
	Variables             []RunVariable `json:"variables,omitempty"`
	PolicyPaths           []string      `json:"policy-paths,omitempty"`
	AllowConfigGeneration *bool         `json:"allow-config-generation,omitempty"`
	TerraformVersion      string        `json:"terraform-version,omitempty"`
	AllowEmptyApply       *bool         `json:"allow-empty-apply,omitempty"`
	MinimalRefresh        *bool         `json:"minimal-refresh,omitempty"`
}

// RunVariable is go-tfe's RunVariable: a value for one run, as an HCL expression.
type RunVariable struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// unsupportedRunOptionsDetail names the options of the request that Stackweaver does not carry out,
// each with the CLI flag that sends it, or returns "" when there is none. The Terraform and
// OpenTofu CLIs always send refresh true, which is what a run does.
func unsupportedRunOptionsDetail(attrs *RunCreateAttributes) string {
	var names []string
	for _, option := range []struct {
		set  bool
		name string
	}{
		{len(attrs.TargetAddrs) > 0, "target-addrs (-target)"},
		{len(attrs.ReplaceAddrs) > 0, "replace-addrs (-replace)"},
		{len(attrs.InvokeActionAddrs) > 0, "invoke-action-addrs (-invoke)"},
		{attrs.RefreshOnly != nil && *attrs.RefreshOnly, "refresh-only (-refresh-only)"},
		{attrs.Refresh != nil && !*attrs.Refresh, "refresh false (-refresh=false)"},
		{len(attrs.Variables) > 0, "variables (-var, -var-file, TF_VAR_ environment variables)"},
		{len(attrs.PolicyPaths) > 0, "policy-paths"},
		{attrs.AllowConfigGeneration != nil && *attrs.AllowConfigGeneration, "allow-config-generation (-generate-config-out)"},
		{attrs.TerraformVersion != "", "terraform-version"},
		{attrs.AllowEmptyApply != nil && *attrs.AllowEmptyApply, "allow-empty-apply"},
		{attrs.MinimalRefresh != nil && *attrs.MinimalRefresh, "minimal-refresh (-minimal-refresh)"},
	} {
		if option.set {
			names = append(names, option.name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	detail := "No run was created, because it asks for options that are not supported yet: " + strings.Join(names, ", ") + "."
	if len(attrs.Variables) > 0 {
		detail += " Set the values as workspace variables, and unset any TF_VAR_ environment variables where the CLI runs."
	}
	return detail
}
