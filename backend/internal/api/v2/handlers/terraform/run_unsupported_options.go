// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import "strings"

// UnsupportedRunOptions are the go-tfe RunCreateOptions attributes that change what a run plans or
// applies and that the executor does not carry out. A run that sets one is refused: created without
// it, `terraform apply -target=X -auto-approve` would apply every pending change.
type UnsupportedRunOptions struct {
	InvokeActionAddrs     []string `json:"invoke-action-addrs,omitempty"`
	PolicyPaths           []string `json:"policy-paths,omitempty"`
	AllowConfigGeneration *bool    `json:"allow-config-generation,omitempty"`
	TerraformVersion      string   `json:"terraform-version,omitempty"`
	MinimalRefresh        *bool    `json:"minimal-refresh,omitempty"`
}

// unsupportedRunOptionsDetail names the options of the request that Stackweaver does not carry out,
// each with the CLI flag that sends it, or returns "" when there is none.
func unsupportedRunOptionsDetail(attrs *RunCreateAttributes) string {
	var names []string
	for _, option := range []struct {
		set  bool
		name string
	}{
		{len(attrs.InvokeActionAddrs) > 0, "invoke-action-addrs (-invoke)"},
		{len(attrs.PolicyPaths) > 0, "policy-paths"},
		{attrs.AllowConfigGeneration != nil && *attrs.AllowConfigGeneration, "allow-config-generation (-generate-config-out)"},
		{attrs.TerraformVersion != "", "terraform-version"},
		{attrs.MinimalRefresh != nil && *attrs.MinimalRefresh, "minimal-refresh (-minimal-refresh)"},
	} {
		if option.set {
			names = append(names, option.name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return "No run was created, because it asks for options that are not supported yet: " + strings.Join(names, ", ") + "."
}
