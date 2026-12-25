// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import "testing"

// A configuration version's source names who uploaded it. The run page reads tfe-cli as "via
// CLI", so only the Terraform or OpenTofu CLI earns it; any other API-token caller is tfe-api.
// OpenTofu's cloud and remote backends send User-Agent OpenTofu/<version>; Terraform's cloud
// backend keeps go-tfe's User-Agent and sends X-Terraform-Integration: cloud.
func TestConfigurationVersionSource(t *testing.T) {
	for _, tc := range []struct {
		name, authMethod, userAgent, integration, want string
	}{
		{"a browser session", "session", "Mozilla/5.0", "", "tfe-ui"},
		{"the OpenTofu CLI", "api_key", "OpenTofu/1.10.0", "", "tfe-cli"},
		{"the OpenTofu CLI with an appended user agent", "api_key", "OpenTofu/1.10.0 ci-runner", "", "tfe-cli"},
		{"the Terraform CLI's cloud backend", "api_key", "go-tfe", "cloud", "tfe-cli"},
		{"the tfe provider", "api_key", "go-tfe", "", "tfe-api"},
		{"curl", "api_key", "curl/8.5.0", "", "tfe-api"},
		{"no user agent", "api_key", "", "", "tfe-api"},
		{"no authentication method", "", "OpenTofu/1.10.0", "", "tfe-api"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := configurationVersionSource(tc.authMethod, tc.userAgent, tc.integration); got != tc.want {
				t.Errorf("configurationVersionSource(%q, %q, %q) = %q, want %q", tc.authMethod, tc.userAgent, tc.integration, got, tc.want)
			}
		})
	}
}
