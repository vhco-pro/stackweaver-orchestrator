// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package team_sync

import "testing"

// AC-08: a team without a provider follows the sole login provider only where the operator says so.
// The setting is off unless OIDC_TEAMS_FOLLOW_SOLE_PROVIDER is "true", in any case.
func TestConfigFromEnv_FollowSoleProvider(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, "1": false, "yes": false, "truthy": false, "true": true, "TRUE": true, "True": true} {
		t.Setenv("OIDC_TEAMS_FOLLOW_SOLE_PROVIDER", value)
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.FollowSoleProvider; got != want {
			t.Errorf("OIDC_TEAMS_FOLLOW_SOLE_PROVIDER=%q: FollowSoleProvider = %v, want %v", value, got, want)
		}
	}
}
