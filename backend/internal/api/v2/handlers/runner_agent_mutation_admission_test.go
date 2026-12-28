// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"testing"
)

func TestRunnerMutationAdmission_EphemeralVariables(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
		hcl   bool
	}{
		{"native", []string{"missing", "token"}, false},
		{"JSON", []string{"missing", "token"}, true},
		{"ordinary only", nil, false},
		{"missing only", []string{"missing"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testVerifiedMutation(t, tc.names, tc.hcl, false)
		})
	}
}

func TestRunnerMutationAdmission_RunVariableOverridesWorkspace(t *testing.T) {
	testVerifiedMutation(t, []string{"token"}, true, true)
}
