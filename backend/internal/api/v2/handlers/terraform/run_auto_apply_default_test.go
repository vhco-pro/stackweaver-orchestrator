// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import "testing"

// A run's auto-apply defaults to its workspace's setting, as the TFE runs API documents ("Defaults
// to the Auto Apply workspace setting"); an auto-apply the request sends wins either way (#1290).
func TestRunAutoApply_DefaultsToTheWorkspaceSetting(t *testing.T) {
	tests := []struct {
		attributes string
		workspace  bool
		want       bool
	}{
		{`{}`, true, true},
		{`{}`, false, false},
		{`{"auto-apply":true}`, false, true},
		{`{"auto-apply":true}`, true, true},
		{`{"auto-apply":false}`, true, false},
		{`{"auto-apply":false}`, false, false},
	}
	for _, tt := range tests {
		if got := runAutoApply(decodeRunAttributes(t, tt.attributes), tt.workspace); got != tt.want {
			t.Errorf("auto-apply of a run created with %s in a workspace with auto-apply %t = %t, want %t", tt.attributes, tt.workspace, got, tt.want)
		}
	}
}
