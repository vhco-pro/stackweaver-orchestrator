// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// TestFollowsBranch: a pull request that moves to another base keeps the plans of the workspaces that
// track the new base, also of those that follow the repository's default branch.
func TestFollowsBranch(t *testing.T) {
	for _, tt := range []struct {
		name, workspace, base, defaultBranch string
		want                                 bool
	}{
		{"named, the new base", "main", "main", "main", true},
		{"named, another branch", "release", "main", "main", false},
		{"follows the default, the new base", "", "main", "main", true},
		{"follows the default, another base", "", "release", "main", false},
		{"follows the default, which is not known", "", "release", "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := followsBranch(&models.Workspace{VCSBranch: tt.workspace}, tt.base, tt.defaultBranch); got != tt.want {
				t.Errorf("followsBranch = %v, want %v", got, tt.want)
			}
		})
	}
}
