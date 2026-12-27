// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

// The tests of the webhook handlers call the path rules by the names below; the rules themselves are
// vcsdispatch.WorkspaceAffected.

import (
	"regexp"

	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
)

// isWorkspaceAffected applies the workspace path rules to the files a set of push commits touches.
func (h *VCSAppInstallationHandlerV2) isWorkspaceAffected(workspace models.Workspace, commits []pushCommitFiles) bool {
	return vcsdispatch.WorkspaceAffected(&workspace, pushedFiles(commits))
}

// isWorkspaceAffectedByFiles applies the workspace path rules to a complete list of changed files.
func (h *VCSAppInstallationHandlerV2) isWorkspaceAffectedByFiles(workspace models.Workspace, changedFiles []string) bool {
	return vcsdispatch.WorkspaceAffected(&workspace, vcsdispatch.Files{Paths: changedFiles, Complete: true})
}

func compileTriggerPattern(pattern string) (*regexp.Regexp, error) {
	return vcsdispatch.CompileTriggerPattern(pattern)
}
