// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// scratchWritingHandler is a read-only handler that writes a memoized table. It is never routed;
// TestReadOnlyRoutesWriteNoMemoizedTable checks that its guard rejects it.
func scratchWritingHandler(teams *repository.TeamRepository) gin.HandlerFunc {
	return func(c *gin.Context) {
		_ = teams.AddMember(uuid.New(), uuid.New())
	}
}

// scratchCountReader reads a workspace's resource count, as no permission check may.
func scratchCountReader(workspace *models.Workspace) bool {
	return workspace.ResourceCount > 0
}

var _, _ = scratchWritingHandler, scratchCountReader
