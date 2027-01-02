// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/memlimit"
)

// processMemoryLimit is the memory limit of the API, or 0 without one. An unreadable limit is logged,
// because plans are then accepted as if there were none.
func processMemoryLimit() int64 {
	limit, err := memlimit.Process()
	if err != nil {
		logger.Warnf("The API cannot read its memory limit and accepts plans of any size up to the route's limit: %v", err)
	}
	return limit
}
