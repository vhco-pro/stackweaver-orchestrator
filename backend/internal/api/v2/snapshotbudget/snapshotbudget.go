// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package snapshotbudget bounds how many playbook snapshots one API process holds in memory.
package snapshotbudget

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

// Sealing and opening each archive hold several buffers. Share one slot across playbook uploads,
// downloads, previews and optional artifact hints in this API process.
var slot = make(chan struct{}, 1)

// TryAcquire takes the slot, or reports false when another snapshot has it. The caller that got it
// calls Release.
func TryAcquire() bool {
	select {
	case slot <- struct{}{}:
		return true
	default:
		return false
	}
}

// Release frees the slot TryAcquire took.
func Release() { <-slot }

// WriteBusy answers a request that found the slot taken.
func WriteBusy(c *gin.Context) {
	c.Header("Retry-After", "1")
	jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Another playbook snapshot is being processed. Retry shortly.")
}
