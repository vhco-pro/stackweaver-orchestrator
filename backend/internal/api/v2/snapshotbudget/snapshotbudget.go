// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package snapshotbudget limits playbook snapshot uploads and in-memory processing.
package snapshotbudget

import (
	"context"
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"golang.org/x/sync/semaphore"
)

// Sealing and opening each archive hold several buffers. Share one slot across playbook uploads,
// downloads, previews and optional artifact hints in this API process.
var slot = semaphore.NewWeighted(1)

var receiving sync.Map // organization ID -> struct{}

// TryReceive reserves one upload per organization while its snapshot uses temporary disk space.
func TryReceive(orgID uuid.UUID) bool {
	_, loaded := receiving.LoadOrStore(orgID, struct{}{})
	return !loaded
}

// ReleaseReceive frees the upload reservation taken by TryReceive.
func ReleaseReceive(orgID uuid.UUID) { receiving.Delete(orgID) }

// TryAcquire takes the slot, or reports false when another snapshot has it. The caller that got it
// calls Release.
func TryAcquire() bool {
	return slot.TryAcquire(1)
}

// Acquire waits for the slot within ctx. The caller releases it on success.
func Acquire(ctx context.Context) error {
	return slot.Acquire(ctx, 1)
}

// Release frees the slot acquired by TryAcquire or Acquire.
func Release() { slot.Release(1) }

// WriteBusy answers a request that found the slot taken.
func WriteBusy(c *gin.Context) {
	c.Header("Retry-After", "1")
	jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Another playbook snapshot is being processed. Retry shortly.")
}
