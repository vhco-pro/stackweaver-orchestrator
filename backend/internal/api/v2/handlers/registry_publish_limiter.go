// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/settings"
)

// RegistryPublishLimiter bounds registry uploads across the handlers of one API process.
type RegistryPublishLimiter struct {
	mu              sync.Mutex
	deadline        time.Duration
	total           int
	perOrganization int
	inUse           int
	byOrganization  map[uuid.UUID]int
}

// NewRegistryPublishLimiter reads the replica and organization limits at startup.
func NewRegistryPublishLimiter() *RegistryPublishLimiter {
	total, perOrganization := settings.RegistryPublishLimits(os.Getenv)
	return &RegistryPublishLimiter{
		deadline: registryPublishDeadline,
		total:    total, perOrganization: perOrganization, byOrganization: make(map[uuid.UUID]int),
	}
}

// tryAcquire keeps the global and organization counts in step and leaves
// callers that must retry outside the limiter.
func (l *RegistryPublishLimiter) tryAcquire(orgID uuid.UUID) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inUse >= l.total || l.byOrganization[orgID] >= l.perOrganization {
		return nil, false
	}
	l.inUse++
	l.byOrganization[orgID]++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.inUse--
		l.byOrganization[orgID]--
		if l.byOrganization[orgID] == 0 {
			delete(l.byOrganization, orgID)
		}
	}), true
}

// admit starts the publish deadline before the first body read. Canceling a context alone
// cannot interrupt a blocked net/http body read, so also expire the connection's read deadline
// if this context ends. Until then the server's own read timeout still applies.
func (l *RegistryPublishLimiter) admit(c *gin.Context, orgID uuid.UUID) (finish func(), ok bool) {
	release := func() {}
	deadline := registryPublishDeadline
	if l != nil {
		release, ok = l.tryAcquire(orgID)
		if !ok {
			writeRegistryPublishBusy(c)
			return nil, false
		}
		deadline = l.deadline
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), deadline)
	c.Request = c.Request.WithContext(ctx)
	readExpired := make(chan struct{})
	stopReadDeadline := context.AfterFunc(ctx, func() {
		_ = http.NewResponseController(c.Writer).SetReadDeadline(time.Now())
		close(readExpired)
	})
	return func() {
		defer release()
		defer cancel()
		if !stopReadDeadline() {
			<-readExpired
		}
		if form := c.Request.MultipartForm; form != nil {
			if err := form.RemoveAll(); err != nil {
				logger.Warnf("removing temporary registry upload files: %v", err)
			}
		}
	}, true
}

func writeRegistryPublishBusy(c *gin.Context) {
	if c.Request.ProtoMajor == 1 {
		c.Header("Connection", "close")
	}
	c.Header("Retry-After", "5")
	jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "The registry is processing the maximum number of publishes. Retry shortly.")
}
