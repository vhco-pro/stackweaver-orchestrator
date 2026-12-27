// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

// QueueRefused answers a request that could not be served in time behind the others for its record
// (package keyqueue), asking for a retry after a second. A client that has gone gets no answer.
func QueueRefused(c *gin.Context, status int, detail string) {
	if c.Request.Context().Err() != nil {
		c.Abort()
		return
	}
	c.Header("Retry-After", "1")
	jsonapi.WriteError(c, status, http.StatusText(status), detail)
}
