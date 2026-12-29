// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"time"

	"github.com/gin-gonic/gin"
)

const requestOriginKey = "request_origin"

// MarkRequestOrigin records when the server began handling a request. It is the first middleware of
// the chain, so the time is taken as soon as the request's headers are read, which is when the
// server starts the connection's write deadline. A handler that must finish some work before that
// deadline measures from here and not from its own start.
func MarkRequestOrigin() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(requestOriginKey, time.Now())
		c.Next()
	}
}

// RequestOrigin returns the time MarkRequestOrigin recorded for the request, or the current time
// when the middleware did not run, as in a handler test.
func RequestOrigin(c *gin.Context) time.Time {
	if v, ok := c.Get(requestOriginKey); ok {
		if at, ok := v.(time.Time); ok {
			return at
		}
	}
	return time.Now()
}
