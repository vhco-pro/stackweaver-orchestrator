// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
)

// zeros is a body of n bytes that is never held in memory.
func zeros(n int64) io.Reader { return io.LimitReader(zeroReader{}, n) }

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// Every route has the general body limit unless it is listed with a larger one.
func TestBaseRouter_LimitsRequestBodies(t *testing.T) {
	const largeRoute = "/api/v2/workspaces/:id/state-versions"
	const over = middleware.DefaultMaxBodyBytes + 1
	const moduleRoute = "/api/v2/runner/jobs/:id/plan-modules"
	moduleLimit := v2routes.LargeBodyLimits()["POST "+moduleRoute]
	for _, tc := range []struct {
		name     string
		method   string
		path     string
		size     int64
		declared bool
		want     int
	}{
		{"at the limit", http.MethodPost, "/api/v2/things", middleware.DefaultMaxBodyBytes, true, http.StatusOK},
		{"declared over the limit", http.MethodPost, "/api/v2/things", over, true, http.StatusRequestEntityTooLarge},
		{"streamed over the limit", http.MethodPost, "/api/v2/things", over, false, http.StatusTeapot},
		{"a route with a larger limit", http.MethodPost, "/api/v2/workspaces/ws-1/state-versions", over, true, http.StatusOK},
		{"a route with a larger limit, over it", http.MethodPost, "/api/v2/runner/jobs/j-1/plan-modules", moduleLimit + 1, true, http.StatusRequestEntityTooLarge},
		{"a route with a larger limit, streamed over it", http.MethodPost, "/api/v2/runner/jobs/j-1/plan-modules", moduleLimit + 1, false, http.StatusTeapot},
		{"the same path under another method", http.MethodPut, "/api/v2/workspaces/ws-1/state-versions", over, true, http.StatusRequestEntityTooLarge},
		{"no such route", http.MethodPost, "/nowhere", over, true, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := probeRouter(t, stubPinger{}, &bytes.Buffer{})
			read := func(c *gin.Context) {
				if _, err := io.Copy(io.Discard, c.Request.Body); err != nil {
					c.Status(http.StatusTeapot)
					return
				}
				c.Status(http.StatusOK)
			}
			r.POST("/api/v2/things", read)
			r.POST(largeRoute, read)
			r.PUT(largeRoute, read)
			r.POST(moduleRoute, read)

			req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, zeros(tc.size))
			req.RemoteAddr = "192.0.2.10:40000"
			req.ContentLength = -1
			if tc.declared {
				req.ContentLength = tc.size
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body)
			}
		})
	}
}
