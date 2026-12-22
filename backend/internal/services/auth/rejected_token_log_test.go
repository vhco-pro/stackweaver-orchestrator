// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestRejectedTokenLog: a refused API token is logged with what identifies its caller, so a
// misconfigured client retrying with a revoked token can be found: the token's short id, the
// route, the client address and its User-Agent. The token itself is never logged, and a hostile
// User-Agent cannot forge log lines or flood the log.
func TestRejectedTokenLog(t *testing.T) {
	gin.SetMode(gin.TestMode)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v2/runner/register", http.NoBody)
	req.RemoteAddr = "172.19.0.1:41234"
	req.Header.Set("User-Agent", "old-runner/0.9\nauth: forged line "+strings.Repeat("x", 500))
	token := "tfe-secret-token-value"

	var line string
	r := gin.New()
	r.POST("/api/v2/runner/register", func(c *gin.Context) { line = rejectedTokenLog(c, token) })
	r.ServeHTTP(httptest.NewRecorder(), req)
	for _, want := range []string{shortTokenID(token), "POST /api/v2/runner/register", "172.19.0.1", "old-runner/0.9"} {
		if !strings.Contains(line, want) {
			t.Errorf("log line %q lacks %q", line, want)
		}
	}
	if strings.Contains(line, token) {
		t.Errorf("the log line carries the token: %q", line)
	}
	if strings.ContainsAny(line, "\n\r") {
		t.Errorf("the User-Agent broke the log line: %q", line)
	}
	if len(line) > 400 {
		t.Errorf("the log line is %d bytes; a long User-Agent is cut", len(line))
	}
}

// A run's log-read-url carries a token in its path, so the line names the route.
func TestRejectedTokenLog_NamesTheRouteAndNotAPathToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var line string
	r := gin.New()
	r.GET("/api/v2/runs/:id/logs/plan/:token", func(c *gin.Context) { line = rejectedTokenLog(c, "tfe-refused") })
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runs/run-1/logs/plan/the-path-token", http.NoBody))
	if !strings.Contains(line, "GET /api/v2/runs/:id/logs/plan/:token") || strings.Contains(line, "the-path-token") {
		t.Errorf("want the route and no path token: %q", line)
	}
}
