// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// Some requests carry a credential in the query, such as the authorization code an OAuth provider
// returns with, so the request log leaves the query out.
func TestRequestLog_LeavesOutTheQuery(t *testing.T) {
	var log bytes.Buffer
	r := probeRouter(t, stubPinger{}, &log)
	r.GET("/auth/callback", func(c *gin.Context) { c.Status(http.StatusOK) })
	serve(r, http.MethodGet, "/auth/callback?code=the-code&state=the-state")

	if got := log.String(); !strings.Contains(got, `"/auth/callback"`) {
		t.Errorf("the request is not in the log: %q", got)
	}
	for _, secret := range []string{"the-code", "the-state"} {
		if strings.Contains(log.String(), secret) {
			t.Errorf("the request log carries %q", secret)
		}
	}
}

// The log-read-url of a run carries its token in the path, since that is the part of a URL the
// Terraform CLI keeps. Its requests are logged by their route, panicking or not, and so is nothing
// of a path no route takes, which can be such a URL mistyped.
func TestRequestLog_LeavesOutATokenInThePath(t *testing.T) {
	for _, tc := range []struct{ name, path, logged string }{
		{"a request", "/runs/run-1/logs/plan/the-token", `"/runs/:id/logs/plan/:token"`},
		{"a panic", "/runs/run-1/logs/apply/the-token", `"/runs/:id/logs/apply/:token"`},
		{"no route", "/runs/run-1/logs/plan/the-token/more", `"(no route)"`},
		{"any other request", "/runs/run-1", `"/runs/:id"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			r := probeRouter(t, stubPinger{}, &log)
			r.GET("/runs/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
			r.GET("/runs/:id/logs/plan/:token", func(c *gin.Context) { c.Status(http.StatusOK) })
			r.GET("/runs/:id/logs/apply/:token", func(*gin.Context) { panic("failed") })
			serve(r, http.MethodGet, tc.path)
			if got := log.String(); !strings.Contains(got, tc.logged) || strings.Contains(got, "the-token") {
				t.Errorf("want %s and no token in the log: %q", tc.logged, got)
			}
		})
	}
}

// gin answers a path that only its trailing slash keeps from a route with a redirect, before any
// middleware runs, and in debug mode prints both addresses. Both can hold a credential.
func TestRequestLog_LeavesOutARedirectedAddress(t *testing.T) {
	for _, mode := range []string{gin.DebugMode, gin.ReleaseMode} {
		t.Run(mode, func(t *testing.T) {
			var log bytes.Buffer
			before := gin.DefaultWriter
			gin.DefaultWriter = &log
			t.Cleanup(func() { gin.DefaultWriter = before; gin.SetMode(gin.TestMode) })
			r := probeRouter(t, stubPinger{}, &log)
			gin.SetMode(mode)
			r.GET("/runs/:id/logs/plan/:token", func(c *gin.Context) { c.Status(http.StatusOK) })

			w := serve(r, http.MethodGet, "/runs/run-1/logs/plan/the-path-token/?token=the-query-token")
			if w.Code != http.StatusMovedPermanently {
				t.Fatalf("got %d, want the redirect", w.Code)
			}
			if mode == gin.DebugMode && !strings.Contains(log.String(), "redirecting request 301") {
				t.Errorf("the redirect is not in the debug log: %q", log.String())
			}
			for _, secret := range []string{"the-path-token", "the-query-token"} {
				if strings.Contains(log.String(), secret) {
					t.Errorf("the log carries %q", secret)
				}
			}
		})
	}
}

func TestRequestLog_LeavesOutRunVariableValues(t *testing.T) {
	var log bytes.Buffer
	router := probeRouter(t, stubPinger{}, &log)
	const canary = "run-variable-log-canary"
	router.POST("/api/v2/runs", func(c *gin.Context) {
		body, err := c.GetRawData()
		if err != nil {
			t.Fatal(err)
		}
		// Exercise the logger with a request error that carries the submitted body.
		_ = c.Error(errors.New(string(body)))
		c.Status(http.StatusUnprocessableEntity)
	})
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs",
		strings.NewReader(`{"data":{"type":"runs","attributes":{"variables":[{"key":"input","value":"`+canary+`"}]}}}`))
	router.ServeHTTP(httptest.NewRecorder(), request)
	if got := log.String(); !strings.Contains(got, `"/api/v2/runs"`) || strings.Contains(got, canary) {
		t.Error("the request log omitted the route or included the submitted run value")
	}
}
