// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRequireIdentifierParams(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RequireIdentifierParams())
	r.GET("/users/:id/password", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/settings", func(c *gin.Context) { c.Status(http.StatusOK) })
	for path, want := range map[string]int{
		"/settings":                             http.StatusOK,
		"/users/395290138306936843/password":    http.StatusOK,
		"/users/V2_395290138306936843/password": http.StatusOK,
		"/users/a-b/password":                   http.StatusOK,
		"/users/a%3Fb/password":                 http.StatusBadRequest,
		"/users/a%23b/password":                 http.StatusBadRequest,
		"/users/../password":                    http.StatusBadRequest,
		"/users/jane.doe@example.com/password":  http.StatusOK,
		"/users/a%20b/password":                 http.StatusBadRequest,
		"/users/a%25b/password":                 http.StatusBadRequest,
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
}
