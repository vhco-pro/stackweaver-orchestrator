// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
)

// TestRBACLookupMemoMiddleware (AC-06, AC-07): a GET or HEAD handler runs with a lookup memo that
// ends when the request does; a request that writes runs without one.
func TestRBACLookupMemoMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, c := range []struct {
		method string
		memo   bool
	}{
		{http.MethodGet, true},
		{http.MethodHead, true},
		{http.MethodPost, false},
		{http.MethodPut, false},
		{http.MethodPatch, false},
		{http.MethodDelete, false},
	} {
		t.Run(c.method, func(t *testing.T) {
			var during bool
			var captured context.Context
			r := gin.New()
			r.Use(RBACLookupMemo())
			r.Handle(c.method, "/x", func(ctx *gin.Context) {
				captured = ctx.Request.Context()
				during = rbac.LookupMemoActive(captured)
				ctx.Status(http.StatusNoContent)
			})
			r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), c.method, "/x", nil))
			if during != c.memo {
				t.Errorf("memo inside the handler = %t, want %t", during, c.memo)
			}
			if captured == nil {
				t.Fatal("the handler did not run")
			}
			if rbac.LookupMemoActive(captured) {
				t.Error("the memo outlived the request")
			}
		})
	}
}
