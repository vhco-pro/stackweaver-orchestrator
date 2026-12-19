// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
)

// RBACLookupMemo lets the permission checks of one read-only request share their lookups, so a
// handler that checks several permissions for the same caller reads each membership, team and
// grant row once (docs/internal/plans/security/rbac-lookup-reuse.md). It runs after
// AuthMiddleware, so the caller and a scoped token's subject are already settled.
//
// Only GET and HEAD get the memo: a handler that writes a membership or a grant and then checks a
// permission must see its own write, and TestReadOnlyRoutesWriteNoMemoizedTable proves that no
// read-only route writes a row the memo holds. The memo ends when the handler chain returns, so
// work that outlives the request reads the database.
func RBACLookupMemo() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			c.Next()
			return
		}
		ctx, release := rbac.WithLookupMemo(c.Request.Context())
		defer release()
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}
