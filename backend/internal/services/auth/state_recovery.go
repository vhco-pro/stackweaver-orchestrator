// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// Recovery credentials are accepted only on the stock CLI's state paths and
// the explicit settlement action. Resource IDs are checked by the wall and
// by the operation's guarded state handlers.
func isStateRecoveryTokenRoute(c *gin.Context) bool {
	switch c.Request.Method {
	case http.MethodGet:
		switch c.FullPath() {
		case "/api/v2/organizations/:name",
			"/api/v2/organizations/:name/entitlement-set",
			"/api/v2/organizations/:name/workspaces/:workspace_name",
			"/api/v2/workspaces/:id",
			"/api/v2/workspaces/:id/current-state-version",
			"/api/v2/state-versions/:id/download":
			return true
		}
	case http.MethodPost:
		switch c.FullPath() {
		case "/api/v2/workspaces/:id/actions/lock",
			"/api/v2/workspaces/:id/actions/unlock",
			"/api/v2/workspaces/:id/state-versions",
			"/api/v2/workspaces/:id/actions/settle-state-recovery":
			return true
		}
	}
	return false
}
