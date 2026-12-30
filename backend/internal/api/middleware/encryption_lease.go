// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/crypto"
)

// RequireEncryptionLease answers 503 while this process may not handle secrets, because it lost
// contact with the key record. The caller tries again and meets a replica that may, or this one after
// its next heartbeat. Without it, a job would fail for good on a credential that nothing is wrong with.
func RequireEncryptionLease(keyring *crypto.Keyring) gin.HandlerFunc {
	return func(c *gin.Context) {
		if keyring != nil && keyring.CheckLease() != nil {
			c.Header("Retry-After", "15")
			jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "this API lost contact with the installation's encryption key record")
			c.Abort()
			return
		}
		c.Next()
	}
}
