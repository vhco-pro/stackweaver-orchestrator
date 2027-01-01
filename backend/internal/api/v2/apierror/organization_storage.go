// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/repository"
)

// WriteStorageQuotaReached refuses a creation without exposing the organization's figures.
func WriteStorageQuotaReached(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, repository.ErrStorageQuotaReached.Error(),
		"The organization is over its storage quota. Its owners can see the figures on the Storage page.")
}
