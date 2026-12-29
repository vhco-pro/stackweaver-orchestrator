// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// AllowVCSFileBrowsing rejects unsupported file operations on an already authorized connection.
func AllowVCSFileBrowsing(c *gin.Context, conn *models.VCSConnection) bool {
	if slices.Contains(vcs.Capabilities(conn), "file-browsing") {
		return true
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
		fmt.Sprintf("This VCS connection (%s) does not support browsing repository files.", conn.Provider))
	return false
}

// WriteVCSRefusal handles a provider credential refusal without treating it as a Stackweaver login error.
func WriteVCSRefusal(c *gin.Context, err error) bool {
	if !errors.Is(err, vcs.ErrSignInRefused) {
		return false
	}
	jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", err.Error())
	return true
}
