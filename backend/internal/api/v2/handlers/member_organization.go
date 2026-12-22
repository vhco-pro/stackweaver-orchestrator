// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// memberOrganization loads the organization the route names in :name for a caller who belongs to
// it. To everyone else it answers as an organization that does not exist, so the answer does not
// confirm the name. It writes the error and returns false when the caller may not proceed.
func memberOrganization(c *gin.Context, orgRepo *repository.OrganizationRepository, authService *auth.Service, rbacService *rbac.Service) (*models.Organization, bool) {
	user, err := authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	org, err := orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil, false
	}
	inOrg, err := rbacService.UserInOrg(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, false
	}
	if !inOrg {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil, false
	}
	return org, true
}
