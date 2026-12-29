// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/repository"
)

// organizationNamePattern is the rule for a new organization name. Other names break web addresses, API
// paths or the Terraform tools: a slash splits the path, and go-tfe refuses a space (#1685, D7).
var organizationNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]*[A-Za-z0-9][A-Za-z0-9_-]*$`)

const (
	maxOrganizationNameLength = 200
	organizationNameRule      = "An organization name has 1 to 200 characters: letters from a to z, digits, hyphens and underscores, with at least one letter or digit"
)

// allowOrganizationName reports whether a new name follows the rule, and answers 422 when it does not.
// A name an organization already has is not checked again, so older names keep working.
func allowOrganizationName(c *gin.Context, name string) bool {
	if len(name) <= maxOrganizationNameLength && organizationNamePattern.MatchString(name) {
		return true
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", organizationNameRule)
	return false
}

// OrganizationNameCheckAttributes says whether a new organization can get the name now.
type OrganizationNameCheckAttributes struct {
	Available bool `json:"available"`
}

// CheckName says whether a name is free, with the rule Create uses. It does not tell a name in use from
// one that was used before, and creating the organization still decides.
// GET /api/v2/account/organization-name-check?name=
func (h *OrganizationHandlerV2) CheckName(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if h.admins != nil && !h.admins.CanCreateOrganizations(c.Request.Context(), user) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "organization creation is limited to platform administrators on this installation")
		return
	}
	name := c.Query("name")
	if !allowOrganizationName(c, name) {
		return
	}
	err = h.orgRepo.CheckNameFree(c.Request.Context(), name)
	taken := errors.Is(err, repository.ErrOrganizationNameTaken) || errors.Is(err, repository.ErrOrganizationNameReserved)
	if err != nil && !taken {
		logger.Warnf("Checking an organization name: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not check the name")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[OrganizationNameCheckAttributes]{
		ID: name, Type: "organization-name-checks", Attributes: OrganizationNameCheckAttributes{Available: !taken},
	})
}
