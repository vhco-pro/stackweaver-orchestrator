// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
)

func (h *WorkspaceHandlerV2) applyWorkspacePublicationProfile(c *gin.Context, workspace *models.Workspace, profile *string) bool {
	if profile == nil || *profile == workspace.StatePublicationProfile {
		return true
	}
	if *profile != runnercontract.PublicationStandard && *profile != runnercontract.PublicationLarge {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Unknown state publication profile")
		return false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Authentication required")
		return false
	}
	allowed, err := h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID)
	if err != nil {
		apierror.Internal(c, "Failed to verify workspace publication permissions", err)
		return false
	}
	if !allowed {
		jsonapi.WriteErrorNoDetail(c, http.StatusForbidden, "Workspace administration is required to select the state publication profile")
		return false
	}
	if h.stateRecoveryService == nil {
		apierror.StatePublication(c, state.ErrPublicationUnqualified)
		return false
	}
	_, err = h.stateRecoveryService.PublicationCapacity().Qualified(*profile)
	if apierror.StatePublication(c, err) {
		return false
	}
	workspace.StatePublicationProfile = *profile
	return true
}
