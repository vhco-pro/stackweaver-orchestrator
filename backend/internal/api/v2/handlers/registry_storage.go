// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

type RegistryStorageHandler struct {
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
}

func NewRegistryStorageHandler(orgRepo *repository.OrganizationRepository, authService *auth.Service, rbacService *rbac.Service) *RegistryStorageHandler {
	return &RegistryStorageHandler{orgRepo: orgRepo, authService: authService, rbacService: rbacService}
}

type RegistryStorageAttributes struct {
	UsedBytes     int64          `json:"used-bytes" doc:"Bytes published, reserved by uploads or awaiting file disposal."`
	RemovingBytes int64          `json:"removing-bytes" doc:"Part of used-bytes charged by disposal rows, including upload reservations."`
	LimitBytes    int64          `json:"limit-bytes"`
	LimitLevel    settings.Level `json:"limit-level"`
}

func (h *RegistryStorageHandler) Show(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	ctx := c.Request.Context()
	org, err := h.orgRepo.WithContext(ctx).GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	member, err := h.rbacService.UserInOrg(ctx, user.ID, org.ID)
	if err != nil || !member {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, org.ID, "You are not a member of this organization", "Organization not found")
		return
	}
	usage, err := h.orgRepo.RegistryStorage().Usage(ctx, org.ID)
	if err != nil {
		logger.Warnf("reading registry storage for %s: %v", org.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Reading registry storage failed")
		return
	}
	limit := settings.EffectiveRegistryStorageLimit(org, settings.DeploymentRegistryStorageLimit(os.Getenv))
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[RegistryStorageAttributes]{
		ID: org.ID.String(), Type: "registry-storage",
		Attributes: RegistryStorageAttributes{
			UsedBytes: usage.PublishedBytes + usage.RemovingBytes, RemovingBytes: usage.RemovingBytes,
			LimitBytes: limit.Value, LimitLevel: limit.Level,
		},
	})
}
