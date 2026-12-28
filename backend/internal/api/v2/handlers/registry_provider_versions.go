// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"gorm.io/gorm"
)

type RegistryProviderVersionPermissions struct {
	CanDelete      bool `json:"can-delete"`
	CanUploadAsset bool `json:"can-upload-asset"`
}

type RegistryProviderVersionAttributes struct {
	Version            string                             `json:"version"`
	CreatedAt          string                             `json:"created-at"`
	UpdatedAt          string                             `json:"updated-at"`
	KeyID              string                             `json:"key-id"`
	Protocols          []string                           `json:"protocols"`
	Permissions        RegistryProviderVersionPermissions `json:"permissions"`
	ShasumsUploaded    bool                               `json:"shasums-uploaded"`
	ShasumsSigUploaded bool                               `json:"shasums-sig-uploaded"`
	SizeBytes          int64                              `json:"size-bytes" doc:"Total size of published binaries and the current checksum files in bytes."`
}

type RegistryProviderVersionRelationships struct {
	RegistryProvider jsonapi.Relationship     `json:"registry-provider"`
	Platforms        jsonapi.ManyRelationship `json:"platforms"`
}

func (h *RegistryProviderResourceHandler) ListProviderVersions(c *gin.Context) {
	provider, ok := h.resolveComposite(c)
	if !ok || !h.requireMember(c, provider.OrganizationID, "Registry provider not found") {
		return
	}
	ctx := c.Request.Context()
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		regProvErr(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	canManage, err := h.rbacService.CheckOrgManageProviders(ctx, user.ID, provider.OrganizationID)
	if err != nil {
		logger.Warnf("checking provider management access for %s: %v", provider.ID, err)
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "Checking provider management access failed")
		return
	}
	page, perPage := jsonapi.PageParams(c, 20, 100)
	versions, total, err := h.versionRepo.WithContext(ctx).ListPage(provider.ID, perPage, jsonapi.Offset(page, perPage))
	if err != nil {
		logger.Warnf("listing versions of provider %s: %v", provider.ID, err)
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "Listing provider versions failed")
		return
	}
	data := make([]jsonapi.Resource[RegistryProviderVersionAttributes], 0, len(versions))
	for _, v := range versions {
		size := v.ChecksumsSize
		platforms := make([]jsonapi.ResourceID, 0, len(v.Platforms))
		for _, platform := range v.Platforms {
			size += platform.BinarySize
			platforms = append(platforms, jsonapi.ResourceID{ID: platform.ID.String(), Type: "registry-provider-platforms"})
		}
		protocols := []string{}
		if v.Protocols != "" {
			protocols = strings.Split(v.Protocols, ",")
		}
		data = append(data, jsonapi.Resource[RegistryProviderVersionAttributes]{
			ID: v.ID.String(), Type: "registry-provider-versions",
			Attributes: RegistryProviderVersionAttributes{
				Version: v.Version, CreatedAt: jsonapi.FormatTime(v.CreatedAt), UpdatedAt: jsonapi.FormatTime(v.UpdatedAt),
				KeyID: v.KeyID, Protocols: protocols, Permissions: RegistryProviderVersionPermissions{
					CanDelete: canManage, CanUploadAsset: canManage,
				},
				ShasumsUploaded: v.ShasumsPath != "", ShasumsSigUploaded: v.ShasumsSigPath != "", SizeBytes: size,
			},
			Relationships: RegistryProviderVersionRelationships{
				RegistryProvider: jsonapi.ToOne(provider.ID.String(), registryProviderType),
				Platforms:        jsonapi.ManyRelationship{Data: platforms},
			},
		})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, perPage, total))
}

func (h *RegistryProviderResourceHandler) DeleteProviderVersion(c *gin.Context) {
	provider, ok := h.resolveComposite(c)
	if !ok || !h.requireManageProviders(c, provider.OrganizationID, "Registry provider not found") {
		return
	}
	version := registry.NormalizeVersion(c.Param("version"))
	err := h.versionRepo.Delete(c.Request.Context(), provider.OrganizationID, provider.ID, version)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		regProvErr(c, http.StatusNotFound, "Not Found", "Registry provider version not found")
		return
	}
	if err != nil {
		logger.Warnf("deleting version %s of provider %s: %v", version, provider.ID, err)
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "Deleting the provider version failed")
		return
	}
	c.Status(http.StatusNoContent)
}
