// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/storageusage"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

type OrganizationStorageHandler struct {
	db           *gorm.DB
	orgs         *repository.OrganizationRepository
	rbac         *rbac.Service
	admins       *platformadmin.Service
	cacheCleanup bool
	store        storage.Client
}

func NewOrganizationStorageHandler(db *gorm.DB, orgs *repository.OrganizationRepository, permissions *rbac.Service, admins *platformadmin.Service, cacheCleanup bool, store storage.Client) *OrganizationStorageHandler {
	return &OrganizationStorageHandler{db: db, orgs: orgs, rbac: permissions, admins: admins, cacheCleanup: cacheCleanup, store: store}
}

type StorageUsageAttributes struct {
	StateBytes           int64   `json:"state-bytes"`
	ConfigurationBytes   int64   `json:"configuration-bytes"`
	LogsBytes            int64   `json:"logs-bytes"`
	ArtifactsBytes       int64   `json:"artifacts-bytes"`
	CacheBytes           int64   `json:"cache-bytes"`
	RegistryBytes        int64   `json:"registry-bytes"`
	TotalBytes           int64   `json:"total-bytes"`
	MeasuredAt           *string `json:"measured-at"`
	Complete             bool    `json:"complete"`
	UnsizedCount         int64   `json:"unsized-count"`
	StorageQuota         *int64  `json:"storage-quota"`
	StorageQuotaLevel    string  `json:"storage-quota-level"`
	OverQuota            bool    `json:"over-quota"`
	CacheSizeLimit       *int64  `json:"cache-size-limit"`
	RegistryStorageLimit int64   `json:"registry-storage-limit"`
}

func (h *OrganizationStorageHandler) Get(c *gin.Context) {
	org := h.organization(c)
	if org == nil {
		return
	}
	ctx := c.Request.Context()
	if userID, ok := storageUser(c); ok {
		member, err := rbac.UserInOrg(ctx, h.orgs, userID, org.ID)
		if err != nil {
			storageReadError(c, "checking organization membership for storage", err)
			return
		}
		if !member {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You must be a member of this organization")
			return
		}
	} else if !organizationKeyCanRead(c, org.ID) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "This credential cannot read organization storage")
		return
	}
	h.read(c, org)
}

func (h *OrganizationStorageHandler) AdminGet(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	if org := h.organization(c); org != nil {
		h.read(c, org)
	}
}

func (h *OrganizationStorageHandler) Measure(c *gin.Context) {
	userID, ok := storageUser(c)
	if !ok {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization owners can request a storage measurement")
		return
	}
	org := h.organization(c)
	if org == nil {
		return
	}
	ctx := c.Request.Context()
	owner, err := h.rbac.IsOrgOwner(ctx, userID, org.ID)
	if err != nil {
		storageReadError(c, "checking organization ownership for storage", err)
		return
	}
	if !owner {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization owners can request a storage measurement")
		return
	}
	claimedAt, retryAfter, err := repository.ClaimStorageMeasure(h.db.WithContext(ctx), org.ID)
	if err != nil {
		storageReadError(c, "claiming a storage measurement", err)
		return
	}
	if claimedAt.IsZero() {
		c.Header("Retry-After", strconv.Itoa(retryAfter))
		jsonapi.WriteError(c, http.StatusTooManyRequests, "Too Many Requests", "An owner can request a storage measurement once every ten minutes")
		return
	}
	measured := false
	defer func() {
		// A disconnected owner has already started a measurement and keeps the cooldown.
		if measured || ctx.Err() != nil {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := repository.ReleaseStorageMeasure(h.db.WithContext(cleanupCtx), org.ID, claimedAt); err != nil {
			logger.Errorf("Releasing a failed storage measurement claim for organization %s: %v", org.ID, err)
		}
	}()
	// With no eligible backlog the measurement only needs the database.
	snapshot, err := repository.MeasureOrganizationStorageIf(ctx, h.db, org.ID, func(tx *gorm.DB) (bool, error) {
		return storageusage.StorageBacklogClear(tx, org.ID)
	})
	if err == nil && snapshot.MeasuredAt == nil {
		// Probe outside the measurement transaction so no lock is held during the listing.
		if err := storageusage.CheckAvailability(ctx, h.store, logger.Get().With("organization_id", org.ID)); err != nil {
			jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Storage is temporarily unavailable. Try measuring again later.")
			return
		}
		snapshot, err = repository.MeasureOrganizationStorage(ctx, h.db, org.ID)
	}
	if err != nil {
		storageReadError(c, "measuring organization storage", err)
		return
	}
	measured = true
	h.writeOrganizationStorage(c, org, snapshot)
}

func storageUser(c *gin.Context) (uuid.UUID, bool) {
	switch {
	case c.GetString("auth_method") == "session",
		c.GetString("auth_method") == "api_key" && c.GetString("token_kind") == models.APIKeyKindUser:
		raw, _ := c.Get("user_id")
		id, ok := raw.(uuid.UUID)
		return id, ok
	default:
		return uuid.Nil, false
	}
}

func (h *OrganizationStorageHandler) organization(c *gin.Context) *models.Organization {
	org, err := h.orgs.WithContext(c.Request.Context()).GetByName(c.Param("name"))
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Not Found")
	case err != nil:
		storageReadError(c, "reading the organization for storage", err)
	}
	return org
}

func (h *OrganizationStorageHandler) read(c *gin.Context, org *models.Organization) {
	var snapshot models.OrganizationStorageSnapshot
	err := h.db.WithContext(c.Request.Context()).Take(&snapshot, "organization_id = ?", org.ID).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		storageReadError(c, "reading the storage snapshot", err)
		return
	}
	h.writeOrganizationStorage(c, org, snapshot)
}

func storageReadError(c *gin.Context, action string, err error) {
	logger.Errorf("%s: %v", action, err)
	jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
}

func organizationStorageQuota(org *models.Organization, deployment int64) (*int64, string) {
	if quota := org.StorageQuota; quota != nil {
		if *quota > 0 {
			return quota, "organization"
		}
	} else if deployment > 0 {
		return &deployment, "deployment"
	}
	return nil, "none"
}

func (h *OrganizationStorageHandler) writeOrganizationStorage(c *gin.Context, org *models.Organization, snapshot models.OrganizationStorageSnapshot) {
	quota, level := organizationStorageQuota(org, repository.DeploymentStorageQuota())
	measured := snapshot.MeasuredAt != nil
	overQuota := measured && quota != nil && snapshot.TotalBytes >= *quota
	var cacheLimit *int64
	if h.cacheCleanup {
		limit := settings.EffectiveCacheSizeLimit(org, settings.DeploymentCacheSizeLimit(os.Getenv)).Value
		if overQuota {
			limit = 0
		}
		cacheLimit = &limit
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[StorageUsageAttributes]{
		Type: "storage-usage",
		ID:   org.ID.String(),
		Attributes: StorageUsageAttributes{
			StateBytes: snapshot.StateBytes, ConfigurationBytes: snapshot.ConfigurationBytes,
			LogsBytes: snapshot.LogBytes, ArtifactsBytes: snapshot.ArtifactBytes,
			CacheBytes: snapshot.CacheBytes, RegistryBytes: snapshot.RegistryBytes, TotalBytes: snapshot.TotalBytes,
			MeasuredAt: jsonapi.FormatTimePtr(snapshot.MeasuredAt), Complete: measured && snapshot.UnsizedCount == 0,
			UnsizedCount: snapshot.UnsizedCount, StorageQuota: quota, StorageQuotaLevel: level,
			OverQuota:            overQuota,
			CacheSizeLimit:       cacheLimit,
			RegistryStorageLimit: settings.EffectiveRegistryStorageLimit(org, settings.DeploymentRegistryStorageLimit(os.Getenv)).Value,
		},
	})
}
