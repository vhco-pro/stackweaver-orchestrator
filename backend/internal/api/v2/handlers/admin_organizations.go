// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AdminOrganizationsHandlerV2 serves the platform administrator's organization API. It lists
// organizations across the deployment and edits the settings reserved for platform administrators.
// TFE API docs: https://developer.hashicorp.com/terraform/enterprise/api-docs/admin/organizations
type AdminOrganizationsHandlerV2 struct {
	db       *gorm.DB
	orgs     *repository.OrganizationRepository
	admins   *platformadmin.Service
	recorder coreaudit.Recorder
}

// NewAdminOrganizationsHandlerV2 creates the handler.
func NewAdminOrganizationsHandlerV2(db *gorm.DB, admins *platformadmin.Service) *AdminOrganizationsHandlerV2 {
	return &AdminOrganizationsHandlerV2{db: db, orgs: repository.NewOrganizationRepository(db), admins: admins, recorder: audit.New(db)}
}

// AdminOrganizationAttributes is TFE's admin organization resource as far as Stackweaver has it,
// with resource counts and organization settings as Stackweaver extensions.
type AdminOrganizationAttributes struct {
	Name                  string `json:"name"`
	ExternalID            string `json:"external-id"`
	NotificationEmail     string `json:"notification-email"`
	IsDisabled            bool   `json:"is-disabled"`
	CreatedAt             string `json:"created-at"`
	MemberCount           int64  `json:"member-count"`
	WorkspaceCount        int64  `json:"workspace-count"`
	RegistryStorageLimit  int64  `json:"registry-storage-limit"`
	CacheSizeLimit        int64  `json:"cache-size-limit"`
	StorageQuota          *int64 `json:"storage-quota"`
	EffectiveStorageQuota *int64 `json:"effective-storage-quota"`
	StorageTotalBytes     *int64 `json:"storage-total-bytes"`
	StorageIncomplete     bool   `json:"storage-incomplete,omitempty" doc:"Present and true when some objects still need sizing."`
	StorageOverQuota      bool   `json:"storage-over-quota"`
	HostedMaxJobs         *int   `json:"hosted-max-concurrent-jobs"`
	HostedPlacementGroup  string `json:"hosted-placement-group"`
}

const adminOrgNotFound = "Organization not found, or client is not an administrator."

func (h *AdminOrganizationsHandlerV2) resources(c *gin.Context, orgs []models.Organization) ([]jsonapi.Resource[AdminOrganizationAttributes], bool) {
	ids := make([]uuid.UUID, 0, len(orgs))
	for _, o := range orgs {
		ids = append(ids, o.ID)
	}
	members, workspaces, err := h.orgs.MemberAndWorkspaceCounts(ids)
	if err != nil {
		logger.Errorf("admin organizations: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to list organizations")
		return nil, false
	}
	pools, err := repository.NewAgentPoolRepository(h.db.WithContext(c.Request.Context())).ListHostedSettings(ids)
	if err != nil {
		logger.Errorf("listing hosted pools for administrator organizations: %v", err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	snapshots := make(map[uuid.UUID]models.OrganizationStorageSnapshot, len(ids))
	if len(ids) != 0 {
		var rows []models.OrganizationStorageSnapshot
		err := h.db.WithContext(c.Request.Context()).Select("organization_id", "total_bytes", "unsized_count").
			Where("organization_id IN ? AND measured_at IS NOT NULL", ids).Find(&rows).Error
		if err != nil {
			storageReadError(c, "reading storage for administrator organizations", err)
			return nil, false
		}
		for _, row := range rows {
			snapshots[row.OrganizationID] = row
		}
	}
	deploymentQuota := repository.DeploymentStorageQuota()
	out := make([]jsonapi.Resource[AdminOrganizationAttributes], 0, len(orgs))
	for _, o := range orgs {
		quota, _ := organizationStorageQuota(&o, deploymentQuota)
		snapshot, measured := snapshots[o.ID]
		var total *int64
		if measured {
			total = &snapshot.TotalBytes
		}
		out = append(out, jsonapi.Resource[AdminOrganizationAttributes]{
			ID:   o.Name,
			Type: "organizations",
			Attributes: AdminOrganizationAttributes{
				Name:                  o.Name,
				ExternalID:            o.ID.String(),
				NotificationEmail:     o.Email,
				CreatedAt:             jsonapi.FormatTime(o.CreatedAt),
				MemberCount:           members[o.ID],
				WorkspaceCount:        workspaces[o.ID],
				RegistryStorageLimit:  o.RegistryStorageLimit,
				CacheSizeLimit:        o.CacheSizeLimit,
				StorageQuota:          o.StorageQuota,
				EffectiveStorageQuota: quota,
				StorageTotalBytes:     total,
				StorageIncomplete:     snapshot.UnsizedCount > 0,
				StorageOverQuota:      total != nil && quota != nil && *total >= *quota,
				HostedMaxJobs:         pools[o.ID].MaxConcurrentJobs,
				HostedPlacementGroup:  cmp.Or(pools[o.ID].PlacementGroup, "default"),
			},
		})
	}
	return out, true
}

// List returns every organization on the installation.
// GET /api/v2/admin/organizations?q=&q[name]=&q[email]=
func (h *AdminOrganizationsHandlerV2) List(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	page, pageSize := jsonapi.PageParams(c, 20, 100)
	orgs, total, err := h.orgs.ListMatching(repository.OrganizationSearch{
		Query: c.Query("q"),
		Name:  c.Query("q[name]"),
		Email: c.Query("q[email]"),
	}, pageSize, jsonapi.Offset(page, pageSize))
	if err != nil {
		logger.Errorf("admin organizations: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to list organizations")
		return
	}
	data, ok := h.resources(c, orgs)
	if !ok {
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, pageSize, total))
}

// Show returns one organization.
// GET /api/v2/admin/organizations/:name
func (h *AdminOrganizationsHandlerV2) Show(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	org, err := h.orgs.GetByName(c.Param("name"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", adminOrgNotFound)
		return
	}
	if err != nil {
		logger.Errorf("admin organizations: reading %q: %v", c.Param("name"), err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to read the organization")
		return
	}
	data, ok := h.resources(c, []models.Organization{*org})
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, data[0])
}

const invalidRegistryStorageLimit = "registry-storage-limit must be zero (the deployment's) or a positive number of bytes"

const (
	invalidHostedMaxJobs        = "hosted-max-concurrent-jobs must be zero (unlimited) or more"
	invalidHostedPlacementGroup = "hosted-placement-group must be a name of 1 to 100 characters"
)

// AdminOrganizationUpdateRequest is the set of fields the platform administrator may edit.
type AdminOrganizationUpdateRequest struct {
	Data *struct {
		ID         string                            `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string                            `json:"type"`
		Attributes adminOrganizationUpdateAttributes `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *AdminOrganizationUpdateRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

type adminOrganizationUpdateAttributes struct {
	RegistryStorageLimit *int64                  `json:"registry-storage-limit" doc:"Storage limit in bytes. Zero uses the deployment default."`
	CacheSizeLimit       jsonapi.NotNull[int64]  `json:"cache-size-limit" doc:"Cache limit in bytes. Zero uses the deployment default."`
	StorageQuota         jsonapi.Nullable[int64] `json:"storage-quota" doc:"Storage quota in bytes. Zero disables the quota. Null uses the deployment default."`
	HostedMaxJobs        jsonapi.Nullable[int]   `json:"hosted-max-concurrent-jobs" doc:"Zero is unlimited. Null uses the deployment default."`
	HostedPlacementGroup jsonapi.NotNull[string] `json:"hosted-placement-group" doc:"Hosted launcher placement group, 1 to 100 characters after trimming."`
	unsupported          bool
	invalid              string
}

// NullableElem exposes the attribute fields to the API reference without the custom decoder.
func (adminOrganizationUpdateAttributes) NullableElem() reflect.Type {
	type shape adminOrganizationUpdateAttributes
	return reflect.TypeFor[shape]()
}

func (a *adminOrganizationUpdateAttributes) UnmarshalJSON(data []byte) error {
	var attributes map[string]json.RawMessage
	if err := json.Unmarshal(data, &attributes); err != nil {
		return err
	}
	if raw, ok := attributes["registry-storage-limit"]; ok {
		if err := json.Unmarshal(raw, &a.RegistryStorageLimit); err != nil {
			return err
		}
		delete(attributes, "registry-storage-limit")
	}
	for _, field := range []struct {
		name string
		dst  any
	}{
		{"cache-size-limit", &a.CacheSizeLimit},
		{"storage-quota", &a.StorageQuota},
		{"hosted-max-concurrent-jobs", &a.HostedMaxJobs},
		{"hosted-placement-group", &a.HostedPlacementGroup},
	} {
		if raw, ok := attributes[field.name]; ok {
			if err := json.Unmarshal(raw, field.dst); err != nil {
				a.invalid = field.name
			}
			delete(attributes, field.name)
		}
	}
	a.unsupported = len(attributes) > 0
	return nil
}

func (a *adminOrganizationUpdateAttributes) valid(c *gin.Context) bool {
	a.HostedPlacementGroup.Value = strings.TrimSpace(a.HostedPlacementGroup.Value)
	var attribute, detail string
	switch {
	case a.unsupported:
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "This route accepts only registry-storage-limit, cache-size-limit, storage-quota, hosted-max-concurrent-jobs and hosted-placement-group")
		return false
	case a.RegistryStorageLimit != nil && *a.RegistryStorageLimit < 0:
		attribute, detail = "registry-storage-limit", invalidRegistryStorageLimit
	case a.invalid == "cache-size-limit" || a.CacheSizeLimit.Null || a.CacheSizeLimit.Value < 0:
		attribute, detail = "cache-size-limit", invalidCacheSizeLimit
	case a.invalid == "storage-quota" || a.StorageQuota.Value < 0:
		attribute, detail = "storage-quota", "storage-quota must be a nonnegative integer in bytes or null"
	case a.invalid == "hosted-max-concurrent-jobs" || a.HostedMaxJobs.Value < 0:
		attribute, detail = "hosted-max-concurrent-jobs", invalidHostedMaxJobs
	case a.invalid == "hosted-placement-group" || a.HostedPlacementGroup.Present &&
		(a.HostedPlacementGroup.Value == "" || utf8.RuneCountInString(a.HostedPlacementGroup.Value) > 100 ||
			strings.ContainsRune(a.HostedPlacementGroup.Value, 0)):
		attribute, detail = "hosted-placement-group", invalidHostedPlacementGroup
	default:
		return true
	}
	jsonapi.WriteAttributeError(c, "Invalid Attribute", attribute, detail)
	return false
}

type adminOrganizationSettingChange struct {
	Old any `json:"old"`
	New any `json:"new"`
}

// Update edits the storage and hosted capacity settings of an organization.
// PATCH /api/v2/admin/organizations/:name
func (h *AdminOrganizationsHandlerV2) Update(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	orgs := h.orgs.WithContext(c.Request.Context())
	org, err := orgs.GetByName(c.Param("name"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", adminOrgNotFound)
		return
	}
	if err != nil {
		logger.Errorf("reading administrator organization %q: %v", c.Param("name"), err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	var req AdminOrganizationUpdateRequest
	if !jsonapi.BindDocument(c, &req, organizationsType) {
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, c.Param("name"), "resource") {
		return
	}
	attrs := req.Data.Attributes
	if !attrs.valid(c) {
		return
	}

	ctx := c.Request.Context()
	err = h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var locked models.Organization
		if err := tx.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).Take(&locked, "id = ?", org.ID).Error; err != nil {
			return fmt.Errorf("locking organization %q: %w", org.Name, err)
		}
		org = &locked
		changes := map[string]any{}
		columns := map[string]any{}
		if attrs.RegistryStorageLimit != nil && *attrs.RegistryStorageLimit != org.RegistryStorageLimit {
			changes["registry-storage-limit"] = adminOrganizationSettingChange{Old: org.RegistryStorageLimit, New: *attrs.RegistryStorageLimit}
			org.RegistryStorageLimit = *attrs.RegistryStorageLimit
			columns[repository.RegistryStorageLimitColumn] = org.RegistryStorageLimit
		}
		if attrs.CacheSizeLimit.Present && attrs.CacheSizeLimit.Value != org.CacheSizeLimit {
			changes["cache-size-limit"] = adminOrganizationSettingChange{Old: org.CacheSizeLimit, New: attrs.CacheSizeLimit.Value}
			org.CacheSizeLimit = attrs.CacheSizeLimit.Value
			columns["cache_size_limit"] = org.CacheSizeLimit
		}
		var quotaChanges map[string]any
		if attrs.StorageQuota.Present {
			var quota *int64
			if !attrs.StorageQuota.Null {
				quota = &attrs.StorageQuota.Value
			}
			if !reflect.DeepEqual(org.StorageQuota, quota) {
				quotaChanges = map[string]any{
					"storage-quota": adminOrganizationSettingChange{Old: org.StorageQuota, New: quota},
				}
				org.StorageQuota = quota
				columns["storage_quota"] = quota
			}
		}
		if len(columns) != 0 {
			if err := tx.Model(org).Updates(columns).Error; err != nil {
				return fmt.Errorf("updating organization limits: %w", err)
			}
		}
		if attrs.HostedMaxJobs.Present || attrs.HostedPlacementGroup.Present {
			if err := updateAdminHostedPool(tx, org.ID, attrs, changes); err != nil {
				return err
			}
		}
		for _, edits := range []map[string]any{changes, quotaChanges} {
			if len(edits) == 0 {
				continue
			}
			event := audit.ResourceEvent("update", "organization", org.ID.String(), org.Name, edits,
				audit.Scope{OrganizationID: &org.ID}, audit.RequestMeta(c))
			if err := h.recorder.WithTx(tx).Record(ctx, event); err != nil {
				return fmt.Errorf("recording organization settings: %w", err)
			}
		}
		return nil
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", adminOrgNotFound)
		return
	}
	if err != nil {
		logger.Errorf("updating settings for administrator organization %q: %v", c.Param("name"), err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	data, ok := h.resources(c, []models.Organization{*org})
	if ok {
		jsonapi.WriteDocument(c, http.StatusOK, data[0])
	}
}

// updateAdminHostedPool acquires the pool lock after the caller has locked the organization.
func updateAdminHostedPool(tx *gorm.DB, orgID uuid.UUID, attrs adminOrganizationUpdateAttributes, changes map[string]any) error {
	if err := models.EnsureHostedPool(tx, orgID); err != nil {
		return err
	}
	var pool models.AgentPool
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
		Take(&pool, "organization_id = ? AND kind = ?", orgID, models.AgentPoolKindHosted).Error; err != nil {
		return fmt.Errorf("locking the hosted pool of organization %s: %w", orgID, err)
	}
	columns := map[string]any{}
	switch {
	case attrs.HostedMaxJobs.Null && pool.MaxConcurrentJobs != nil:
		changes["hosted-max-concurrent-jobs"] = adminOrganizationSettingChange{Old: pool.MaxConcurrentJobs, New: nil}
		columns["max_concurrent_jobs"] = nil
	case attrs.HostedMaxJobs.Present && !attrs.HostedMaxJobs.Null &&
		(pool.MaxConcurrentJobs == nil || *pool.MaxConcurrentJobs != attrs.HostedMaxJobs.Value):
		changes["hosted-max-concurrent-jobs"] = adminOrganizationSettingChange{Old: pool.MaxConcurrentJobs, New: attrs.HostedMaxJobs.Value}
		columns["max_concurrent_jobs"] = attrs.HostedMaxJobs.Value
	}
	if attrs.HostedPlacementGroup.Present && attrs.HostedPlacementGroup.Value != pool.PlacementGroup {
		changes["hosted-placement-group"] = adminOrganizationSettingChange{Old: pool.PlacementGroup, New: attrs.HostedPlacementGroup.Value}
		columns["placement_group"] = attrs.HostedPlacementGroup.Value
	}
	if len(columns) == 0 {
		return nil
	}
	if err := tx.Model(&pool).Updates(columns).Error; err != nil {
		return fmt.Errorf("updating the hosted pool of organization %s: %w", orgID, err)
	}
	return nil
}
