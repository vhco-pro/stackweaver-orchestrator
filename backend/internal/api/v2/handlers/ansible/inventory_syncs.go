// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/capturemanifest"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/placement"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// InventorySyncHandler serves inventory sync run history (AWX's inventory
// update jobs): list per inventory, detail with captured output.
type InventorySyncHandler struct {
	syncRepo      *repository.AnsibleInventorySyncRepository
	inventoryRepo *repository.AnsibleInventoryRepository
	authService   *auth.Service
	rbacService   *rbac.Service
}

// NewInventorySyncHandler creates a new inventory sync handler.
func NewInventorySyncHandler(
	syncRepo *repository.AnsibleInventorySyncRepository,
	inventoryRepo *repository.AnsibleInventoryRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *InventorySyncHandler {
	return &InventorySyncHandler{
		syncRepo:      syncRepo,
		inventoryRepo: inventoryRepo,
		authService:   authService,
		rbacService:   rbacService,
	}
}

// mayReadInventorySyncs requires organization Ansible read and, for a
// project inventory, read access to that inventory. Sync output can contain
// host variables and connection details.
func mayReadInventorySyncs(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, inventory *models.AnsibleInventory) (bool, error) {
	allowed, err := rbacService.CheckOrgReadAnsible(c.Request.Context(), userID, inventory.OrganizationID)
	if err == nil && allowed && inventory.ProjectID != nil {
		return inventoryPermission(c, rbacService, userID, inventory, false)
	}
	return allowed, err
}

// authorizeInventoryRead refuses a caller who may not read the inventory's syncs.
func (h *InventorySyncHandler) authorizeInventoryRead(c *gin.Context, inventoryID uuid.UUID, missing string) bool {
	inventory, err := h.inventoryRepo.GetByID(inventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	hasPermission, err := mayReadInventorySyncs(c, h.rbacService, user.ID, inventory)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, inventory.OrganizationID, "You don't have permission to view this inventory's sync history", missing)
		return false
	}
	return true
}

// List returns the sync history of an inventory, newest first (no output).
// GET /api/v2/ansible/inventories/:id/syncs
func (h *InventorySyncHandler) List(c *gin.Context) {
	inventoryID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory_id")
		return
	}

	if !h.authorizeInventoryRead(c, inventoryID, "Inventory not found") {
		return
	}

	// page[number]/page[size]. This used to read limit/offset while reporting a correct
	// six-member block including the true total, which is the most dangerous combination there
	// is: total-pages can exceed 1, so a client is invited to ask for page 2, and the offset it
	// sends is never read - it gets page 1 again. That is the inventory-sources bug in #761,
	// which rendered every row twice. It did not bite here only because the one caller sends
	// ?limit=50 and never pages. Reporting a true total and honouring page[number] are one
	// feature; this endpoint had the first half without the second.
	page, perPage := jsonapi.PageParams(c, 20, 100)

	syncs, total, err := h.syncRepo.ListByInventory(inventoryID, perPage, jsonapi.Offset(page, perPage))
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list inventory syncs")
		return
	}

	ids := make([]uuid.UUID, 0, len(syncs))
	for i := range syncs {
		ids = append(ids, syncs[i].ID)
	}
	items, err := h.syncRepo.WithContext(c.Request.Context()).ImagePullItems(inventoryID, ids, true)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Could not read inventory sync placement")
		return
	}
	meta := InventorySyncListMeta{PaginationMeta: jsonapi.NewPaginationMeta(page, perPage, total)}
	notices := make(map[uuid.UUID]string, len(items))
	for i := range items {
		item := &items[i]
		if notice := placement.WorkItemImagePull(item); notice != "" {
			if item.SyncRunID != nil {
				notices[*item.SyncRunID] = notice
			} else {
				meta.ImagePullWaits = append(meta.ImagePullWaits, notice)
			}
		}
	}

	data := make([]jsonapi.Resource[InventorySyncAttributes], 0, len(syncs))
	for i := range syncs {
		row := formatInventorySyncResponse(&syncs[i], false)
		row.Attributes.ImagePull = notices[syncs[i].ID]
		data = append(data, row)
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, meta)
}

// InventorySyncListMeta adds the pending work to the attempt history's pagination.
type InventorySyncListMeta struct {
	jsonapi.PaginationMeta
	ImagePullWaits []string `json:"image-pull-waits,omitempty" doc:"Image pull notices for syncs waiting for another attempt."`
}

// Get returns one sync run including its captured output.
// GET /api/v2/ansible/inventory-syncs/:sync_id
func (h *InventorySyncHandler) Get(c *gin.Context) {
	id, err := uuid.Parse(c.Param("sync_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory sync ID")
		return
	}

	sync, err := h.syncRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory sync not found")
		return
	}
	if !h.authorizeInventoryRead(c, sync.InventoryID, "Inventory sync not found") {
		return
	}

	row := formatInventorySyncResponse(sync, true)
	items, err := h.syncRepo.WithContext(c.Request.Context()).ImagePullItems(sync.InventoryID, []uuid.UUID{sync.ID}, false)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Could not read inventory sync placement")
		return
	}
	if len(items) != 0 {
		row.Attributes.ImagePull = placement.WorkItemImagePull(&items[0])
	}
	jsonapi.WriteDocument(c, http.StatusOK, row)
}

// formatInventorySyncResponse formats a sync run for JSON:API responses.
// Output is only included on detail fetches.
func formatInventorySyncResponse(sync *models.AnsibleInventorySync, includeOutput bool) jsonapi.Resource[InventorySyncAttributes] {
	attrs := InventorySyncAttributes{
		Status:           string(sync.Status),
		TriggeredBy:      sync.TriggeredBy,
		HostsDiscovered:  sync.HostsDiscovered,
		GroupsDiscovered: sync.GroupsDiscovered,
		Error:            sync.Error,
		Commit:           sync.Commit,
		StartedAt:        jsonapi.FormatTimePtr(sync.StartedAt),
		FinishedAt:       jsonapi.FormatTimePtr(sync.FinishedAt),
		CreatedAt:        jsonapi.FormatTime(sync.CreatedAt),
		Members:          capturemanifest.Of(sync.CaptureManifest),
	}
	// The row names its source by the name recorded when it opened, so it keeps naming a source that
	// was deleted since (#1166, D4); a row stored before that column falls back to the live source.
	attrs.SourceName = sync.SourceName
	if attrs.SourceName == "" && sync.Source != nil {
		attrs.SourceName = sync.Source.Name
	}
	if includeOutput {
		attrs.Output = &sync.Output
	}
	relationships := InventorySyncRelationships{
		Inventory: jsonapi.ToOne(sync.InventoryID.String(), "inventories"),
	}
	if sync.SourceID != nil {
		r := jsonapi.ToOne(sync.SourceID.String(), "inventory-sources")
		relationships.Source = &r
	}
	return jsonapi.Resource[InventorySyncAttributes]{
		ID:            sync.ID.String(),
		Type:          "inventory-syncs",
		Attributes:    attrs,
		Relationships: relationships,
	}
}
