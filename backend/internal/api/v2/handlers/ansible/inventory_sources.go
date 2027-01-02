// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
)

// InventorySourceHandler handles inventory source API requests
type InventorySourceHandler struct {
	sourceService    *ansible.InventorySourceService
	inventoryService *ansible.InventoryService
	authService      *auth.Service
	rbacService      *rbac.Service
	workItems        *ansible.WorkItemService
	levelRefs        *levelrefs.Checker
}

// NewInventorySourceHandler creates a new inventory source handler
func NewInventorySourceHandler(
	sourceService *ansible.InventorySourceService,
	inventoryService *ansible.InventoryService,
	authService *auth.Service,
	rbacService *rbac.Service,
	workItems *ansible.WorkItemService,
) *InventorySourceHandler {
	return &InventorySourceHandler{
		sourceService:    sourceService,
		inventoryService: inventoryService,
		authService:      authService,
		rbacService:      rbacService,
		workItems:        workItems,
	}
}

// authorizeInventoryByID loads the inventory named by the :id path param and gates
// the caller against it (collection routes Create/List). AUD-100.
func (h *InventorySourceHandler) authorizeInventoryByID(c *gin.Context, inventoryID uuid.UUID, write bool) bool {
	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), inventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return false
	}
	return authorizeInventoryResource(c, h.authService, h.rbacService, inventory, write, "Inventory not found")
}

// mayUseSourceCredentials is mayUseCredentials for a source of the inventory. It writes the error
// response and ok is false when it cannot tell.
func (h *InventorySourceHandler) mayUseSourceCredentials(c *gin.Context, inventoryID uuid.UUID) (allowed, ok bool) {
	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), inventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return false, false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false, false
	}
	return mayUseCredentials(c, h.rbacService, user.ID, inventory.ProjectID)
}

// authorizeSourceCredential gates a caller who creates a source with a credential.
func (h *InventorySourceHandler) authorizeSourceCredential(c *gin.Context, inventoryID uuid.UUID) bool {
	allowed, ok := h.mayUseSourceCredentials(c, inventoryID)
	if ok && !allowed {
		refuseCredentialUse(c)
	}
	return ok && allowed
}

// SetLevelRefs sets the checker of the run image and identity binding a source selects.
func (h *InventorySourceHandler) SetLevelRefs(c *levelrefs.Checker) { h.levelRefs = c }

// levelRefOptions checks the run image (an Ansible one) and identity binding a source selects
// against its inventory's organization and sets them on opts, writing the 422 and returning false on
// an invalid one (#933, D0, D6, D8).
func (h *InventorySourceHandler) levelRefOptions(c *gin.Context, inventoryID uuid.UUID, opts *ansible.UpdateInventorySourceOptions, runImage, binding *string) bool {
	if runImage == nil && binding == nil {
		return true
	}
	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), inventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return false
	}
	if h.levelRefs == nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "run images and identity bindings are not configured")
		return false
	}
	img, set, err := h.levelRefs.RunImage(inventory.OrganizationID, models.RunImageKindAnsible, runImage)
	if err == nil {
		opts.SetRunImage, opts.RunImageID = set, img
		var b *uuid.UUID
		if b, set, err = h.levelRefs.IdentityBinding(inventory.OrganizationID, binding); err == nil {
			opts.SetIdentityBinding, opts.IdentityBindingID = set, b
		}
	}
	if err != nil {
		if errors.Is(err, levelrefs.ErrInvalid) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	return true
}

// authorizeSource resolves the source's parent inventory and gates the caller
// against it (item routes Get/Update/Delete/Sync). Returns the source and true
// when authorized. AUD-100.
func (h *InventorySourceHandler) authorizeSource(c *gin.Context, sourceID uuid.UUID, write bool) (*models.AnsibleInventorySource, bool) {
	source, err := h.sourceService.GetInventorySource(c.Request.Context(), sourceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory source not found")
		return nil, false
	}
	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), source.InventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return nil, false
	}
	if !authorizeInventoryResource(c, h.authService, h.rbacService, inventory, write, "Inventory source not found") {
		return nil, false
	}
	return source, true
}

// CreateInventorySourceRequest represents the JSON:API request to create an inventory source
type CreateInventorySourceRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name               string                       `json:"name" binding:"required,min=1,max=255"`
			Description        string                       `json:"description"`
			SourceType         models.InventorySourceType   `json:"source-type" binding:"required,oneof=aws azure gcp vmware custom"`
			CredentialID       *string                      `json:"credential-id"`
			Config             models.InventorySourceConfig `json:"config"`
			UpdateOnLaunch     *bool                        `json:"update-on-launch"`
			UpdateCacheTimeout *int                         `json:"update-cache-timeout"`
			Overwrite          *bool                        `json:"overwrite"`
			OverwriteVars      *bool                        `json:"overwrite-vars"`
			Verbosity          *int                         `json:"verbosity"`
			SyncTimeout        *int                         `json:"sync-timeout"`
			RunImageID         *string                      `json:"run-image-id"`
			IdentityBindingID  *string                      `json:"identity-binding-id"`
			GroupByInstanceID  *bool                        `json:"group-by-instance-id"`
			GroupByRegion      *bool                        `json:"group-by-region"`
			GroupByAZ          *bool                        `json:"group-by-availability-zone"`
			GroupByTag         string                       `json:"group-by-tag"`
			HostnameVar        string                       `json:"hostname-var"`
			InstanceFilters    string                       `json:"instance-filters"`
			EnabledVar         *string                      `json:"enabled-var"`
			EnabledValue       *string                      `json:"enabled-value"`
			Enabled            *bool                        `json:"enabled"`
		} `json:"attributes"`
	} `json:"data"`
}

// UpdateInventorySourceRequest represents the JSON:API request to update an inventory source
type UpdateInventorySourceRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name               *string                       `json:"name"`
			Description        *string                       `json:"description"`
			SourceType         *string                       `json:"source-type"`
			CredentialID       jsonapi.Nullable[string]      `json:"credential-id"`
			Config             *models.InventorySourceConfig `json:"config"`
			Enabled            *bool                         `json:"enabled"`
			UpdateOnLaunch     *bool                         `json:"update-on-launch"`
			UpdateCacheTimeout *int                          `json:"update-cache-timeout"`
			Overwrite          *bool                         `json:"overwrite"`
			OverwriteVars      *bool                         `json:"overwrite-vars"`
			Verbosity          *int                          `json:"verbosity"`
			SyncTimeout        *int                          `json:"sync-timeout"`
			RunImageID         jsonapi.Nullable[string]      `json:"run-image-id"`
			IdentityBindingID  jsonapi.Nullable[string]      `json:"identity-binding-id"`
			GroupByInstanceID  *bool                         `json:"group-by-instance-id"`
			GroupByRegion      *bool                         `json:"group-by-region"`
			GroupByAZ          *bool                         `json:"group-by-availability-zone"`
			GroupByTag         *string                       `json:"group-by-tag"`
			HostnameVar        *string                       `json:"hostname-var"`
			InstanceFilters    *string                       `json:"instance-filters"`
			EnabledVar         jsonapi.Nullable[string]      `json:"enabled-var"`
			EnabledValue       jsonapi.Nullable[string]      `json:"enabled-value"`
		} `json:"attributes"`
	} `json:"data"`
}

// InventorySourceListMeta is the meta of an inventory's list of sources. Supports names what the sources
// of this API can do that a client has to detect, also when the list is empty.
type InventorySourceListMeta struct {
	jsonapi.PaginationMeta
	Supports []string `json:"supports"`
}

// supportsEnabledVariable tells a client that sources have enabled-var and enabled-value (#1627).
const supportsEnabledVariable = "enabled-variable"

// Create creates a new inventory source
func (h *InventorySourceHandler) Create(c *gin.Context) {
	// Get inventory_id from path parameter (route: /ansible/inventories/:id/sources)
	inventoryIDStr := c.Param("id")
	if inventoryIDStr == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "inventory_id is required in path")
		return
	}

	inventoryID, err := uuid.Parse(inventoryIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory_id")
		return
	}

	if !h.authorizeInventoryByID(c, inventoryID, true) {
		return
	}

	if refuseSyncSchedule(c) || refuseEnabledRuleType(c) {
		return
	}
	var req CreateInventorySourceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != "inventory-sources" {
		jsonapi.WriteWrongType(c, "inventory-sources", req.Data.Type)
		return
	}

	attrs := req.Data.Attributes

	var credentialID *uuid.UUID
	if attrs.CredentialID != nil && *attrs.CredentialID != "" {
		id, err := uuid.Parse(*attrs.CredentialID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential_id")
			return
		}
		if !h.authorizeSourceCredential(c, inventoryID) {
			return
		}
		credentialID = &id
	}

	// The sync attributes the caller sent. One left out stays nil and the service supplies the
	// create default, so the row is written once with its final values.
	syncOpts := ansible.UpdateInventorySourceOptions{
		UpdateOnLaunch:     attrs.UpdateOnLaunch,
		UpdateCacheTimeout: attrs.UpdateCacheTimeout,
		Overwrite:          attrs.Overwrite,
		OverwriteVars:      attrs.OverwriteVars,
		Verbosity:          attrs.Verbosity,
		TimeoutSeconds:     attrs.SyncTimeout,
		Enabled:            attrs.Enabled,
		GroupByInstanceID:  attrs.GroupByInstanceID,
		GroupByRegion:      attrs.GroupByRegion,
		GroupByAZ:          attrs.GroupByAZ,
		EnabledVar:         attrs.EnabledVar,
		EnabledValue:       attrs.EnabledValue,
	}
	if attrs.GroupByTag != "" {
		syncOpts.GroupByTag = &attrs.GroupByTag
	}
	if attrs.HostnameVar != "" {
		syncOpts.HostnameVar = &attrs.HostnameVar
	}
	if attrs.InstanceFilters != "" {
		syncOpts.InstanceFilters = &attrs.InstanceFilters
	}
	if attrs.SyncTimeout != nil {
		if detail := settings.CheckRunTimeout("sync-timeout", *attrs.SyncTimeout, settings.RunTimeoutLimits(os.Getenv).Max); detail != "" {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "sync-timeout", detail)
			return
		}
	}
	if !h.levelRefOptions(c, inventoryID, &syncOpts, attrs.RunImageID, attrs.IdentityBindingID) {
		return
	}

	source, err := h.sourceService.CreateInventorySourceWithOptions(
		c.Request.Context(),
		inventoryID,
		attrs.Name,
		attrs.Description,
		attrs.SourceType,
		credentialID,
		attrs.Config,
		syncOpts,
	)
	// The service validates the caller's input (the credential and its type, the Azure
	// configuration) in the same call that writes the row. Input errors keep their sentence and
	// answer 400; anything else is logged and answered with an operator-authored message. A
	// constructed inventory takes no source, because its build would remove what a sync adds.
	if writeInventoryRefusal(c, err) {
		return
	}
	if refusal, ok := errors.AsType[*ansible.EnabledRuleError](err); ok {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refusal.Attribute, refusal.Detail)
		return
	}
	if refused := ansible.RefusedFields(err); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}
	if errors.Is(err, ansible.ErrInvalidInput) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to create inventory source", err)
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatInventorySourceResponse(source))
}

// Get retrieves an inventory source by ID
func (h *InventorySourceHandler) Get(c *gin.Context) {
	id, err := uuid.Parse(c.Param("source_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory source ID")
		return
	}

	source, ok := h.authorizeSource(c, id, false)
	if !ok {
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatInventorySourceResponse(source))
}

// List lists inventory sources for an inventory
func (h *InventorySourceHandler) List(c *gin.Context) {
	// Get inventory_id from path parameter (route: /ansible/inventories/:id/sources)
	inventoryIDStr := c.Param("id")
	if inventoryIDStr == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "inventory_id is required")
		return
	}

	inventoryID, err := uuid.Parse(inventoryIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory_id")
		return
	}

	if !h.authorizeInventoryByID(c, inventoryID, false) {
		return
	}

	// page[number]/page[size], not limit/offset. This handler already emitted correct pagination
	// meta, which made the mismatch worse rather than harmless: fetchAllPages
	// (frontend/src/lib/pagination.ts) believed the total-pages it was told, asked for page 2,
	// and got page 1 back because the offset it sent was never read - so the Sources tab listed
	// every row twice and never reached the ones past the first page.
	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	sources, total, err := h.sourceService.ListInventorySources(c.Request.Context(), inventoryID, perPage, offset)
	if err != nil {
		apierror.Internal(c, "Failed to list inventory sources", err)
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formatInventorySourcesResponse(sources), InventorySourceListMeta{
		PaginationMeta: jsonapi.NewPaginationMeta(page, perPage, total),
		Supports:       []string{supportsEnabledVariable},
	})
}

// Update updates an inventory source
func (h *InventorySourceHandler) Update(c *gin.Context) {
	id, err := uuid.Parse(c.Param("source_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory source ID")
		return
	}

	source, ok := h.authorizeSource(c, id, true)
	if !ok {
		return
	}

	if refuseSyncSchedule(c) || refuseEnabledRuleType(c) {
		return
	}
	var req UpdateInventorySourceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != "inventory-sources" {
		jsonapi.WriteWrongType(c, "inventory-sources", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, source.ID) {
		return
	}

	attrs := req.Data.Attributes

	if utf8.RuneCountInString(derefString(attrs.Name)) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must be at most 255 characters")
		return
	}

	opts := ansible.UpdateInventorySourceOptions{
		Name:               attrs.Name,
		Description:        attrs.Description,
		Config:             attrs.Config,
		Enabled:            attrs.Enabled,
		HostnameVar:        attrs.HostnameVar,
		GroupByRegion:      attrs.GroupByRegion,
		GroupByAZ:          attrs.GroupByAZ,
		GroupByInstanceID:  attrs.GroupByInstanceID,
		GroupByTag:         attrs.GroupByTag,
		InstanceFilters:    attrs.InstanceFilters,
		UpdateOnLaunch:     attrs.UpdateOnLaunch,
		UpdateCacheTimeout: attrs.UpdateCacheTimeout,
		Overwrite:          attrs.Overwrite,
		OverwriteVars:      attrs.OverwriteVars,
		Verbosity:          attrs.Verbosity,
		TimeoutSeconds:     attrs.SyncTimeout,
		EnabledVar:         attrs.EnabledVar.Pointer(),
		EnabledValue:       attrs.EnabledValue.Pointer(),
	}

	if attrs.SyncTimeout != nil {
		if detail := settings.CheckRunTimeout("sync-timeout", *attrs.SyncTimeout, settings.RunTimeoutLimits(os.Getenv).Max); detail != "" {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "sync-timeout", detail)
			return
		}
	}
	if !h.levelRefOptions(c, source.InventoryID, &opts, attrs.RunImageID.Pointer(), attrs.IdentityBindingID.Pointer()) {
		return
	}

	// Handle credential: null or empty string = clear credential (switch to OIDC), non-empty = set credential
	if attrs.CredentialID.Present {
		if attrs.CredentialID.Value == "" {
			opts.ClearCredential = true
		} else {
			credID, err := uuid.Parse(attrs.CredentialID.Value)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential_id")
				return
			}
			opts.CredentialID = &credID
		}
	}
	// An edit that names a credential, or that sends what a credential is used with, is held to what
	// the caller may do with credentials. The service decides on the locked row, where it sees
	// whether the source keeps a credential and whether anything changes.
	if opts.CredentialID != nil || attrs.Config != nil || opts.SetRunImage {
		allowed, ok := h.mayUseSourceCredentials(c, source.InventoryID)
		if !ok {
			return
		}
		opts.KeepCredentialOnly = !allowed
	}

	source, err = h.sourceService.UpdateInventorySource(c.Request.Context(), id, opts)
	if errors.Is(err, ansible.ErrCredentialNotHeld) {
		refuseCredentialUse(c)
		return
	}
	if refusal, ok := errors.AsType[*ansible.EnabledRuleError](err); ok {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refusal.Attribute, refusal.Detail)
		return
	}
	if refused := ansible.RefusedFields(err); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}
	if errors.Is(err, ansible.ErrInvalidInput) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to update inventory source", err)
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatInventorySourceResponse(source))
}

// Delete deletes an inventory source
func (h *InventorySourceHandler) Delete(c *gin.Context) {
	id, err := uuid.Parse(c.Param("source_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory source ID")
		return
	}

	if _, ok := h.authorizeSource(c, id, true); !ok {
		return
	}

	if err := h.sourceService.DeleteInventorySource(c.Request.Context(), id); err != nil {
		apierror.Internal(c, "Failed to delete inventory source", err)
		return
	}

	c.Status(http.StatusNoContent)
}

// Sync triggers a sync for an inventory source
func (h *InventorySourceHandler) Sync(c *gin.Context) {
	id, err := uuid.Parse(c.Param("source_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory source ID")
		return
	}

	// Verify the source exists and authorize the caller.
	source, ok := h.authorizeSource(c, id, true)
	if !ok {
		return
	}

	if !source.Enabled {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Inventory source is disabled")
		return
	}
	if h.workItems == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Syncs are not available")
		return
	}

	// Request the sync work item; a launcher of the source's pool runs it (#933, D2). The request
	// marks the source syncing, keeping its last host count, and puts it back to failed with the
	// reason when it fails (#885).
	_, err = h.workItems.RequestSourceSync(c.Request.Context(), source, "manual")
	if errors.Is(err, ansible.ErrInventorySourceDisabled) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Inventory source is disabled")
		return
	}
	if answeredDeletedParent(c, err) {
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to request the sync", err)
		return
	}
	// Reflect the syncing status in the response.
	source.Status = models.InventorySourceStatusSyncing

	jsonapi.WriteDocument(c, http.StatusAccepted, formatInventorySourceResponse(source))
}

// formatInventorySourceResponse formats a source for JSON:API response
func formatInventorySourceResponse(source *models.AnsibleInventorySource) jsonapi.Resource[InventorySourceAttributes] {
	relationships := InventorySourceRelationships{
		Inventory: jsonapi.ToOne(source.InventoryID.String(), "ansible-inventories"),
	}
	if source.CredentialID != nil {
		r := jsonapi.ToOne(source.CredentialID.String(), "ansible-credentials")
		relationships.Credential = &r
	}

	// A cloud source ignores the filters an earlier release stored and accepts no new ones.
	instanceFilters := source.InstanceFilters
	if source.Type.IsCloud() {
		instanceFilters = ""
	}

	return jsonapi.Resource[InventorySourceAttributes]{
		ID:   source.ID.String(),
		Type: "inventory-sources",
		Attributes: InventorySourceAttributes{
			Name:                    source.Name,
			Description:             source.Description,
			SourceType:              string(source.Type),
			Config:                  source.Config,
			UpdateOnLaunch:          source.UpdateOnLaunch,
			UpdateCacheTimeout:      source.UpdateCacheTimeout,
			Overwrite:               source.Overwrite,
			OverwriteVars:           source.OverwriteVars,
			Verbosity:               source.Verbosity,
			SyncTimeout:             source.TimeoutSeconds,
			RunImageID:              levelrefs.UUIDString(source.RunImageID),
			IdentityBindingID:       levelrefs.UUIDString(source.IdentityBindingID),
			GroupByInstanceID:       source.GroupByInstanceID,
			GroupByRegion:           source.GroupByRegion,
			GroupByAvailabilityZone: source.GroupByAvailabilityZone,
			GroupByTag:              source.GroupByTag,
			HostnameVar:             source.HostnameVar,
			InstanceFilters:         instanceFilters,
			EnabledVar:              source.EnabledVar,
			EnabledValue:            source.EnabledValue,
			Status:                  string(source.Status),
			LastSyncAt:              jsonapi.FormatTimePtr(source.LastSyncAt),
			LastSyncError:           source.LastSyncError,
			LastSyncLog:             source.LastSyncLog,
			HostsCount:              source.HostsCount,
			Enabled:                 source.Enabled,
			CreatedAt:               jsonapi.FormatTime(source.CreatedAt),
			UpdatedAt:               jsonapi.FormatTime(source.UpdatedAt),
		},
		Relationships: relationships,
	}
}

// formatInventorySourcesResponse formats multiple sources for JSON:API response
func formatInventorySourcesResponse(sources []models.AnsibleInventorySource) []jsonapi.Resource[InventorySourceAttributes] {
	result := make([]jsonapi.Resource[InventorySourceAttributes], len(sources))
	for i := range sources {
		result[i] = formatInventorySourceResponse(&sources[i])
	}
	return result
}

// refuseSyncSchedule answers 400 for a non-empty sync-schedule: the attribute never started a sync
// and is no longer part of the resource; scheduled syncs are schedules of type inventory_source
// (the Schedules spec). An empty string or null is accepted and ignored, so a configuration that
// cleared it still applies.
func refuseSyncSchedule(c *gin.Context) bool {
	raw, ok := rawAttributes(c)["sync-schedule"]
	if !ok {
		return false
	}
	var value string
	if string(raw) == "null" || (json.Unmarshal(raw, &value) == nil && value == "") {
		return false
	}
	jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "sync-schedule is not accepted: create a schedule of type inventory_source for this source")
	return true
}

// refuseEnabledRuleType answers 422 at an enabled variable or value that is neither text nor null, which
// the binding would refuse without naming the attribute.
func refuseEnabledRuleType(c *gin.Context) bool {
	attributes := rawAttributes(c)
	for _, name := range []string{"enabled-var", "enabled-value"} {
		raw, ok := attributes[name]
		if !ok {
			continue
		}
		var value *string
		if json.Unmarshal(raw, &value) != nil {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", name, name+" must be text")
			return true
		}
	}
	return false
}

// rawAttributes reads the attributes of the request's document as they were sent, and puts the body
// back for the binding that follows. A body that is no such document has none.
func rawAttributes(c *gin.Context) map[string]json.RawMessage {
	body, err := c.GetRawData()
	if err != nil {
		return nil
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(body))
	var doc struct {
		Data struct {
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	return doc.Data.Attributes
}
