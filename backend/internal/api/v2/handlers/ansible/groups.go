// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"cmp"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// GroupHandler handles Ansible inventory group API endpoints
type GroupHandler struct {
	inventoryService *ansible.InventoryService
	inventoryRepo    *repository.AnsibleInventoryRepository
	authService      *auth.Service
	rbacService      *rbac.Service
}

// NewGroupHandler creates a new group handler
func NewGroupHandler(
	inventoryService *ansible.InventoryService,
	inventoryRepo *repository.AnsibleInventoryRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *GroupHandler {
	return &GroupHandler{
		inventoryService: inventoryService,
		inventoryRepo:    inventoryRepo,
		authService:      authService,
		rbacService:      rbacService,
	}
}

// authorizeGroup resolves the group's parent inventory and gates the caller against
// it (AUD-100). Returns the group and true when authorized; writes the JSON:API
// error and returns false otherwise.
func (h *GroupHandler) authorizeGroup(c *gin.Context, groupID uuid.UUID, write bool) (*models.AnsibleInventoryGroup, bool) {
	group, err := h.inventoryService.GetGroup(c.Request.Context(), groupID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Group not found")
		return nil, false
	}
	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), group.InventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return nil, false
	}
	if !authorizeInventoryResource(c, h.authService, h.rbacService, inventory, write, "Group not found") {
		return nil, false
	}
	return group, true
}

// authorizeInventoryByID loads the inventory named by the :id path param and gates
// the caller against it (used by the collection routes List/Create). AUD-100.
func (h *GroupHandler) authorizeInventoryByID(c *gin.Context, inventoryID uuid.UUID, write bool) bool {
	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), inventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return false
	}
	return authorizeInventoryResource(c, h.authService, h.rbacService, inventory, write, "Inventory not found")
}

// CreateGroupRequest represents the request to create a group
type CreateGroupRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name        string                    `json:"name" binding:"required"`
			Description string                    `json:"description"`
			Variables   models.InventoryVariables `json:"variables"`
		} `json:"attributes"`
		Relationships struct {
			Parent struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"parent,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data"`
}

// UpdateGroupRequest represents the request to update a group
type UpdateGroupRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name        *string                    `json:"name"`
			Description *string                    `json:"description"`
			Variables   *models.InventoryVariables `json:"variables"`
		} `json:"attributes"`
		Relationships struct {
			// Parent: null or an empty id moves the group to the top level.
			Parent jsonapi.RelationshipUpdate `json:"parent,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data"`
}

// List lists all groups in an inventory
// GET /api/v2/ansible/inventories/:id/groups
func (h *GroupHandler) List(c *gin.Context) {
	inventoryIDStr := c.Param("id")
	inventoryID, err := uuid.Parse(inventoryIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	if !h.authorizeInventoryByID(c, inventoryID, false) {
		return
	}

	groups, total, err := h.inventoryService.ListGroups(c.Request.Context(), inventoryID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list groups")
		return
	}

	synced, err := h.inventoryService.SyncedGroups(c.Request.Context(), inventoryID, groups...)
	if err != nil {
		logger.Errorf("Listing the groups of inventory %s: %v", inventoryID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list groups")
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, formatGroupsResponse(groups, synced), jsonapi.NewPaginationMeta(page, perPage, total))
}

// Create creates a new group in an inventory
// POST /api/v2/ansible/inventories/:id/groups
func (h *GroupHandler) Create(c *gin.Context) {
	inventoryIDStr := c.Param("id")
	inventoryID, err := uuid.Parse(inventoryIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	if !h.authorizeInventoryByID(c, inventoryID, true) {
		return
	}

	var req CreateGroupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != "ansible-groups" {
		jsonapi.WriteWrongType(c, "ansible-groups", req.Data.Type)
		return
	}

	var parentID *uuid.UUID
	if req.Data.Relationships.Parent.Data != nil {
		pid, err := uuid.Parse(req.Data.Relationships.Parent.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid parent group ID")
			return
		}
		parentID = &pid
	}

	group, err := h.inventoryService.CreateGroup(
		c.Request.Context(),
		inventoryID,
		req.Data.Attributes.Name,
		req.Data.Attributes.Description,
		req.Data.Attributes.Variables,
		parentID,
	)
	if err != nil {
		writeInventoryWriteError(c, err, "Group not found")
		return
	}

	h.writeGroup(c, http.StatusCreated, group)
}

// Get retrieves a group by ID
// GET /api/v2/ansible/groups/:id
func (h *GroupHandler) Get(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid group ID")
		return
	}

	group, ok := h.authorizeGroup(c, id, false)
	if !ok {
		return
	}

	h.writeGroup(c, http.StatusOK, group)
}

// Update updates a group
// PATCH /api/v2/ansible/groups/:id
func (h *GroupHandler) Update(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid group ID")
		return
	}

	if _, ok := h.authorizeGroup(c, id, true); !ok {
		return
	}

	var req UpdateGroupRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != "ansible-groups" {
		jsonapi.WriteWrongType(c, "ansible-groups", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, id) {
		return
	}

	var parentID *uuid.UUID
	parent := req.Data.Relationships.Parent
	if parent.Names() {
		pid, err := uuid.Parse(parent.Data.Value.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid parent group ID")
			return
		}
		parentID = &pid
	}

	group, err := h.inventoryService.UpdateGroup(
		c.Request.Context(),
		id,
		req.Data.Attributes.Name,
		req.Data.Attributes.Description,
		req.Data.Attributes.Variables,
		parentID,
		parent.Clears(),
	)
	if err != nil {
		writeInventoryWriteError(c, err, "Group not found")
		return
	}

	h.writeGroup(c, http.StatusOK, group)
}

// Delete deletes a group
// DELETE /api/v2/ansible/groups/:id
func (h *GroupHandler) Delete(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid group ID")
		return
	}

	if _, ok := h.authorizeGroup(c, id, true); !ok {
		return
	}

	if err := h.inventoryService.DeleteGroup(c.Request.Context(), id); err != nil {
		writeInventoryWriteError(c, err, "Group not found")
		return
	}

	c.Status(http.StatusNoContent)
}

// writeGroup answers with the group and what the inventory's syncs set on it.
func (h *GroupHandler) writeGroup(c *gin.Context, status int, group *models.AnsibleInventoryGroup) {
	synced, err := h.inventoryService.SyncedGroups(c.Request.Context(), group.InventoryID, *group)
	if err != nil {
		logger.Errorf("Reading what the syncs set on group %s: %v", group.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the group")
		return
	}
	jsonapi.WriteDocument(c, status, formatGroupResponse(group, synced[group.ID]))
}

// formatGroupResponse formats a group for JSON:API response
func formatGroupResponse(group *models.AnsibleInventoryGroup, synced ansible.SyncedGroup) jsonapi.Resource[GroupAttributes] {
	hosts := make([]jsonapi.ResourceID, len(group.HostIDs))
	for i, id := range group.HostIDs {
		hosts[i] = jsonapi.ResourceID{ID: id.String(), Type: "ansible-hosts"}
	}

	children := make([]jsonapi.ResourceID, 0, len(group.Children)+len(synced.ChildIDs))
	listed := make(map[uuid.UUID]bool, cap(children))
	addChild := func(id uuid.UUID) {
		if !listed[id] {
			listed[id] = true
			children = append(children, jsonapi.ResourceID{ID: id.String(), Type: "ansible-groups"})
		}
	}
	for i := range group.Children {
		addChild(group.Children[i].ID)
	}
	for _, id := range synced.ChildIDs {
		addChild(id)
	}

	relationships := GroupRelationships{
		Inventory: jsonapi.ToOne(group.InventoryID.String(), "ansible-inventories"),
		Hosts:     jsonapi.ManyRelationship{Data: hosts},
		Children:  jsonapi.ManyRelationship{Data: children},
	}
	if parent := cmp.Or(group.ParentID, synced.ParentID); parent != nil {
		r := jsonapi.ToOne(parent.String(), "ansible-groups")
		relationships.Parent = &r
	}

	return jsonapi.Resource[GroupAttributes]{
		ID:   group.ID.String(),
		Type: "ansible-groups",
		Attributes: GroupAttributes{
			Name:                   group.Name,
			Description:            group.Description,
			Variables:              shownVariables(group.Variables),
			SyncedVariables:        synced.Variables,
			VariablesDisplay:       displayVariables(group.Variables),
			SyncedVariablesDisplay: displayVariables(synced.Variables),
			CreatedAt:              jsonapi.FormatTime(group.CreatedAt),
			UpdatedAt:              jsonapi.FormatTime(group.UpdatedAt),
		},
		Relationships: relationships,
	}
}

// formatGroupsResponse formats multiple groups for JSON:API response
func formatGroupsResponse(groups []models.AnsibleInventoryGroup, synced map[uuid.UUID]ansible.SyncedGroup) []jsonapi.Resource[GroupAttributes] {
	result := make([]jsonapi.Resource[GroupAttributes], len(groups))
	for i, group := range groups {
		result[i] = formatGroupResponse(&group, synced[group.ID])
	}
	return result
}
