// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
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
	group, err := h.inventoryService.GetGroup(groupID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Group not found")
		return nil, false
	}
	inventory, err := h.inventoryService.GetInventory(group.InventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return nil, false
	}
	if !authorizeInventoryResource(c, h.authService, h.rbacService, inventory, write) {
		return nil, false
	}
	return group, true
}

// authorizeInventoryByID loads the inventory named by the :id path param and gates
// the caller against it (used by the collection routes List/Create). AUD-100.
func (h *GroupHandler) authorizeInventoryByID(c *gin.Context, inventoryID uuid.UUID, write bool) bool {
	inventory, err := h.inventoryService.GetInventory(inventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return false
	}
	return authorizeInventoryResource(c, h.authService, h.rbacService, inventory, write)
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
		Type       string `json:"type"`
		Attributes struct {
			Name        *string                    `json:"name"`
			Description *string                    `json:"description"`
			Variables   *models.InventoryVariables `json:"variables"`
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

	groups, total, err := h.inventoryService.ListGroups(inventoryID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list groups")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formatGroupsResponse(groups), jsonapi.NewPaginationMeta(page, perPage, total))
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
	if writeInventoryRefusal(c, err) {
		return
	}
	if errors.Is(err, ansible.ErrInvalidInput) {
		// A parent the group may not name: a group of another inventory and one that does not
		// exist get this same answer (InventoryService.checkParentGroup).
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatGroupResponse(group))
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

	jsonapi.WriteDocument(c, http.StatusOK, formatGroupResponse(group))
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

	var parentID *uuid.UUID
	if req.Data.Relationships.Parent.Data != nil {
		pid, err := uuid.Parse(req.Data.Relationships.Parent.Data.ID)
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
		false, // Don't clear parent unless explicitly requested
	)
	if writeInventoryRefusal(c, err) {
		return
	}
	if errors.Is(err, ansible.ErrInvalidInput) {
		// As on create: the one answer for a parent the group may not name.
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatGroupResponse(group))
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

	if err := h.inventoryService.DeleteGroup(id); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	c.Status(http.StatusNoContent)
}

// formatGroupResponse formats a group for JSON:API response
func formatGroupResponse(group *models.AnsibleInventoryGroup) jsonapi.Resource[GroupAttributes] {
	hosts := make([]jsonapi.ResourceID, len(group.Hosts))
	for i, host := range group.Hosts {
		hosts[i] = jsonapi.ResourceID{ID: host.ID.String(), Type: "ansible-hosts"}
	}

	children := make([]jsonapi.ResourceID, len(group.Children))
	for i, child := range group.Children {
		children[i] = jsonapi.ResourceID{ID: child.ID.String(), Type: "ansible-groups"}
	}

	relationships := GroupRelationships{
		Inventory: jsonapi.ToOne(group.InventoryID.String(), "ansible-inventories"),
		Hosts:     jsonapi.ManyRelationship{Data: hosts},
		Children:  jsonapi.ManyRelationship{Data: children},
	}
	if group.ParentID != nil {
		r := jsonapi.ToOne(group.ParentID.String(), "ansible-groups")
		relationships.Parent = &r
	}

	return jsonapi.Resource[GroupAttributes]{
		ID:   group.ID.String(),
		Type: "ansible-groups",
		Attributes: GroupAttributes{
			Name:        group.Name,
			Description: group.Description,
			Variables:   group.Variables,
			CreatedAt:   jsonapi.FormatTime(group.CreatedAt),
			UpdatedAt:   jsonapi.FormatTime(group.UpdatedAt),
		},
		Relationships: relationships,
	}
}

// formatGroupsResponse formats multiple groups for JSON:API response
func formatGroupsResponse(groups []models.AnsibleInventoryGroup) []jsonapi.Resource[GroupAttributes] {
	result := make([]jsonapi.Resource[GroupAttributes], len(groups))
	for i, group := range groups {
		result[i] = formatGroupResponse(&group)
	}
	return result
}
