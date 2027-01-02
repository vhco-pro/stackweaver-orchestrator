// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// HostHandler handles Ansible inventory host API endpoints
type HostHandler struct {
	inventoryService *ansible.InventoryService
	inventoryRepo    *repository.AnsibleInventoryRepository
	authService      *auth.Service
	rbacService      *rbac.Service
}

// NewHostHandler creates a new host handler
func NewHostHandler(
	inventoryService *ansible.InventoryService,
	inventoryRepo *repository.AnsibleInventoryRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *HostHandler {
	return &HostHandler{
		inventoryService: inventoryService,
		inventoryRepo:    inventoryRepo,
		authService:      authService,
		rbacService:      rbacService,
	}
}

// authorizeHost resolves the host's parent inventory and gates the caller against
// it (AUD-100). Returns the host and true when authorized; writes the JSON:API
// error and returns false otherwise (404 host/inventory not found, else the
// authorizeInventoryResource verdict).
func (h *HostHandler) authorizeHost(c *gin.Context, hostID uuid.UUID, write bool) (*models.AnsibleInventoryHost, bool) {
	host, err := h.inventoryService.GetHost(c.Request.Context(), hostID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Host not found")
		return nil, false
	}
	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), host.InventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return nil, false
	}
	if !authorizeInventoryResource(c, h.authService, h.rbacService, inventory, write, "Host not found") {
		return nil, false
	}
	return host, true
}

// authorizeInventoryByID loads the inventory named by the :id path param and gates
// the caller against it (used by the collection routes List/Create). AUD-100.
func (h *HostHandler) authorizeInventoryByID(c *gin.Context, inventoryID uuid.UUID, write bool) bool {
	inventory, err := h.inventoryService.GetInventory(c.Request.Context(), inventoryID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return false
	}
	return authorizeInventoryResource(c, h.authService, h.rbacService, inventory, write, "Inventory not found")
}

// hostPortMember is the port attribute of a write. A value that is neither an integer nor null
// does not end the decode, so the refusal can answer 422 and name the attribute while malformed
// JSON still answers 400.
type hostPortMember struct {
	jsonapi.Nullable[int]
	notInt bool
}

func (m *hostPortMember) UnmarshalJSON(data []byte) error {
	m.notInt = m.Nullable.UnmarshalJSON(data) != nil
	return nil
}

// accepted writes a 422 and returns false when the value is neither an integer nor null.
func (m *hostPortMember) accepted(c *gin.Context) bool {
	if m.notInt {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "port", "port must be an integer from 1 to 65535 or null")
		return false
	}
	return true
}

// CreateHostRequest represents the request to create a host
type CreateHostRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name        string                    `json:"name" binding:"required"`
			Description string                    `json:"description"`
			Hostname    string                    `json:"hostname"`
			Port        hostPortMember            `json:"port"`
			Variables   models.InventoryVariables `json:"variables"`
			Enabled     *bool                     `json:"enabled"`
		} `json:"attributes"`
	} `json:"data"`
}

// UpdateHostRequest represents the request to update a host
type UpdateHostRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name        *string                    `json:"name"`
			Description *string                    `json:"description"`
			Hostname    *string                    `json:"hostname"`
			Port        hostPortMember             `json:"port"`
			Variables   *models.InventoryVariables `json:"variables"`
			Enabled     *bool                      `json:"enabled"`
		} `json:"attributes"`
	} `json:"data"`
}

// hostMembershipProbe reads group membership sent as a host attribute. A host is not a member of a
// group through its own attributes: membership has its own route, so a host write naming groups is
// refused rather than saved without them (#346). It is read apart from the request structs so the
// API reference does not list group_ids as a host attribute.
type hostMembershipProbe struct {
	Data struct {
		Attributes struct {
			GroupIDs     json.RawMessage `json:"group_ids"`
			GroupIDsDash json.RawMessage `json:"group-ids"`
		} `json:"attributes"`
	} `json:"data"`
}

const hostMembershipDetail = "group membership is not a host attribute; add a host to a group with " +
	"POST /api/v2/ansible/hosts/:id/groups/:group_id and remove it with DELETE on the same path"

// bindHostWrite binds a host create or update document into req. On a body that cannot be bound, or
// one that names groups, it writes the 400 itself and returns false.
func bindHostWrite(c *gin.Context, req any) bool {
	if err := c.ShouldBindBodyWith(req, binding.JSON); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return false
	}
	var probe hostMembershipProbe
	if err := c.ShouldBindBodyWith(&probe, binding.JSON); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return false
	}
	sent := ""
	switch attrs := probe.Data.Attributes; {
	case attrs.GroupIDs != nil:
		sent = "group_ids"
	case attrs.GroupIDsDash != nil:
		sent = "group-ids"
	default:
		return true
	}
	jsonapi.WritePointedErrors(c, http.StatusBadRequest, jsonapi.TitleBadRequest,
		jsonapi.PointedDetail{Pointer: attributePointer(sent), Detail: hostMembershipDetail})
	return false
}

// List lists all hosts in an inventory
// GET /api/v2/ansible/inventories/:id/hosts
func (h *HostHandler) List(c *gin.Context) {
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

	hosts, total, err := h.inventoryService.ListHosts(c.Request.Context(), inventoryID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list hosts")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formatHostsResponse(hosts), jsonapi.NewPaginationMeta(page, perPage, total))
}

// Create creates a new host in an inventory
// POST /api/v2/ansible/inventories/:id/hosts
func (h *HostHandler) Create(c *gin.Context) {
	inventoryIDStr := c.Param("id")
	inventoryID, err := uuid.Parse(inventoryIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	if !h.authorizeInventoryByID(c, inventoryID, true) {
		return
	}

	var req CreateHostRequest
	if !bindHostWrite(c, &req) {
		return
	}
	if req.Data.Type != "ansible-hosts" {
		jsonapi.WriteWrongType(c, "ansible-hosts", req.Data.Type)
		return
	}
	if !req.Data.Attributes.Port.accepted(c) {
		return
	}

	var port *int
	if p := req.Data.Attributes.Port; p.Present && !p.Null {
		port = &p.Value
	}

	enabled := true
	if req.Data.Attributes.Enabled != nil {
		enabled = *req.Data.Attributes.Enabled
	}

	host, err := h.inventoryService.CreateHost(
		c.Request.Context(),
		inventoryID,
		req.Data.Attributes.Name,
		req.Data.Attributes.Description,
		req.Data.Attributes.Hostname,
		port,
		req.Data.Attributes.Variables,
		enabled,
	)
	if err != nil {
		writeInventoryWriteError(c, err, "Host not found")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatHostResponse(host))
}

// Get retrieves a host by ID
// GET /api/v2/ansible/hosts/:id
func (h *HostHandler) Get(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid host ID")
		return
	}

	host, ok := h.authorizeHost(c, id, false)
	if !ok {
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatHostResponse(host))
}

// Update updates a host
// PATCH /api/v2/ansible/hosts/:id
func (h *HostHandler) Update(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid host ID")
		return
	}

	if _, ok := h.authorizeHost(c, id, true); !ok {
		return
	}

	var req UpdateHostRequest
	if !bindHostWrite(c, &req) {
		return
	}
	if req.Data.Type != "ansible-hosts" {
		jsonapi.WriteWrongType(c, "ansible-hosts", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, id) {
		return
	}
	if !req.Data.Attributes.Port.accepted(c) {
		return
	}

	var port *int
	clearPort := false
	if p := req.Data.Attributes.Port; p.Present {
		if p.Null {
			clearPort = true
		} else {
			port = &p.Value
		}
	}

	host, err := h.inventoryService.UpdateHost(
		c.Request.Context(),
		id,
		req.Data.Attributes.Name,
		req.Data.Attributes.Description,
		req.Data.Attributes.Hostname,
		port,
		req.Data.Attributes.Variables,
		req.Data.Attributes.Enabled,
		clearPort,
	)
	if err != nil {
		writeInventoryWriteError(c, err, "Host not found")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatHostResponse(host))
}

// Delete deletes a host
// DELETE /api/v2/ansible/hosts/:id
func (h *HostHandler) Delete(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid host ID")
		return
	}

	if _, ok := h.authorizeHost(c, id, true); !ok {
		return
	}

	if err := h.inventoryService.DeleteHost(c.Request.Context(), id); err != nil {
		writeInventoryWriteError(c, err, "Host not found")
		return
	}

	c.Status(http.StatusNoContent)
}

// AddToGroup adds a host to a group
// POST /api/v2/ansible/hosts/:id/groups/:group_id
func (h *HostHandler) AddToGroup(c *gin.Context) {
	hostIDStr := c.Param("id")
	hostID, err := uuid.Parse(hostIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid host ID")
		return
	}

	groupIDStr := c.Param("group_id")
	groupID, err := uuid.Parse(groupIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid group ID")
		return
	}

	if !h.authorizeHostGroup(c, hostID, groupID) {
		return
	}

	if err := h.inventoryService.AddHostToGroup(c.Request.Context(), hostID, groupID); err != nil {
		writeHostGroupError(c, err)
		return
	}

	c.Status(http.StatusNoContent)
}

// RemoveFromGroup removes a host from a group
// DELETE /api/v2/ansible/hosts/:id/groups/:group_id
func (h *HostHandler) RemoveFromGroup(c *gin.Context) {
	hostIDStr := c.Param("id")
	hostID, err := uuid.Parse(hostIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid host ID")
		return
	}

	groupIDStr := c.Param("group_id")
	groupID, err := uuid.Parse(groupIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid group ID")
		return
	}

	if !h.authorizeHostGroup(c, hostID, groupID) {
		return
	}

	if err := h.inventoryService.RemoveHostFromGroup(c.Request.Context(), hostID, groupID); err != nil {
		writeHostGroupError(c, err)
		return
	}

	c.Status(http.StatusNoContent)
}

// authorizeHostGroup gates a host-group membership change (AUD-100). The caller
// needs write on the host's inventory, and the group must belong to that same
// inventory. Authorizing the host alone let a caller with write on their own host
// inject it into (or remove it from) another tenant's group by naming that
// group's UUID. A group outside the host's inventory answers 404 exactly like a
// missing group, so the endpoint is not an existence oracle for foreign groups.
func (h *HostHandler) authorizeHostGroup(c *gin.Context, hostID, groupID uuid.UUID) bool {
	host, ok := h.authorizeHost(c, hostID, true)
	if !ok {
		return false
	}
	group, err := h.inventoryService.GetGroup(c.Request.Context(), groupID)
	if err != nil || group.InventoryID != host.InventoryID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Group not found")
		return false
	}
	return true
}

// writeInventoryRefusal answers a write the inventory service refused because of what its
// inventory is, with 409 and the service's sentence, and reports whether it did. A constructed
// inventory takes its hosts and groups from its build alone (ansible.ErrConstructedInventory); a
// VCS inventory takes them from its repository file (ansible.ErrVCSInventory). The request is well
// formed; it conflicts with the inventory. Every host, group and source route that can add, attach,
// move, rename or change a row asks this before its other error mapping.
func writeInventoryRefusal(c *gin.Context, err error) bool {
	if !errors.Is(err, ansible.ErrConstructedInventory) && !errors.Is(err, ansible.ErrVCSInventory) {
		return false
	}
	jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, err.Error())
	return true
}

// writeHostGroupError maps a host-group association error to its response. The
// repository's cross-inventory guard backs up authorizeHostGroup, so it answers
// with the same 404.
func writeHostGroupError(c *gin.Context, err error) {
	writeInventoryWriteError(c, err, "Host or group not found")
}

// CodeInventoryBusy is the JSON:API error code of the 409 a hand write answers when it could not take
// the inventory's locks within its bound. No other 409 carries it, so a client retries only this one
// (#1165, D2).
const CodeInventoryBusy = "inventory-busy"

// writeVariablesNotStorable answers 422 for a hand write whose variables hold a number the database
// cannot store (#1274, D3), and reports whether it did.
func writeVariablesNotStorable(c *gin.Context, err error) bool {
	if !errors.Is(err, ansible.ErrVariablesNotStorable) {
		return false
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "data.attributes.variables holds a number outside the range the database can store")
	return true
}

// writeInventoryWriteError answers a failed hand write of a host, group or membership (#1165, D2): a
// constructed inventory's refusal and a busy inventory are 409, as is a name the inventory already
// has; a host or group removed meanwhile, or a group of another inventory, is 404; a parent the group
// may not name is 400; variables holding a number the database cannot store are 422; anything else is 500.
func writeInventoryWriteError(c *gin.Context, err error, notFound string) {
	var duplicate *ansible.DuplicateNameError
	switch {
	case writeInventoryRefusal(c, err):
	case writeVariablesNotStorable(c, err):
	case errors.Is(err, repository.ErrInventoryBusy):
		// The code tells a client this 409 is the one to retry (R-5 F-09).
		jsonapi.WriteCodedError(c, http.StatusConflict, CodeInventoryBusy, jsonapi.TitleConflict, repository.ErrInventoryBusy.Error())
	case errors.As(err, &duplicate):
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, duplicate.Error())
	case errors.Is(err, repository.ErrHostGroupInventoryMismatch):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Group not found")
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", notFound)
	case len(ansible.RefusedFields(err)) > 0:
		refusal := ansible.RefusedFields(err)[0]
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refusal.Field, refusal.Detail)
	case errors.Is(err, ansible.ErrInvalidInput):
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
	default:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
	}
}

// shownVariables is a row's variables as the API shows them: a stored SQL NULL, which GORM reads as a
// nil map, is an empty object.
func shownVariables(variables models.InventoryVariables) models.InventoryVariables {
	if variables == nil {
		return models.InventoryVariables{}
	}
	return variables
}

// displayVariables is the text of each variable, for a reader: numbers exact, Ansible's markers left out.
func displayVariables(variables models.InventoryVariables) map[string]string {
	display := make(map[string]string, len(variables))
	for name, value := range variables {
		display[name] = ansible.InventoryVariableDisplayText(value)
	}
	return display
}

// formatHostResponse formats a host for JSON:API response
func formatHostResponse(host *models.AnsibleInventoryHost) jsonapi.Resource[HostAttributes] {
	groups := make([]jsonapi.ResourceID, len(host.Groups))
	for i, group := range host.Groups {
		groups[i] = jsonapi.ResourceID{ID: group.ID.String(), Type: "ansible-groups"}
	}

	var enabledBySource jsonapi.Relationship
	if host.EnabledBySourceID != nil {
		enabledBySource = jsonapi.ToOne(host.EnabledBySourceID.String(), "inventory-sources")
	}

	return jsonapi.Resource[HostAttributes]{
		ID:   host.ID.String(),
		Type: "ansible-hosts",
		Attributes: HostAttributes{
			Name:             host.Name,
			Description:      host.Description,
			Hostname:         host.Hostname,
			Port:             host.Port,
			Variables:        shownVariables(host.Variables),
			VariablesDisplay: displayVariables(host.Variables),
			Enabled:          host.Enabled,
			CreatedAt:        jsonapi.FormatTime(host.CreatedAt),
			UpdatedAt:        jsonapi.FormatTime(host.UpdatedAt),
		},
		Relationships: HostRelationships{
			Inventory:       jsonapi.ToOne(host.InventoryID.String(), "ansible-inventories"),
			Groups:          jsonapi.ManyRelationship{Data: groups},
			EnabledBySource: enabledBySource,
		},
	}
}

// formatHostsResponse formats multiple hosts for JSON:API response
func formatHostsResponse(hosts []models.AnsibleInventoryHost) []jsonapi.Resource[HostAttributes] {
	result := make([]jsonapi.Resource[HostAttributes], len(hosts))
	for i, host := range hosts {
		result[i] = formatHostResponse(&host)
	}
	return result
}
