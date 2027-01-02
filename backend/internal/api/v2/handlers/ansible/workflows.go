// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// WorkflowHandler handles Ansible workflow template endpoints
type WorkflowHandler struct {
	workflowRepo *repository.AnsibleWorkflowRepository
	orgRepo      *repository.OrganizationRepository
	projectRepo  *repository.ProjectRepository
	authService  *auth.Service
	rbacService  *rbac.Service
	// engine executes workflow runs, and owns the rule for what a workflow, a node and an edge
	// may name. Every write asks it, so it is required.
	engine *ansible.WorkflowEngineService
}

// NewWorkflowHandler creates a new WorkflowHandler
func NewWorkflowHandler(
	workflowRepo *repository.AnsibleWorkflowRepository,
	orgRepo *repository.OrganizationRepository,
	projectRepo *repository.ProjectRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	engine *ansible.WorkflowEngineService,
) *WorkflowHandler {
	return &WorkflowHandler{
		workflowRepo: workflowRepo,
		orgRepo:      orgRepo,
		projectRepo:  projectRepo,
		authService:  authService,
		rbacService:  rbacService,
		engine:       engine,
	}
}

// checkWorkflowPermission reports whether the user holds permission on the workflow. A workflow
// keeps no project once its project is deleted, so its organization's access decides then.
func (h *WorkflowHandler) checkWorkflowPermission(ctx context.Context, userID uuid.UUID, workflow *models.AnsibleWorkflow, permission rbac.Permission) (bool, error) {
	return checkWorkflowPermission(ctx, h.rbacService, userID, workflow, permission)
}

// checkWorkflowPermission checks a permission on the workflow's project, or on its organization when
// it belongs to none.
func checkWorkflowPermission(ctx context.Context, service *rbac.Service, userID uuid.UUID, workflow *models.AnsibleWorkflow, permission rbac.Permission) (bool, error) {
	if workflow.ProjectID == uuid.Nil {
		return service.CheckOrgAnsiblePermission(ctx, userID, workflow.OrganizationID, permission)
	}
	return service.CheckAnsibleResourcePermission(ctx, userID, rbac.ResourceTypeAnsibleJobTemplate, workflow.ID.String(), permission, &workflow.ProjectID)
}

// ============================================================================
// Request/Response types
// ============================================================================

type CreateWorkflowRequest struct {
	Data *struct {
		Type       string `json:"type" doc:"Send ansible-workflows. A missing or different type returns 400."`
		Attributes struct {
			Name                 string `json:"name" doc:"Required. Supply a nonblank workflow name."`
			Description          string `json:"description"`
			AllowSimultaneous    bool   `json:"allow-simultaneous"`
			AskVariablesOnLaunch bool   `json:"ask-variables-on-launch"`
			AskInventoryOnLaunch bool   `json:"ask-inventory-on-launch"`
			AskLimitOnLaunch     bool   `json:"ask-limit-on-launch"`
			ExtraVars            string `json:"extra-vars"`
			Limit                string `json:"limit"`
			SurveyEnabled        bool   `json:"survey-enabled"`
		} `json:"attributes"`
		Relationships struct {
			Project struct {
				Data *struct {
					ID string `json:"id"`
				} `json:"data"`
			} `json:"project"`
			Inventory struct {
				Data *struct {
					ID string `json:"id"`
				} `json:"data"`
			} `json:"inventory"`
		} `json:"relationships"`
	} `json:"data" binding:"required" doc:"Required. Omitting data or sending null returns 400."`
}

func (r *CreateWorkflowRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// UpdateWorkflowRequest is the PATCH document of a workflow. Every attribute is a pointer because
// absent and zero mean different things here: an attribute the document leaves out is not
// touched, one it carries is stored, the empty string and false included.
type UpdateWorkflowRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name                 *string `json:"name"`
			Description          *string `json:"description"`
			AllowSimultaneous    *bool   `json:"allow-simultaneous"`
			AskVariablesOnLaunch *bool   `json:"ask-variables-on-launch"`
			AskInventoryOnLaunch *bool   `json:"ask-inventory-on-launch"`
			AskLimitOnLaunch     *bool   `json:"ask-limit-on-launch"`
			ExtraVars            *string `json:"extra-vars"`
			Limit                *string `json:"limit"`
			SurveyEnabled        *bool   `json:"survey-enabled"`
		} `json:"attributes"`
	} `json:"data"`
}

// nodeWriteAttributes is what a request that creates a step says about it.
type nodeWriteAttributes struct {
	NodeType               string  `json:"node-type" doc:"Required. Omission returns 422. Use job_template, inventory_sync or approval."`
	Identifier             string  `json:"identifier" doc:"Required. A blank identifier returns 422."`
	PositionX              float64 `json:"position-x"`
	PositionY              float64 `json:"position-y"`
	ExtraVars              string  `json:"extra-vars"`
	Limit                  string  `json:"limit"`
	Tags                   string  `json:"tags"`
	SkipTags               string  `json:"skip-tags"`
	Verbosity              int     `json:"verbosity"`
	AllParentsMustConverge bool    `json:"all-parents-must-converge"`
	ApprovalTimeout        int     `json:"approval-timeout"`
	ApprovalMessage        string  `json:"approval-message"`
}

// nodeWriteRelationships is what a step names in a request that creates it.
type nodeWriteRelationships struct {
	JobTemplate struct {
		Data *struct {
			ID string `json:"id"`
		} `json:"data"`
	} `json:"job-template"`
	Inventory struct {
		Data *struct {
			ID string `json:"id"`
		} `json:"data"`
	} `json:"inventory"`
	Credential struct {
		Data *struct {
			ID string `json:"id"`
		} `json:"data"`
	} `json:"credential"`
	// InventorySource is the source an inventory_sync node syncs (#1057).
	InventorySource struct {
		Data *struct {
			ID string `json:"id"`
		} `json:"data"`
	} `json:"inventory-source"`
}

type CreateNodeRequest struct {
	Data *struct {
		Type          string                 `json:"type" doc:"Send ansible-workflow-nodes. A missing or different type returns 400."`
		Attributes    nodeWriteAttributes    `json:"attributes"`
		Relationships nodeWriteRelationships `json:"relationships"`
	} `json:"data" binding:"required" doc:"Required. Omitting data or sending null returns 400."`
}

func (r *CreateNodeRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// UpdateNodeRequest is the PATCH document of a workflow node, with the same pointer rule as
// UpdateWorkflowRequest. It carries the attributes a node can change after it is created; its
// type, identifier, approval settings and relationships are set by CreateNodeRequest only.
type UpdateNodeRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			PositionX              *float64 `json:"position-x"`
			PositionY              *float64 `json:"position-y"`
			ExtraVars              *string  `json:"extra-vars"`
			Limit                  *string  `json:"limit"`
			Tags                   *string  `json:"tags"`
			SkipTags               *string  `json:"skip-tags"`
			Verbosity              *int     `json:"verbosity"`
			AllParentsMustConverge *bool    `json:"all-parents-must-converge"`
		} `json:"attributes"`
		Relationships struct {
			// InventorySource replaces the source of an inventory_sync node. Left out, the source
			// stays; with null data it is refused, since such a node needs one (#1057).
			InventorySource *struct {
				Data *struct {
					ID string `json:"id"`
				} `json:"data"`
			} `json:"inventory-source"`
		} `json:"relationships"`
	} `json:"data"`
}

// nodeSourceModeProbe reads a playbook source mode sent with a node. A node has none: its job runs the
// playbook with the playbook's own mode, so a write naming one is refused rather than saved without it
// (#725). It is read apart from the request structs so the API reference does not list source-mode as a
// node attribute.
type nodeSourceModeProbe struct {
	Data struct {
		Attributes struct {
			SourceMode json.RawMessage `json:"source-mode"`
		} `json:"attributes"`
	} `json:"data"`
}

const nodeSourceModeDetail = "source-mode is not a workflow node attribute; a node's job runs the playbook with the playbook's own source mode"

// bindNodeWrite binds a node update document into req. On a body that cannot be bound, or one
// that names a source mode, it writes the 400 itself and returns false.
func bindNodeWrite(c *gin.Context, req any) bool {
	var probe nodeSourceModeProbe
	for _, into := range []any{req, &probe} {
		if err := c.ShouldBindBodyWith(into, binding.JSON); err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
			return false
		}
	}
	return nodeSourceModeAccepted(c, probe)
}

// bindWithProbe binds the request document into req and reads the same bytes into probe, for members the
// API reference does not list. It writes the refusal itself and returns false.
func bindWithProbe(c *gin.Context, req jsonapi.TypedDocument, resourceType string, probe any) bool {
	var body bytes.Buffer
	originalBody := c.Request.Body
	c.Request.Body = io.NopCloser(io.TeeReader(originalBody, &body))
	bound := jsonapi.BindDocument(c, req, resourceType)
	c.Request.Body = originalBody
	if !bound {
		return false
	}
	if err := json.NewDecoder(&body).Decode(probe); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return false
	}
	return true
}

func nodeSourceModeAccepted(c *gin.Context, probe nodeSourceModeProbe) bool {
	if probe.Data.Attributes.SourceMode == nil {
		return true
	}
	jsonapi.WritePointedErrors(c, http.StatusBadRequest, jsonapi.TitleBadRequest,
		jsonapi.PointedDetail{Pointer: attributePointer("source-mode"), Detail: nodeSourceModeDetail})
	return false
}

// Sentences of the inventory-source rules of a node (#1057).
const (
	errNodeSourceRequired   = "inventory-source is required for inventory_sync nodes"
	errNodeSourceNotAllowed = "inventory-source applies only to inventory_sync nodes"
)

// errExtraVarsNotObject is the answer to an `extra-vars` attribute that is not a JSON object. Its
// text is the detail of the 400 the caller reads.
var errExtraVarsNotObject = errors.New("extra-vars must be a JSON object")

// errWorkflowChanged is a write whose check no longer covers the workflow it would be stored in.
var errWorkflowChanged = errors.New("the workflow changed while the request was checked. Try again")

// extraVarsColumn turns the `extra-vars` attribute, a JSON object travelling as a string, into
// the value its jsonb column stores. The empty string clears the variables: it becomes the empty
// object, which is what a row created without any holds.
//
// Anything else must decode to a JSON object. The raw text is kept for the JSONB column.
func extraVarsColumn(attr string) (datatypes.JSON, models.ExtraVariables, error) {
	if attr == "" {
		return datatypes.JSON("{}"), nil, nil
	}
	var object models.ExtraVariables
	if err := object.UnmarshalJSON([]byte(attr)); err != nil || object == nil {
		return nil, nil, errExtraVarsNotObject
	}
	return datatypes.JSON(attr), object, nil
}

// extraVarsForWrite keeps the string attribute's JSON and checks it before any write.
func (h *WorkflowHandler) extraVarsForWrite(c *gin.Context, attr string) (datatypes.JSON, models.ExtraVariables, bool) {
	raw, vars, err := extraVarsColumn(attr)
	if err != nil {
		jsonapi.WritePointedErrors(c, http.StatusBadRequest, jsonapi.TitleBadRequest,
			jsonapi.PointedDetail{Pointer: attributePointer("extra-vars"), Detail: err.Error()})
		return nil, nil, false
	}
	if err := models.CheckStorable(h.workflowRepo.DB().WithContext(c.Request.Context()), models.InventoryVariables(vars)); err != nil {
		if !writeExtraVarsNotStorable(c, err) {
			apierror.Internal(c, "Checking extra variables", err)
		}
		return nil, nil, false
	}
	return raw, vars, true
}

// referentsAccepted answers the request when err, the result of checking what a row names, is
// not nil, and reports whether the handler may go on.
//
// The checks are the services' (for a workflow, a node or an edge the engine's
// CheckWorkflowReferents, CheckNodeReferents, CheckNodeOverrides and CreateEdge;
// for a job the job service's launch): the service is what later acts on a stored reference with no caller to authorize, so
// it owns the rule and applies the same one again at the point of use. A row the caller may not
// name is their input and answers 400 with the service's sentence, which is the same for a row
// of another organization and for one that does not exist. Anything else is the database's and
// answers 500 without its text.
func referentsAccepted(c *gin.Context, err error, failure string) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, ansible.ErrInvalidInput):
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
	default:
		apierror.Internal(c, failure, err)
	}
	return false
}

// promptsAccepted is referentsAccepted for the engine's checks of what a job template prompts for,
// which refuse values the request holds where pointer says.
func promptsAccepted(c *gin.Context, err error, pointer func(field string) string, failure string) bool {
	return !answeredRefusedFields(c, err, pointer) && referentsAccepted(c, err, failure)
}

type CreateEdgeRequest struct {
	Data *struct {
		Type       string `json:"type" doc:"Send ansible-workflow-edges. A missing or different type returns 400."`
		Attributes struct {
			Condition string `json:"condition"` // on_success, on_failure, always
		} `json:"attributes"`
		Relationships struct {
			SourceNode struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			} `json:"source-node"`
			TargetNode struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			} `json:"target-node"`
		} `json:"relationships"`
	} `json:"data" binding:"required" doc:"Required. Omitting data or sending null returns 400."`
}

func (r *CreateEdgeRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// ============================================================================
// Workflow CRUD
// ============================================================================

// List lists workflows for an organization
// GET /api/v2/organizations/:name/ansible/workflows
func (h *WorkflowHandler) List(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Organization not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list workflows in this organization")
		return
	}

	// This read page[number] into a variable named `offset` and converted in place, which
	// arrived at the right answer but had no upper bound on page[size] - so page[size]=100000
	// pulled the whole table in one request.
	page, limit := jsonapi.PageParams(c, 20, 100)
	offset := jsonapi.Offset(page, limit)

	workflows, total, err := h.workflowRepo.ListByOrganization(org.ID, limit, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to list workflows")
		return
	}

	data := make([]*WorkflowResource, len(workflows))
	for i, w := range workflows {
		data[i] = formatWorkflowResponse(&w)
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, limit, total))
}

// Create creates a new workflow
// POST /api/v2/organizations/:name/ansible/workflows
func (h *WorkflowHandler) Create(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Organization not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create workflows in this organization")
		return
	}

	var req CreateWorkflowRequest
	if !jsonapi.BindDocument(c, &req, "ansible-workflows") {
		return
	}

	// The model's `not null` is satisfied by the empty string, so the name is checked here.
	if strings.TrimSpace(req.Data.Attributes.Name) == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "name is required")
		return
	}
	extraVars, _, ok := h.extraVarsForWrite(c, req.Data.Attributes.ExtraVars)
	if !ok {
		return
	}

	workflow := &models.AnsibleWorkflow{
		OrganizationID:       org.ID,
		Name:                 req.Data.Attributes.Name,
		Description:          req.Data.Attributes.Description,
		AllowSimultaneous:    req.Data.Attributes.AllowSimultaneous,
		AskVariablesOnLaunch: req.Data.Attributes.AskVariablesOnLaunch,
		AskInventoryOnLaunch: req.Data.Attributes.AskInventoryOnLaunch,
		AskLimitOnLaunch:     req.Data.Attributes.AskLimitOnLaunch,
		ExtraVars:            extraVars,
		Limit:                req.Data.Attributes.Limit,
		SurveyEnabled:        req.Data.Attributes.SurveyEnabled,
	}

	if req.Data.Relationships.Project.Data != nil {
		projectID, err := uuid.Parse(req.Data.Relationships.Project.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid project ID")
			return
		}
		workflow.ProjectID = projectID
	} else {
		// No project relationship: fall back to the org's default project
		// (mirrors inventory creation). Without this the insert violates the
		// project foreign key.
		if org.DefaultProjectID == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "A project relationship is required (no default project exists)")
			return
		}
		workflow.ProjectID = *org.DefaultProjectID
	}

	if req.Data.Relationships.Inventory.Data != nil {
		inventoryID, err := uuid.Parse(req.Data.Relationships.Inventory.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid inventory ID")
			return
		}
		workflow.InventoryID = &inventoryID
	}

	// The permission check above is about the organization in the URL. It says nothing about
	// the project and the inventory the document names, which must be that organization's too:
	// the workflow's own permissions are derived from its project.
	if !referentsAccepted(c, h.engine.CheckWorkflowReferents(c.Request.Context(), workflow), "Failed to create workflow") {
		return
	}

	if workflow.InventoryID != nil &&
		!namedInventoryAccepted(c, h.workflowRepo.DB(), h.rbacService, user.ID, org.ID, workflow.ProjectID, *workflow.InventoryID, "") {
		return
	}

	if answeredRefusedFields(c, ansible.CheckLimitLength(workflow.Limit), attributePointer) {
		return
	}

	workflow.CreatedBy = &user.ID

	if err := h.workflowRepo.Create(workflow); err != nil {
		if apierror.ProjectNotFound(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to create workflow")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatWorkflowResponse(workflow))
}

// Get retrieves a workflow by ID
// GET /api/v2/ansible/workflows/:id
func (h *WorkflowHandler) Get(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid workflow ID")
		return
	}

	stored, err := h.workflowRepo.ReadGraph(c.Request.Context(), id)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Workflow not found")
		return
	}
	workflow := stored.Workflow

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateRead)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to view this workflow", "Workflow not found")
		return
	}

	permissions, err := h.workflowPermissions(c.Request.Context(), user.ID, workflow)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return
	}
	writeWorkflowGraph(c, stored, permissions)
}

// workflowPermissions is what the caller may do with the workflow.
func (h *WorkflowHandler) workflowPermissions(ctx context.Context, userID uuid.UUID, workflow *models.AnsibleWorkflow) (*WorkflowPermissions, error) {
	var held WorkflowPermissions
	for permission, into := range map[rbac.Permission]*bool{
		rbac.PermissionAnsibleJobTemplateWrite: &held.CanUpdate,
		rbac.PermissionAnsibleJobExecute:       &held.CanLaunch,
	} {
		allowed, err := h.checkWorkflowPermission(ctx, userID, workflow, permission)
		if err != nil {
			return nil, err
		}
		*into = allowed
	}
	return &held, nil
}

// writeWorkflowGraph answers with the workflow, its steps and links, what the caller may do with it, and
// the revision a save of the whole graph names.
func writeWorkflowGraph(c *gin.Context, stored *repository.StoredWorkflowGraph, permissions *WorkflowPermissions) {
	workflow, edges := stored.Workflow, stored.Edges
	response := formatWorkflowResponse(workflow)
	response.Attributes.GraphRevision = ansible.GraphRevision(workflow.Nodes, edges)
	response.Attributes.Permissions = permissions

	nodesData := make([]jsonapi.Resource[WorkflowNodeAttributes], len(workflow.Nodes))
	for i := range workflow.Nodes {
		node := &workflow.Nodes[i]
		nodesData[i] = formatNodeResponse(node)
		nodesData[i].Attributes.InventorySourceDeleted = node.InventorySourceID != nil && !stored.Sources[*node.InventorySourceID]
	}
	response.Relationships.Nodes = &WorkflowNodesRelationship{Data: nodesData}

	edgesData := make([]jsonapi.Resource[WorkflowEdgeAttributes], len(edges))
	for i := range edges {
		edgesData[i] = formatEdgeResponse(&edges[i])
	}
	response.Relationships.Edges = &WorkflowEdgesRelationship{Data: edgesData}

	jsonapi.WriteDocument(c, http.StatusOK, response)
}

// Update updates a workflow
// PATCH /api/v2/ansible/workflows/:id
func (h *WorkflowHandler) Update(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid workflow ID")
		return
	}

	workflow, err := h.workflowRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to update this workflow", "Workflow not found")
		return
	}

	var req UpdateWorkflowRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return
	}
	if req.Data.Type != "ansible-workflows" {
		jsonapi.WriteWrongType(c, "ansible-workflows", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, id) {
		return
	}

	// The two attributes that can be refused are checked before the lock is taken, so a refused
	// document leaves the row exactly as it was.
	attrs := req.Data.Attributes
	if attrs.Name != nil && strings.TrimSpace(*attrs.Name) == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "name must not be empty")
		return
	}
	columns := map[string]any{}
	var sentExtraVars models.ExtraVariables
	if attrs.ExtraVars != nil {
		raw, vars, ok := h.extraVarsForWrite(c, *attrs.ExtraVars)
		if !ok {
			return
		}
		columns["extra_vars"], sentExtraVars = raw, vars
	}
	if attrs.Name != nil {
		columns["name"] = *attrs.Name
	}
	if attrs.Description != nil {
		columns["description"] = *attrs.Description
	}
	if attrs.AllowSimultaneous != nil {
		columns["allow_simultaneous"] = *attrs.AllowSimultaneous
	}
	if attrs.AskVariablesOnLaunch != nil {
		columns["ask_variables_on_launch"] = *attrs.AskVariablesOnLaunch
	}
	if attrs.AskInventoryOnLaunch != nil {
		columns["ask_inventory_on_launch"] = *attrs.AskInventoryOnLaunch
	}
	if attrs.AskLimitOnLaunch != nil {
		columns["ask_limit_on_launch"] = *attrs.AskLimitOnLaunch
	}
	if attrs.Limit != nil {
		columns["limit"] = *attrs.Limit
	}
	if attrs.SurveyEnabled != nil {
		columns["survey_enabled"] = *attrs.SurveyEnabled
	}

	// The workflow's variables and limit reach every template its nodes run.
	// A limit that is sent as it is stored changes nothing, so a workflow whose template stopped
	// prompting can still be edited otherwise (#1118).
	limitChanges := attrs.Limit != nil && *attrs.Limit != workflow.Limit
	reachesTemplates := attrs.ExtraVars != nil || limitChanges
	checked := map[uuid.UUID]bool{}
	if reachesTemplates {
		nodes, err := h.workflowRepo.ListNodesByWorkflow(id)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to load workflow nodes")
			return
		}
		if !h.authorizeNodeTemplates(c, user.ID, workflow, nodes, []map[string]any{sentExtraVars}, attributePointer("extra-vars"), nil, ansible.CheckLaunchVariables) {
			return
		}
		if limitChanges {
			// After the permission checks: what the caller may not do is said first (#1118).
			unread, ok := h.unreadTemplates(c, user.ID, nodes...)
			if !ok || !promptsAccepted(c, h.engine.CheckWorkflowLimit(*attrs.Limit, nodes, unread), attributePointer, "Failed to update workflow") {
				return
			}
		}
		for i := range nodes {
			checked[nodes[i].ID] = true
		}
	}

	// The workflow is written under its row lock with only the named columns, so a link a delete
	// cleared while this request was in flight stays cleared (#1330).
	updated, err := h.workflowRepo.UpdateLocked(c.Request.Context(), id, func(_ *gorm.DB, locked *models.AnsibleWorkflow) (map[string]any, error) {
		if attrs.Limit != nil && !limitChanges && locked.Limit != workflow.Limit {
			return nil, errWorkflowChanged // the unchecked limit would be a change by now
		}
		for i := range locked.Nodes {
			if reachesTemplates && !checked[locked.Nodes[i].ID] {
				return nil, errWorkflowChanged
			}
		}
		return columns, nil
	})
	switch {
	case errors.Is(err, errWorkflowChanged):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to update workflow")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatWorkflowResponse(updated))
}

// Delete deletes a workflow
// DELETE /api/v2/ansible/workflows/:id
func (h *WorkflowHandler) Delete(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid workflow ID")
		return
	}

	workflow, err := h.workflowRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to delete this workflow", "Workflow not found")
		return
	}

	err = h.workflowRepo.WithContext(c.Request.Context()).Delete(id)
	if errors.Is(err, repository.ErrWorkflowRunActive) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to delete workflow")
		return
	}

	c.Status(http.StatusNoContent)
}

// ============================================================================
// Node operations
// ============================================================================

// CreateNode creates a new node in a workflow
// POST /api/v2/ansible/workflows/:id/nodes
func (h *WorkflowHandler) CreateNode(c *gin.Context) {
	workflowIDStr := c.Param("id")
	workflowID, err := uuid.Parse(workflowIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid workflow ID")
		return
	}

	workflow, err := h.workflowRepo.GetByID(workflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to modify this workflow", "Workflow not found")
		return
	}

	var req CreateNodeRequest
	var probe nodeSourceModeProbe
	if !bindWithProbe(c, &req, "ansible-workflow-nodes", &probe) {
		return
	}
	if !nodeSourceModeAccepted(c, probe) {
		return
	}
	if req.Data.Attributes.ApprovalTimeout < 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "approval-timeout", "approval-timeout must be zero or greater")
		return
	}
	if req.Data.Attributes.NodeType == "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "node-type", "node-type is required")
		return
	}
	if strings.TrimSpace(req.Data.Attributes.Identifier) == "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "identifier", "identifier is required")
		return
	}

	extraVars, _, ok := h.extraVarsForWrite(c, req.Data.Attributes.ExtraVars)
	if !ok {
		return
	}
	// A node of a type the engine does not know is never started and never finished, so the
	// run it is part of never ends.
	nodeType := models.WorkflowNodeType(req.Data.Attributes.NodeType)
	if nodeType == models.WorkflowNodeTypeWorkflow {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Running a workflow inside a workflow is not supported.")
		return
	}
	if !nodeType.IsValid() {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, fmt.Sprintf(
			"node-type must be one of %s, %s, %s",
			models.WorkflowNodeTypeJobTemplate, models.WorkflowNodeTypeInventorySync, models.WorkflowNodeTypeApproval,
		))
		return
	}

	if req.Data.Attributes.ApprovalTimeout > ansible.MaxApprovalTimeout {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "approval-timeout", fmt.Sprintf("approval-timeout can be at most %d seconds", ansible.MaxApprovalTimeout))
		return
	}

	node := &models.AnsibleWorkflowNode{
		WorkflowID:             workflowID,
		NodeType:               nodeType,
		Identifier:             req.Data.Attributes.Identifier,
		PositionX:              req.Data.Attributes.PositionX,
		PositionY:              req.Data.Attributes.PositionY,
		ExtraVars:              extraVars,
		Limit:                  req.Data.Attributes.Limit,
		Tags:                   req.Data.Attributes.Tags,
		SkipTags:               req.Data.Attributes.SkipTags,
		Verbosity:              req.Data.Attributes.Verbosity,
		AllParentsMustConverge: req.Data.Attributes.AllParentsMustConverge,
		ApprovalTimeout:        req.Data.Attributes.ApprovalTimeout,
		ApprovalMessage:        req.Data.Attributes.ApprovalMessage,
	}

	// A relationship identifier that does not parse is the caller's mistake. Left unchecked it
	// became the zero UUID and failed at the foreign key, which the caller read as a 500.
	if req.Data.Relationships.JobTemplate.Data != nil {
		templateID, err := uuid.Parse(req.Data.Relationships.JobTemplate.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid job template ID")
			return
		}
		node.JobTemplateID = &templateID
	}

	if req.Data.Relationships.Inventory.Data != nil {
		inventoryID, err := uuid.Parse(req.Data.Relationships.Inventory.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid inventory ID")
			return
		}
		node.InventoryID = &inventoryID
	}

	if req.Data.Relationships.Credential.Data != nil {
		credentialID, err := uuid.Parse(req.Data.Relationships.Credential.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid credential ID")
			return
		}
		node.CredentialID = &credentialID
	}

	// An inventory sync node syncs the source it names, and only such a node names one (#1057).
	if req.Data.Relationships.InventorySource.Data != nil {
		sourceID, err := uuid.Parse(req.Data.Relationships.InventorySource.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid inventory source ID")
			return
		}
		node.InventorySourceID = &sourceID
	}
	switch {
	case nodeType == models.WorkflowNodeTypeJobTemplate && node.JobTemplateID == nil:
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "A job_template node must name a job template")
		return
	case nodeType == models.WorkflowNodeTypeInventorySync && node.InventorySourceID == nil:
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, errNodeSourceRequired)
		return
	case nodeType != models.WorkflowNodeTypeInventorySync && node.InventorySourceID != nil:
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, errNodeSourceNotAllowed)
		return
	}

	// The permission check above is about the workflow. What the node names must belong to the
	// workflow's organization as well, or a launch would run another organization's job
	// template on that organization's hosts. The inventory is checked last, in
	// mayNameInventory, so that no answer about the others tells one the caller may not read from one
	// that does not exist.
	others := *node
	others.InventoryID = nil
	if !referentsAccepted(c, h.engine.CheckNodeReferents(c.Request.Context(), workflow.OrganizationID, &others), "Failed to create node") {
		return
	}
	mayNameInventory := func() bool {
		return node.InventoryID == nil ||
			namedInventoryAccepted(c, h.workflowRepo.DB(), h.rbacService, user.ID, workflow.OrganizationID, workflow.ProjectID, *node.InventoryID, "") &&
				referentsAccepted(c, h.engine.CheckNodeReferents(c.Request.Context(), workflow.OrganizationID, node), "Failed to create node")
	}
	if node.InventorySourceID != nil {
		allowed, err := h.checkNodeSourcePermission(c, user.ID, workflow.OrganizationID, *node.InventorySourceID)
		if !nodeSourcePermissionAccepted(c, allowed, err) {
			return
		}
	}
	if node.JobTemplateID != nil && node.NodeType == models.WorkflowNodeTypeJobTemplate {
		template, err := h.workflowRepo.GetNodeTemplate(c.Request.Context(), *node.JobTemplateID)
		if err != nil {
			apierror.Internal(c, "Failed to create node", err)
			return
		}
		// A copy carries the template, so that creating the node writes the node alone.
		candidate := *node
		candidate.JobTemplate = template
		// Both reach the template through this request, which sent only the node's own.
		for _, reaching := range []struct {
			column  datatypes.JSON
			pointer string
		}{{workflow.ExtraVars, ""}, {node.ExtraVars, attributePointer("extra-vars")}} {
			vars, err := ansible.DecodeVariables(reaching.column)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
				return
			}
			if !h.authorizeNodeTemplates(c, user.ID, workflow, []models.AnsibleWorkflowNode{candidate}, []map[string]any{vars}, reaching.pointer, nil, ansible.CheckLaunchVariables) {
				return
			}
		}
		if !mayNameInventory() { // after the template: one the caller may not launch is refused for that
			return
		}
		// After the permission checks: what the caller may not do is said first (#1118).
		unread, ok := h.unreadTemplates(c, user.ID, candidate)
		if !ok || !referentsAccepted(c, h.engine.CheckNodeOverrides(node, unread[template.ID]), "Failed to create node") {
			return
		}
		if !promptsAccepted(c, h.engine.CheckNodePrompts(node, workflow.Limit, unread[template.ID]), attributePointer, "Failed to create node") {
			return
		}
		// The workflow's limit reaches the node as well. The request names the template it is refused for.
		templatePointer := func(string) string { return "/data/relationships/job-template" }
		if !promptsAccepted(c, h.engine.CheckWorkflowLimit(workflow.Limit, []models.AnsibleWorkflowNode{*node}, unread), templatePointer, "Failed to create node") {
			return
		}
	} else if !mayNameInventory() {
		return
	}

	err = h.workflowRepo.CreateNodeLocked(c.Request.Context(), node, func(locked *models.AnsibleWorkflow) error {
		if !bytes.Equal(locked.ExtraVars, workflow.ExtraVars) || locked.Limit != workflow.Limit {
			return errWorkflowChanged
		}
		return nil
	})
	switch {
	case errors.Is(err, errWorkflowChanged):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to create node")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatNodeResponse(node))
}

// ListNodes lists nodes in a workflow
// GET /api/v2/ansible/workflows/:id/nodes
func (h *WorkflowHandler) ListNodes(c *gin.Context) {
	workflowIDStr := c.Param("id")
	workflowID, err := uuid.Parse(workflowIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid workflow ID")
		return
	}

	workflow, err := h.workflowRepo.GetByID(workflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateRead)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to view this workflow", "Workflow not found")
		return
	}

	nodes, err := h.workflowRepo.ListNodesByWorkflow(workflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to list nodes")
		return
	}

	data := make([]jsonapi.Resource[WorkflowNodeAttributes], len(nodes))
	for i, node := range nodes {
		data[i] = formatNodeResponse(&node)
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// UpdateNode updates a node
// PATCH /api/v2/ansible/workflow-nodes/:id
func (h *WorkflowHandler) UpdateNode(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid node ID")
		return
	}

	node, err := h.workflowRepo.GetNodeByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Node not found")
		return
	}

	workflow, err := h.workflowRepo.GetByID(node.WorkflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to modify this workflow", "Node not found")
		return
	}

	var req UpdateNodeRequest
	if !bindNodeWrite(c, &req) {
		return
	}
	if req.Data.Type != "ansible-workflow-nodes" {
		jsonapi.WriteWrongType(c, "ansible-workflow-nodes", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, id) {
		return
	}

	rel := req.Data.Relationships.InventorySource
	attrs := req.Data.Attributes
	columns := map[string]any{}
	var sentExtraVars models.ExtraVariables
	if attrs.ExtraVars != nil {
		raw, vars, ok := h.extraVarsForWrite(c, *attrs.ExtraVars)
		if !ok {
			return
		}
		columns["extra_vars"], sentExtraVars = raw, vars
	}
	if attrs.PositionX != nil {
		columns["position_x"] = *attrs.PositionX
	}
	if attrs.PositionY != nil {
		columns["position_y"] = *attrs.PositionY
	}
	if attrs.Limit != nil {
		columns["limit"] = *attrs.Limit
	}
	if attrs.Tags != nil {
		columns["tags"] = *attrs.Tags
	}
	if attrs.SkipTags != nil {
		columns["skip_tags"] = *attrs.SkipTags
	}
	if attrs.Verbosity != nil {
		columns["verbosity"] = *attrs.Verbosity
	}
	if attrs.AllParentsMustConverge != nil {
		columns["all_parents_must_converge"] = *attrs.AllParentsMustConverge
	}

	// Moving a node on the canvas changes nothing about what it runs. Its template is set for good
	// when it is created, so the one loaded above is the one the locked row names.
	runsDifferently := attrs.ExtraVars != nil || attrs.Limit != nil || attrs.Tags != nil || attrs.SkipTags != nil ||
		attrs.Verbosity != nil || attrs.AllParentsMustConverge != nil
	if runsDifferently {
		if !h.authorizeNodeTemplates(c, user.ID, workflow, []models.AnsibleWorkflowNode{*node}, []map[string]any{sentExtraVars}, attributePointer("extra-vars"), nil, ansible.CheckLaunchVariables) {
			return
		}
		// Only values this request sends are held to the template's flags, so a node whose template
		// stopped prompting can still be edited otherwise (#1118).
		candidate := models.AnsibleWorkflowNode{NodeType: node.NodeType, JobTemplateID: node.JobTemplateID, Identifier: node.Identifier}
		if attrs.ExtraVars != nil {
			candidate.ExtraVars = datatypes.JSON(*attrs.ExtraVars)
		}
		candidate.Limit, candidate.Tags, candidate.SkipTags = deref(attrs.Limit), deref(attrs.Tags), deref(attrs.SkipTags)
		if attrs.Verbosity != nil {
			candidate.Verbosity = *attrs.Verbosity
		}
		unread, ok := h.unreadTemplates(c, user.ID, *node)
		if !ok || !promptsAccepted(c, h.engine.CheckNodePrompts(&candidate, workflow.Limit, node.JobTemplate != nil && unread[node.JobTemplate.ID]), attributePointer, "Failed to update node") {
			return
		}
	}

	// Read permissions before taking the lock. Only a source that differs from the locked node's
	// source needs the result.
	var sourceID uuid.UUID
	var sourceIDErr, sourcePermissionErr error
	var maySyncSource bool
	if rel != nil && rel.Data != nil {
		sourceID, sourceIDErr = uuid.Parse(rel.Data.ID)
		if sourceIDErr == nil {
			maySyncSource, sourcePermissionErr = h.checkNodeSourcePermission(c, user.ID, workflow.OrganizationID, sourceID)
		}
	}

	// The node is written under its row lock with only the named columns, and the inventory source
	// is judged against the locked node, so a link a delete cleared while this request was in flight
	// stays cleared (#1330).
	updated, err := h.workflowRepo.UpdateNodeLocked(c.Request.Context(), id, func(tx *gorm.DB, locked *models.AnsibleWorkflowNode) (map[string]any, error) {
		// What can be refused is checked before anything is written, in the order the endpoint has
		// always answered it, so a refused document leaves the row exactly as it was.
		if rel != nil {
			switch {
			case locked.NodeType != models.WorkflowNodeTypeInventorySync:
				jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, errNodeSourceNotAllowed)
				return nil, errNodeUpdateAnswered
			case rel.Data == nil:
				jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, errNodeSourceRequired)
				return nil, errNodeUpdateAnswered
			case sourceIDErr != nil:
				jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid inventory source ID")
				return nil, errNodeUpdateAnswered
			}
			candidate := *locked
			candidate.InventorySourceID = &sourceID
			if !referentsAccepted(c, ansible.CheckNodeReferentsOn(c.Request.Context(), tx, workflow.OrganizationID, &candidate), "Failed to update node") {
				return nil, errNodeUpdateAnswered
			}
			if (locked.InventorySourceID == nil || *locked.InventorySourceID != sourceID) &&
				!nodeSourcePermissionAccepted(c, maySyncSource, sourcePermissionErr) {
				return nil, errNodeUpdateAnswered
			}
			columns["inventory_source_id"] = sourceID
		}
		return columns, nil
	})
	switch {
	case errors.Is(err, errNodeUpdateAnswered):
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Node not found")
		return
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to update node")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatNodeResponse(updated))
}

// errNodeUpdateAnswered marks a node update whose apply has already written the error response:
// the transaction rolls back and the handler writes nothing more.
var errNodeUpdateAnswered = errors.New("workflow node update answered")

// DeleteNode deletes a node
// DELETE /api/v2/ansible/workflow-nodes/:id
func (h *WorkflowHandler) DeleteNode(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid node ID")
		return
	}

	node, err := h.workflowRepo.GetNodeByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Node not found")
		return
	}

	workflow, err := h.workflowRepo.GetByID(node.WorkflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to modify this workflow", "Node not found")
		return
	}

	if err := h.workflowRepo.WithContext(c.Request.Context()).DeleteNode(id); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to delete node")
		return
	}

	c.Status(http.StatusNoContent)
}

// ============================================================================
// Edge operations
// ============================================================================

// CreateEdge creates a new edge between nodes
// POST /api/v2/ansible/workflows/:id/edges
func (h *WorkflowHandler) CreateEdge(c *gin.Context) {
	workflowIDStr := c.Param("id")
	workflowID, err := uuid.Parse(workflowIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid workflow ID")
		return
	}

	workflow, err := h.workflowRepo.GetByID(workflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to modify this workflow", "Workflow not found")
		return
	}

	var req CreateEdgeRequest
	if !jsonapi.BindDocument(c, &req, "ansible-workflow-edges") {
		return
	}

	// Both ends are required. An identifier that is absent or does not parse is the caller's
	// mistake; left unchecked it became the zero UUID and failed at the foreign key.
	sourceNodeID, err := uuid.Parse(req.Data.Relationships.SourceNode.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid source node ID")
		return
	}
	targetNodeID, err := uuid.Parse(req.Data.Relationships.TargetNode.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid target node ID")
		return
	}
	// The engine follows an edge only when its condition is one it knows.
	condition := models.WorkflowEdgeCondition(req.Data.Attributes.Condition)
	if !condition.IsValid() {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, fmt.Sprintf(
			"condition must be one of %s, %s, %s",
			models.WorkflowEdgeOnSuccess, models.WorkflowEdgeOnFailure, models.WorkflowEdgeAlways,
		))
		return
	}

	edge := &models.AnsibleWorkflowEdge{
		WorkflowID:   workflowID,
		SourceNodeID: sourceNodeID,
		TargetNodeID: targetNodeID,
		Condition:    condition,
	}

	// An edge joins two nodes of the workflow in the URL. The foreign keys only ask that the two
	// rows exist, so an edge could be hung on a node of any other workflow.
	// The engine refuses an edge that closes a cycle too.
	if !referentsAccepted(c, h.engine.CreateEdge(c.Request.Context(), edge), "Failed to create edge") {
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatEdgeResponse(edge))
}

// ListEdges lists edges in a workflow
// GET /api/v2/ansible/workflows/:id/edges
func (h *WorkflowHandler) ListEdges(c *gin.Context) {
	workflowIDStr := c.Param("id")
	workflowID, err := uuid.Parse(workflowIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid workflow ID")
		return
	}

	workflow, err := h.workflowRepo.GetByID(workflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateRead)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to view this workflow", "Workflow not found")
		return
	}

	edges, err := h.workflowRepo.ListEdgesByWorkflow(workflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to list edges")
		return
	}

	data := make([]jsonapi.Resource[WorkflowEdgeAttributes], len(edges))
	for i, edge := range edges {
		data[i] = formatEdgeResponse(&edge)
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// DeleteEdge deletes an edge
// DELETE /api/v2/ansible/workflow-edges/:id
func (h *WorkflowHandler) DeleteEdge(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid edge ID")
		return
	}

	edge, err := h.workflowRepo.GetEdgeByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Edge not found")
		return
	}

	workflow, err := h.workflowRepo.GetByID(edge.WorkflowID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to modify this workflow", "Edge not found")
		return
	}

	if err := h.workflowRepo.WithContext(c.Request.Context()).DeleteEdge(id); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to delete edge")
		return
	}

	c.Status(http.StatusNoContent)
}

// ============================================================================
// Response formatters
// ============================================================================

func formatWorkflowResponse(w *models.AnsibleWorkflow) *WorkflowResource {
	rels := &WorkflowRelationships{
		Organization: jsonapi.ToOne(w.OrganizationID.String(), "organizations"),
	}
	if w.ProjectID != uuid.Nil {
		r := jsonapi.ToOne(w.ProjectID.String(), "projects")
		rels.Project = &r
	}
	if w.InventoryID != nil {
		r := jsonapi.ToOne(w.InventoryID.String(), "ansible-inventories")
		rels.Inventory = &r
	}
	return &WorkflowResource{
		ID:   w.ID.String(),
		Type: "ansible-workflows",
		Attributes: WorkflowAttributes{
			Name:                 w.Name,
			Description:          w.Description,
			AllowSimultaneous:    w.AllowSimultaneous,
			AskVariablesOnLaunch: w.AskVariablesOnLaunch,
			AskInventoryOnLaunch: w.AskInventoryOnLaunch,
			AskLimitOnLaunch:     w.AskLimitOnLaunch,
			ExtraVars:            string(w.ExtraVars),
			Limit:                w.Limit,
			SurveyEnabled:        w.SurveyEnabled,
			CreatedAt:            jsonapi.FormatTime(w.CreatedAt),
			UpdatedAt:            jsonapi.FormatTime(w.UpdatedAt),
		},
		Relationships: rels,
	}
}

func formatNodeResponse(n *models.AnsibleWorkflowNode) jsonapi.Resource[WorkflowNodeAttributes] {
	attrs := WorkflowNodeAttributes{
		NodeType:               string(n.NodeType),
		Identifier:             n.Identifier,
		PositionX:              n.PositionX,
		PositionY:              n.PositionY,
		ExtraVars:              string(n.ExtraVars),
		Limit:                  n.Limit,
		Tags:                   n.Tags,
		SkipTags:               n.SkipTags,
		Verbosity:              n.Verbosity,
		AllParentsMustConverge: n.AllParentsMustConverge,
		ApprovalTimeout:        n.ApprovalTimeout,
		ApprovalMessage:        n.ApprovalMessage,
		CreatedAt:              jsonapi.FormatTime(n.CreatedAt),
	}
	rels := WorkflowNodeRelationships{
		Workflow: jsonapi.ToOne(n.WorkflowID.String(), "ansible-workflows"),
	}
	if n.JobTemplateID != nil {
		r := jsonapi.ToOne(n.JobTemplateID.String(), "ansible-job-templates")
		rels.JobTemplate = &r
		if n.JobTemplate != nil {
			attrs.JobTemplateName = n.JobTemplate.Name
		}
	}
	if n.InventoryID != nil {
		r := jsonapi.ToOne(n.InventoryID.String(), "ansible-inventories")
		rels.Inventory = &r
	}
	if n.CredentialID != nil {
		r := jsonapi.ToOne(n.CredentialID.String(), "ansible-credentials")
		rels.Credential = &r
	}
	if n.InventorySourceID != nil {
		r := jsonapi.ToOne(n.InventorySourceID.String(), "inventory-sources")
		rels.InventorySource = &r
	}
	return jsonapi.Resource[WorkflowNodeAttributes]{
		ID:            n.ID.String(),
		Type:          "ansible-workflow-nodes",
		Attributes:    attrs,
		Relationships: rels,
	}
}

func formatEdgeResponse(e *models.AnsibleWorkflowEdge) jsonapi.Resource[WorkflowEdgeAttributes] {
	return jsonapi.Resource[WorkflowEdgeAttributes]{
		ID:   e.ID.String(),
		Type: "ansible-workflow-edges",
		Attributes: WorkflowEdgeAttributes{
			Condition: string(e.Condition),
			CreatedAt: jsonapi.FormatTime(e.CreatedAt),
		},
		Relationships: WorkflowEdgeRelationships{
			Workflow:   jsonapi.ToOne(e.WorkflowID.String(), "ansible-workflows"),
			SourceNode: jsonapi.ToOne(e.SourceNodeID.String(), "ansible-workflow-nodes"),
			TargetNode: jsonapi.ToOne(e.TargetNodeID.String(), "ansible-workflow-nodes"),
		},
	}
}
