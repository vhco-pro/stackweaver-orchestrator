// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// ReplaceWorkflowGraphRequest is every step and link a workflow is to have, in the form the workflow is
// read in.
type ReplaceWorkflowGraphRequest struct {
	Data *struct {
		ID         string `json:"id,omitempty" doc:"A nonempty ID must identify the workflow selected by the URL."`
		Type       string `json:"type" doc:"Send ansible-workflows. A missing or different type returns 400."`
		Attributes struct {
			GraphRevision string `json:"graph-revision" doc:"Required. The graph-revision of the workflow as it was read. One that is no longer stored returns 409 and changes nothing."`
		} `json:"attributes"`
		Relationships struct {
			Nodes *struct {
				Data []graphNodeDocument `json:"data" doc:"Required. At most 500 steps. A stored step that is not listed is deleted."`
			} `json:"nodes"`
			Edges *struct {
				Data []graphEdgeDocument `json:"data" doc:"Required. At most 2,000 links. A stored link that is not listed is deleted."`
			} `json:"edges"`
		} `json:"relationships"`
	} `json:"data" binding:"required" doc:"Required. Omitting data or sending null returns 400."`
}

func (r *ReplaceWorkflowGraphRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

type graphNodeDocument struct {
	ID            string                 `json:"id,omitempty" doc:"The ID of a stored step. Send id or lid, not both."`
	LID           string                 `json:"lid,omitempty" doc:"A name of your choice for a new step, which links in the same request use."`
	Type          string                 `json:"type" doc:"Send ansible-workflow-nodes."`
	Attributes    nodeWriteAttributes    `json:"attributes"`
	Relationships nodeWriteRelationships `json:"relationships"`
}

type graphEdgeDocument struct {
	Type       string `json:"type" doc:"Send ansible-workflow-edges."`
	Attributes struct {
		Condition string `json:"condition" doc:"One of on_success, on_failure and always. Omission means on_success."`
	} `json:"attributes"`
	Relationships struct {
		SourceNode graphNodeReference `json:"source-node"`
		TargetNode graphNodeReference `json:"target-node"`
	} `json:"relationships"`
}

type graphNodeReference struct {
	Data struct {
		ID  string `json:"id,omitempty"`
		LID string `json:"lid,omitempty"`
	} `json:"data"`
}

// graphSourceModeProbe is nodeSourceModeProbe for each step of a graph.
type graphSourceModeProbe struct {
	Data struct {
		Relationships struct {
			Nodes struct {
				Data []struct {
					Attributes struct {
						SourceMode json.RawMessage `json:"source-mode"`
					} `json:"attributes"`
				} `json:"data"`
			} `json:"nodes"`
		} `json:"relationships"`
	} `json:"data"`
}

const workflowChangedDetail = "the workflow was changed after it was read. Read it again, and then send your change"

// ReplaceGraph replaces every step and link of a workflow at once
// PUT /api/v2/ansible/workflows/:id/graph
func (h *WorkflowHandler) ReplaceGraph(c *gin.Context) {
	ctx := c.Request.Context()
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid workflow ID")
		return
	}
	workflow, edges, err := h.workflowRepo.WithContext(ctx).GetByIDWithEdges(id)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Workflow not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	allowed, err := h.checkWorkflowPermission(ctx, user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return
	}
	if !allowed {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to modify this workflow", "Workflow not found")
		return
	}

	var req ReplaceWorkflowGraphRequest
	var probe graphSourceModeProbe
	if !bindWithProbe(c, &req, "ansible-workflows", &probe) || !jsonapi.ValidatePatchUUID(c, req.Data.ID, id) {
		return
	}
	revision := ansible.GraphRevision(workflow.Nodes, edges)
	switch req.Data.Attributes.GraphRevision {
	case revision:
	case "":
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "graph-revision", "graph-revision is required: read the workflow, and send back the one it has")
		return
	default:
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", workflowChangedDetail)
		return
	}

	wanted, refused := graphRequest(&req, &probe, workflow.Nodes)
	if len(refused) == 0 {
		refused, err = h.storeVariablesForm(ctx, wanted.Nodes, workflow.Nodes)
		if err != nil {
			apierror.Internal(c, "Checking extra variables", err)
			return
		}
	}
	var plan *ansible.GraphPlan
	if len(refused) == 0 {
		plan, refused = ansible.PlanGraph(workflow.Nodes, edges, wanted)
	}
	if len(refused) > 0 {
		writeGraphRefusals(c, http.StatusUnprocessableEntity, "Unprocessable Entity", refused)
		return
	}
	checked, ok := h.authorizeGraph(c, user.ID, workflow, plan)
	if !ok {
		return
	}
	// Read before the save, so that nothing that can fail comes between a stored workflow and its answer.
	permissions, err := h.workflowPermissions(ctx, user.ID, workflow)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return
	}

	var stored *repository.StoredWorkflowGraph
	if plan.Empty() {
		if stored, err = h.workflowRepo.ReadGraph(ctx, id); err != nil {
			jsonapi.WriteLookupError(c, err, "Workflow not found")
			return
		}
	} else {
		change, names := graphChange(plan)
		change.Templates = slices.Collect(maps.Keys(checked))
		stored, err = h.workflowRepo.ReplaceGraph(ctx, id, change, names, func(locked repository.LockedWorkflowGraph) error {
			now := locked.Workflow
			if ansible.GraphRevision(locked.Nodes, locked.Edges) != revision || !bytes.Equal(now.ExtraVars, workflow.ExtraVars) || now.Limit != workflow.Limit ||
				now.ProjectID != workflow.ProjectID || !ansible.SameID(now.InventoryID, workflow.InventoryID) {
				return errWorkflowChanged
			}
			for i := range locked.Templates {
				if template := &locked.Templates[i]; !template.UpdatedAt.Equal(checked[template.ID].UpdatedAt) {
					return errTemplateChanged
				}
			}
			return nil
		})
		switch {
		case errors.Is(err, errTemplateChanged):
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", errTemplateChanged.Error())
			return
		case errors.Is(err, errWorkflowChanged):
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", workflowChangedDetail)
			return
		case errors.Is(err, repository.ErrWorkflowReferentGone):
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", repository.ErrWorkflowReferentGone.Error())
			return
		case errors.Is(err, gorm.ErrRecordNotFound):
			jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
			return
		case err != nil:
			apierror.Internal(c, "Failed to save the workflow", err)
			return
		}
	}
	writeWorkflowGraph(c, stored, permissions)
}

// errTemplateChanged refuses a graph that was checked against a job template which was edited meanwhile.
var errTemplateChanged = errors.New("a job template of the workflow was changed while the request was checked. Try again")

func writeGraphRefusals(c *gin.Context, code int, title string, refused []ansible.GraphRefusal) {
	details := make([]jsonapi.PointedDetail, len(refused))
	for i := range refused {
		details[i] = jsonapi.PointedDetail{Pointer: refused[i].Pointer, Detail: refused[i].Detail}
	}
	jsonapi.WritePointedErrors(c, code, title, details...)
}

// graphRequest reads the document. It refuses what cannot be read as a step or link, or as a value the
// database can hold.
func graphRequest(req *ReplaceWorkflowGraphRequest, probe *graphSourceModeProbe, stored []models.AnsibleWorkflowNode) (ansible.GraphRequest, []ansible.GraphRefusal) {
	var wanted ansible.GraphRequest
	var refused []ansible.GraphRefusal
	refuse := func(pointer, detail string) {
		refused = append(refused, ansible.GraphRefusal{Pointer: pointer, Detail: detail})
	}
	// Leaving one out must not delete every step of a workflow.
	nodes, edges := req.Data.Relationships.Nodes, req.Data.Relationships.Edges
	if nodes == nil || nodes.Data == nil {
		refuse("/data/relationships/nodes", "nodes is required: every step the workflow is to have, or an empty list for none")
	}
	if edges == nil || edges.Data == nil {
		refuse("/data/relationships/edges", "edges is required: every link the workflow is to have, or an empty list for none")
	}
	if len(refused) > 0 {
		return wanted, refused
	}

	storedVars := make(map[string]string, len(stored))
	for i := range stored {
		storedVars[stored[i].ID.String()] = string(stored[i].ExtraVars)
	}
	for i := range nodes.Data {
		doc := &nodes.Data[i]
		at := func(path string) string { return ansible.GraphNodePointer(i, path) }
		if doc.Type != "ansible-workflow-nodes" {
			refuse(at("/type"), "the type of a step must be ansible-workflow-nodes")
		}
		if i < len(probe.Data.Relationships.Nodes.Data) && probe.Data.Relationships.Nodes.Data[i].Attributes.SourceMode != nil {
			refuse(at("/attributes/source-mode"), nodeSourceModeDetail)
		}
		attrs := &doc.Attributes
		node := models.AnsibleWorkflowNode{
			NodeType: models.WorkflowNodeType(attrs.NodeType), Identifier: attrs.Identifier, PositionX: attrs.PositionX, PositionY: attrs.PositionY,
			Limit: attrs.Limit, Tags: attrs.Tags, SkipTags: attrs.SkipTags, Verbosity: attrs.Verbosity, AllParentsMustConverge: attrs.AllParentsMustConverge,
			ApprovalTimeout: attrs.ApprovalTimeout, ApprovalMessage: attrs.ApprovalMessage,
		}
		for _, text := range []struct{ name, value string }{
			{"node-type", attrs.NodeType},
			{"identifier", attrs.Identifier},
			{"limit", attrs.Limit},
			{"tags", attrs.Tags},
			{"skip-tags", attrs.SkipTags},
			{"approval-message", attrs.ApprovalMessage},
		} {
			if strings.ContainsRune(text.value, 0) {
				refuse(at("/attributes/"+text.name), text.name+" holds a character the database cannot store")
			}
		}
		// The variables of a stored step come back as they were read, which for an old row may be none.
		if vars, ok := storedVars[strings.ToLower(doc.ID)]; ok && vars == attrs.ExtraVars {
			node.ExtraVars = []byte(vars)
		} else if raw, _, err := extraVarsColumn(attrs.ExtraVars); err != nil {
			refuse(at("/attributes/extra-vars"), err.Error())
		} else {
			node.ExtraVars = raw
		}
		rels := &doc.Relationships
		for _, named := range []struct {
			relationship, what string
			data               *struct {
				ID string `json:"id"`
			}
			into **uuid.UUID
		}{
			{"job-template", "job template", rels.JobTemplate.Data, &node.JobTemplateID},
			{"inventory", "inventory", rels.Inventory.Data, &node.InventoryID},
			{"credential", "credential", rels.Credential.Data, &node.CredentialID},
			{"inventory-source", "inventory source", rels.InventorySource.Data, &node.InventorySourceID},
		} {
			if named.data == nil {
				continue
			}
			id, err := uuid.Parse(named.data.ID)
			if err != nil {
				refuse(at("/relationships/"+named.relationship), "Invalid "+named.what+" ID")
				continue
			}
			*named.into = &id
		}
		wanted.Nodes = append(wanted.Nodes, ansible.GraphRequestNode{Ref: ansible.GraphNodeRef{ID: doc.ID, LID: doc.LID}, Node: node})
	}
	for i := range edges.Data {
		doc := &edges.Data[i]
		if doc.Type != "ansible-workflow-edges" {
			refuse(fmt.Sprintf("/data/relationships/edges/data/%d/type", i), "the type of a link must be ansible-workflow-edges")
		}
		source, target := doc.Relationships.SourceNode.Data, doc.Relationships.TargetNode.Data
		wanted.Edges = append(wanted.Edges, ansible.GraphRequestEdge{
			Source: ansible.GraphNodeRef{ID: source.ID, LID: source.LID}, Target: ansible.GraphNodeRef{ID: target.ID, LID: target.LID},
			Condition: models.WorkflowEdgeCondition(doc.Attributes.Condition),
		})
	}
	return wanted, refused
}

// storeVariablesForm writes the variables of nodes the way the database returns them, so that spacing and
// the order of keys are no change. Ones it cannot store are refused.
func (h *WorkflowHandler) storeVariablesForm(ctx context.Context, nodes []ansible.GraphRequestNode, stored []models.AnsibleWorkflowNode) ([]ansible.GraphRefusal, error) {
	known := map[string]bool{"": true, "{}": true, "null": true}
	for i := range stored {
		known[string(stored[i].ExtraVars)] = true
	}
	var at []int
	var objects []string
	for i := range nodes {
		if vars := string(nodes[i].Node.ExtraVars); !known[vars] {
			at, objects = append(at, i), append(objects, vars)
		}
	}
	forms, err := h.workflowRepo.StoredVariables(ctx, objects)
	if err == nil {
		for i, form := range forms {
			nodes[at[i]].Node.ExtraVars = []byte(form)
		}
		return nil, nil
	}
	if !isDataException(err) {
		return nil, err
	}
	var refused []ansible.GraphRefusal
	for i := range objects {
		if _, err := h.workflowRepo.StoredVariables(ctx, objects[i:i+1]); isDataException(err) {
			refused = append(refused, ansible.GraphRefusal{
				Pointer: ansible.GraphNodePointer(at[i], "/attributes/extra-vars"), Detail: "extra-vars holds a number or a character the database cannot store",
			})
		} else if err != nil {
			return nil, err
		}
	}
	return refused, nil
}

// isDataException reports whether PostgreSQL refused a value (SQLSTATE class 22).
func isDataException(err error) bool {
	refusal, ok := errors.AsType[*pgconn.PgError](err)
	return ok && strings.HasPrefix(refusal.Code, "22")
}

// authorizeGraph holds each planned step to what the routes for single steps hold it to: CreateNode's
// checks when it is new or names something else to run, UpdateNode's when it runs otherwise, and none
// when only its name or place changed. It writes the refusal and returns false. What the caller may not
// do is said before what the templates do not take. It returns the job templates it looked at. An answer
// that holds for more than one step is asked for once: a first save can hold 500 steps of one template.
func (h *WorkflowHandler) authorizeGraph(c *gin.Context, userID uuid.UUID, workflow *models.AnsibleWorkflow, plan *ansible.GraphPlan) (map[uuid.UUID]*models.AnsibleJobTemplate, bool) {
	ctx := c.Request.Context()
	workflowVars, err := ansible.DecodeVariables(workflow.ExtraVars)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return nil, false
	}
	engine := h.engine.RememberTemplates()
	templates := map[uuid.UUID]*models.AnsibleJobTemplate{}
	known := map[graphReferents]bool{}
	usable := map[uuid.UUID]bool{} // inventories the caller may name
	// A template the caller may launch stays launchable whatever the variables, as long as they are of the
	// same kind: whether CheckLaunchVariables refuses them is all that authorizeNodeTemplate looks at.
	launchable := map[graphLaunch]bool{}
	var held []*models.AnsibleWorkflowNode // for each planned step, the one whose template is checked
	for i := range plan.Nodes {
		p := &plan.Nodes[i]
		held = append(held, nil)
		if !p.RunsOtherwise() && !p.NamesOther() {
			continue
		}
		at := func(path string) string { return ansible.GraphNodePointer(p.Index, path) }
		node := p.Node // a copy carries the template, so that only the step is written
		if p.NamesOther() {
			names := referentsOf(&node)
			if !known[names] {
				others := node // the inventory is checked last, in mayNameInventory
				others.InventoryID = nil
				if err := engine.CheckNodeReferents(ctx, workflow.OrganizationID, &others); err != nil {
					graphReferentRefused(c, err, at(""))
					return nil, false
				}
			}
			if !known[names] && node.InventorySourceID != nil {
				allowed, err := h.checkNodeSourcePermission(c, userID, workflow.OrganizationID, *node.InventorySourceID)
				if !nodeSourcePermissionAcceptedAt(c, allowed, err, at("/relationships/inventory-source")) {
					return nil, false
				}
			}
			known[names] = true
		}
		mayNameInventory := func() bool {
			if !p.NamesOther() || node.InventoryID == nil {
				return true
			}
			if !usable[*node.InventoryID] && !namedInventoryAccepted(c, h.workflowRepo.DB(), h.rbacService, userID, workflow.OrganizationID, workflow.ProjectID, *node.InventoryID, at("/relationships/inventory")) {
				return false
			}
			usable[*node.InventoryID] = true
			if node.InventorySourceID == nil {
				return true
			}
			if err := engine.CheckNodeReferents(c.Request.Context(), workflow.OrganizationID, &node); err != nil { // the source is one of the inventory
				graphReferentRefused(c, err, at(""))
				return false
			}
			return true
		}
		if node.JobTemplateID == nil || node.NodeType != models.WorkflowNodeTypeJobTemplate {
			if !mayNameInventory() {
				return nil, false
			}
			continue
		}
		template := templates[*node.JobTemplateID]
		if template == nil {
			if template, err = h.workflowRepo.GetNodeTemplate(ctx, *node.JobTemplateID); err != nil {
				apierror.Internal(c, "Failed to save the workflow", err)
				return nil, false
			}
			templates[*node.JobTemplateID] = template
		}
		node.JobTemplate = template

		sent := []reachingVariables{}
		if p.NamesOther() {
			sent = append(sent, reachingVariables{workflowVars, at("/relationships/job-template")})
		}
		if p.NamesOther() || p.VarsChanged() {
			vars, err := ansible.DecodeVariables(node.ExtraVars)
			if err != nil {
				writeGraphRefusals(c, http.StatusBadRequest, jsonapi.TitleBadRequest, []ansible.GraphRefusal{{Pointer: at("/attributes/extra-vars"), Detail: err.Error()}})
				return nil, false
			}
			sent = append(sent, reachingVariables{vars, at("/attributes/extra-vars")})
		}
		launch := graphLaunch{template.ID, slices.ContainsFunc(sent, func(s reachingVariables) bool { return ansible.CheckLaunchVariables(s.vars) != nil })}
		if !launchable[launch] {
			if !h.authorizeNodeTemplate(c, userID, workflow, &node, at("/relationships/job-template"), sent, nil, ansible.CheckLaunchVariables) {
				return nil, false
			}
			launchable[launch] = true
		}
		if !mayNameInventory() {
			return nil, false
		}
		held[i] = &node
	}

	var refused []ansible.GraphRefusal
	unread := map[uuid.UUID]bool{}
	for i, node := range held {
		if node == nil {
			continue
		}
		if _, asked := unread[node.JobTemplate.ID]; !asked {
			answer, ok := h.unreadTemplates(c, userID, *node)
			if !ok {
				return nil, false
			}
			maps.Copy(unread, answer)
		}
		more, err := graphNodeValues(engine, &plan.Nodes[i], node, workflow, unread)
		if err != nil {
			apierror.Internal(c, "Failed to save the workflow", err)
			return nil, false
		}
		refused = append(refused, more...)
	}
	if len(refused) > 0 {
		writeGraphRefusals(c, http.StatusBadRequest, jsonapi.TitleBadRequest, refused)
		return nil, false
	}
	return templates, true
}

// graphLaunch is what decides whether a caller may have a step run a job template: the template, and
// whether the step's variables are ones CheckLaunchVariables refuses.
type graphLaunch struct {
	template uuid.UUID
	refused  bool
}

// graphReferents is everything a step names.
type graphReferents struct{ template, source, nested, inventory, credential uuid.UUID }

func referentsOf(n *models.AnsibleWorkflowNode) graphReferents {
	id := func(id *uuid.UUID) uuid.UUID {
		if id == nil {
			return uuid.Nil
		}
		return *id
	}
	return graphReferents{id(n.JobTemplateID), id(n.InventorySourceID), id(n.NestedWorkflowID), id(n.InventoryID), id(n.CredentialID)}
}

// graphNodeValues returns why the values of a planned step do not fit its template.
func graphNodeValues(engine *ansible.WorkflowEngineService, p *ansible.PlannedNode, node *models.AnsibleWorkflowNode, workflow *models.AnsibleWorkflow, unread map[uuid.UUID]bool) ([]ansible.GraphRefusal, error) {
	var refused []ansible.GraphRefusal
	// add collects a refusal of the caller's input, and returns any other error.
	add := func(err error, pointer func(field string) string) error {
		if fields := ansible.RefusedFields(err); len(fields) > 0 {
			for _, field := range fields {
				refused = append(refused, ansible.GraphRefusal{Pointer: pointer(field.Field), Detail: field.Detail})
			}
			return nil
		}
		if errors.Is(err, ansible.ErrInvalidInput) {
			refused = append(refused, ansible.GraphRefusal{Pointer: pointer(""), Detail: err.Error()})
			return nil
		}
		return err
	}
	attribute := func(field string) string {
		if field == "" {
			return ansible.GraphNodePointer(p.Index, "")
		}
		return ansible.GraphNodePointer(p.Index, "/attributes/"+field)
	}
	isUnread := unread[node.JobTemplate.ID]
	if p.NamesOther() {
		if err := add(engine.CheckNodeOverrides(node, isUnread), attribute); err != nil {
			return nil, err
		}
		// The workflow's inventory and limit reach the step as well. The request names the template they are refused for.
		template := func(string) string { return ansible.GraphNodePointer(p.Index, "/relationships/job-template") }
		if err := add(ansible.CheckWorkflowInventory(workflow, node), template); err != nil {
			return nil, err
		}
		if err := add(engine.CheckWorkflowLimit(workflow.Limit, []models.AnsibleWorkflowNode{*node}, unread), template); err != nil {
			return nil, err
		}
	}
	changed := p.ChangedPrompts()
	if err := add(engine.CheckNodePrompts(&changed, workflow.Limit, isUnread), attribute); err != nil {
		return nil, err
	}
	return refused, nil
}

// graphReferentRefused answers for a step that names a row it may not.
func graphReferentRefused(c *gin.Context, err error, pointer string) {
	if errors.Is(err, ansible.ErrInvalidInput) {
		writeGraphRefusals(c, http.StatusBadRequest, jsonapi.TitleBadRequest, []ansible.GraphRefusal{{Pointer: pointer, Detail: err.Error()}})
	} else {
		apierror.Internal(c, "Failed to save the workflow", err)
	}
}

// graphChange is what the plan writes, and the steps whose referents have to be there still.
func graphChange(plan *ansible.GraphPlan) (change repository.WorkflowGraphChange, names []models.AnsibleWorkflowNode) {
	change = repository.WorkflowGraphChange{DeletedNodes: plan.DeletedNodes, CreatedEdges: plan.CreatedEdges, DeletedEdges: plan.DeletedEdges}
	for i := range plan.Nodes {
		p := &plan.Nodes[i]
		if p.Stored == nil {
			change.CreatedNodes = append(change.CreatedNodes, p.Node)
		} else {
			change.UpdatedNodes = append(change.UpdatedNodes, p.Node)
		}
		if p.NamesOther() {
			names = append(names, p.Node)
		}
	}
	return change, names
}
