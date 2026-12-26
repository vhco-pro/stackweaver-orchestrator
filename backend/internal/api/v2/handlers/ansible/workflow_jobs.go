// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// resolveWorkflowForRun loads the workflow and checks the caller's permission.
// Writes the error response and returns nil on failure.
func (h *WorkflowHandler) resolveWorkflowForRun(c *gin.Context, permission rbac.Permission) *models.AnsibleWorkflow {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workflow ID")
		return nil
	}
	return h.resolveWorkflowByID(c, id, permission)
}

// resolveWorkflowByID is resolveWorkflowForRun for callers that already know
// the workflow ID (run/node-run endpoints whose :id is a different resource).
func (h *WorkflowHandler) resolveWorkflowByID(c *gin.Context, id uuid.UUID, permission rbac.Permission) *models.AnsibleWorkflow {
	workflow, err := h.workflowRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workflow not found")
		return nil
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil
	}
	hasPermission, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, permission)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to run this workflow")
		return nil
	}
	return workflow
}

// scheduleNameable reports whether the runs may name the schedule that started them: the caller may
// read the organization's schedules. It asks only when a schedule started one of the runs. It writes
// the error response and answers ok false on failure.
func (h *WorkflowHandler) scheduleNameable(c *gin.Context, organizationID uuid.UUID, jobs ...models.AnsibleWorkflowJob) (nameable, ok bool) {
	if !slices.ContainsFunc(jobs, func(job models.AnsibleWorkflowJob) bool { return job.ScheduleID != nil }) {
		return false, true
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false, false
	}
	nameable, err = h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, organizationID)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return false, false
	}
	return nameable, true
}

// formatWorkflowJob renders a run; nameSchedule is whether the caller may see which schedule started it.
func formatWorkflowJob(job *models.AnsibleWorkflowJob, nameSchedule bool) jsonapi.Resource[WorkflowJobAttributes] {
	rels := WorkflowJobRelationships{Workflow: jsonapi.ToOne(job.WorkflowID.String(), "ansible-workflows")}
	if nameSchedule && job.ScheduleID != nil {
		r := jsonapi.ToOne(job.ScheduleID.String(), schedulesType)
		rels.Schedule = &r
	}
	return jsonapi.Resource[WorkflowJobAttributes]{
		ID:   job.ID.String(),
		Type: "ansible-workflow-jobs",
		Attributes: WorkflowJobAttributes{
			Name:         job.Name,
			Status:       job.Status,
			StartedAt:    jsonapi.FormatTimePtr(job.StartedAt),
			FinishedAt:   jsonapi.FormatTimePtr(job.FinishedAt),
			CreatedAt:    jsonapi.FormatTime(job.CreatedAt),
			ScheduledFor: scheduledSlotOf(job.ScheduleID, job.ScheduledFor),
		},
		Relationships: rels,
	}
}

func formatWorkflowNodeJob(nodeJob *models.AnsibleWorkflowNodeJob) jsonapi.Resource[WorkflowNodeJobAttributes] {
	rels := WorkflowNodeJobRelationships{
		Node: jsonapi.ToOne(nodeJob.NodeID.String(), "ansible-workflow-nodes"),
	}
	if nodeJob.AnsibleJobID != nil {
		r := jsonapi.ToOne(nodeJob.AnsibleJobID.String(), "ansible-jobs")
		rels.Job = &r
	}
	if nodeJob.Node.JobTemplateID != nil {
		r := jsonapi.ToOne(nodeJob.Node.JobTemplateID.String(), "ansible-job-templates")
		rels.JobTemplate = &r
	}
	if nodeJob.WorkItemID != nil {
		r := jsonapi.ToOne(*nodeJob.WorkItemID, "work-items")
		rels.WorkItem = &r
	}
	return jsonapi.Resource[WorkflowNodeJobAttributes]{
		ID:   nodeJob.ID.String(),
		Type: "ansible-workflow-node-jobs",
		Attributes: WorkflowNodeJobAttributes{
			Status:     nodeJob.Status,
			NodeType:   nodeJob.Node.NodeType,
			Identifier: nodeJob.Node.Identifier,
			StartedAt:  jsonapi.FormatTimePtr(nodeJob.StartedAt),
			FinishedAt: jsonapi.FormatTimePtr(nodeJob.FinishedAt),
			Denied:     nodeJob.Denied,
		},
		Relationships: rels,
	}
}

// WorkflowLaunchRequest is the optional workflow launch document (#858, D5), the counterpart of
// the job template launch: {"data": {"type": "ansible-workflow-jobs", "attributes":
// {"extra-vars": {...}}}}.
type WorkflowLaunchRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			ExtraVars map[string]interface{} `json:"extra-vars"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *WorkflowLaunchRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// errLaunchAnswered marks a launch whose check has already written the error response.
var errLaunchAnswered = errors.New("workflow launch answered")

// LaunchWorkflow starts a run of the workflow's current graph.
// POST /api/v2/ansible/workflows/:id/launch
func (h *WorkflowHandler) LaunchWorkflow(c *gin.Context) {
	workflow := h.resolveWorkflowForRun(c, rbac.PermissionAnsibleJobExecute)
	if workflow == nil {
		return
	}
	if h.engine == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Workflow engine not configured")
		return
	}
	// The body is optional. One with no bytes, or only whitespace, means "no body"; a body that
	// is there must be the launch document, and one that cannot be read must not start a run
	// without the variables its sender asked for.
	var req WorkflowLaunchRequest
	present, ok := jsonapi.BindOptionalDocument(c, &req, "ansible-workflow-jobs")
	if !ok {
		return
	}
	var extraVars map[string]interface{}
	if present {
		extraVars = req.Data.Attributes.ExtraVars
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if !authorizeLaunchVariables(c, ansible.CheckLaunchVariables(extraVars), attributePointer("extra-vars"), func() (bool, error) {
		return h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	}) {
		return
	}

	// The nodes' templates run as this caller's launch, so it is checked on what the run will hold.
	// Stored variables count too: a node written before node writes were checked may hold some its
	// writer could not send.
	authorize := func(nodes []models.AnsibleWorkflowNode, vars map[string]any) error {
		for i := range nodes {
			if nodes[i].NodeType != models.WorkflowNodeTypeJobTemplate {
				continue
			}
			// The engine never starts a template of another organization, and a template stays in its
			// own. Any other reference it refuses may be mended before the node is dispatched, so it
			// excuses nothing here.
			template := &models.AnsibleWorkflowNode{JobTemplateID: nodes[i].JobTemplateID}
			if err := h.engine.CheckNodeReferents(c.Request.Context(), workflow.OrganizationID, template); errors.Is(err, ansible.ErrInvalidInput) {
				continue
			} else if err != nil {
				apierror.Internal(c, "Failed to check workflow nodes", err)
				return errLaunchAnswered
			}
			nodeVars, err := ansible.DecodeVariables(nodes[i].ExtraVars)
			if err != nil {
				return fmt.Errorf("node %q: %w", nodes[i].Identifier, err)
			}
			// vars is what the run will hold: the workflow's stored variables under the ones this
			// launch sends. Only the sent ones are new to the templates' credentials.
			if !h.authorizeNodeTemplates(c, user.ID, workflow, nodes[i:i+1], []map[string]any{extraVars}, attributePointer("extra-vars"), []map[string]any{vars, nodeVars}) {
				return errLaunchAnswered
			}
		}
		return nil
	}

	wfJob, err := h.engine.LaunchWorkflow(c.Request.Context(), workflow.ID, &user.ID, extraVars, authorize)
	if errors.Is(err, errLaunchAnswered) {
		return
	}
	// A variable the workflow does not prompt for is the caller's input; every other refusal is about
	// the state the workflow is in.
	if errors.Is(err, ansible.ErrNotPrompted) && answeredRefusedFields(c, err, attributePointer) {
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, formatWorkflowJob(wfJob, false))
}

// ListWorkflowJobs lists a workflow's runs.
// GET /api/v2/ansible/workflows/:id/jobs
func (h *WorkflowHandler) ListWorkflowJobs(c *gin.Context) {
	workflow := h.resolveWorkflowForRun(c, rbac.PermissionAnsibleJobTemplateRead)
	if workflow == nil {
		return
	}
	// This one caps rows, so it cannot use NewFullPageMeta. It already carried the true total,
	// just in a bespoke one-member block no client knows how to read; the six-member block says
	// the same thing in the shape go-tfe and fetchAllPages already expect. Reporting it obliges
	// the handler to honour page[number] too - see PageParams.
	page, perPage := jsonapi.PageParams(c, 50, 100)
	jobs, total, err := h.workflowRepo.ListWorkflowJobsByWorkflow(workflow.ID, perPage, jsonapi.Offset(page, perPage))
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list workflow runs")
		return
	}
	nameSchedule, ok := h.scheduleNameable(c, workflow.OrganizationID, jobs...)
	if !ok {
		return
	}
	data := make([]jsonapi.Resource[WorkflowJobAttributes], 0, len(jobs))
	for i := range jobs {
		data = append(data, formatWorkflowJob(&jobs[i], nameSchedule))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetWorkflowJob returns one run with its node jobs.
// GET /api/v2/ansible/workflow-jobs/:id
func (h *WorkflowHandler) GetWorkflowJob(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workflow job ID")
		return
	}
	wfJob, err := h.workflowRepo.GetWorkflowJobByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workflow run not found")
		return
	}
	// Permission via the parent workflow.
	workflow := h.resolveWorkflowByID(c, wfJob.WorkflowID, rbac.PermissionAnsibleJobTemplateRead)
	if workflow == nil {
		return
	}
	nameSchedule, ok := h.scheduleNameable(c, workflow.OrganizationID, *wfJob)
	if !ok {
		return
	}
	nodes := make([]jsonapi.Resource[WorkflowNodeJobAttributes], 0, len(wfJob.NodeJobs))
	for i := range wfJob.NodeJobs {
		nodes = append(nodes, formatWorkflowNodeJob(&wfJob.NodeJobs[i]))
	}
	jsonapi.WriteDoc(c, http.StatusOK, jsonapi.Document{Data: formatWorkflowJob(wfJob, nameSchedule), Included: nodes})
}

// ApproveWorkflowNode approves a waiting approval node.
// POST /api/v2/ansible/workflow-node-jobs/:id/approve
func (h *WorkflowHandler) ApproveWorkflowNode(c *gin.Context) {
	h.decideWorkflowNode(c, true)
}

// DenyWorkflowNode denies a waiting approval node.
// POST /api/v2/ansible/workflow-node-jobs/:id/deny
func (h *WorkflowHandler) DenyWorkflowNode(c *gin.Context) {
	h.decideWorkflowNode(c, false)
}

func (h *WorkflowHandler) decideWorkflowNode(c *gin.Context, approve bool) {
	if h.engine == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Workflow engine not configured")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid node job ID")
		return
	}
	nodeJob, err := h.workflowRepo.GetNodeJobByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workflow node run not found")
		return
	}
	wfJob, err := h.workflowRepo.GetWorkflowJobByID(nodeJob.WorkflowJobID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workflow run not found")
		return
	}
	// Approving runs jobs, so it requires execute permission on the workflow.
	if h.resolveWorkflowByID(c, wfJob.WorkflowID, rbac.PermissionAnsibleJobExecute) == nil {
		return
	}
	user, _ := h.authService.GetUserFromContext(c)
	var decidedBy *uuid.UUID
	if user != nil {
		decidedBy = &user.ID
	}
	if approve {
		err = h.engine.ApproveNode(c.Request.Context(), id, decidedBy)
	} else {
		err = h.engine.DenyNode(c.Request.Context(), id, decidedBy)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	}
	c.Status(http.StatusNoContent)
}
