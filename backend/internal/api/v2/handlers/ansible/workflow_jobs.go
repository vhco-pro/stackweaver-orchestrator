// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// resolveWorkflowForRun loads the workflow and checks the caller's permission.
// Writes the error response and returns nil on failure.
func (h *WorkflowHandler) resolveWorkflowForRun(c *gin.Context, permission rbac.Permission) *models.AnsibleWorkflow {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workflow ID")
		return nil
	}
	return h.resolveWorkflowByID(c, id, permission, "Workflow not found")
}

// resolveWorkflowByID is resolveWorkflowForRun for callers that already know
// the workflow ID (run/node-run endpoints whose :id is a different resource).
func (h *WorkflowHandler) resolveWorkflowByID(c *gin.Context, id uuid.UUID, permission rbac.Permission, missing string) *models.AnsibleWorkflow {
	workflow, err := h.workflowRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", missing)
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
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, workflow.OrganizationID, "You do not have permission to run this workflow", missing)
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

// workflowRunView is what a caller may see of a workflow's runs and do to them.
type workflowRunView struct {
	nameSchedule  bool // which schedule started a run
	readVariables bool
	execute       bool
	userNames     map[uuid.UUID]string
}

// workflowRunResources renders runs of the workflow for the caller. It writes the error response and
// answers ok false on failure.
func (h *WorkflowHandler) workflowRunResources(c *gin.Context, workflow *models.AnsibleWorkflow, runs ...models.AnsibleWorkflowJob) (resources []jsonapi.Resource[WorkflowJobAttributes], ok bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	var view workflowRunView
	if view.nameSchedule, ok = h.scheduleNameable(c, workflow.OrganizationID, runs...); !ok {
		return nil, false
	}
	ctx := c.Request.Context()
	for permission, allowed := range map[rbac.Permission]*bool{
		rbac.PermissionAnsibleJobTemplateRead: &view.readVariables, rbac.PermissionAnsibleJobExecute: &view.execute,
	} {
		if *allowed, err = h.checkWorkflowPermission(ctx, user.ID, workflow, permission); err != nil {
			apierror.Internal(c, "Failed to check permissions", err)
			return nil, false
		}
	}
	var people []uuid.UUID
	for i := range runs {
		for _, id := range []*uuid.UUID{runs[i].LaunchedBy, runs[i].CanceledBy} {
			if id != nil {
				people = append(people, *id)
			}
		}
	}
	if view.userNames, err = repository.NewUserRepository(h.workflowRepo.DB()).NamesByID(ctx, people); err != nil {
		apierror.Internal(c, "Failed to read who launched the workflow runs", err)
		return nil, false
	}
	resources = make([]jsonapi.Resource[WorkflowJobAttributes], len(runs))
	for i := range runs {
		resources[i] = formatWorkflowJob(&runs[i], view)
	}
	return resources, true
}

// writeWorkflowRun answers with one run.
func (h *WorkflowHandler) writeWorkflowRun(c *gin.Context, code int, workflow *models.AnsibleWorkflow, run *models.AnsibleWorkflowJob) {
	if resources, ok := h.workflowRunResources(c, workflow, *run); ok {
		jsonapi.WriteDocument(c, code, resources[0])
	}
}

func formatWorkflowJob(job *models.AnsibleWorkflowJob, view workflowRunView) jsonapi.Resource[WorkflowJobAttributes] {
	rels := WorkflowJobRelationships{Workflow: jsonapi.ToOne(job.WorkflowID.String(), "ansible-workflows")}
	if view.nameSchedule && job.ScheduleID != nil {
		r := jsonapi.ToOne(job.ScheduleID.String(), schedulesType)
		rels.Schedule = &r
	}
	if job.InventoryID != nil {
		rels.Inventory = jsonapi.ToOne(job.InventoryID.String(), "ansible-inventories")
	}
	if job.RelaunchedFromID != nil {
		rels.RelaunchedFrom = jsonapi.ToOne(job.RelaunchedFromID.String(), "ansible-workflow-jobs")
	}
	active := job.Status == models.WorkflowRunPending || job.Status == models.WorkflowRunRunning
	attributes := WorkflowJobAttributes{
		Name:              job.Name,
		Status:            job.Status,
		StartedAt:         jsonapi.FormatTimePtr(job.StartedAt),
		FinishedAt:        jsonapi.FormatTimePtr(job.FinishedAt),
		CreatedAt:         jsonapi.FormatTime(job.CreatedAt),
		ScheduledFor:      scheduledSlotOf(job.ScheduleID, job.ScheduledFor),
		Limit:             job.Limit,
		LaunchedBy:        view.userName(job.LaunchedBy),
		CancelRequestedAt: jsonapi.FormatTimePtr(job.CancelRequestedAt),
		CanceledBy:        view.userName(job.CanceledBy),
		Permissions: WorkflowJobPermissions{
			CanCancel:   view.execute && active && job.CancelRequestedAt == nil,
			CanRelaunch: view.execute && !active,
		},
	}
	if view.readVariables {
		attributes.ExtraVars, attributes.LaunchExtraVars = jsonOrNull(job.ExtraVars), jsonOrNull(job.LaunchExtraVars)
	}
	return jsonapi.Resource[WorkflowJobAttributes]{
		ID:            job.ID.String(),
		Type:          "ansible-workflow-jobs",
		Attributes:    attributes,
		Relationships: rels,
	}
}

// userName is the name of a user, nil for none and for one that was deleted.
func (v workflowRunView) userName(id *uuid.UUID) *string {
	if id == nil {
		return nil
	}
	if name, ok := v.userNames[*id]; ok {
		return &name
	}
	return nil
}

// jsonOrNull is a JSON column as it is, or null for an empty one.
func jsonOrNull(column []byte) json.RawMessage {
	if len(column) == 0 {
		return json.RawMessage("null")
	}
	return column
}

func formatWorkflowNodeJob(nodeJob *models.AnsibleWorkflowNodeJob) jsonapi.Resource[WorkflowNodeJobAttributes] {
	step := nodeJob.Step()
	var rels WorkflowNodeJobRelationships
	if nodeJob.NodeID != nil {
		rels.Node = jsonapi.ToOne(nodeJob.NodeID.String(), "ansible-workflow-nodes")
	}
	if nodeJob.AnsibleJobID != nil {
		r := jsonapi.ToOne(nodeJob.AnsibleJobID.String(), "ansible-jobs")
		rels.Job = &r
	}
	if step.JobTemplateID != nil {
		r := jsonapi.ToOne(step.JobTemplateID.String(), "ansible-job-templates")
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
			Status:       nodeJob.Status,
			NodeType:     step.NodeType,
			Identifier:   step.Identifier,
			StartedAt:    jsonapi.FormatTimePtr(nodeJob.StartedAt),
			FinishedAt:   jsonapi.FormatTimePtr(nodeJob.FinishedAt),
			Denied:       nodeJob.Denied,
			StatusReason: nodeJob.StatusReason,

			ReceivedArtifactNames: append([]string{}, nodeJob.ReceivedArtifactNames.Names...),
			WithheldArtifactNames: append([]models.WithheldArtifactName{}, nodeJob.WithheldArtifactNames.Names...),
			OmittedArtifactCount:  nodeJob.WithheldArtifactNames.Omitted,
			HiddenArtifactCount:   nodeJob.ReceivedArtifactNames.Hidden + nodeJob.WithheldArtifactNames.Hidden,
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
			ExtraVars models.ExtraVariables `json:"extra-vars"`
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

// on is the handler with its permission checks reading through tx, for a check made while tx holds a
// lock.
func (h *WorkflowHandler) on(tx *gorm.DB) *WorkflowHandler {
	bound := *h
	bound.workflowRepo = repository.NewAnsibleWorkflowRepository(tx)
	bound.rbacService = rbac.NewServiceWithTeams(repository.NewOrganizationRepository(tx), repository.NewTeamRepository(tx), repository.NewProjectRepository(tx))
	return &bound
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

	h.launchRun(c, workflow, extraVars, ansible.CheckLaunchVariables, attributePointer, func(ctx context.Context, user uuid.UUID, authorize ansible.LaunchAuthorizer) (*models.AnsibleWorkflowJob, error) {
		return h.engine.LaunchWorkflow(ctx, workflow.ID, &user, extraVars, authorize)
	})
}

// RelaunchWorkflowJob launches the workflow of an ended run as it is now, with the variables the run's
// launch submitted.
// POST /api/v2/ansible/workflow-jobs/:id/actions/relaunch
func (h *WorkflowHandler) RelaunchWorkflowJob(c *gin.Context) {
	original, workflow := h.resolveRunToControl(c)
	if original == nil {
		return
	}
	if original.Active() { // before its variables are looked at: a run that goes on is refused for that
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", ansible.ErrWorkflowRunNotEnded.Error())
		return
	}
	submitted, err := ansible.DecodeVariables(original.LaunchExtraVars)
	if err != nil {
		apierror.Internal(c, "Failed to read the variables of the workflow run", err)
		return
	}
	sentNothing := func(string) string { return "" } // so no refusal points into the request
	h.launchRun(c, workflow, submitted, ansible.CheckReplayedVariables, sentNothing, func(ctx context.Context, user uuid.UUID, authorize ansible.LaunchAuthorizer) (*models.AnsibleWorkflowJob, error) {
		return h.engine.RelaunchWorkflowJob(ctx, original, &user, authorize)
	})
}

// launchRun checks that the caller may launch the workflow with the submitted variables, launches it and
// answers with the new run or the refusal. check is what the submitted variables are held to, as in
// authorizeNodeTemplates, and pointer names the member of the request that holds a field. A caller who
// may not read the workflow is refused without the names of its stored variables and nodes, and may send
// variables only while the workflow prompts for them.
func (h *WorkflowHandler) launchRun(
	c *gin.Context, workflow *models.AnsibleWorkflow, extraVars map[string]any, check func(vars map[string]any) error, pointer func(field string) string,
	launch func(ctx context.Context, user uuid.UUID, authorize ansible.LaunchAuthorizer) (*models.AnsibleWorkflowJob, error),
) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if !authorizeLaunchVariables(c, check(extraVars), pointer("extra-vars"), func() (bool, error) {
		return h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateWrite)
	}) {
		return
	}

	mayRead, err := h.checkWorkflowPermission(c.Request.Context(), user.ID, workflow, rbac.PermissionAnsibleJobTemplateRead)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return
	}
	checkStored := check
	if !mayRead {
		checkStored = ansible.CheckReplayedVariables
	}

	// The nodes' templates run as this caller's launch, so it is checked on what the run will hold.
	// Stored variables count too: a node written before node writes were checked may hold some its
	// writer could not send.
	authorize := func(tx *gorm.DB, workflow *models.AnsibleWorkflow, nodes []models.AnsibleWorkflowNode, vars map[string]any) (map[uuid.UUID]bool, error) {
		if !mayRead { // before anything the workflow stores is looked at
			if err := ansible.CheckVariablesPrompted(workflow, extraVars); err != nil {
				return nil, err
			}
		}
		// vars is what the run will hold: the workflow's stored variables under the ones this launch sends.
		stored := vars
		if !mayRead { // a sent variable would hide a stored one, and the answer would tell that it is there
			var err error
			if stored, err = ansible.DecodeVariables(workflow.ExtraVars); err != nil {
				return nil, err
			}
		}
		onTx, withoutCredentials := h.on(tx), map[uuid.UUID]bool{}
		for i := range nodes {
			if nodes[i].NodeType != models.WorkflowNodeTypeJobTemplate {
				continue
			}
			// The engine never starts a template of another organization, and a template stays in its
			// own. Any other reference it refuses may be mended before the node is dispatched, so it
			// excuses nothing here.
			template := &models.AnsibleWorkflowNode{JobTemplateID: nodes[i].JobTemplateID}
			if err := ansible.CheckNodeReferentsOn(c.Request.Context(), tx, workflow.OrganizationID, template); errors.Is(err, ansible.ErrInvalidInput) {
				continue
			} else if err != nil {
				apierror.Internal(c, "Failed to check workflow nodes", err)
				return nil, errLaunchAnswered
			}
			nodeVars, err := ansible.DecodeVariables(nodes[i].ExtraVars)
			if err != nil {
				return nil, fmt.Errorf("node %q: %w", nodes[i].Identifier, err)
			}
			// Only the sent variables are new to the templates' credentials.
			if !onTx.authorizeNodeTemplates(c, user.ID, workflow, nodes[i:i+1], []map[string]any{extraVars}, pointer("extra-vars"), nil, check) ||
				!onTx.authorizeNodeTemplates(c, user.ID, workflow, nodes[i:i+1], nil, "", []map[string]any{stored, nodeVars}, checkStored) {
				return nil, errLaunchAnswered
			}
			if nodes[i].JobTemplate == nil {
				continue
			}
			// The template may hold a credential by the time the node starts.
			without, ok := launchWithoutCredentials(c, onTx.rbacService, user.ID, nodes[i].JobTemplate, extraVars)
			if !ok {
				return nil, errLaunchAnswered
			}
			withoutCredentials[nodes[i].ID] = without
		}
		return withoutCredentials, nil
	}

	wfJob, err := launch(c.Request.Context(), user.ID, authorize)
	if errors.Is(err, errLaunchAnswered) || writeExtraVarsNotStorable(c, err) {
		return
	}
	// A variable the workflow does not prompt for is the caller's input; every other refusal is about
	// the state the workflow is in.
	if errors.Is(err, ansible.ErrNotPrompted) && answeredRefusedFields(c, err, pointer) {
		return
	}
	if errors.Is(err, ansible.ErrWorkflowNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow not found")
		return
	}
	if err != nil {
		detail := err.Error()
		if !mayRead && !errors.Is(err, ansible.ErrWorkflowQueueFull) && !errors.Is(err, ansible.ErrWorkflowRunNotEnded) {
			logger.Warnf("Refused a launch of workflow %s: %v", workflow.ID, err)
			detail = "the workflow cannot be launched as it is now; a member who may read it is told why"
		}
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
		return
	}
	h.writeWorkflowRun(c, http.StatusCreated, workflow, wfJob)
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
	data, ok := h.workflowRunResources(c, workflow, jobs...)
	if !ok {
		return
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
	workflow := h.resolveWorkflowByID(c, wfJob.WorkflowID, rbac.PermissionAnsibleJobTemplateRead, "Workflow run not found")
	if workflow == nil {
		return
	}
	run, ok := h.workflowRunResources(c, workflow, *wfJob)
	if !ok {
		return
	}
	nodes := make([]jsonapi.Resource[WorkflowNodeJobAttributes], 0, len(wfJob.NodeJobs))
	for i := range wfJob.NodeJobs {
		nodes = append(nodes, formatWorkflowNodeJob(&wfJob.NodeJobs[i]))
	}
	jsonapi.WriteDoc(c, http.StatusOK, jsonapi.Document{Data: run[0], Included: nodes})
}

// CancelWorkflowJob cancels a run: what waits is canceled, what runs is asked to stop, and the run ends
// once it has.
// POST /api/v2/ansible/workflow-jobs/:id/actions/cancel
func (h *WorkflowHandler) CancelWorkflowJob(c *gin.Context) {
	run, workflow := h.resolveRunToControl(c)
	if run == nil {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	run, err = h.engine.CancelWorkflowJob(c.Request.Context(), run.ID, &user.ID)
	switch {
	case errors.Is(err, repository.ErrWorkflowRunEnded):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The workflow run has already ended")
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Workflow run not found")
		return
	case err != nil:
		apierror.Internal(c, "Failed to cancel the workflow run", err)
		return
	}
	h.writeWorkflowRun(c, http.StatusOK, workflow, run)
}

// resolveRunToControl loads the run named in the path, and its workflow, for a caller who may launch the
// workflow. It writes the error response and returns nil on failure.
func (h *WorkflowHandler) resolveRunToControl(c *gin.Context) (*models.AnsibleWorkflowJob, *models.AnsibleWorkflow) {
	if h.engine == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Workflow engine not configured")
		return nil, nil
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workflow job ID")
		return nil, nil
	}
	run, err := h.workflowRepo.GetWorkflowJobByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workflow run not found")
		return nil, nil
	}
	workflow := h.resolveWorkflowByID(c, run.WorkflowID, rbac.PermissionAnsibleJobExecute, "Workflow run not found")
	if workflow == nil {
		return nil, nil
	}
	return run, workflow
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
	if h.resolveWorkflowByID(c, wfJob.WorkflowID, rbac.PermissionAnsibleJobExecute, "Workflow node run not found") == nil {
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
