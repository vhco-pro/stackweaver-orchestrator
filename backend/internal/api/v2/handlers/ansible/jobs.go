// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/placement"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// JobHandler handles Ansible job API endpoints
type JobHandler struct {
	jobService   *ansible.JobService
	projectRepo  *repository.ProjectRepository
	orgRepo      *repository.OrganizationRepository
	templateRepo *repository.AnsibleJobTemplateRepository
	authService  *auth.Service
	rbacService  *rbac.Service
}

// NewJobHandler creates a new job handler
func NewJobHandler(
	jobService *ansible.JobService,
	projectRepo *repository.ProjectRepository,
	orgRepo *repository.OrganizationRepository,
	templateRepo *repository.AnsibleJobTemplateRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *JobHandler {
	return &JobHandler{
		jobService:   jobService,
		projectRepo:  projectRepo,
		orgRepo:      orgRepo,
		templateRepo: templateRepo,
		authService:  authService,
		rbacService:  rbacService,
	}
}

// reader shows jobs to the request's caller.
func (h *JobHandler) reader(c *gin.Context, user *models.User) *jobReader {
	return newJobReader(c.Request.Context(), user.ID, h.rbacService, h.projectRepo)
}

// launchProject is the project relationship of a launch without a template.
type launchProject struct {
	Data jsonapi.Nullable[struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}] `json:"data"`

	// present is set when the request has the relationship at all, and malformed when it does not
	// hold one identifier or null.
	present   bool
	malformed bool
}

// UnmarshalJSON records that the relationship was in the document, which its value does not tell for
// {} and null. It replaces what an earlier member of the same name left, so the last one counts
// whole. A wrong shape is recorded and not returned, because the decoder's own error does not name
// the relationship; named reports it.
func (p *launchProject) UnmarshalJSON(raw []byte) error {
	*p = launchProject{present: true}
	var members struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &members) != nil {
		p.malformed = true
		return nil
	}
	if members.Data != nil {
		p.malformed = json.Unmarshal(members.Data, &p.Data) != nil
	}
	return nil
}

// projectsType is the JSON:API resource type of a project.
const projectsType = "projects"

// named returns the project a launch names: nil when the request leaves the relationship out or sends
// "data": null. Anything else that is not one identifier of a project is answered 400 here and
// returns false, because reading it as an omitted one would start a job its caller described
// incompletely.
func (p *launchProject) named(c *gin.Context) (*uuid.UUID, bool) {
	if !p.present {
		return nil, true
	}
	if p.malformed {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest,
			`data.relationships.project must be an object whose "data" is null or one identifier with the type "projects" and an id`)
		return nil, false
	}
	if p.Data.Null {
		return nil, true
	}
	id, err := uuid.Parse(p.Data.Value.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid project ID")
		return nil, false
	}
	if p.Data.Value.Type != projectsType {
		jsonapi.WriteWrongTypeAt(c, "data.relationships.project.data", projectsType, p.Data.Value.Type)
		return nil, false
	}
	return &id, true
}

// LaunchJobRequest represents the request to launch a job
type LaunchJobRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name           string                `json:"name"`
			JobType        string                `json:"job-type"`
			ExtraVars      models.ExtraVariables `json:"extra-vars"`
			Limit          string                `json:"limit"`
			Tags           string                `json:"tags"`
			SkipTags       string                `json:"skip-tags"`
			Verbosity      int                   `json:"verbosity"`
			Forks          *int                  `json:"forks" doc:"Parallelism for this job. 0, omission or null leaves forks unset so the executor omits -f and the applicable ansible.cfg or Ansible's default of 5 applies. A positive integer passes -f <n>. A negative value answers 400 with a source.pointer to /data/attributes/forks."`
			BecomeEnabled  bool                  `json:"become-enabled"`
			DiffMode       bool                  `json:"diff-mode"`
			AnsibleVersion string                `json:"ansible-version"`
			// SourceMode is the playbook source mode of this one job, cached or fresh; absent or null keeps
			// the playbook's own (#725).
			SourceMode *string `json:"source-mode"`
		} `json:"attributes"`
		Relationships struct {
			// Project is optional; launchProject.named tells an absent one from an incomplete one.
			Project  launchProject `json:"project,omitempty"`
			Playbook struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"playbook"`
			Inventory struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"inventory"`
			// Credentials is the job's credential set (AWX-style: at most one per
			// type, vault credentials may repeat with distinct vault IDs).
			Credentials struct {
				Data []struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"credentials,omitempty"`
			// AgentPool is a pool the launch names (#1376); without it the job takes the project's or
			// the organization's agent-mode default, else hosted capacity.
			AgentPool struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"agent-pool,omitempty"`
		} `json:"relationships"`
	} `json:"data"`
}

// launchJobAttributes and launchJobRelationships are the members an ad hoc playbook launch reads;
// any other member is refused (#1376).
var (
	launchJobAttributes    = []string{"name", "job-type", "extra-vars", "limit", "tags", "skip-tags", "verbosity", "forks", "become-enabled", "diff-mode", "ansible-version", "source-mode"}
	launchJobRelationships = []string{"project", "playbook", "inventory", "credentials", "agent-pool"}
	templateLaunchAttrs    = []string{"extra-vars", "limit", "tags", "skip-tags", "job-type", "diff-mode", "source-mode"}
)

// ansibleJobsType is the JSON:API resource type a launch document carries: a launch creates a job.
const ansibleJobsType = "ansible-jobs"

// LaunchFromTemplateRequest is the document a template launch may carry. The whole body is
// optional; see decodeLaunchFromTemplateRequest for what counts as absent.
type LaunchFromTemplateRequest struct {
	Data *LaunchFromTemplateData `json:"data"`
}

// LaunchFromTemplateData is the resource object of a launch document.
type LaunchFromTemplateData struct {
	Type       string                       `json:"type"`
	Attributes LaunchFromTemplateAttributes `json:"attributes"`
}

// LaunchFromTemplateAttributes are the values one launch sets in place of the template's own.
// The three strings are pointers because absent and empty mean different things: an absent
// attribute keeps the template's value, an empty one replaces it with nothing.
type LaunchFromTemplateAttributes struct {
	ExtraVars models.ExtraVariables `json:"extra-vars"`
	Limit     *string               `json:"limit"`
	Tags      *string               `json:"tags"`
	SkipTags  *string               `json:"skip-tags"`
	// JobType and DiffMode replace the template's for this launch; a value other than the
	// template's needs its ask-on-launch flag (#1376).
	JobType  *string `json:"job-type"`
	DiffMode *bool   `json:"diff-mode"`
	// SourceMode is the playbook source mode of this one job, cached or fresh; one other than the
	// playbook's needs ask-source-mode-on-launch (#725).
	SourceMode *string `json:"source-mode"`
}

// flatLaunchKeys are the override names as top-level members of the body, in the snake_case
// spelling and the dash-case one. A launch has never read them there, so a body carrying one is
// refused rather than launched without the values its sender believes it set.
var flatLaunchKeys = []string{"extra_vars", "extra-vars", "limit", "tags", "skip_tags", "skip-tags", "job_type", "job-type", "diff_mode", "diff-mode", "source_mode", "source-mode"}

const flatLaunchKeysDetail = "top-level fields are not accepted: extra_vars, limit, tags, skip_tags, job_type, diff_mode, source_mode; " +
	"use data.attributes (extra-vars, limit, tags, skip-tags, job-type, diff-mode, source-mode)"

// decodeLaunchFromTemplateRequest reads the optional launch body. On a rejection it writes the
// 400 itself and returns false.
//
// A body with no bytes, only whitespace, or no members at all ("{}", "null") asks for nothing
// and launches with the template's values. Anything else must be a document of type
// "ansible-jobs". The body is read once and decoded twice from the same bytes, first for its
// top-level members, so that a sender of the flat shape gets the most specific message: flat
// override keys first (even beside a valid document), then a missing `data`, then `data.type`.
func decodeLaunchFromTemplateRequest(c *gin.Context) (ansible.TemplateLaunchOverrides, bool) {
	var none ansible.TemplateLaunchOverrides

	raw, err := c.GetRawData()
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "request body could not be read")
		return none, false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return none, true
	}

	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		if _, isSyntax := errors.AsType[*json.SyntaxError](err); isSyntax {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
			return none, false
		}
		// Valid JSON that is not an object: not a document of any kind.
		jsonapi.WriteDocumentRequired(c, ansibleJobsType)
		return none, false
	}
	for _, key := range flatLaunchKeys {
		if _, present := members[key]; present {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, flatLaunchKeysDetail)
			return none, false
		}
	}
	if len(members) == 0 {
		return none, true
	}

	if member := unreadMember(raw, templateLaunchAttrs, nil); member != "" {
		writeUnreadMember(c, member, templateLaunchAttrs)
		return none, false
	}
	var req LaunchFromTemplateRequest
	if err := binding.JSON.BindBody(raw, &req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return none, false
	}
	if req.Data == nil {
		jsonapi.WriteDocumentRequired(c, ansibleJobsType)
		return none, false
	}
	if req.Data.Type != ansibleJobsType {
		jsonapi.WriteWrongType(c, ansibleJobsType, req.Data.Type)
		return none, false
	}

	attrs := req.Data.Attributes
	overrides := ansible.TemplateLaunchOverrides{
		ExtraVars:  models.JobExtraVars(attrs.ExtraVars),
		Limit:      attrs.Limit,
		Tags:       attrs.Tags,
		SkipTags:   attrs.SkipTags,
		DiffMode:   attrs.DiffMode,
		SourceMode: attrs.SourceMode,
	}
	if attrs.JobType != nil {
		jobType := models.AnsibleJobType(*attrs.JobType)
		overrides.JobType = &jobType
	}
	return overrides, true
}

// syncGrant is the playbook a launch may sync: playbookID when the caller may write it, which is what a
// sync needs, and nil otherwise. The service holds the grant against the playbook it locks: it decides
// whether a capture the launch requests is a sync of the playbook or for the job alone, and whether the
// launch may run a playbook kept cached fresh (ansible.ErrFreshLaunchNeedsSync). It writes the error and
// returns false when the permission cannot be read.
func (h *JobHandler) syncGrant(c *gin.Context, userID, playbookID, projectID uuid.UUID) (*uuid.UUID, bool) {
	allowed, err := h.rbacService.CheckAnsibleResourcePermission(c.Request.Context(), userID,
		rbac.ResourceTypeAnsiblePlaybook, playbookID.String(), rbac.PermissionAnsiblePlaybookWrite, &projectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, false
	}
	if !allowed {
		return nil, true
	}
	return &playbookID, true
}

// ListByProject lists all jobs for a project
// GET /api/v2/projects/:id/ansible/jobs
func (h *JobHandler) ListByProject(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
		return
	}

	// RBAC check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJob,
		"",
		rbac.PermissionAnsibleJobRead,
		&projectID,
	)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, projectID, "You don't have permission to list jobs in this project", "Project not found")
		return
	}

	// filter[slice-group-id] returns the sibling slices of one sliced launch -
	// the whole fan-out, unpaginated, because a caller asking for it wants to
	// present them as the single logical run they were.
	if groupStr := c.Query("filter[slice-group-id]"); groupStr != "" {
		groupID, parseErr := uuid.Parse(groupStr)
		if parseErr != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid filter[slice-group-id]: must be a UUID")
			return
		}
		siblings, listErr := h.jobService.ListJobsBySliceGroup(projectID, groupID)
		if listErr != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list jobs")
			return
		}
		jsonapi.WriteDocumentMeta(c, http.StatusOK, h.reader(c, user).all(siblings), jsonapi.NewPaginationMeta(1, len(siblings), int64(len(siblings))))
		return
	}

	// filter[job-template-id] narrows the list to one template's jobs, so a template page reads its
	// recent jobs under the project's job read (#1312). The name stays literal at the c.Query call,
	// where the golden harness records what a handler reads for the API reference.
	var filter repository.JobListFilter
	var ok bool
	if filter.TemplateID, ok = optionalUUIDFilter(c, "filter[job-template-id]", c.Query("filter[job-template-id]")); !ok {
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	jobs, total, err := h.jobService.ListJobsByProjectFiltered(projectID, filter, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list jobs")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, h.reader(c, user).all(jobs), jsonapi.NewPaginationMeta(page, perPage, total))
}

// ListByOrganization lists all jobs for an organization
// GET /api/v2/organizations/:name/ansible/jobs
func (h *JobHandler) ListByOrganization(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// RBAC check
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
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You don't have permission to list jobs in this organization")
		return
	}

	// filter[job-template-id], filter[playbook-id] and filter[schedule-id] narrow the list to one
	// template's, playbook's or schedule's jobs, so its page reads its recent jobs from every page
	// (#914; the Schedules spec, S2).
	// The names stay literal at each c.Query call, where the golden harness records what a
	// handler reads for the API reference.
	var filter repository.JobListFilter
	var ok bool
	if filter.TemplateID, ok = optionalUUIDFilter(c, "filter[job-template-id]", c.Query("filter[job-template-id]")); !ok {
		return
	}
	if filter.PlaybookID, ok = optionalUUIDFilter(c, "filter[playbook-id]", c.Query("filter[playbook-id]")); !ok {
		return
	}
	if filter.ScheduleID, ok = optionalUUIDFilter(c, "filter[schedule-id]", c.Query("filter[schedule-id]")); !ok {
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	jobs, total, err := h.jobService.ListJobsByOrganizationFiltered(org.ID, filter, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list jobs")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, h.reader(c, user).all(jobs), jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetQueue gets the job queue for an organization
// GET /api/v2/organizations/:name/ansible/jobs/queue
func (h *JobHandler) GetQueue(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// RBAC check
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
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You don't have permission to view the job queue for this organization")
		return
	}

	// page[number]/page[size], matching what the client actually sends (pageQuery in
	// frontend/src/api/ansible.ts). This read `limit`, which was harmless only while the
	// endpoint reported no total: now that it reports a true one, total-pages can exceed 1, and
	// serving page 1 for every page requested is exactly the inventory-sources defect (#761).
	page, limit := jsonapi.PageParams(c, 50, 100)

	// A top-N view of the queue, not a pageable collection: the caller gets the oldest `limit`
	// and there is no page 2. The block is still honest about that - one page of `limit`, and a
	// total-count describing the whole queue, which is what tells an operator whether they are
	// seeing all of it (#773).
	jobs, total, err := h.jobService.GetJobQueue(org.ID, limit, jsonapi.Offset(page, limit))
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get job queue")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, h.reader(c, user).all(jobs), jsonapi.NewPaginationMeta(page, limit, total))
}

// launchJobType reads a launch's job-type attribute. An absent value is a run. Any value other than
// run, check or syntax is refused: reading it as a run would change the hosts of a launch that
// asked for a dry run (#1376).
func launchJobType(sent string) (models.AnsibleJobType, error) {
	switch sent {
	case "", string(models.AnsibleJobTypeRun):
		return models.AnsibleJobTypeRun, nil
	case string(models.AnsibleJobTypeCheck):
		return models.AnsibleJobTypeCheck, nil
	case string(models.AnsibleJobTypeSyntax):
		return models.AnsibleJobTypeSyntax, nil
	}
	return "", fmt.Errorf("job-type %q is not a job type a launch takes; use run, check or syntax", sent)
}

// LaunchByOrganization launches a new job (org-scoped, TFE-compatible pattern)
// POST /api/v2/organizations/:name/ansible/jobs
func (h *JobHandler) LaunchByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// The body names the playbook, and the launch is authorized in its project: authorizeDirectLaunch.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	raw, err := c.GetRawData()
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "request body could not be read")
		return
	}
	if member := unreadMember(raw, launchJobAttributes, launchJobRelationships); member != "" {
		writeUnreadMember(c, member, append(append([]string{}, launchJobAttributes...), launchJobRelationships...))
		return
	}
	var req LaunchJobRequest
	if err := binding.JSON.BindBody(raw, &req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != ansibleJobsType {
		jsonapi.WriteWrongType(c, ansibleJobsType, req.Data.Type)
		return
	}
	jobType, err := launchJobType(req.Data.Attributes.JobType)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// The project is optional: the job runs in its playbook's project, and a project the request
	// names must be that one (authorizeDirectLaunch).
	namedProject, ok := req.Data.Relationships.Project.named(c)
	if !ok {
		return
	}

	// Parse playbook ID
	playbookID, err := uuid.Parse(req.Data.Relationships.Playbook.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	// Parse inventory ID
	inventoryID, err := uuid.Parse(req.Data.Relationships.Inventory.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	// Parse the credential set (optional)
	var credentialIDs []uuid.UUID
	for _, ref := range req.Data.Relationships.Credentials.Data {
		cid, err := uuid.Parse(ref.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
			return
		}
		credentialIDs = append(credentialIDs, cid)
	}

	// The pool the launch names; the service checks that the project may use it (#1376).
	var agentPoolID *uuid.UUID
	if ref := req.Data.Relationships.AgentPool.Data; ref != nil {
		id, err := uuid.Parse(ref.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, ansible.ErrPoolNotFound.Error())
			return
		}
		agentPoolID = &id
	}

	projectID, named, ok := authorizeDirectLaunch(c, h.rbacService, h.jobService, user.ID, org.ID, directLaunchReferents{
		playbookID: playbookID, inventoryID: inventoryID, namedProject: namedProject, withCredentials: len(credentialIDs) > 0,
	})
	if !ok {
		return
	}
	err = h.jobService.CheckNamedCredentials(c.Request.Context(), projectID, credentialIDs)
	var clash *repository.CredentialSetConflictError
	if errors.As(err, &clash) { // a variable with two owners, as when a job template takes the credentials
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", clash.Error())
		return
	}
	if answeredProjectReferent(c, err, h.projectRepo, h.rbacService, user.ID, "the playbook's project") || !referentsAccepted(c, err, "Failed to launch job") {
		return
	}

	syncable, ok := h.syncGrant(c, user.ID, playbookID, projectID)
	if !ok {
		return
	}

	createdBy := &user.ID

	forks := 0
	if req.Data.Attributes.Forks != nil {
		forks = *req.Data.Attributes.Forks
	}

	input := ansible.LaunchJobInput{
		ProjectID:      projectID,
		PlaybookID:     playbookID,
		InventoryID:    inventoryID,
		Name:           req.Data.Attributes.Name,
		JobType:        jobType,
		ExtraVars:      models.JobExtraVars(req.Data.Attributes.ExtraVars),
		Limit:          req.Data.Attributes.Limit,
		Tags:           req.Data.Attributes.Tags,
		SkipTags:       req.Data.Attributes.SkipTags,
		Verbosity:      req.Data.Attributes.Verbosity,
		Forks:          forks,
		CredentialIDs:  credentialIDs,
		AgentPoolID:    agentPoolID,
		BecomeEnabled:  req.Data.Attributes.BecomeEnabled,
		DiffMode:       req.Data.Attributes.DiffMode,
		AnsibleVersion: req.Data.Attributes.AnsibleVersion,
		CreatedBy:      createdBy,

		SourceMode:         req.Data.Attributes.SourceMode,
		SyncablePlaybookID: syncable,
		InventoriesChecked: named,
	}

	job, err := h.jobService.LaunchJob(context.Background(), input)
	// A caller of this route may hold a project key, which cannot list the organization's pools.
	// A pool the project may not use therefore answers as one that does not exist, without its name.
	if errors.Is(err, ansible.ErrPoolNotUsable) {
		err = ansible.ErrPoolNotFound
	}
	if freshLaunchRefused(c, err, attributePointer("source-mode")) || answeredRefusedFields(c, err, attributePointer) {
		return
	}
	// A credential or pool the job may not name answers 400, an identity its pool does not offer 422.
	if answeredRefusedFields(c, err, attributePointer) ||
		answeredProjectReferent(c, err, h.projectRepo, h.rbacService, user.ID, "the playbook's project") ||
		!launchAccepted(c, err, "Failed to launch job") {
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, h.reader(c, user).one(job))
}

// Get retrieves a job by ID
// GET /api/v2/ansible/jobs/:id
func (h *JobHandler) Get(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job ID")
		return
	}

	// RBAC check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	job, err := h.jobService.GetJob(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job not found")
		return
	}

	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJob,
		job.ID.String(),
		rbac.PermissionAnsibleJobRead,
		&job.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, job.ProjectID, "You don't have permission to view this job", "Job not found")
		return
	}

	waits, capture, err := h.jobService.WaitingFor(c.Request.Context(), job)
	if err != nil {
		logger.Errorf("Reading job %s: %v", job.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read what the job waits for")
		return
	}

	listed := h.reader(c, user).one(job)
	doc := jsonapi.Resource[JobDetailAttributes]{
		ID: listed.ID, Type: listed.Type, Relationships: listed.Relationships,
		Attributes: JobDetailAttributes{
			JobAttributes: listed.Attributes, Artifacts: job.Artifacts, ArtifactsHidden: job.Artifacts.Hidden(), ArtifactsDropped: job.ArtifactsDropped,
		},
	}
	if doc.Attributes.ArtifactsHidden || job.Artifacts == nil {
		doc.Attributes.Artifacts = models.JobArtifacts{}
	}
	doc.Attributes.WaitingFor = &waits
	if capture != nil && doc.Attributes.Placement.ImagePull == "" {
		doc.Attributes.Placement.ImagePull = placement.WorkItemImagePull(capture)
	}
	doc.Attributes.Placement = placement.WithQueue(h.jobService.HostedQueueAt, doc.Attributes.Placement, job.AgentPoolID, job.CreatedAt,
		job.Status == models.AnsibleJobStatusPending && job.RunnerID == nil)
	jsonapi.WriteDocument(c, http.StatusOK, doc)
}

// Cancel cancels a job
// POST /api/v2/ansible/jobs/:id/actions/cancel
func (h *JobHandler) Cancel(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job ID")
		return
	}

	// RBAC check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	existingJob, err := h.jobService.GetJob(id)
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			apierror.Internal(c, "Could not read job", err)
			return
		}
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job not found")
		return
	}

	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJob,
		existingJob.ID.String(),
		rbac.PermissionAnsibleJobExecute,
		&existingJob.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, existingJob.ProjectID, "You don't have permission to cancel this job", "Job not found")
		return
	}

	job, err := h.jobService.CancelJob(id)
	if err != nil {
		if errors.Is(err, ansible.ErrJobNotCancelable) {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
			return
		}
		apierror.Internal(c, "Could not cancel job", err)
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, h.reader(c, user).one(job))
}

// jobPlaybookDeletedDetail answers a relaunch of a job whose playbook was deleted. The job keeps
// its history, but there is no playbook left to run.
const jobPlaybookDeletedDetail = "Cannot relaunch job: the playbook it ran has been deleted. " +
	"Launch the job again from another playbook or job template."

// Relaunch relaunches a job
// POST /api/v2/ansible/jobs/:id/actions/relaunch
func (h *JobHandler) Relaunch(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job ID")
		return
	}

	// RBAC check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	existingJob, err := h.jobService.GetJob(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job not found")
		return
	}

	// Relaunching an ad hoc job runs an ad hoc command, so it takes what Run Command takes.
	projectDescription := "the playbook's project"
	var named []models.AnsibleInventory
	if existingJob.JobType == models.AnsibleJobTypeAdHoc {
		projectDescription = "the command's project"
		var ok bool
		if named, ok = authorizeAdHoc(c, h.rbacService, h.jobService, user.ID, existingJob.ProjectID, &existingJob.Inventory, len(existingJob.Credentials) > 0, "Job not found"); !ok {
			return
		}
	} else {
		hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			user.ID,
			rbac.ResourceTypeAnsibleJob,
			existingJob.ID.String(),
			rbac.PermissionAnsibleJobExecute,
			&existingJob.ProjectID,
		)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return
		}
		if !hasPermission {
			apierror.RefuseInProject(c, h.rbacService, user.ID, existingJob.ProjectID, "You don't have permission to relaunch this job", "Job not found")
			return
		}
		var ok bool
		if named, ok = authorizeRelaunchInventory(c, h.rbacService, h.jobService, user.ID, existingJob); !ok {
			return
		}
	}

	// A relaunch sends the variables of the original launch again, so its caller is held to what a
	// launch of the template lets them send (#1118). The job's record says what that launch sent: the
	// values it runs with can be those of a variable set the caller may not read.
	if existingJob.TemplateID != nil && existingJob.LaunchOverrides != nil {
		template, err := h.templateRepo.GetByID(*existingJob.TemplateID)
		if err != nil {
			apierror.Internal(c, "Failed to relaunch job", err)
			return
		}
		if !authorizeStoredTemplateVariables(c, h.rbacService, user.ID, template, ansible.CheckLaunchedVariables(existingJob), "") {
			return
		}
	}

	var syncable *uuid.UUID
	if existingJob.PlaybookID != nil {
		var ok bool
		if syncable, ok = h.syncGrant(c, user.ID, *existingJob.PlaybookID, existingJob.ProjectID); !ok {
			return
		}
	}

	createdBy := &user.ID

	job, err := h.jobService.RelaunchJobWithSyncGrant(context.Background(), id, createdBy, syncable, named)
	if freshLaunchRefused(c, err, "") {
		return
	}
	if errors.Is(err, ansible.ErrNotPrompted) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	}
	if answeredProjectReferent(c, err, h.projectRepo, h.rbacService, user.ID, projectDescription) || !launchAccepted(c, err, "Failed to relaunch job") {
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, h.reader(c, user).one(job))
}

// Delete deletes a job
// DELETE /api/v2/ansible/jobs/:id
func (h *JobHandler) Delete(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job ID")
		return
	}

	// RBAC check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	existingJob, err := h.jobService.GetJob(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job not found")
		return
	}

	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJob,
		existingJob.ID.String(),
		rbac.PermissionAnsibleJobExecute,
		&existingJob.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, existingJob.ProjectID, "You don't have permission to delete this job", "Job not found")
		return
	}

	err = h.jobService.DeleteJob(id)
	if errors.Is(err, repository.ErrJobUnfinished) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Wait for the job to finish before deleting it. A user with permission to execute the job can cancel it. After cancellation, wait for the execution to stop.")
		return
	}
	if errors.Is(err, repository.ErrJobStepUnsettled) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The workflow step of this job has yet to take the job's result. Try again in a moment.")
		return
	}
	if err != nil {
		// AUD-063: don't echo the raw service error to the client.
		apierror.Internal(c, "Failed to delete job", err)
		return
	}

	c.Status(http.StatusNoContent)
}

// GetEvents retrieves events for a job
// GET /api/v2/ansible/jobs/:id/events
// validEventStatuses are the values filter[status] accepts - the same vocabulary
// the run viewer's status tiles use.
var validEventStatuses = map[string]bool{
	"ok": true, "changed": true, "failed": true, "unreachable": true, "skipped": true,
}

// maxEventsPerPoll caps one `?after=` response; a burst larger than this is
// picked up by the next poll.
const maxEventsPerPoll = 2000

func (h *JobHandler) GetEvents(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job ID")
		return
	}

	// RBAC check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	job, err := h.jobService.GetJob(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job not found")
		return
	}

	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJob,
		job.ID.String(),
		rbac.PermissionAnsibleJobRead,
		&job.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, job.ProjectID, "You don't have permission to view events for this job", "Job not found")
		return
	}

	// filter[host] / filter[status] / filter[task] / filter[counter] narrow the
	// stream in the database instead of in the browser, which is what keeps a
	// 500-host run usable. They compose with each other, with `after`, and with
	// pagination.
	filter := repository.EventFilter{
		Host: c.Query("filter[host]"),
		Task: c.Query("filter[task]"),
	}

	if status := c.Query("filter[status]"); status != "" {
		if !validEventStatuses[status] {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid filter[status]: must be one of ok, changed, failed, unreachable, skipped")
			return
		}
		filter.Status = status
	}

	if counterStr := c.Query("filter[counter]"); counterStr != "" {
		counter, parseErr := strconv.Atoi(counterStr)
		if parseErr != nil || counter < 0 {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid filter[counter]: must be a non-negative integer")
			return
		}
		filter.Counter = &counter
	}

	// fields[events]=summary drops the heavy parts of each event (stdout,
	// gathered facts, module args, loop results) so a client that only needs to
	// draw the run does not download megabytes of module output.
	summary := false
	if fields := c.Query("fields[events]"); fields != "" {
		if fields != "summary" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid fields[events]: the only supported value is \"summary\"")
			return
		}
		summary = true
	}

	// Incremental live polling: ?after=<counter> returns only events newer
	// than the given counter, so a polling client appends instead of
	// re-downloading the whole history every interval.
	if afterStr := c.Query("after"); afterStr != "" {
		after, parseErr := strconv.Atoi(afterStr)
		if parseErr != nil || after < 0 {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid after parameter")
			return
		}
		filter.After = &after
		events, _, listErr := h.jobService.GetJobEventsFiltered(id, filter, maxEventsPerPoll, 0)
		if listErr != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get job events")
			return
		}
		jsonapi.WriteDocument(c, http.StatusOK, formatEventsResponse(events, summary))
		return
	}

	page, perPage := jsonapi.PageParams(c, 100, 500)
	offset := (page - 1) * perPage

	events, total, err := h.jobService.GetJobEventsFiltered(id, filter, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get job events")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formatEventsResponse(events, summary), jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetOutput retrieves the combined output for a job
// GET /api/v2/ansible/jobs/:id/output
func (h *JobHandler) GetOutput(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job ID")
		return
	}

	// RBAC check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	job, err := h.jobService.GetJob(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job not found")
		return
	}

	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJob,
		job.ID.String(),
		rbac.PermissionAnsibleJobRead,
		&job.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, job.ProjectID, "You don't have permission to view output for this job", "Job not found")
		return
	}

	output, err := h.jobService.GetJobOutput(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get job output")
		return
	}

	// The output is a text stream, so it is served as text, the way the run logs are (#858, D1).
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(output))
}

// LaunchFromTemplate launches a job from a template
// POST /api/v2/ansible/job-templates/:id/launch
func (h *JobHandler) LaunchFromTemplate(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid template ID")
		return
	}

	// RBAC check
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Template not found")
		return
	}

	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJob,
		"",
		rbac.PermissionAnsibleJobExecute,
		&template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, template.ProjectID, "You don't have permission to launch jobs from this template", "Template not found")
		return
	}

	overrides, ok := decodeLaunchFromTemplateRequest(c)
	if !ok {
		return
	}
	if !authorizeStoredTemplateVariables(c, h.rbacService, user.ID, template, ansible.CheckLaunchVariables(overrides.ExtraVars), attributePointer("extra-vars")) {
		return
	}
	// Such variables for a template that holds credentials take credential read too. The launch
	// decides that on the credential set it stores on the job, not on an earlier read of it.
	if overrides.WithoutCredentials, ok = launchWithoutCredentials(c, h.rbacService, user.ID, template, overrides.ExtraVars); !ok {
		return
	}

	if overrides.SyncablePlaybookID, ok = h.syncGrant(c, user.ID, template.PlaybookID, template.ProjectID); !ok {
		return
	}
	if overrides.SourceMode != nil {
		overrides.PlaybookID = &template.PlaybookID
	}
	mayRead, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(), user.ID, rbac.ResourceTypeAnsibleJobTemplate, template.ID.String(), rbac.PermissionAnsibleJobTemplateRead, &template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	overrides.TemplateUnread = !mayRead

	createdBy := &user.ID

	job, err := h.jobService.LaunchFromTemplateWithOverrides(context.Background(), id, overrides, createdBy)
	if errors.Is(err, ansible.ErrLaunchCredentialUse) {
		refuseCredentialVariables(c, ansible.CheckLaunchVariables(overrides.ExtraVars), attributePointer("extra-vars"))
		return
	}
	if freshLaunchRefused(c, err, attributePointer("source-mode")) {
		return
	}
	sentPointer := func(field string) string {
		if field == "limit" && overrides.Limit == nil {
			return "" // the template's own limit was refused
		}
		return attributePointer(field)
	}
	if answeredRefusedFields(c, err, sentPointer) ||
		answeredProjectReferent(c, err, h.projectRepo, h.rbacService, user.ID, "the playbook's project") ||
		!launchAccepted(c, err, "Failed to launch job from template") {
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, h.reader(c, user).one(job))
}

// jobResource is a job in a JSON:API response.
type jobResource = jsonapi.Resource[JobAttributes]

// formatJobResponse formats a job for a caller who may read the variable sets reads names.
func formatJobResponse(job *models.AnsibleJob, reads variableSetReads, timeoutLevel string) jobResource {
	extraVars, withheld := shownExtraVars(job, reads)
	attributes := JobAttributes{
		Name:              job.Name,
		JobType:           job.JobType,
		PlaybookName:      job.PlaybookName,
		SourceCommit:      job.SourceCommit,
		SourceMode:        job.PlaybookSnapshotMode,
		SourceVCSProvider: job.SourceVCSProvider,
		SourceRepository:  job.SourceRepository,
		SourceVCSAccount:  job.SourceVCSAccount,
		Status:            job.Status,
		ExtraVars:         extraVars,
		ExtraVarsWithheld: withheld,
		Limit:             job.Limit,
		Tags:              job.Tags,
		SkipTags:          job.SkipTags,
		Verbosity:         job.Verbosity,
		Forks:             job.Forks,
		BecomeEnabled:     job.BecomeEnabled,
		SliceNumber:       job.SliceNumber,
		SliceCount:        job.SliceCount,
		CallbackAddress:   job.CallbackAddress,
		CheckMode:         job.JobType == models.AnsibleJobTypeCheck || (job.JobType == models.AnsibleJobTypeAdHoc && job.CheckMode),
		DiffMode:          job.DiffMode,
		AnsibleVersion:    job.AnsibleVersion,
		ExitCode:          job.ExitCode,
		ErrorMessage:      job.ErrorMessage,
		TimeoutSeconds:    settings.JobTimeLimit(job, settings.RunTimeoutLimits(os.Getenv)).Value,
		TimeoutLevel:      timeoutLevel,
		TimedOut:          job.TimedOut,
		TimeoutPhase:      job.TimeoutPhase,
		HostsTotal:        job.HostsTotal,
		HostsOk:           job.HostsOk,
		HostsChanged:      job.HostsChanged,
		HostsFailed:       job.HostsFailed,
		HostsUnreachable:  job.HostsUnreachable,
		HostsSkipped:      job.HostsSkipped,
		HostsRescued:      job.HostsRescued,
		HostsIgnored:      job.HostsIgnored,
		HasWarnings:       job.HasWarnings,
		WarningsCount:     job.WarningsCount,
		ScheduledFor:      scheduledSlotOf(job.ScheduleID, job.ScheduledFor),
		LaunchType:        job.LaunchType,
		CreatedAt:         jsonapi.FormatTime(job.CreatedAt),
		UpdatedAt:         jsonapi.FormatTime(job.UpdatedAt),

		InventorySyncWarnings: formatInventorySyncWarnings(job.InventorySyncWarnings),
		Placement: placement.WithImagePull(placement.FromModel(job.Attempt, job.Placement), job.Placement,
			job.Status == models.AnsibleJobStatusPending || job.Status == models.AnsibleJobStatusRunning,
			job.Status == models.AnsibleJobStatusFailed || job.Status == models.AnsibleJobStatusError),
	}

	if job.JobType == models.AnsibleJobTypeAdHoc {
		attributes.Module = job.Module
		attributes.ModuleArgs = job.ModuleArgs
	}
	if job.StartedAt != nil {
		v := jsonapi.FormatTime(*job.StartedAt)
		attributes.StartedAt = &v
	}
	if job.FinishedAt != nil {
		v := jsonapi.FormatTime(*job.FinishedAt)
		attributes.FinishedAt = &v
	}
	// Slice group ties sibling slices of one launch together; runner-id reveals
	// which agent executed the slice. Both are needed to verify, end-to-end, that
	// slicing fans out across distinct runners with a correct host partition.
	if job.SliceGroupID != nil {
		v := job.SliceGroupID.String()
		attributes.SliceGroupID = &v
	}
	if job.RunnerID != nil {
		v := job.RunnerID.String()
		attributes.RunnerID = &v
	}

	relationships := JobRelationships{
		Project:   jsonapi.ToOne(job.ProjectID.String(), "projects"),
		Inventory: jsonapi.ToOne(job.InventoryID.String(), "ansible-inventories"),
	}

	// Ad hoc jobs have no playbook (transient playbook generated by the runner), and a job whose
	// playbook was deleted has lost the link; playbook-name still names what it ran.
	if job.PlaybookID != nil {
		r := jsonapi.ToOne(job.PlaybookID.String(), "ansible-playbooks")
		relationships.Playbook = &r
	}
	if job.TemplateID != nil {
		r := jsonapi.ToOne(job.TemplateID.String(), "ansible-job-templates")
		relationships.Template = &r
	}
	if job.ScheduleID != nil {
		r := jsonapi.ToOne(job.ScheduleID.String(), "schedules")
		relationships.Schedule = &r
	}
	if job.TriggerInventorySyncID != nil {
		r := jsonapi.ToOne(job.TriggerInventorySyncID.String(), "inventory-syncs")
		relationships.InventorySync = &r
	}
	if job.WorkflowJobID != nil {
		r := jsonapi.ToOne(job.WorkflowJobID.String(), "ansible-workflow-jobs")
		relationships.WorkflowJob = &r
	}
	// The job's own credential set, as snapshotted at launch. Preloaded by the
	// job repository; an empty set simply omits the relationship.
	if len(job.Credentials) > 0 {
		refs := make([]jsonapi.ResourceID, 0, len(job.Credentials))
		for _, cred := range job.Credentials {
			refs = append(refs, jsonapi.ResourceID{ID: cred.ID.String(), Type: "ansible-credentials"})
		}
		relationships.Credentials = &jsonapi.ManyRelationship{Data: refs}
	}
	if job.CreatedBy != nil {
		r := jsonapi.ToOne(job.CreatedBy.String(), "users")
		relationships.CreatedBy = &r
	}
	attributes.AgentPoolSource = job.AgentPoolSource
	if job.AgentPoolID != nil {
		r := jsonapi.ToOne(job.AgentPoolID.String(), "agent-pools")
		relationships.AgentPool = &r
		if job.AgentPool != nil {
			attributes.AgentPoolName = job.AgentPool.Name
		}
	}
	if job.RunnerID != nil {
		r := jsonapi.ToOne(job.RunnerID.String(), "runners")
		relationships.Runner = &r
		if job.Runner != nil {
			attributes.RunnerName = job.Runner.Name
		}
	}

	return jsonapi.Resource[JobAttributes]{
		ID:            job.ID.String(),
		Type:          "ansible-jobs",
		Attributes:    attributes,
		Relationships: relationships,
	}
}

// formatInventorySyncWarnings renders a job's inventory sync warnings, always as a list.
func formatInventorySyncWarnings(warnings models.InventorySyncWarnings) []JobInventorySyncWarning {
	out := make([]JobInventorySyncWarning, 0, len(warnings))
	for _, w := range warnings {
		entry := JobInventorySyncWarning{
			Kind:       w.Kind,
			SourceName: w.SourceName,
			FailedAt:   jsonapi.FormatTime(w.FailedAt),
			Error:      w.Error,
		}
		if w.SourceID != uuid.Nil {
			entry.SourceID = w.SourceID.String()
		}
		if w.LastSuccessfulSyncAt != nil {
			v := jsonapi.FormatTime(*w.LastSuccessfulSyncAt)
			entry.LastSuccessfulSyncAt = &v
		}
		out = append(out, entry)
	}
	return out
}

// formatEventResponse formats an event for JSON:API response
func formatEventResponse(event *models.AnsibleJobEvent) jsonapi.Resource[EventAttributes] {
	return jsonapi.Resource[EventAttributes]{
		ID:   event.ID.String(),
		Type: "ansible-job-events",
		Attributes: EventAttributes{
			Counter:    event.Counter,
			EventType:  event.Event,
			EventData:  event.EventData,
			Host:       event.Host,
			Task:       event.Task,
			Play:       event.Play,
			Role:       event.Role,
			Stdout:     event.Stdout,
			Stderr:     event.Stderr,
			TaskOutput: eventTaskOutput(event),
			Changed:    event.Changed,
			Failed:     event.Failed,
			Skipped:    event.Skipped,
			Timestamp:  jsonapi.FormatTime(event.Timestamp),
			CreatedAt:  jsonapi.FormatTime(event.CreatedAt),
		},
		Relationships: EventRelationships{Job: jsonapi.ToOne(event.JobID.String(), "ansible-jobs")},
	}
}

// undecodedOutput stands in for a line of the job's output that is no structured event. The line can be a
// callback's that failed to decode, with text the callback hides.
const undecodedOutput = "[output not shown: this line is not a structured event; it is in the job's raw output]"

// eventTaskOutput renders only the callback's text fields. Callback rows keep
// the full JSON line in Stdout for the raw log, even when decoding failed. A row
// without event data holds text that Stackweaver wrote, except for an undecoded line.
func eventTaskOutput(event *models.AnsibleJobEvent) string {
	if len(event.EventData) == 0 && event.Stdout+event.Stderr != "" {
		if event.Event == "runner_output" {
			// Rows written before the notice carried event data.
			if event.Stdout == logarchive.JobCancelMarker && event.Stderr == "" {
				return logarchive.JobCancelMarker
			}
			return undecodedOutput
		}
		return strings.Trim(strings.TrimRight(event.Stdout, "\n")+"\n"+strings.TrimRight(event.Stderr, "\n"), "\n")
	}
	if censored, hide := censoredTaskOutput(event.EventData); hide {
		return censored
	}

	var lines []string
	var appendText func(map[string]any)
	appendText = func(result map[string]any) {
		if censored, hide := censoredTaskOutput(result); hide {
			if censored != "" {
				lines = append(lines, censored)
			}
			return
		}
		if out, _ := result["stdout"].(string); out != "" {
			lines = append(lines, out)
		} else if out, ok := result["stdout_lines"].([]any); ok {
			for _, line := range out {
				if text, _ := line.(string); text != "" {
					lines = append(lines, text)
				}
			}
		}
		for _, field := range []string{"stderr", "msg"} {
			if text, _ := result[field].(string); text != "" {
				lines = append(lines, text)
			}
		}
		iterations, _ := result["results"].([]any)
		for _, iteration := range iterations {
			if item, ok := iteration.(map[string]any); ok {
				appendText(item)
			}
		}
	}
	hosts, _ := event.EventData["hosts"].(map[string]any)
	if len(hosts) > 0 {
		for _, name := range slices.Sorted(maps.Keys(hosts)) {
			result, _ := hosts[name].(map[string]any)
			appendText(result)
		}
	} else {
		appendText(event.EventData)
		result, _ := event.EventData["result"].(map[string]any)
		appendText(result)
	}
	return strings.Join(lines, "\n")
}

func censoredTaskOutput(result map[string]any) (string, bool) {
	if value, censored := result["censored"]; censored {
		text, _ := value.(string)
		return text, true
	}
	noLog, _ := result["_ansible_no_log"].(bool)
	return "", noLog
}

// formatEventsResponse formats multiple events for JSON:API response
func formatEventsResponse(events []models.AnsibleJobEvent, summary bool) []jsonapi.Resource[EventAttributes] {
	result := make([]jsonapi.Resource[EventAttributes], len(events))
	for i, event := range events {
		if summary {
			result[i] = formatEventSummaryResponse(&event)
			continue
		}
		result[i] = formatEventResponse(&event)
	}
	return result
}

// maxSummaryMsgLen keeps a summary row small even when a module returns an
// essay; the full text is one filter[counter] fetch away.
const maxSummaryMsgLen = 200

// formatEventSummaryResponse is the `fields[events]=summary` projection: enough
// to draw a run (what happened, to whom, when, and how long it took) without the
// payload that makes a fleet run expensive - stdout/stderr, gathered facts,
// module args, and loop results all stay behind.
func formatEventSummaryResponse(event *models.AnsibleJobEvent) jsonapi.Resource[EventAttributes] {
	// The projection maps below shape Ansible's OWN event payload, whose schema Stackweaver
	// does not define - typing them as structs would invent a contract we do not own, the
	// same reasoning as the Zitadel passthroughs. The resource shell around them is typed.
	summaryData := models.JobExtraVars{}
	if verb, ok := event.EventData["_event"].(string); ok {
		summaryData["_event"] = verb
	}
	if ts, ok := event.EventData["_timestamp"].(string); ok {
		summaryData["_timestamp"] = ts
	}
	if task, ok := event.EventData["task"].(map[string]interface{}); ok {
		slim := map[string]interface{}{}
		for _, key := range []string{"id", "name", "path", "duration"} {
			if v, ok := task[key]; ok {
				slim[key] = v
			}
		}
		summaryData["task"] = slim
	}
	if play, ok := event.EventData["play"].(map[string]interface{}); ok {
		slim := map[string]interface{}{}
		for _, key := range []string{"id", "name", "path", "duration"} {
			if v, ok := play[key]; ok {
				slim[key] = v
			}
		}
		summaryData["play"] = slim
	}
	if stats, ok := event.EventData["stats"]; ok {
		// The recap is already per-host counters; it is what the totals come
		// from, so it survives the projection whole.
		summaryData["stats"] = stats
	}
	if hosts, ok := event.EventData["hosts"].(map[string]interface{}); ok {
		slimHosts := map[string]interface{}{}
		for name, raw := range hosts {
			result, _ := raw.(map[string]interface{})
			slim := map[string]interface{}{}
			for _, key := range []string{"action", "changed", "failed", "skipped", "unreachable", "rc", "attempts", "skip_reason"} {
				if v, ok := result[key]; ok {
					slim[key] = v
				}
			}
			if msg, ok := result["msg"].(string); ok {
				if len(msg) > maxSummaryMsgLen {
					msg = msg[:maxSummaryMsgLen] + "…"
				}
				slim["msg"] = msg
			}
			slimHosts[name] = slim
		}
		summaryData["hosts"] = slimHosts
	}

	return jsonapi.Resource[EventAttributes]{
		ID:   event.ID.String(),
		Type: "ansible-job-events",
		Attributes: EventAttributes{
			Counter:   event.Counter,
			EventType: event.Event,
			EventData: summaryData,
			Host:      event.Host,
			Task:      event.Task,
			Play:      event.Play,
			Role:      event.Role,
			Changed:   event.Changed,
			Failed:    event.Failed,
			Skipped:   event.Skipped,
			Timestamp: jsonapi.FormatTime(event.Timestamp),
			CreatedAt: jsonapi.FormatTime(event.CreatedAt),
			Summary:   true,
		},
		Relationships: EventRelationships{Job: jsonapi.ToOne(event.JobID.String(), "ansible-jobs")},
	}
}

// optionalUUIDFilter parses the value of the query filter name: nil when it is empty, and a 400
// written, with ok false, when it is not a UUID.
func optionalUUIDFilter(c *gin.Context, name, raw string) (*uuid.UUID, bool) {
	if raw == "" {
		return nil, true
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid "+name+": must be a UUID")
		return nil, false
	}
	return &id, true
}
