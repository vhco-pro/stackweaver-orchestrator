// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// RunnerHandlerV2 handles runner management endpoints
type RunnerHandlerV2 struct {
	runnerRepo  *repository.RunnerRepository
	jobExecRepo *repository.RunnerJobExecutionRepository
	poolRepo    *repository.AgentPoolRepository
	orgRepo     *repository.OrganizationRepository
	rbacService *rbac.Service
	apiKeys     *apikey.Service
}

// SetAPIKeyService wires the API key service Delete uses to remove a deleted launcher's tokens.
// Set after construction because the service is built later in route registration, as for
// AgentPoolHandlerV2.SetAPIKeyService.
func (h *RunnerHandlerV2) SetAPIKeyService(s *apikey.Service) {
	h.apiKeys = s
}

// NewRunnerHandlerV2 creates a new runner handler
func NewRunnerHandlerV2(
	runnerRepo *repository.RunnerRepository,
	jobExecRepo *repository.RunnerJobExecutionRepository,
	poolRepo *repository.AgentPoolRepository,
	orgRepo *repository.OrganizationRepository,
	rbacService *rbac.Service,
) *RunnerHandlerV2 {
	return &RunnerHandlerV2{
		runnerRepo:  runnerRepo,
		jobExecRepo: jobExecRepo,
		poolRepo:    poolRepo,
		orgRepo:     orgRepo,
		rbacService: rbacService,
	}
}

// requireManageAgentPools checks org:manage-agent-pools permission
func (h *RunnerHandlerV2) requireManageAgentPools(c *gin.Context, orgID uuid.UUID, missing string) bool {
	userID, exists := c.Get("user_id")
	if !exists {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return false
	}
	uid := userID.(uuid.UUID)
	ok, err := h.rbacService.CheckOrgManageAgentPools(c.Request.Context(), uid, orgID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !ok {
		apierror.RefuseInOrganization(c, h.rbacService, uid, orgID, "You do not have permission to manage agent pools and launchers for this organization", missing)
		return false
	}
	return true
}

// List lists runners for an organization
// GET /api/v2/organizations/:name/runners
func (h *RunnerHandlerV2) List(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if !h.requireManageAgentPools(c, org.ID, "Organization not found") {
		return
	}

	// Parse query params
	opts := repository.ListRunnersOptions{
		Query: c.Query("q"),
		Sort:  c.Query("sort"),
	}

	if poolIDStr := c.Query("filter[agent_pool_id]"); poolIDStr != "" {
		poolID, err := uuid.Parse(poolIDStr)
		if err == nil {
			opts.AgentPoolID = &poolID
		}
	}
	if status := c.Query("filter[status]"); status != "" {
		opts.Status = status
	}
	// filter[runner_type] matches what a launcher can run: tofu and ansible each also return the
	// combined launchers that serve both engines (one-launcher spec, OD23).
	if runnerType := c.Query("filter[runner_type]"); runnerType != "" {
		opts.RunnerType = runnerType
	}

	// Pagination
	pageSize := 20
	pageNum := 1
	if ps := c.Query("page[size]"); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 && n <= 100 {
			pageSize = n
		}
	}
	if pn := c.Query("page[number]"); pn != "" {
		if n, err := strconv.Atoi(pn); err == nil && n > 0 {
			pageNum = n
		}
	}
	opts.Limit = pageSize
	opts.Offset = (pageNum - 1) * pageSize

	runnerRepo := h.runnerRepo.WithContext(c.Request.Context())
	runners, total, err := runnerRepo.ListByOrganization(org.ID, opts)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	runnerIDs := make([]uuid.UUID, 0, len(runners))
	for _, runner := range runners {
		runnerIDs = append(runnerIDs, runner.ID)
	}
	currentJobs, err := runnerRepo.CurrentJobCounts(runnerIDs)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	data := make([]jsonapi.Resource[RunnerAttributes], 0, len(runners))
	for _, r := range runners {
		r.CurrentJobs = currentJobs[r.ID]
		data = append(data, buildRunnerResponse(&r))
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(pageNum, pageSize, total))
}

// GetByID returns a runner by ID
// GET /api/v2/runners/:id
func (h *RunnerHandlerV2) GetByID(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid launcher ID")
		return
	}

	runner, err := h.runnerRepo.GetByID(id)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Launcher not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if !h.requireManageAgentPools(c, runner.OrgID(), "Launcher not found") {
		return
	}

	currentJobs, ok := h.runnerCurrentJobs(c, runner.ID)
	if !ok {
		return
	}
	runner.CurrentJobs = currentJobs

	jobs, _ := h.jobExecRepo.ListByRunner(runner.ID, 10)
	response := buildRunnerResponse(runner)

	// Add job history to response
	jobHistory := make([]RunnerRecentJob, 0, len(jobs))
	for _, j := range jobs {
		jobHistory = append(jobHistory, RunnerRecentJob{
			ID:            j.ID.String(),
			JobType:       j.JobType,
			JobID:         j.JobID.String(),
			WorkspaceID:   j.WorkspaceID,
			WorkspaceName: j.WorkspaceName,
			Status:        j.Status,
			StartedAt:     jsonapi.FormatTimePtr(j.StartedAt),
			FinishedAt:    jsonapi.FormatTimePtr(j.FinishedAt),
			DurationMS:    j.Duration().Milliseconds(),
		})
	}
	response.Attributes.RecentJobs = &jobHistory

	jsonapi.WriteDocument(c, http.StatusOK, response)
}

// Update updates a runner (labels, description)
// PATCH /api/v2/runners/:id
func (h *RunnerHandlerV2) Update(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid launcher ID")
		return
	}

	runner, err := h.runnerRepo.GetByID(id)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Launcher not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if !h.requireManageAgentPools(c, runner.OrgID(), "Launcher not found") {
		return
	}

	var req struct {
		Data struct {
			ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
			Attributes struct {
				Description *string  `json:"description"`
				Labels      []string `json:"labels"`
			} `json:"attributes"`
		} `json:"data"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, runner.ID) {
		return
	}

	attrs := req.Data.Attributes
	var labels *models.RunnerLabels
	if attrs.Labels != nil {
		labels = new(models.RunnerLabels(attrs.Labels))
	}
	currentJobs, ok := h.runnerCurrentJobs(c, runner.ID)
	if !ok {
		return
	}
	if err := h.runnerRepo.WithContext(c.Request.Context()).PatchSettings(runner, attrs.Description, labels); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	runner.CurrentJobs = currentJobs
	jsonapi.WriteDocument(c, http.StatusOK, buildRunnerResponse(runner))
}

// Drain asks a runner's launcher to drain (#933, D11): its next heartbeat answers drain, and the
// launcher finishes its in-flight jobs, claims nothing more and deregisters. A hosted runner is
// the platform's, not the organization's, and is not drained here.
//
// POST /api/v2/runners/:id/actions/drain
func (h *RunnerHandlerV2) Drain(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid launcher ID")
		return
	}
	runner, err := h.runnerRepo.GetByID(id)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Launcher not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	if runner.IsHosted() {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Launcher not found")
		return
	}
	if !h.requireManageAgentPools(c, runner.OrgID(), "Launcher not found") {
		return
	}
	currentJobs, ok := h.runnerCurrentJobs(c, runner.ID)
	if !ok {
		return
	}
	if err := h.runnerRepo.RequestDrain(runner.ID); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if runner, err = h.runnerRepo.GetByID(id); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	runner.CurrentJobs = currentJobs
	jsonapi.WriteDocument(c, http.StatusAccepted, buildRunnerResponse(runner))
}

func (h *RunnerHandlerV2) runnerCurrentJobs(c *gin.Context, id uuid.UUID) (int, bool) {
	counts, err := h.runnerRepo.WithContext(c.Request.Context()).CurrentJobCounts([]uuid.UUID{id})
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return 0, false
	}
	return counts[id], true
}

// Delete deletes a runner
// DELETE /api/v2/runners/:id
func (h *RunnerHandlerV2) Delete(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid launcher ID")
		return
	}

	runner, err := h.runnerRepo.GetByID(id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Launcher not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if !h.requireManageAgentPools(c, runner.OrgID(), "Launcher not found") {
		return
	}

	// The lookup above runs outside the delete's transaction, so a delete that overlaps another
	// delete of the same launcher can pass it and then remove no row (#856). The launcher is gone
	// either way, so answer as the lookup would have.
	if err := h.runnerRepo.Delete(id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Launcher not found")
			return
		}
		if errors.Is(err, repository.ErrRunnerBusy) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The launcher's work is changing. Try again in a moment.")
			return
		}
		if errors.Is(err, repository.ErrRunnerHasActiveWork) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict",
				"The launcher is running work, or an apply it ran may still be stopping. Drain it, or wait until its runs, jobs and syncs have finished, then delete it. Force-cancel a run whose apply you know has stopped.")
			return
		}
		logger.Errorf("deleting launcher %s: %v", id, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	// Registration minted the launcher a token (a `runner-<name>` key with runner:<id>:* scopes).
	// Deregistration already removes it; a delete must too, or the key stays in its owner's API
	// key list. The launcher is gone at this point, so a failure is logged rather than answered:
	// the token cannot authenticate without its launcher (RunnerAuth).
	if h.apiKeys != nil {
		if err := h.apiKeys.DeleteAPIKeysForRunner(id); err != nil {
			logger.Errorf("deleting the tokens of deleted launcher %s: %v", id, err)
		}
	}

	c.Status(http.StatusNoContent)
}

// GetStats returns runner statistics for an organization
// GET /api/v2/organizations/:name/runners/stats
func (h *RunnerHandlerV2) GetStats(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if !h.requireManageAgentPools(c, org.ID, "Organization not found") {
		return
	}

	total, online, err := h.runnerRepo.CountByOrganization(org.ID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, RunnerStatsDocument{
		Type: "runner-stats",
		Attributes: RunnerStatsAttributes{
			Total:   total,
			Online:  online,
			Offline: total - online,
		},
	})
}

// buildRunnerResponse builds a JSON:API response for a runner
func buildRunnerResponse(r *models.Runner) jsonapi.Resource[RunnerAttributes] {
	var lastHeartbeat *string
	if r.LastHeartbeatAt != nil {
		formatted := jsonapi.FormatTime(*r.LastHeartbeatAt)
		lastHeartbeat = &formatted
	}

	attrs := RunnerAttributes{
		Name:                       r.Name,
		Description:                r.Description,
		AgentPoolID:                r.PoolID().String(),
		RunnerType:                 r.RunnerType,
		Status:                     r.Status,
		Hostname:                   r.Hostname,
		IPAddress:                  r.IPAddress,
		OSType:                     r.OSType,
		OSVersion:                  r.OSVersion,
		AgentVersion:               r.AgentVersion,
		Labels:                     r.Labels,
		TofuVersion:                r.TofuVersion,
		AnsibleVersion:             r.AnsibleVersion,
		AvailableCollections:       r.AvailableCollections,
		MaxConcurrentJobs:          r.MaxConcurrentJobs,
		CurrentJobs:                r.CurrentJobs,
		LastHeartbeatAt:            lastHeartbeat,
		RegisteredAt:               jsonapi.FormatTime(r.RegisteredAt),
		Driver:                     r.Driver,
		NetworkMode:                r.NetworkMode,
		LauncherSettingsAttributes: launcherSettings(r),
	}
	if r.DrainRequestedAt != nil {
		at := jsonapi.FormatTime(*r.DrainRequestedAt)
		attrs.DrainRequestedAt = &at
	}

	// Include pool name if preloaded
	if r.AgentPool.ID != uuid.Nil {
		attrs.AgentPoolName = r.AgentPool.Name
	}

	return jsonapi.Resource[RunnerAttributes]{
		ID:         r.ID.String(),
		Type:       "runners",
		Attributes: attrs,
		Relationships: OrgAndAgentPoolRelationships{
			Organization: jsonapi.ToOne(r.OrgID().String(), "organizations"),
			AgentPool:    jsonapi.ToOne(r.PoolID().String(), "agent-pools"),
		},
	}
}
