// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/download"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// The two run-task download surfaces: the machine-readable plan JSON (webhook payload's
// plan_json_api_url - fixes the links.json-output URL the plan document has always advertised but
// never served) and the configuration archive (configuration_version_download_url - pre_plan
// services have no plan yet and scan source instead; also closes the standing TFE gap, go-tfe's
// ConfigurationVersions.Download).
//
// Both are registered on the ROOT router with a dual-auth chain: TaskTokenGate serves valid
// task-token requests directly (external services send `Authorization: Bearer <access_token>`),
// and everything else falls through to the normal AuthMiddleware + OrgResolutionWall before the
// same final handler runs with authorizeRun/workspace checks.

// taskTokenContextKey marks a request already authorized by a run-task access token.
const taskTokenContextKey = "task_token_result_id" //nolint:gosec // G101: a gin context key, not a credential

// TaskTokenGate serves verified task-token requests or passes normal API callers to the auth chain.
// match returns nil when the token authorizes this resource.
func TaskTokenGate(match func(c *gin.Context, taskResultID, runID string) error, final gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := taskTokenFromAuthHeader(c.GetHeader("Authorization"))
		if tok == "" {
			c.Next()
			return
		}
		trID, runID, ok := verifyTaskResultToken(tok)
		err := repository.ErrPrivatePlanUnavailable
		if ok {
			err = match(c, trID, runID)
		}
		if err != nil {
			taskDownloadError(c, http.StatusUnauthorized, "Invalid or expired run task access token", err)
			c.Abort()
			return
		}
		c.Set(taskTokenContextKey, trID)
		final(c)
		c.Abort()
	}
}

// MatchTaskPlan matches the plan ID to the run named by the token.
func MatchTaskPlan(c *gin.Context, _, runID string) error {
	if runID != c.Param("id") {
		return repository.ErrPrivatePlanUnavailable
	}
	return nil
}

// taskConfigurationRun loads the run that names this configuration version and checks
// that the version belongs to the run's workspace.
func taskConfigurationRun(c *gin.Context, runRepo *repository.RunRepository, configRepo *repository.ConfigurationVersionRepository, runID string) (*models.Run, error) {
	ctx := c.Request.Context()
	run, err := runRepo.WithContext(ctx).GetByID(runID)
	if err != nil {
		return nil, err
	}
	if run.ConfigurationVersionID == nil || *run.ConfigurationVersionID != c.Param("id") {
		return nil, repository.ErrPrivatePlanUnavailable
	}
	if _, err := configRepo.WithContext(ctx).GetByIDForWorkspace(*run.ConfigurationVersionID, run.WorkspaceID); err != nil {
		return nil, err
	}
	return run, nil
}

// MatchTaskConfigurationVersion checks that the task has pre-plan or full-plan access
// to the run's original configuration.
func (h *RunHandlerV2) MatchTaskConfigurationVersion(runRepo *repository.RunRepository, configRepo *repository.ConfigurationVersionRepository) func(*gin.Context, string, string) error {
	return func(c *gin.Context, resultID, runID string) error {
		run, err := taskConfigurationRun(c, runRepo, configRepo, runID)
		if err != nil {
			return err
		}
		result, err := h.taskResultRepo.GetByID(resultID)
		if err != nil {
			return err
		}
		token := taskTokenFromAuthHeader(c.GetHeader("Authorization"))
		claims, err := h.checkScopedTaskPlan(c.Request.Context(), token, run, result)
		if err != nil {
			return err
		}
		if claims.Purpose != models.TaskPlanFull && claims.Purpose != "callback" {
			return repository.ErrPrivatePlanUnavailable
		}
		return nil
	}
}

func taskDownloadError(c *gin.Context, status int, detail string, err error) {
	if err != nil && !errors.Is(err, repository.ErrPrivatePlanUnavailable) && !errors.Is(err, gorm.ErrRecordNotFound) {
		status, detail = http.StatusServiceUnavailable, "The task download is temporarily unavailable"
	}
	taskError(c, status, http.StatusText(status), detail)
}

// taskTokenAuthorized reports whether the request already passed the task-token gate.
func taskTokenAuthorized(c *gin.Context) bool {
	_, ok := c.Get(taskTokenContextKey)
	return ok
}

// planJSONComputedKeys are Stackweaver-computed additions stored alongside the raw
// `terraform show -json` output in runs.plan_output; the json-output endpoint strips them so the
// body approximates the raw plan JSON that TFE serves.
var planJSONComputedKeys = map[string]bool{
	"AddCount": true, "ChangeCount": true, "DestroyCount": true, "OutputChangeCount": true,
	models.PlanOutputRefreshOnlyKey: true, models.PlanOutputGeneratedTFCEnvironmentKey: true,
}

// GetPlanJSONOutput handles GET /plans/:id/json-output (plan ID = run ID). TFE redirects to an
// archivist URL; we serve the JSON directly (a valid, documented variation - go-tfe follows either).
// The document carries the plan's values and the prior state, so a caller needs full-state read; a
// run task's token carries its own grant.
func (h *RunHandlerV2) GetPlanJSONOutput(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	runID := c.Param("id")
	var run *models.Run
	if taskTokenAuthorized(c) {
		loaded, err := h.runRepo.WithContext(c.Request.Context()).GetByID(runID)
		if err != nil {
			taskDownloadError(c, http.StatusNotFound, "Plan not found", err)
			return
		}
		run = loaded
	} else {
		authed, ok := h.authorizeRun(c, runID, "read")
		if !ok || !h.authorizeFullPlanRead(c, authed) {
			return
		}
		run = authed
	}

	if len(run.PlanOutput) == 0 {
		taskError(c, http.StatusNotFound, "Not Found", "No plan JSON output is available for this run yet")
		return
	}
	if taskTokenAuthorized(c) {
		token := taskTokenFromAuthHeader(c.GetHeader("Authorization"))
		result, err := h.taskResultRepo.GetByID(c.GetString(taskTokenContextKey))
		if err != nil {
			taskDownloadError(c, http.StatusForbidden, "The task token has no plan access", err)
			return
		}
		claims, err := h.checkScopedTaskPlan(c.Request.Context(), token, run, result)
		if err != nil || claims.Purpose == "callback" {
			taskDownloadError(c, http.StatusForbidden, "The task token has no plan access", err)
			return
		}
		if claims.Purpose == models.TaskPlanStructure {
			c.JSON(http.StatusOK, projectPlanStructure(run.PlanOutput))
			return
		}
	}
	if taskTokenAuthorized(c) || ProtectedPlanDeliveryEnabled() {
		if run.PlanJSONDigest != "" {
			h.serveExactPrivatePlan(c, run)
			return
		}
		c.Header("X-Stackweaver-Plan-Representation", "normalized")
	}
	out := make(map[string]interface{}, len(run.PlanOutput))
	for k, v := range run.PlanOutput {
		if planJSONComputedKeys[k] {
			continue
		}
		out[k] = v
	}
	c.JSON(http.StatusOK, out)
}

func (h *RunHandlerV2) serveExactPrivatePlan(c *gin.Context, run *models.Run) {
	const artifactLimit = 128 << 20
	digest, err := hex.DecodeString(run.PlanJSONDigest)
	if h.storageClient == nil || h.cryptoSvc == nil || err != nil || len(digest) != sha256.Size {
		taskError(c, http.StatusServiceUnavailable, "Service Unavailable", "The private plan artifact is unavailable")
		return
	}
	raw, err := h.storageClient.GetStream(c.Request.Context(), models.RunPrivatePlanJSONKey(run.ID, run.PlanJSONDigest))
	if err != nil {
		taskError(c, http.StatusServiceUnavailable, "Service Unavailable", "The private plan artifact is unavailable")
		return
	}
	defer func() { _ = raw.Close() }()
	sealedLimit := crypto.SealedSize(artifactLimit)
	sealed, err := io.ReadAll(io.LimitReader(raw, int64(sealedLimit+1)))
	if err != nil || len(sealed) > sealedLimit {
		taskError(c, http.StatusServiceUnavailable, "Service Unavailable", "The private plan artifact could not be verified")
		return
	}
	body, err := h.cryptoSvc.DecryptAtRest(sealed, nil)
	sum := sha256.Sum256(body)
	if err != nil || len(body) > artifactLimit || hex.EncodeToString(sum[:]) != run.PlanJSONDigest {
		taskError(c, http.StatusServiceUnavailable, "Service Unavailable", "The private plan artifact could not be verified")
		return
	}
	current, err := h.runRepo.WithContext(c.Request.Context()).GetByID(run.ID)
	if err != nil && taskTokenAuthorized(c) {
		taskDownloadError(c, http.StatusConflict, "The private plan binding changed", err)
		return
	}
	if err != nil || current.PlanJSONDigest != run.PlanJSONDigest || current.WorkspaceID != run.WorkspaceID {
		taskError(c, http.StatusConflict, "Conflict", "The private plan binding changed")
		return
	}
	if taskTokenAuthorized(c) {
		token := taskTokenFromAuthHeader(c.GetHeader("Authorization"))
		tokenClaims, valid := scopedTaskClaims(token)
		if !valid {
			taskError(c, http.StatusForbidden, "Forbidden", "The task token has no plan access")
			return
		}
		result, err := h.taskResultRepo.GetByID(tokenClaims.ResultID)
		if err != nil {
			taskDownloadError(c, http.StatusForbidden, "The task token has no plan access", err)
			return
		}
		claims, err := h.checkScopedTaskPlan(c.Request.Context(), token, current, result)
		if err != nil || claims.Purpose != models.TaskPlanFull {
			taskDownloadError(c, http.StatusForbidden, "The task token has no plan access", err)
			return
		}
	} else if !h.authorizeFullPlanRead(c, current) {
		return
	}
	c.Header("X-Stackweaver-Plan-Representation", "exact")
	c.Data(http.StatusOK, "application/json", body)
}

func (h *RunHandlerV2) authorizeFullPlanRead(c *gin.Context, run *models.Run) bool {
	if status := h.fullPlanPermission(c, run); status != http.StatusOK {
		taskError(c, status, http.StatusText(status), "Full-state access to this workspace is required")
		return false
	}
	return true
}

func (h *RunHandlerV2) canReadPrivatePlan(c *gin.Context, run *models.Run) bool {
	return h.fullPlanPermission(c, run) == http.StatusOK
}

func (h *RunHandlerV2) fullPlanPermission(c *gin.Context, run *models.Run) int {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		return http.StatusUnauthorized
	}
	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		return http.StatusNotFound
	}
	ok, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspace.ID, rbac.PermissionFullStateRead, workspace.ProjectID)
	if err != nil || !ok {
		return http.StatusForbidden
	}
	return http.StatusOK
}

// DownloadConfigurationVersion handles GET /configuration-versions/:id/download, streaming the
// config tar.gz (go-tfe ConfigurationVersions.Download).
func (h *ConfigurationVersionHandlerV2) DownloadConfigurationVersion(c *gin.Context) {
	cvID := c.Param("id")
	cv, err := h.configVersionRepo.GetByID(cvID)
	if err != nil {
		if taskTokenAuthorized(c) {
			taskDownloadError(c, http.StatusNotFound, "Configuration version not found", err)
		} else {
			taskError(c, http.StatusNotFound, "Not Found", "Configuration version not found")
		}
		return
	}

	if taskTokenAuthorized(c) {
		// The gate matched the token's run to this configuration version already (see routes.go).
	} else {
		user, uerr := h.authService.GetUserFromContext(c)
		if uerr != nil {
			taskError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
			return
		}
		ws, werr := h.workspaceRepo.GetByID(cv.WorkspaceID)
		if werr != nil {
			taskError(c, http.StatusNotFound, "Not Found", "Configuration version not found")
			return
		}
		allowed, perr := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, ws.ID, rbac.PermissionWorkspaceRead, ws.ProjectID)
		if perr != nil || !allowed {
			if owner, oerr := h.rbacService.IsOrgOwner(c.Request.Context(), user.ID, ws.Project.OrganizationID); oerr != nil || !owner {
				apierror.RefuseInProject(c, h.rbacService, user.ID, ws.ProjectID, "You do not have permission to download this configuration version", "Configuration version not found")
				return
			}
		}
	}

	if h.storageClient == nil {
		taskError(c, http.StatusServiceUnavailable, "Service Unavailable", "Object storage is not configured")
		return
	}
	storageKey := cv.TarballKey()
	stream, err := h.storageClient.GetStream(c.Request.Context(), storageKey)
	if err != nil {
		taskError(c, http.StatusNotFound, "Not Found", "Configuration archive not found (was it uploaded?)")
		return
	}
	defer func() { _ = stream.Close() }()
	c.Header("Content-Type", "application/gzip")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", cv.ID+".tar.gz"))
	c.Status(http.StatusOK)
	download.Stream(c, "configuration version "+cv.ID, stream)
}
