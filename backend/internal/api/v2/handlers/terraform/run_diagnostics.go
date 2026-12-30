// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/storage"
)

func ProtectedPlanDeliveryEnabled() bool {
	return runtask.ProtectedPlanDeliveryEnabled()
}

// WithholdWorkItemDiagnostics hides private text after the caller's access has been checked.
// Pass nil for output when it is served separately.
func WithholdWorkItemDiagnostics(output, errorMessage *string) {
	if output != nil {
		*output = ""
	}
	if *errorMessage != "" {
		*errorMessage = runtask.PrivateDiagnosticsNotice
	}
}

const applyLogOpening = logbuffer.MarkerSTX + "OpenTofu apply started.\nProtected plan delivery\n\n"

// Allow for the launcher's 60-second stop grace, plus time to notice the
// cancellation and send diagnostics. An unsettled apply can stay dispatched.
const canceledApplyLogGrace = 90 * time.Second

func (h *RunHandlerV2) canceledApplyMayReport(run *models.Run) bool {
	return h.guardedApplies && h.storageClient != nil && run.Attempt > 0 &&
		run.Status == models.RunStatusCancelled && run.ApplyStartedAt != nil &&
		run.DispatchedAt != nil && run.CompletedAt != nil &&
		time.Since(*run.CompletedAt) < canceledApplyLogGrace
}

// publicPhaseLog is derived from persisted server state. Legacy runner text,
// mixed provenance, and arbitrary messages never enter this projection.
func publicPhaseLog(run *models.Run, phase string) []byte {
	switch phase {
	case "plan":
		if run.StartedAt == nil {
			return nil
		}
		body := logbuffer.MarkerSTX + "OpenTofu plan started.\n"
		switch {
		case run.PlanCompletedAt != nil:
			body += "Plan completed.\n" + logbuffer.MarkerETX
		case run.CompletedAt != nil:
			body += publicPhaseResult(run) + logbuffer.MarkerETX
		}
		return []byte(body)
	case "apply":
		if run.ApplyStartedAt == nil {
			return nil
		}
		// Terraform and OpenTofu skip three lines before displaying the result.
		body := applyLogOpening
		if run.CompletedAt != nil || logarchive.PhaseEnded(run, phase) {
			body += publicPhaseResult(run) + logbuffer.MarkerETX
		}
		return []byte(body)
	}
	return nil
}

// serverRunError is the error the server itself wrote for run, or empty. It carries no private
// diagnostics and says why the run stopped, so every reader of the run may see it.
func serverRunError(run *models.Run) string {
	if run.Status == models.RunStatusErrored &&
		(strings.HasSuffix(run.StatusDetail, apierror.CheckEncryptionKey) || strings.HasSuffix(run.StatusDetail, apierror.RestoreObject)) {
		return run.StatusDetail
	}
	switch run.ErrorMessage {
	case models.RunErrorUnreadEmptyApplyPlan, models.RunErrorCaptureLinkChanged, repository.RunErrorNoMatchingEngineVersion:
		return run.ErrorMessage
	}
	return ""
}

func publicPhaseResult(run *models.Run) string {
	status := run.Status
	if status == models.RunStatusErrored {
		if reason := serverRunError(run); reason != "" {
			return "Execution failed. " + reason + "\n"
		}
		return runtask.PrivateDiagnosticsNotice + "\n"
	}
	if status == models.RunStatusCancelled || status == models.RunStatusForceCanceled || status == models.RunStatusDiscarded {
		return "Execution canceled.\n"
	}
	return "Execution finished.\n"
}

func writePublicPhaseLog(c *gin.Context, workspace *models.Workspace, run *models.Run, phase string, offset, limit int) {
	c.Header("Cache-Control", "private, no-store")
	var body []byte
	if workspace.ExecutionMode != "local" {
		body = sliceLogBytes(publicPhaseLog(run, phase), offset, limit)
	}
	c.Data(http.StatusOK, "text/plain", body)
}

// canReadRunOutput is the full-state check for a response whose content varies by caller.
func (h *RunHandlerV2) canReadRunOutput(c *gin.Context, run *models.Run) bool {
	c.Header("Cache-Control", "private, no-store")
	return h.canReadPrivatePlan(c, run)
}

// serveProtectedPhaseLog serves the protected view, including the original output for
// full-state readers. It leaves the ordinary log path to the caller when delivery is off.
func (h *RunHandlerV2) serveProtectedPhaseLog(c *gin.Context, workspace *models.Workspace, run *models.Run, phase string, offset, limit int) bool {
	if !ProtectedPlanDeliveryEnabled() {
		return false
	}
	if workspace.ExecutionMode == "local" || !h.canReadRunOutput(c, run) {
		writePublicPhaseLog(c, workspace, run, phase, offset, limit)
		return true
	}

	if phase == "apply" {
		if run.Status == models.RunStatusApplying && run.DispatchedAt == nil {
			// A re-queued apply still names the lost attempt until the next claim.
			c.Data(http.StatusOK, "text/plain", nil)
			return true
		}
		if h.storageClient != nil && run.Attempt > 0 {
			excerpt, available := h.readProtectedDiagnosticExcerpt(c, runnercontract.PrivateDiagnosticExcerptKey(run.ID, phase, run.Attempt))
			if !available {
				return true
			}
			if excerpt != nil {
				if h.authorizeFullPlanRead(c, run) {
					// The stock CLI skips the first three lines of the apply stream.
					log := applyLogOpening + string(excerpt) + logbuffer.MarkerETX
					c.Data(http.StatusOK, "text/plain", sliceLogBytes([]byte(log), offset, limit))
				}
				return true
			}
		}
		if h.guardedApplies {
			// Preflight uses a separate buffer. Keep offsets on the opening shared
			// by the diagnostic excerpt and the terminal status summary.
			switch {
			case h.canceledApplyMayReport(run):
				c.Data(http.StatusOK, "text/plain", sliceLogBytes([]byte(applyLogOpening), offset, limit))
			case run.Status == models.RunStatusErrored && run.ApplyStartedAt != nil &&
				run.ErrorMessage != "" && serverRunError(run) == "":
				if h.authorizeFullPlanRead(c, run) {
					log := applyLogOpening + "Execution failed. " + run.ErrorMessage + "\n" + logbuffer.MarkerETX
					c.Data(http.StatusOK, "text/plain", sliceLogBytes([]byte(log), offset, limit))
				}
			default:
				writePublicPhaseLog(c, workspace, run, phase, offset, limit)
			}
			return true
		}
	}

	var fallback []byte
	if logarchive.PhaseEnded(run, phase) || serverRunError(run) != "" {
		fallback = publicPhaseLog(run, phase)
	}
	if log, size, ok := h.fetchPhaseLogs(c, run, phase, offset, limit, fallback); ok && h.authorizeFullPlanRead(c, run) {
		c.DataFromReader(http.StatusOK, size, "text/plain", log, nil)
	}
	return true
}

// GetPrivateDiagnostics returns only the named run's authorized diagnostic
// stream. The ordinary plain-text log URLs remain usable by stock clients.
func (h *RunHandlerV2) GetPrivateDiagnostics(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	run, ok := h.authorizeRunMetadata(c)
	if !ok {
		return
	}
	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Run diagnostics not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Authentication required")
		return
	}
	authorized, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspace.ID, rbac.PermissionFullStateRead, workspace.ProjectID)
	if err != nil || !authorized {
		jsonapi.WriteErrorNoDetail(c, http.StatusForbidden, "Full-state read access is required")
		return
	}
	phase := c.Param("phase")
	if phase != "plan" && (phase != "apply" || !runHasApplyPhase(run.Operation)) {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Run diagnostics not found")
		return
	}
	offset, _ := strconv.Atoi(c.Query("offset"))
	limit, _ := strconv.Atoi(c.Query("limit"))
	if limit <= 0 || limit > 256<<10 {
		limit = 256 << 10
	}
	offset = max(0, offset)
	var logs []byte
	if c.Query("failure") == "true" {
		if run.Status == models.RunStatusErrored && ((phase == "apply") == (run.ApplyStartedAt != nil)) {
			logs = sliceLogBytes([]byte(run.ErrorMessage), offset, limit)
		}
	} else {
		if h.storageClient != nil && phase == "apply" && run.Attempt > 0 {
			key := runnercontract.PrivateDiagnosticExcerptKey(run.ID, phase, run.Attempt)
			var available bool
			logs, available = h.readProtectedDiagnosticExcerpt(c, key)
			if !available {
				return
			}
		}
		if logs == nil {
			log, _, found := h.fetchPhaseLogs(c, run, phase, offset, limit, nil)
			if !found {
				return
			}
			if logs, err = io.ReadAll(log); err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Run diagnostics are temporarily unavailable")
				return
			}
		} else {
			logs = sliceLogBytes(logs, offset, limit)
		}
	}
	authorized, err = h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspace.ID, rbac.PermissionFullStateRead, workspace.ProjectID)
	if err != nil || !authorized {
		jsonapi.WriteErrorNoDetail(c, http.StatusForbidden, "Full-state read access is required")
		return
	}
	c.Data(http.StatusOK, "text/plain", logs)
}

func (h *RunHandlerV2) readProtectedDiagnosticExcerpt(c *gin.Context, key string) ([]byte, bool) {
	stream, err := h.storageClient.GetStream(c.Request.Context(), key)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, true
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Encrypted run diagnostics are temporarily unavailable")
		return nil, false
	}
	defer func() { _ = stream.Close() }()
	sealedLimit := crypto.SealedSize(runnercontract.MaxPrivateDiagnosticReportBytes)
	sealed, err := io.ReadAll(io.LimitReader(stream, int64(sealedLimit)+1))
	if err != nil || len(sealed) > sealedLimit || h.cryptoSvc == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Encrypted run diagnostics are temporarily unavailable")
		return nil, false
	}
	original, err := h.cryptoSvc.DecryptAtRest(sealed, nil)
	if err != nil || len(original) > runnercontract.MaxPrivateDiagnosticReportBytes {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Encrypted run diagnostics are temporarily unavailable")
		return nil, false
	}
	return original, true
}
