// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// RunnerIsolationAuthority resolves only the installation's independent
// runtime signing authorities, scoped to the original runtime and pool.
type RunnerIsolationAuthority interface {
	Key(ctx context.Context, organizationID, poolID uuid.UUID, driver, authorityID string) ed25519.PublicKey
}

type runnerIsolationRequest struct {
	Data *struct {
		Type       string                                  `json:"type"`
		Attributes runnercontract.MutationIsolationRequest `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *runnerIsolationRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

func (h *WorkspaceHandlerV2) SetRunnerIsolationAuthority(a RunnerIsolationAuthority) {
	h.isolationAuthority = a
}

func (h *WorkspaceHandlerV2) VerifyRunnerIsolation(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	workspace, err := h.workspaceRepo.WithContext(c.Request.Context()).GetByID(c.Param("id"))
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Workspace not found")
		return
	}
	if !h.authorizeStateRecoveryOperator(c, workspace) {
		return
	}
	var doc runnerIsolationRequest
	if !jsonapi.BindDocument(c, &doc, "runner-isolation-verifications") {
		return
	}
	request := doc.Data.Attributes
	if len(request.AuthorityID) == 0 || len(request.AuthorityID) > 128 {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid isolation evidence")
		return
	}
	if h.isolationAuthority == nil {
		refuseRunnerIsolation(c)
		return
	}
	ctx := c.Request.Context()
	repo := repository.NewRunRepository(h.db)
	hold, err := repo.ActiveMutationHold(ctx, workspace.ID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		refuseRunnerIsolation(c)
		return
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Placement recovery is unavailable")
		return
	}
	key := h.isolationAuthority.Key(ctx, hold.OrganizationID, hold.AgentPoolID, hold.PlacementKind, request.AuthorityID)
	keyDigest := sha256.Sum256(key)
	evidence, ok := request.Verify(key)
	if !ok || len(hold.AdmissionKeyDigest) != sha256.Size || bytes.Equal(keyDigest[:], hold.AdmissionKeyDigest) {
		refuseRunnerIsolation(c)
		return
	}
	runtime, _ := runnercontract.ParseMutationRuntimeIdentity(evidence.Driver, evidence.RuntimeIdentity)
	if runtime.PodUID != "" && evidence.Observation != runnercontract.IsolationPodStopped && evidence.Observation != runnercontract.IsolationOriginalHostFenced {
		refuseRunnerIsolation(c)
		return
	}
	status, err := repo.RecordMutationIsolation(ctx, hold, evidence, request.AuthorityID, sha256.Sum256(request.Evidence), true)
	switch {
	case errors.Is(err, repository.ErrClaimConflict), errors.Is(err, repository.ErrInvalidClaim), errors.Is(err, gorm.ErrRecordNotFound):
		refuseRunnerIsolation(c)
	case err != nil:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Placement recovery is unavailable")
	default:
		jsonapi.WriteMeta(c, http.StatusOK, status)
	}
}

func (h *WorkspaceHandlerV2) authorizeStateRecoveryOperator(c *gin.Context, workspace *models.Workspace) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Authentication required")
		return false
	}
	ctx := c.Request.Context()
	for _, permission := range []rbac.Permission{rbac.PermissionFullStateWrite, rbac.PermissionWorkspaceLocking} {
		ok, err := h.rbacService.CheckWorkspacePermission(ctx, user.ID, workspace.ID, permission, workspace.ProjectID)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to verify recovery permissions")
			return false
		}
		if !ok {
			// To a caller outside the organization the workspace does not exist.
			inside, err := apierror.InsideProjectOrganization(c, h.rbacService, user.ID, workspace.ProjectID)
			if err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to verify recovery permissions")
				return false
			}
			if !inside {
				jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Workspace not found")
				return false
			}
			jsonapi.WriteErrorNoDetail(c, http.StatusForbidden, "Workspace lock and full-state write access are required")
			return false
		}
	}
	return true
}

func refuseRunnerIsolation(c *gin.Context) {
	jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeMutationRecovery, "Conflict", "The evidence does not establish isolation of the original runner placement.")
}
