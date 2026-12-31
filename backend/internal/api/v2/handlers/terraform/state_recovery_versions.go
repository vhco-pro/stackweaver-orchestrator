// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"crypto/sha256"
	"errors"
	"math"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"gorm.io/gorm"
)

func (h *StateVersionHandlerV2) authorizeRecoveryStateAccess(c *gin.Context, workspace *models.Workspace) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Authentication required")
		return false
	}
	for _, permission := range []rbac.Permission{rbac.PermissionFullStateWrite, rbac.PermissionWorkspaceLocking} {
		ok, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspace.ID, permission, workspace.ProjectID)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to verify recovery permissions")
			return false
		}
		if !ok {
			jsonapi.WriteErrorNoDetail(c, http.StatusForbidden, "Workspace lock and full-state write access are required")
			return false
		}
	}
	return true
}

func (h *StateVersionHandlerV2) serveRecoveryState(c *gin.Context, workspace *models.Workspace, targetID string) bool {
	p, key, scoped := stateRecoveryIdentity(c)
	if !scoped {
		return false
	}
	if workspace.ID != p.WorkspaceID {
		writeStateRecoveryError(c, repository.ErrClaimForbidden)
		return true
	}
	if !h.authorizeRecoveryStateAccess(c, workspace) {
		return true
	}
	ctx := c.Request.Context()
	err := h.stateVersionRepo.WithStateRecovery(ctx, workspace.ID, p.OperationID, key, func(tx *gorm.DB, op *models.StateRecovery, _ *models.RunnerMutationAttempt) error {
		current, err := repository.BoundRecoveryCurrent(tx, op, true)
		if err != nil {
			return err
		}
		switch {
		case targetID != "" && (current == nil || current.ID != targetID):
			return repository.ErrClaimForbidden
		case current == nil:
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "No state version for this workspace")
		case targetID == "":
			h.writeVersionWithProcessing(c, current, repository.NewStateVersionOutputRepository(tx), tx) //nolint:contextcheck // it uses the request's own context
		default:
			if h.stateService == nil {
				return errors.New("state storage unavailable")
			}
			capacity := h.stateService.PublicationCapacity()
			limit, release, err := capacity.AcquireStateRead(recoveryPublicationProfile(op), current.Size, false)
			if err != nil {
				return err
			}
			defer release()
			raw, err := h.stateService.ReadBoundedAdmittedVersionObject(ctx, tx, current.ID, limit)
			if err != nil {
				return err
			}
			if ctx.Err() == nil {
				c.Data(http.StatusOK, "application/json", raw)
			}
		}
		if c.Writer.Written() {
			c.Writer.Flush()
		}
		return nil
	})
	if !c.Writer.Written() && ctx.Err() == nil && !apierror.StateMissing(c, err) {
		writeStateRecoveryError(c, err)
	}
	return true
}

func (h *StateVersionHandlerV2) preflightRecoveryStateUpload(c *gin.Context, workspace *models.Workspace) (profile runnercontract.PublicationProfile, release func(), ok bool) {
	p, key, scoped := stateRecoveryIdentity(c)
	if !scoped || p.WorkspaceID != workspace.ID {
		writeStateRecoveryError(c, repository.ErrClaimForbidden)
		return profile, nil, false
	}
	if !h.authorizeRecoveryStateAccess(c, workspace) {
		return profile, nil, false
	}
	if h.stateService == nil || h.stateService.Crypto() == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Encrypted recovery storage is unavailable")
		return profile, nil, false
	}
	err := h.stateVersionRepo.WithStateRecovery(c.Request.Context(), workspace.ID, p.OperationID, key, func(tx *gorm.DB, op *models.StateRecovery, _ *models.RunnerMutationAttempt) error {
		profile = recoveryPublicationProfile(op)
		_, err := repository.BoundRecoveryCurrent(tx, op, true)
		return err
	})
	if writeStateRecoveryError(c, err) {
		return profile, nil, false
	}
	if encoding := strings.ToLower(strings.TrimSpace(c.GetHeader("Content-Encoding"))); encoding != "" && encoding != "identity" {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnsupportedMediaType, "Recovery state requires uncompressed JSON")
		return profile, nil, false
	}
	wire := c.Request.ContentLength
	if wire < 0 {
		wire = state.PublicationCLIWireLimit(profile)
	}
	decoded := min(profile.DecodedLimit(), wire)
	release, err = h.stateService.PublicationCapacity().Acquire(profile, state.PublicationCLIWrite, decoded, wire)
	if writeStateRecoveryError(c, err) {
		return profile, nil, false
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, wire)
	return profile, release, true
}

func (h *StateVersionHandlerV2) publishRecoveryState(c *gin.Context, version *models.StateVersion, raw []byte, profile runnercontract.PublicationProfile, release func()) {
	capacity := h.stateService.PublicationCapacity()
	if err := capacity.Require(profile, int64(len(raw))); writeStateRecoveryError(c, err) {
		return
	}
	if version.RunID != nil {
		writeStateRecoveryError(c, repository.ErrClaimConflict)
		return
	}
	p, key, _ := stateRecoveryIdentity(c)
	ctx := c.Request.Context()
	sum := sha256.Sum256(raw)
	var publication models.StatePublication
	var writer bool
	err := h.stateVersionRepo.WithStateRecovery(ctx, p.WorkspaceID, p.OperationID, key, func(tx *gorm.DB, op *models.StateRecovery, _ *models.RunnerMutationAttempt) error {
		if recoveryPublicationProfile(op) != profile {
			return repository.ErrClaimConflict
		}
		recovered, err := recoveredVersion(raw, op.CandidateDigest, op.BaseVersionID == nil)
		if err != nil || version.Serial == nil || *recovered.Serial != *version.Serial ||
			(version.Lineage != "" && version.Lineage != recovered.Lineage) {
			return repository.ErrClaimConflict
		}
		version.Lineage = recovered.Lineage
		latest, err := repository.BoundRecoveryCurrent(tx, op, true)
		if err != nil {
			return err
		}
		top := op.CandidateSerial
		if latest != nil && latest.Serial != nil {
			top = max(top, int64(*latest.Serial))
		}
		if incoming := int64(*version.Serial); incoming != op.CandidateSerial && (top == math.MaxInt64 || incoming != top+1) {
			// A repeated finalized upload has already advanced the current
			// serial. The reservation check still requires the exact bytes.
			if latest == nil || latest.PublicationID == nil || latest.Serial == nil || *latest.Serial != *version.Serial {
				return repository.ErrClaimConflict
			}
		}
		publication, writer, err = repository.ReserveRecoveryPublication(tx, op, sum[:], int64(len(raw)))
		return err
	})
	if writeStateRecoveryError(c, err) {
		return
	}
	if err := h.stateService.VerifyStatePublication(ctx, &publication, raw, writer); writeStateRecoveryError(c, err) {
		return
	}
	err = h.stateVersionRepo.WithStateRecovery(ctx, p.WorkspaceID, p.OperationID, key, func(tx *gorm.DB, op *models.StateRecovery, _ *models.RunnerMutationAttempt) error {
		var err error
		if err := capacity.Require(recoveryPublicationProfile(op), int64(len(raw))); err != nil {
			return err
		}
		publication, err = repository.FinalizeRecoveryPublication(tx, op, publication, version)
		return err
	})
	if writeStateRecoveryError(c, err) {
		return
	}
	stored, err := h.stateVersionRepo.WithContext(ctx).GetByID(*publication.StateVersionID)
	if writeStateRecoveryError(c, err) {
		return
	}
	raw = nil
	release()
	h.stateService.ProcessStoredState(ctx, stored.ID)
	if refreshed, err := h.stateVersionRepo.WithContext(ctx).GetByID(stored.ID); err == nil {
		stored = refreshed
	}
	h.writeCreatedVersion(c, stored)
}
