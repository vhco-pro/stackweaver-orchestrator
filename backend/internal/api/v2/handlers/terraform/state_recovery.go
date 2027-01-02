// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

const (
	stateRecoveryTokenLifetime = 15 * time.Minute
)

type authorizeRecoveryRequest struct {
	HoldID          uuid.UUID  `json:"hold_id" binding:"required"`
	RecoveryID      *uuid.UUID `json:"recovery_id"`
	FirstState      bool       `json:"first_state"`
	Profile         string     `json:"profile,omitempty"`
	Generation      *int64     `json:"generation" binding:"required"`
	CandidateSHA256 string     `json:"candidate_sha256" binding:"required"`
	CandidateSerial *int64     `json:"candidate_serial" binding:"required"`
}

type authorizeRecoveryDocument struct {
	Data *struct {
		Type       string                   `json:"type"`
		Attributes authorizeRecoveryRequest `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *authorizeRecoveryDocument) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

type stateRecoveryAuthorization struct {
	RecoveryID uuid.UUID `json:"recovery_id"`
	Token      string    `json:"token"`
	ExpiresAt  string    `json:"expires_at"`
}

type stateRecoverySettlement struct {
	RecoveryID     uuid.UUID `json:"recovery_id"`
	StateVersionID string    `json:"state_version_id"`
	SHA256         string    `json:"sha256"`
	SizeBytes      int64     `json:"size_bytes"`
	SettledAt      string    `json:"settled_at"`
}

func (h *WorkspaceHandlerV2) SetStateRecoveryService(s *state.Service) {
	h.stateRecoveryService = s
}

func (h *WorkspaceHandlerV2) AuthorizeStateRecovery(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	workspace, err := h.workspaceRepo.WithContext(c.Request.Context()).GetByID(c.Param("id"))
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Workspace not found")
		return
	}
	if !h.authorizeStateRecoveryOperator(c, workspace) {
		return
	}
	if h.stateRecoveryService == nil || h.stateRecoveryService.Crypto() == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Encrypted recovery storage is unavailable")
		return
	}
	var request authorizeRecoveryDocument
	if !jsonapi.BindDocument(c, &request, "state-recovery-authorizations") {
		return
	}
	body := request.Data.Attributes
	digest, err := hex.DecodeString(body.CandidateSHA256)
	if err != nil || len(digest) != sha256.Size || *body.CandidateSerial < 0 || *body.Generation < 0 {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid candidate, serial or generation")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Authentication required")
		return
	}
	id := uuid.New()
	if body.RecoveryID != nil {
		id = *body.RecoveryID
	}
	expires := time.Now().UTC().Add(stateRecoveryTokenLifetime).Truncate(time.Microsecond)
	key, bearer, err := apikey.PrepareStateRecoveryToken(apikey.StateRecoveryPrincipal{
		WorkspaceID: workspace.ID, OperationID: id, OperatorID: user.ID, OrganizationID: workspace.Project.OrganizationID,
	}, expires)
	if err != nil {
		apierror.Internal(c, "Failed to create recovery authorization", err)
		return
	}
	ctx := c.Request.Context()
	repo := repository.NewStateVersionRepository(h.db)
	if body.Profile == "" {
		hold, err := repository.NewRunRepository(h.db).ActiveMutationHold(ctx, workspace.ID)
		if writeStateRecoveryError(c, err) {
			return
		}
		body.Profile = hold.PublicationProfile
	}
	capacity := h.stateRecoveryService.PublicationCapacity()
	profile, err := capacity.Qualified(body.Profile)
	if writeStateRecoveryError(c, err) {
		return
	}
	var reconciled *models.StateVersion

	op, err := repo.AuthorizeStateRecovery(ctx, repository.RecoveryAuthorization{
		WorkspaceID: workspace.ID, HoldID: body.HoldID, OperationID: id, Resume: body.RecoveryID != nil,
		FirstState: body.FirstState,
		Generation: *body.Generation, CandidateDigest: [sha256.Size]byte(digest), CandidateSerial: *body.CandidateSerial,
		Profile: profile, Credential: key, CheckPublicationProfile: func() error { return capacity.Require(profile, 0) },
	}, func(publication models.StatePublication) (*models.StateVersion, error) {
		_, release, err := capacity.AcquireStateRead(profile, publication.Size, true)
		if err != nil {
			return nil, err
		}
		defer release()
		raw, err := h.stateRecoveryService.ReadStatePublication(ctx, &publication)
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil //nolint:nilnil // The retirement transaction handles a reservation with no uploaded object.
		}
		if err != nil {
			return nil, err
		}
		reconciled, err = recoveredVersion(raw, publication.EvidenceDigest, body.FirstState)
		if err != nil {
			return nil, err
		}

		return reconciled, nil
	})
	if writeStateRecoveryError(c, err) {
		return
	}
	if reconciled != nil {
		h.stateRecoveryService.ProcessStoredState(ctx, reconciled.ID)
	}
	jsonapi.WriteMeta(c, http.StatusCreated, stateRecoveryAuthorization{RecoveryID: op.ID, Token: bearer, ExpiresAt: jsonapi.FormatTime(expires)})
}

func (h *WorkspaceHandlerV2) SettleStateRecovery(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	p, key, ok := stateRecoveryIdentity(c)
	if !ok || c.Param("id") != p.WorkspaceID {
		writeStateRecoveryError(c, repository.ErrClaimForbidden)
		return
	}
	workspace, err := h.workspaceRepo.WithContext(c.Request.Context()).GetByID(p.WorkspaceID)
	if err != nil || !h.authorizeStateRecoveryOperator(c, workspace) {
		if err != nil {
			writeStateRecoveryError(c, err)
		}
		return
	}
	if h.stateRecoveryService == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Recovery storage is unavailable")
		return
	}
	ctx := c.Request.Context()
	var result stateRecoverySettlement
	err = repository.NewStateVersionRepository(h.db).WithStateRecovery(ctx, p.WorkspaceID, p.OperationID, key, func(tx *gorm.DB, op *models.StateRecovery, hold *models.RunnerMutationAttempt) error {
		if err := repository.SettleRecoveredState(tx, op, hold, func(version *models.StateVersion) ([]byte, int64, error) {
			capacity := h.stateRecoveryService.PublicationCapacity()
			profile := recoveryPublicationProfile(op)
			limit, release, err := capacity.AcquireStateRead(profile, version.Size, true)
			if err != nil {
				return nil, 0, err
			}
			defer release()
			raw, err := h.stateRecoveryService.ReadBoundedAdmittedVersionObject(ctx, tx, version.ID, limit)
			if err != nil {
				return nil, 0, err
			}
			if _, err := recoveredVersion(raw, op.CandidateDigest, op.BaseVersionID == nil); err != nil {
				return nil, 0, err
			}
			if err := capacity.Require(profile, int64(len(raw))); err != nil {
				return nil, 0, err
			}
			sum := sha256.Sum256(raw)
			return sum[:], int64(len(raw)), nil
		}); err != nil {
			return err
		}
		result = stateRecoverySettlement{
			RecoveryID: op.ID, StateVersionID: *op.StateVersionID, SettledAt: jsonapi.FormatTime(*op.SettledAt),
			SHA256: hex.EncodeToString(op.SettlementDigest), SizeBytes: op.SettlementSize,
		}
		return nil
	})
	if !writeStateRecoveryError(c, err) {
		repository.NewRunRepository(h.db.WithContext(ctx)).WakeWaitingRuns(p.WorkspaceID)
		jsonapi.WriteMeta(c, http.StatusOK, result)
	}
}

func stateRecoveryIdentity(c *gin.Context) (apikey.StateRecoveryPrincipal, *models.APIKey, bool) {
	raw, _ := c.Get("api_key")
	key, _ := raw.(*models.APIKey)
	p, ok := apikey.ParseStateRecoveryPrincipal(key)
	return p, key, ok
}

func (h *WorkspaceHandlerV2) serveRecoveryWorkspace(c *gin.Context, workspace *models.Workspace, action string) bool {
	p, key, ok := stateRecoveryIdentity(c)
	if !ok {
		return false
	}
	c.Header("Cache-Control", "private, no-store")
	if workspace.ID != p.WorkspaceID {
		writeStateRecoveryError(c, repository.ErrClaimForbidden)
		return true
	}
	if !h.authorizeStateRecoveryOperator(c, workspace) {
		return true
	}
	var projected models.Workspace
	var version *models.StateVersion
	ctx := c.Request.Context()
	err := repository.NewStateVersionRepository(h.db).WithStateRecovery(ctx, workspace.ID, p.OperationID, key, func(tx *gorm.DB, op *models.StateRecovery, _ *models.RunnerMutationAttempt) error {
		var err error
		switch action {
		case "lock":
			err = repository.BindStateRecoveryLock(tx, op)
		case "unlock":
			err = repository.NoteStateRecoveryUnlock(tx, op)
		case "show":
			version, err = repository.BoundRecoveryCurrent(tx, op, false)
		}
		if err == nil && action != "show" {
			version, err = currentWorkspaceStateVersion(tx, workspace.ID)
		}
		if err == nil {
			projected = *workspace
			projected.Locked = op.LockedAt != nil && op.UnlockRequestedAt == nil
			projected.LockedAt, projected.LockedBy, projected.LockedReason = nil, nil, ""
			if projected.Locked {
				projected.LockedAt, projected.LockedBy = op.LockedAt, &op.OperatorID
			}
		}
		return err
	})
	if !writeStateRecoveryError(c, err) {
		jsonapi.WriteDocument(c, http.StatusOK, h.workspaceResponse(c, &projected, workspaceLatestChangeAt(&projected, version)))
	}
	return true
}

func recoveredVersion(raw, candidateDigest []byte, firstState bool) (*models.StateVersion, error) {
	candidate, err := state.ParseReconciledCandidate(raw, firstState)
	if err != nil || !bytes.Equal(candidate.Digest[:], candidateDigest) {
		return nil, repository.ErrClaimConflict
	}
	if firstState {
		if _, err := uuid.Parse(candidate.Lineage); err != nil {
			return nil, repository.ErrClaimConflict
		}
	}
	serial := int(candidate.Serial)
	return &models.StateVersion{ResourcesProcessed: new(bool), Serial: &serial, Lineage: candidate.Lineage}, nil
}

func recoveryPublicationProfile(op *models.StateRecovery) runnercontract.PublicationProfile {
	return runnercontract.PublicationProfile{Name: op.Profile, Qualification: op.Qualification}
}

func writeStateRecoveryError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	if apierror.StateMutationConflict(c, err) || apierror.StatePublication(c, err) || apierror.StateUnreadable(c, err) || apierror.StateMissing(c, err) {
		return true
	}
	c.Header("Cache-Control", "private, no-store")
	switch {
	case errors.Is(err, repository.ErrClaimForbidden):
		jsonapi.WriteErrorNoDetail(c, http.StatusForbidden, "This credential does not authorize the recovery operation")
	case errors.Is(err, repository.ErrClaimConflict):
		jsonapi.WriteCodedError(c, http.StatusConflict, "state_recovery_mismatch", "Conflict", "The operation does not match the authorized recovery candidate, lock or generation.")
	default:
		apierror.Internal(c, "State recovery could not be verified", err)
	}
	return true
}
