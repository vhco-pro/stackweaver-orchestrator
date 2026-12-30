// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

func (h *RunnerAgentHandler) ReattachMutation(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	h = h.artifactReadContext(c.Request.Context())
	var placement runnercontract.MutationPlacement
	if err := c.ShouldBindJSON(&placement); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid placement information")
		return
	}
	hold, ok := h.recoverableLauncherMutation(c, placement.Attempt)
	if !ok {
		return
	}
	status, err := repository.NewRunRepository(h.db).MutationRecoveryStatus(c.Request.Context(), hold, placement)
	writeMutationRecoveryStatus(c, status, err)
}

func (h *RunnerAgentHandler) SettleMutationFailure(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	h = h.artifactReadContext(c.Request.Context())
	var request runnercontract.MutationIsolationRequest
	var placement runnercontract.MutationPlacement
	if err := c.ShouldBindJSON(&request); err != nil || json.Unmarshal(request.Evidence, &placement) != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid isolation evidence")
		return
	}
	hold, ok := h.recoverableLauncherMutation(c, placement.Attempt)
	if !ok {
		return
	}
	if h.mutationAuthority == nil || request.AuthorityID == "" || request.AuthorityID != hold.AuthorityID {
		writeMutationRecoveryStatus(c, runnercontract.MutationRecoveryStatus{}, repository.ErrClaimConflict)
		return
	}
	ctx := c.Request.Context()
	key := h.mutationAuthority.Key(ctx, hold.OrganizationID, hold.AgentPoolID, hold.PlacementKind, request.AuthorityID)
	keyDigest := sha256.Sum256(key)
	evidence, ok := request.Verify(key)
	if !ok || !bytes.Equal(keyDigest[:], hold.AdmissionKeyDigest) || evidence.Observation == runnercontract.IsolationOriginalHostFenced {
		writeMutationRecoveryStatus(c, runnercontract.MutationRecoveryStatus{}, repository.ErrClaimConflict)
		return
	}
	status, err := repository.NewRunRepository(h.db).RecordMutationIsolation(ctx, hold, evidence, request.AuthorityID, sha256.Sum256(request.Evidence), false)
	writeMutationRecoveryStatus(c, status, err)
}

func (h *RunnerAgentHandler) recoverableLauncherMutation(c *gin.Context, attempt int) (*models.RunnerMutationAttempt, bool) {
	if _, isJob := callingJob(c); isJob {
		writeRunnerForbidden(c, "the original launcher registration is required")
		return nil, false
	}
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "the original launcher registration is required")
		return nil, false
	}
	id := c.Param("id")
	if !strings.HasPrefix(id, "run-") || attempt < 1 {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid run or attempt")
		return nil, false
	}
	// Read the current attempt before checking for a hold. Once the run has advanced,
	// mutation admission can no longer add a hold for the older attempt.
	var run models.Run
	runErr := h.db.Select("id", "workspace_id", "agent_pool_id", "runner_id", "attempt", "status").Take(&run, "id = ?", id).Error
	hold, err := repository.NewRunRepository(h.db).MutationAttempt(c.Request.Context(), id, attempt)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if runErr != nil {
			writeMutationRecoveryStatus(c, runnercontract.MutationRecoveryStatus{}, runErr)
			return nil, false
		}
		if !h.authorizeRunnerForRun(c, &run, true) {
			return nil, false
		}
		if attempt < run.Attempt {
			jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeJobClaimStale, "Conflict", "the expected claim has changed")
			return nil, false
		}
		if run.Attempt != attempt {
			writeMutationRecoveryStatus(c, runnercontract.MutationRecoveryStatus{}, repository.ErrClaimConflict)
			return nil, false
		}
		jsonapi.WriteCodedError(c, http.StatusNotFound, runnercontract.ErrorCodeNoGuardedMutation, "Not Found", "the original claim has no guarded mutation")
		return nil, false
	}
	if err != nil {
		writeMutationRecoveryStatus(c, runnercontract.MutationRecoveryStatus{}, err)
		return nil, false
	}
	if runner.ID != hold.LauncherID {
		writeRunnerForbidden(c, "the original launcher registration is required")
		return nil, false
	}
	if !h.authorizePool(c, runner, hold.OrganizationID, &hold.AgentPoolID, &hold.LauncherID, "original run") {
		return nil, false
	}
	return hold, true
}

func writeMutationRecoveryStatus(c *gin.Context, status runnercontract.MutationRecoveryStatus, err error) {
	switch {
	case errors.Is(err, repository.ErrClaimConflict), errors.Is(err, repository.ErrInvalidClaim):
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeMutationRecovery, "Conflict", "the request does not match the original mutation")
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Original mutation not found")
	case err != nil:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Placement recovery is unavailable")
	default:
		jsonapi.WriteMeta(c, http.StatusOK, status)
	}
}
