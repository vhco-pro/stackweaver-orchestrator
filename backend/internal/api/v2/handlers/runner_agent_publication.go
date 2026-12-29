// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

func (h *RunnerAgentHandler) SetPublicationCapacity(capacity *state.PublicationCapacity) {
	h.publicationCapacity = capacity
}

func (h *RunnerAgentHandler) publishRunnerState(c *gin.Context, hold *models.RunnerMutationAttempt, run *models.Run) {
	c.Header("Cache-Control", "private, no-store")
	rawKey, _ := c.Get("api_key")
	reporter, _ := rawKey.(*models.APIKey)
	principal, isJob := callingJob(c)
	if !isJob || hold == nil || reporter == nil || principal.Kind != models.JobTypeTofuRun ||
		principal.JobID != hold.RunID || principal.Attempt != hold.Attempt || principal.RunnerID != hold.LauncherID ||
		reporter.ID != hold.ReportingCredentialID || !hold.ReportDeadline.After(time.Now()) {
		writeRunnerForbidden(c, "the original mutation reporter is required")
		return
	}
	if h.stateService == nil || h.mutationAuthority == nil {
		writePublicationConflict(c, "the original publication storage or authority is unavailable")
		return
	}
	if c.ContentType() != "application/octet-stream" {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnsupportedMediaType, "An exact state file is required")
		return
	}
	ctx := c.Request.Context()
	key := h.mutationAuthority.Key(ctx, hold.OrganizationID, hold.AgentPoolID, hold.PlacementKind, hold.AuthorityID)
	fields := c.Request.Header.Values(runnercontract.StateCheckpointHeader)
	if len(fields) != 1 {
		writePublicationConflict(c, "a verified terminal state checkpoint is required")
		return
	}
	proof, trusted := runnercontract.VerifyStateCheckpoint(fields[0], key)
	if !trusted || proof.HoldID != hold.ID.String() || proof.RunID != hold.RunID || proof.Attempt != hold.Attempt ||
		proof.PreparationSHA256 != hold.PreparationSHA256 || proof.RuntimeIdentity != hold.PlacementIdentity ||
		proof.CheckpointID == "" || len(proof.CheckpointID) > 128 || proof.CompletedAt.IsZero() || proof.CompletedAt.After(hold.ReportDeadline) {
		writePublicationConflict(c, "a verified terminal state checkpoint is required")
		return
	}
	if proof.SizeBytes <= 0 {
		jsonapi.WriteErrorNoDetail(c, http.StatusRequestEntityTooLarge, "State exceeds the publication limit")
		return
	}
	profile := runnercontract.PublicationProfile{Name: hold.PublicationProfile, Qualification: hold.PublicationQualification}
	if c.Request.ContentLength > proof.SizeBytes {
		apierror.StatePublication(c, state.ErrPublicationSize)
		return
	}
	release, err := h.publicationCapacity.Acquire(profile, state.PublicationRawWrite, proof.SizeBytes, proof.SizeBytes)
	if apierror.StatePublication(c, err) {
		return
	}
	defer release()
	body := bytes.NewBuffer(make([]byte, 0, proof.SizeBytes+bytes.MinRead))
	if _, err := body.ReadFrom(io.LimitReader(c.Request.Body, proof.SizeBytes+1)); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Cannot read the state file")
		return
	}
	raw := body.Bytes()
	digest := sha256.Sum256(raw)
	if int64(len(raw)) != proof.SizeBytes || hex.EncodeToString(digest[:]) != proof.SHA256 {
		writePublicationConflict(c, "the state file does not match the checkpoint")
		return
	}
	var metadata struct {
		Version int    `json:"version"`
		Serial  *int   `json:"serial"`
		Lineage string `json:"lineage"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil || metadata.Version != 4 ||
		metadata.Serial == nil || *metadata.Serial < 0 || metadata.Lineage == "" {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid OpenTofu state")
		return
	}
	repo := repository.NewRunRepository(h.db)
	evidence := sha256.Sum256([]byte(fields[0]))
	publication, writer, err := repo.ReserveRunnerStatePublication(ctx, hold, reporter, digest[:], int64(len(raw)), proof.CheckpointID, evidence[:])
	if err != nil {
		writePublicationError(c, err)
		return
	}
	if publication.FinalizedAt == nil {
		if err := h.stateService.VerifyStatePublication(ctx, &publication, raw, writer); err != nil {
			writePublicationError(c, err)
			return
		}
		version := models.StateVersion{ResourcesProcessed: new(bool), Serial: metadata.Serial, Lineage: metadata.Lineage}
		if run.ConfigurationVersionID != nil {
			if config, err := h.runConfigurationVersion(run); err == nil {
				version.CommitHash, version.Committer = config.CommitHash, config.Committer
			}
		}
		if err := h.publicationCapacity.Require(profile, proof.SizeBytes); apierror.StatePublication(c, err) {
			return
		}
		publication, err = repo.FinalizeRunnerStatePublication(ctx, hold, reporter, &publication, &version)
		if err != nil {
			writePublicationError(c, err)
			return
		}
	}
	if publication.StateVersionID == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "State publication receipt is unavailable")
		return
	}
	release()
	h.stateService.ProcessStoredState(ctx, *publication.StateVersionID)
	jsonapi.WriteMeta(c, http.StatusOK, runnercontract.StatePublicationReceipt{
		VersionID: *publication.StateVersionID, Version: publication.StateVersion, PublicationID: publication.ID.String(),
		SHA256: hex.EncodeToString(publication.Digest), SizeBytes: publication.Size,
	})
}

func writePublicationConflict(c *gin.Context, detail string) {
	jsonapi.WriteCodedError(c, http.StatusConflict, "state_publication_pending", "Conflict", detail)
}

func writePublicationError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, repository.ErrClaimForbidden):
		writeRunnerForbidden(c, "the original mutation reporter is no longer authorized")
	case errors.Is(err, repository.ErrClaimConflict), errors.Is(err, repository.ErrStateSerialRegression), errors.Is(err, gorm.ErrRecordNotFound):
		writePublicationConflict(c, "the state publication conflicts with the original attempt")
	case errors.Is(err, storage.ErrNotFound):
		writePublicationConflict(c, "exact readback has not confirmed the reserved state")
	default:
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "State publication is temporarily unavailable")
	}
}
