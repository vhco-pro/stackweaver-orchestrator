// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// MaxPlanModulesBytes bounds the modules archive a plan phase uploads and an apply downloads.
const MaxPlanModulesBytes = models.MaxPlanModulesBytes

// PlanModulesStaged answers a staged modules archive: its digest, which the plan upload names.
type PlanModulesStaged struct {
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

func planModulesPath(runID string) string { return "/api/v2/runner/jobs/" + runID + "/plan-modules" }

// UploadPlanModules stages the archive of the modules a plan phase installed, encrypted at rest under
// a key named by the run, the attempt and its digest (#1384). It becomes the plan's only when the
// saved plan's upload names the digest and finalizes with it. Repeating an upload is idempotent.
//
// POST /api/v2/runner/jobs/:id/plan-modules
func (h *RunnerAgentHandler) UploadPlanModules(c *gin.Context) {
	run, ok := h.loadRunForJob(c)
	if !ok {
		return
	}
	if run.Status != models.RunStatusPlanning {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "the modules archive is uploaded by the plan phase only")
		return
	}
	if h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	defer runnerArtifactUpload.start(c)()
	archive, err := io.ReadAll(io.LimitReader(c.Request.Body, MaxPlanModulesBytes+1))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "reading the modules archive")
		return
	}
	if len(archive) > MaxPlanModulesBytes {
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", "the modules archive exceeds the size limit")
		return
	}
	if len(archive) == 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the modules archive is empty")
		return
	}
	sum := sha256.Sum256(archive)
	digest := hex.EncodeToString(sum[:])
	key := models.PlanModulesObjectKey(run.ID, max(run.Attempt, 1), digest)
	sealed, err := h.atRest().EncryptAtRest(archive)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if err := h.storageClient.Put(c.Request.Context(), key, sealed); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if _, err := h.readPlanModules(c.Request.Context(), key, sum[:], int64(len(archive))); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	c.JSON(http.StatusOK, PlanModulesStaged{SHA256: digest, SizeBytes: int64(len(archive))})
}

// readPlanModules returns a stored archive after checking it against its binding.
func (h *RunnerAgentHandler) readPlanModules(ctx context.Context, key string, digest []byte, size int64) ([]byte, error) {
	data, err := h.storageClient.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	archive, err := h.atRest().DecryptAtRest(data, nil)
	if err != nil {
		return nil, fmt.Errorf("opening the saved plan's modules: %w: %w", errUnreadableSavedPlan, err)
	}
	sum := sha256.Sum256(archive)
	if int64(len(archive)) != size || !bytes.Equal(sum[:], digest) {
		return nil, errors.New("modules archive content differs from its binding")
	}
	return archive, nil
}

// stagedPlanModules resolves the plan upload's modules header: the digest and size of the archive
// staged for this attempt, or nil when the header is absent.
func (h *RunnerAgentHandler) stagedPlanModules(ctx context.Context, run *models.Run, header string) (digest []byte, size int64, err error) {
	if header == "" {
		return nil, 0, nil
	}
	if !cacheSHA256.MatchString(header) {
		return nil, 0, repository.ErrClaimConflict
	}
	digest, _ = hex.DecodeString(header)
	key := models.PlanModulesObjectKey(run.ID, max(run.Attempt, 1), header)
	data, err := h.storageClient.Get(ctx, key)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, 0, repository.ErrClaimConflict
		}
		return nil, 0, err
	}
	archive, err := h.atRest().DecryptAtRest(data, nil)
	if err != nil {
		return nil, 0, err
	}
	sum := sha256.Sum256(archive)
	if !bytes.Equal(sum[:], digest) {
		return nil, 0, repository.ErrClaimConflict
	}
	return digest, int64(len(archive)), nil
}

func (h *RunnerAgentHandler) disposeRefusedPlanModules(ctx context.Context, repo *repository.RunRepository, runID string, attempt int, refusal error) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	// Another upload may have bound an archive for this attempt before the refusal.
	bound, found, err := repo.RunnerPlanArtifact(cleanupCtx, runID, attempt)
	if err != nil {
		logger.Warnf("checking the finalized plan before disposing staged modules for run %s: %v", runID, err)
		return
	}
	if found && bound.Attempt == attempt {
		h.disposeStagedPlanModules(cleanupCtx, &bound)
		return
	}
	// A refused reporter can share staged modules with an upload that can still finalize.
	// Only a missing run or a superseded state generation rules out a future binding here.
	if errors.Is(refusal, gorm.ErrRecordNotFound) || errors.Is(refusal, repository.ErrStateGenerationMoved) {
		h.disposeStagedPlanModules(cleanupCtx, &models.RunnerPlanArtifact{RunID: runID, Attempt: attempt})
	}
}

// disposeStagedPlanModules removes the attempt's staged archives that the finalized plan does not name.
func (h *RunnerAgentHandler) disposeStagedPlanModules(ctx context.Context, artifact *models.RunnerPlanArtifact) {
	objects, err := h.storageClient.List(ctx, models.PlanModulesPrefix(artifact.RunID, artifact.Attempt))
	if err != nil {
		logger.Warnf("listing staged modules archives for run %s: %v", artifact.RunID, err)
		return
	}
	keep := ""
	if artifact.ModulesDigest != nil {
		keep = models.PlanModulesObjectKey(artifact.RunID, artifact.Attempt, hex.EncodeToString(artifact.ModulesDigest))
	}
	for _, o := range objects {
		if o.Key != keep {
			if err := h.storageClient.Delete(ctx, o.Key); err != nil {
				logger.Warnf("disposing a staged modules archive for run %s: %v", artifact.RunID, err)
			}
		}
	}
}

// DownloadPlanModules returns the modules archive bound to a run's saved plan to its apply job, under
// the saved plan's checks.
//
// GET /api/v2/runner/jobs/:id/plan-modules
func (h *RunnerAgentHandler) DownloadPlanModules(c *gin.Context) {
	run, ok := h.loadRunForJob(c)
	if !ok {
		return
	}
	if h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	ctx := c.Request.Context()
	attempt := max(run.Attempt, 1)
	artifact, found, err := repository.NewRunRepository(h.db).RunnerPlanArtifact(ctx, run.ID, attempt)
	if err != nil {
		writeRunnerPlanError(c, err)
		return
	}
	if !found || artifact.ModulesDigest == nil || run.Status != models.RunStatusApplying {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "No modules archive for this run")
		return
	}
	validator := "\"" + hex.EncodeToString(artifact.ModulesDigest) + "\""
	if value := c.GetHeader("If-Match"); value != "" && value != validator {
		jsonapi.WriteErrorNoDetail(c, http.StatusPreconditionFailed, "The modules archive validator does not match")
		return
	}
	key := models.PlanModulesObjectKey(run.ID, artifact.Attempt, hex.EncodeToString(artifact.ModulesDigest))
	archive, err := h.readPlanModules(ctx, key, artifact.ModulesDigest, artifact.ModulesSizeBytes)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			h.refuseMissingRunInput(c, run, http.StatusNotFound, "saved plan modules archive", key)
		} else {
			h.writeRunInputError(c, run, err)
		}
		return
	}
	c.Header("ETag", validator)
	c.Header("Cache-Control", "private, no-store")
	c.Data(http.StatusOK, "application/octet-stream", archive)
}
