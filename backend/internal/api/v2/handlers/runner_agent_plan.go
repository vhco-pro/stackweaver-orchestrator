// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/response"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// MaxPlanFileBytes bounds one uploaded saved plan.
const MaxPlanFileBytes = models.MaxPlanFileBytes

// planFileKey is the legacy key for saved plans written before the API finalized an object
// binding. New uploads use a key that no other plan attempt can write.
func planFileKey(runID string) string {
	return models.RunPlanFileKey(runID)
}

// planFilePath is the route an apply job fetches its saved plan from.
func planFilePath(runID string) string {
	return "/api/v2/runner/jobs/" + runID + "/plan"
}

// atRest returns the service every object the API writes on a job's behalf is sealed with: the
// platform key state is sealed with, or the credentials key where no state service is wired.
func (h *RunnerAgentHandler) atRest() *crypto.CryptoService {
	if h.stateService != nil && h.stateService.Crypto() != nil {
		return h.stateService.Crypto()
	}
	return h.cryptoService
}

// isUnsealedPlan reports whether data was stored as it is rather than sealed: sealed payloads are
// base64 text, and a plan file is not.
func isUnsealedPlan(data []byte) bool {
	_, err := base64.StdEncoding.DecodeString(string(data))
	return err != nil
}

// loadRunForJob loads a run and authorizes the caller as its assigned runner or its job token.
func (h *RunnerAgentHandler) loadRunForJob(c *gin.Context) (*models.Run, bool) {
	scoped := *h
	scoped.db = h.db.WithContext(c.Request.Context())
	h = &scoped
	var run models.Run
	if err := h.db.First(&run, "id = ?", c.Param("id")).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Run not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return nil, false
	}
	if !h.authorizeRunnerForRun(c, &run, true) {
		return nil, false
	}
	return &run, true
}

// UploadPlan stores the saved plan a run's plan phase produced (#933, D2, AC6). The body is the
// plan file itself, streamed; it is sealed with the at-rest helper before it reaches object storage
// (AC73), because a saved plan may carry sensitive values in cleartext.
//
// POST /api/v2/runner/jobs/:id/plan
func (h *RunnerAgentHandler) UploadPlan(c *gin.Context) {
	run, ok := h.loadRunForJob(c)
	if !ok {
		return
	}
	if run.Status != models.RunStatusPlanning {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "a saved plan is uploaded by the plan phase only")
		return
	}
	if h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	defer runnerArtifactUpload.start(c)()
	plan, err := io.ReadAll(io.LimitReader(c.Request.Body, MaxPlanFileBytes+1))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "reading the plan file")
		return
	}
	if len(plan) > MaxPlanFileBytes {
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", "the plan file exceeds the size limit")
		return
	}
	if len(plan) == 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the plan file is empty")
		return
	}
	invocation := c.GetHeader(runnercontract.PlanInvocationHeader)
	engine := c.GetHeader(runnercontract.PlanEngineHeader)
	if (invocation != "" || engine != "") && (!cacheSHA256.MatchString(invocation) || !cacheSHA256.MatchString(engine)) {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "The saved plan engine and invocation bindings must be SHA-256 digests")
		return
	}
	ctx := c.Request.Context()
	sum := sha256.Sum256(plan)
	attempt := max(run.Attempt, 1)
	repo := repository.NewRunRepository(h.db)
	// The modules archive the plan phase staged finalizes with the plan, or the upload fails (#1384).
	modulesDigest, modulesSize, err := h.stagedPlanModules(ctx, run, c.GetHeader(runnercontract.PlanModulesHeader))
	if err != nil {
		writeRunnerPlanError(c, err)
		return
	}
	input, foundInput, err := repo.RunnerPlanInput(ctx, run.ID, attempt)
	if err != nil {
		writeRunnerPlanError(c, err)
		return
	}
	if !foundInput {
		writeRunnerPlanError(c, repository.ErrClaimConflict)
		return
	}
	if input.ProviderLockMode == settings.ProviderLockReadonly && !cachedesc.PlanMatchesLock(bytes.NewReader(plan), int64(len(plan)), input.CommittedProviders) {
		jsonapi.WriteError(c, http.StatusConflict, "Provider lock", "The saved plan was not made with the committed lock file.")
		return
	}
	artifact, found, err := repo.RunnerPlanArtifact(ctx, run.ID, attempt)
	if err != nil {
		writeRunnerPlanError(c, err)
		return
	}
	newObject := !found || artifact.Attempt != attempt
	if !newObject {
		if artifact.SizeBytes != int64(len(plan)) || !bytes.Equal(artifact.Digest, sum[:]) ||
			artifact.InvocationSHA256 != invocation || artifact.EngineSHA256 != engine ||
			artifact.ModulesSizeBytes != modulesSize || !bytes.Equal(artifact.ModulesDigest, modulesDigest) {
			writeRunnerPlanError(c, repository.ErrClaimConflict)
			return
		}
		if _, err := h.readRunnerPlan(ctx, artifact.ObjectKey(), &artifact); err != nil {
			writeRunnerPlanError(c, err)
			return
		}
	} else {
		artifact = models.RunnerPlanArtifact{
			ID: uuid.New(), RunID: run.ID, Attempt: attempt, InputID: input.ID, Digest: sum[:], SizeBytes: int64(len(plan)),
			InvocationSHA256: invocation, EngineSHA256: engine, ModulesDigest: modulesDigest, ModulesSizeBytes: modulesSize,
		}
		if err := h.writeRunnerPlan(ctx, &artifact, plan); err != nil {
			writeRunnerPlanError(c, err)
			return
		}
	}
	raw, _ := c.Get("api_key")
	key, _ := raw.(*models.APIKey)
	var credentialID uuid.UUID
	if key != nil && key.Kind == models.APIKeyKindJob {
		credentialID = key.ID
	}
	selected, err := repo.FinalizeRunnerPlanArtifact(ctx, run, credentialID, &artifact)
	refused := errors.Is(err, repository.ErrClaimConflict) || errors.Is(err, repository.ErrClaimForbidden) ||
		errors.Is(err, gorm.ErrRecordNotFound)
	// Only discard our new object after a definite refusal or when another upload won.
	// An unknown commit outcome may already have bound the object to the run.
	if newObject && (refused || (err == nil && selected.ID != artifact.ID)) {
		h.disposeUnusedRunnerPlan(ctx, &artifact)
	}
	if err != nil {
		if refused {
			h.disposeRefusedPlanModules(ctx, repo, run.ID, attempt, err)
		}
		writeRunnerPlanError(c, err)
		return
	}
	h.disposeStagedPlanModules(ctx, &selected)
	response.Status(c, http.StatusOK, "stored")
}

func (h *RunnerAgentHandler) writeRunnerPlan(ctx context.Context, artifact *models.RunnerPlanArtifact, plan []byte) error {
	sealed, err := h.atRest().EncryptAtRest(plan)
	if err != nil {
		return err
	}
	if err := h.storageClient.Put(ctx, artifact.ObjectKey(), sealed); err != nil {
		return err
	}
	opened, err := h.readRunnerPlan(ctx, artifact.ObjectKey(), artifact)
	if err == nil && !bytes.Equal(opened, plan) {
		err = errors.New("saved plan readback does not match the upload")
	}
	if err != nil {
		h.disposeUnusedRunnerPlan(ctx, artifact)
	}
	return err
}

func (h *RunnerAgentHandler) disposeUnusedRunnerPlan(ctx context.Context, artifact *models.RunnerPlanArtifact) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := h.storageClient.Delete(cleanupCtx, artifact.ObjectKey()); err != nil && !errors.Is(err, storage.ErrNotFound) {
		logger.Warnf("disposing the unused saved plan for run %s: %v", artifact.RunID, err)
	}
}

// errUnreadableSavedPlan reports a saved plan, or its modules, that the configured key cannot open.
var errUnreadableSavedPlan = errors.New("saved plan cannot be opened")

func (h *RunnerAgentHandler) readRunnerPlan(ctx context.Context, key string, artifact *models.RunnerPlanArtifact) ([]byte, error) {
	data, err := h.storageClient.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	if artifact == nil {
		plan, err := h.atRest().DecryptAtRest(data, isUnsealedPlan)
		if err != nil {
			return nil, fmt.Errorf("opening the saved plan: %w: %w", errUnreadableSavedPlan, err)
		}
		return plan, nil
	}
	plan, err := h.atRest().DecryptAtRest(data, nil)
	if err != nil {
		return nil, fmt.Errorf("opening the saved plan: %w: %w", errUnreadableSavedPlan, err)
	}
	digest := sha256.Sum256(plan)
	if int64(len(plan)) != artifact.SizeBytes || !bytes.Equal(digest[:], artifact.Digest) {
		return nil, errors.New("saved plan content differs from its finalized binding")
	}
	return plan, nil
}

func writeRunnerPlanError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, repository.ErrClaimConflict):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "the plan claim changed or has already finalized different bytes")
	case errors.Is(err, repository.ErrClaimForbidden):
		writeRunnerForbidden(c, "the plan reporter is no longer authorized")
	default:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
	}
}

// DownloadPlan returns a run's saved plan to its apply job.
//
// GET /api/v2/runner/jobs/:id/plan
func (h *RunnerAgentHandler) DownloadPlan(c *gin.Context) {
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
	protected := runtask.ProtectedPlanDeliveryEnabled()
	if protected {
		if !found || run.ClaimedPhase != "apply" || run.Status != models.RunStatusApplying || !h.revalidateBlobClaim(c, run) {
			if !c.Writer.Written() {
				writeRunnerForbidden(c, "the original live apply reporter and saved plan binding are required")
			}
			return
		}
		if value := c.GetHeader("If-Match"); value != "\""+hex.EncodeToString(artifact.Digest)+"\"" {
			jsonapi.WriteErrorNoDetail(c, http.StatusPreconditionFailed, "The saved plan validator does not match")
			return
		}
	}
	key := planFileKey(run.ID)
	var binding *models.RunnerPlanArtifact
	if found {
		key = artifact.ObjectKey()
		binding = &artifact
	}
	plan, err := h.readRunnerPlan(ctx, key, binding)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			h.refuseMissingRunInput(c, run, http.StatusNotFound, "saved plan", key)
		} else {
			h.writeRunInputError(c, run, err)
		}
		return
	}
	if protected {
		if !h.revalidateBlobClaim(c, run) {
			return
		}
		current, present, err := repository.NewRunRepository(h.db).RunnerPlanArtifact(ctx, run.ID, attempt)
		if err != nil || !present || current.ObjectKey() != artifact.ObjectKey() || current.SizeBytes != artifact.SizeBytes || !bytes.Equal(current.Digest, artifact.Digest) {
			jsonapi.WriteErrorNoDetail(c, http.StatusPreconditionFailed, "The saved plan binding has changed")
			return
		}
	}
	if found {
		c.Header("ETag", "\""+hex.EncodeToString(artifact.Digest)+"\"")
	}
	c.Header("Cache-Control", "private, no-store")
	c.Data(http.StatusOK, "application/octet-stream", plan)
}

// planDescriptor returns the saved plan an apply phase applies, or nil when the run is not applying
// or its plan phase stored none.
//
//nolint:nilnil // A non-apply phase or an apply without a saved plan has no descriptor.
func (h *RunnerAgentHandler) planDescriptor(ctx context.Context, run *models.Run, assignment **runnercontract.ProviderLockAssignment) (*runnercontract.PlanDescriptor, error) {
	if run.Status != models.RunStatusApplying || h.storageClient == nil {
		return nil, nil
	}
	artifact, found, err := repository.NewRunRepository(h.db).RunnerPlanArtifact(ctx, run.ID, max(run.Attempt, 1))
	if err != nil {
		return nil, err
	}
	if found {
		*assignment = describeProviderLock(&artifact.Input)
		return &runnercontract.PlanDescriptor{
			Path: planFilePath(run.ID), SizeBytes: artifact.SizeBytes, SHA256: hex.EncodeToString(artifact.Digest),
			StateInput: describeRunnerPlanInput(&artifact.Input), InvocationSHA256: artifact.InvocationSHA256, EngineSHA256: artifact.EngineSHA256,
			Modules: planModulesRef(&artifact),
		}, nil
	}
	objects, err := h.storageClient.List(ctx, planFileKey(run.ID))
	if err != nil {
		return nil, err
	}
	for _, o := range objects {
		if o.Key == planFileKey(run.ID) {
			return &runnercontract.PlanDescriptor{Path: planFilePath(run.ID), SizeBytes: o.Size}, nil
		}
	}
	return nil, nil
}

func describeRunnerPlanInput(input *models.RunnerPlanInput) *runnercontract.PlanStateDescriptor {
	descriptor := &runnercontract.PlanStateDescriptor{Generation: input.Generation}
	if input.StateVersionID != nil {
		descriptor.VersionID = *input.StateVersionID
		descriptor.SizeBytes = input.StateSizeBytes
		descriptor.SHA256 = hex.EncodeToString(input.StateDigest)
	}
	return descriptor
}

// planModulesRef describes the modules archive bound to a finalized plan, or nil when it has none.
func planModulesRef(artifact *models.RunnerPlanArtifact) *runnercontract.BlobRef {
	if artifact.ModulesDigest == nil {
		return nil
	}
	return &runnercontract.BlobRef{Path: planModulesPath(artifact.RunID), SizeBytes: artifact.ModulesSizeBytes, SHA256: hex.EncodeToString(artifact.ModulesDigest)}
}

// savedTFCEnvironment reads the generated defaults recorded with the completed plan.
func savedTFCEnvironment(plan models.PlanOutput) (map[string]string, error) {
	value, found := plan[models.PlanOutputGeneratedTFCEnvironmentKey]
	if !found {
		return nil, nil //nolint:nilnil // the plan recorded no defaults
	}
	fields, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("reading the saved plan's generated TFC environment: expected an object")
	}
	env := make(map[string]string, len(fields))
	for key, field := range fields {
		text, ok := field.(string)
		if !ok {
			return nil, errors.New("reading the saved plan's generated TFC environment: expected a string")
		}
		env[key] = text
	}
	if !runnercontract.ValidGeneratedTFCEnvironment(env) {
		return nil, errors.New("reading the saved plan's generated TFC environment: invalid name")
	}
	return env, nil
}
