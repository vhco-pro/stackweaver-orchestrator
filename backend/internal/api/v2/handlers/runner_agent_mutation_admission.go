// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// MutationAdmissionAuthority resolves installed trust and validates publication readiness for
// an authenticated attempt. An unqualified installation has no authority configured.
type MutationAdmissionAuthority interface {
	Key(ctx context.Context, organizationID, poolID uuid.UUID, driver, authorityID string) ed25519.PublicKey
	Ready(ctx context.Context, proof runnercontract.MutationPreparation) bool
}

func (h *RunnerAgentHandler) SetMutationAdmissionAuthority(authority MutationAdmissionAuthority) {
	h.mutationAuthority = authority
}

// mutationClaim describes the original limits to the supervisor during its
// credential-free preparation.
func (h *RunnerAgentHandler) mutationClaim(c *gin.Context, run *models.Run) (runnercontract.MutationClaim, bool) {
	principal, isJob := callingJob(c)
	raw, _ := c.Get("api_key")
	reporter, _ := raw.(*models.APIKey)
	poolID := run.AgentPoolID
	if poolID == nil {
		poolID = run.Workspace.AgentPoolID
	}
	if !isJob || reporter == nil || reporter.ExpiresAt == nil || poolID == nil ||
		run.DispatchedAt == nil || run.Placement.Driver == "" || run.Placement.PlacementID == "" {
		return runnercontract.MutationClaim{}, false
	}
	profile, err := h.publicationCapacity.Qualified(run.Workspace.StatePublicationProfile)
	if err != nil {
		return runnercontract.MutationClaim{}, false
	}
	timeout := settings.EffectiveWorkspaceRunTimeout(&run.Workspace, settings.RunTimeoutLimits(os.Getenv)).Value
	execution := run.DispatchedAt.Add(time.Duration(timeout) * time.Second).UTC().Truncate(time.Microsecond)
	report := execution.Add(apikey.JobTokenGrace)
	if reporter.ExpiresAt.Before(report) {
		report = reporter.ExpiresAt.UTC().Truncate(time.Microsecond)
	}
	if report.Before(execution) || !execution.After(time.Now()) {
		return runnercontract.MutationClaim{}, false
	}
	return runnercontract.MutationClaim{
		OrganizationID: run.Workspace.Project.OrganizationID.String(), PoolID: poolID.String(), LauncherID: principal.RunnerID.String(),
		ReporterID: reporter.ID.String(), WorkspaceID: run.WorkspaceID, RunID: run.ID, Attempt: run.Attempt, RunType: run.ClaimedRunType,
		Driver: run.Placement.Driver, PlacementID: run.Placement.PlacementID, PublicationProfile: profile, ExecutionDeadline: execution, ReportDeadline: report,
	}, true
}

// AdmitMutation protects the first possible provider mutation of a claimed apply or destroy.
func (h *RunnerAgentHandler) AdmitMutation(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	h = h.artifactReadContext(c.Request.Context())
	principal, isJob := callingJob(c)
	if !isJob || principal.Kind != models.JobTypeTofuRun || principal.JobID != c.Param("id") {
		writeRunnerForbidden(c, "the original OpenTofu job reporter is required")
		return
	}
	run, ok := h.loadRunForJob(c)
	if !ok {
		return
	}
	if run.Status != models.RunStatusApplying || run.ClaimedPhase != "apply" {
		writeMutationAdmissionConflict(c)
		return
	}
	rawKey, _ := c.Get("api_key")
	reporter, _ := rawKey.(*models.APIKey)
	if reporter == nil || reporter.OrganizationID == nil {
		writeRunnerForbidden(c, "the original OpenTofu job reporter is required")
		return
	}

	var request runnercontract.MutationAdmissionRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid preparation request")
		return
	}
	if len(request.AuthorityID) == 0 || len(request.AuthorityID) > 128 || h.mutationAuthority == nil {
		writeMutationAdmissionConflict(c)
		return
	}
	orgID, poolID, err := h.runOrgAndPool(run)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if poolID == nil || orgID != *reporter.OrganizationID {
		writeRunnerForbidden(c, "the job reporter must belong to this workspace and pool")
		return
	}

	ctx := c.Request.Context()
	key := h.mutationAuthority.Key(ctx, orgID, *poolID, run.Placement.Driver, request.AuthorityID)
	proof, verified := request.Verify(key)
	if !verified || proof.OrganizationID != orgID.String() || proof.PoolID != poolID.String() ||
		proof.LauncherID != principal.RunnerID.String() || proof.ReporterID != reporter.ID.String() ||
		proof.WorkspaceID != run.WorkspaceID || proof.RunID != run.ID || proof.Attempt != principal.Attempt ||
		proof.RunType != run.ClaimedRunType || proof.Driver != run.Placement.Driver || proof.PlacementID != run.Placement.PlacementID {
		writeMutationAdmissionConflict(c)
		return
	}
	profile := runnercontract.PublicationProfile{Name: proof.PublicationProfile, Qualification: proof.PublicationQualification}
	checkProfile := func() error { return h.publicationCapacity.Require(profile, proof.State.SizeBytes) }
	if err := checkProfile(); err != nil {
		writeMutationAdmissionConflict(c)
		return
	}
	attempt, valid := preparedMutationAttempt(proof, orgID, *poolID, principal.RunnerID, reporter.ID)
	if !valid || !h.mutationAuthority.Ready(ctx, proof) {
		writeMutationAdmissionConflict(c)
		return
	}
	preparationDigest := sha256.Sum256(request.Preparation)
	attempt.PreparationSHA256 = hex.EncodeToString(preparationDigest[:])
	attempt.AuthorityID = request.AuthorityID
	keyDigest := sha256.Sum256(key)
	attempt.AdmissionKeyDigest = keyDigest[:]
	environment, err := h.mutationEnvironment(ctx, run, reporter.ExpiresAt)
	if err != nil {
		h.writeMutationPreparationError(c, run, err)
		return
	}
	receipt := runnercontract.MutationAdmissionReceipt{EnvironmentVars: environment.values}
	var values map[string]variable.RunVariable
	if h.variableService != nil {
		if values, err = h.runVariablesWithMeta(ctx, run); err != nil {
			h.writeRunInputError(c, run, err)
			return
		}
	}
	if len(proof.EphemeralVariables) != 0 && values != nil {
		receipt.Variables = make(map[string]string)
		for _, name := range proof.EphemeralVariables {
			if input, ok := values[name]; ok {
				receipt.Variables[name] = input.Value
				if input.HCL {
					receipt.VariablesHCL = append(receipt.VariablesHCL, name)
				}
				if input.RunOverride {
					receipt.RunVariableKeys = append(receipt.RunVariableKeys, name)
				}
			}
		}
	}
	// The saved plan holds the run's other variables. The supervisor gets none of them as an input, but hides the
	// sensitive ones in what it reports, so they are part of what this apply was given.
	entries := append(runInputSecretEntries(values, environment.inputs), environment.identity...)
	planned, err := h.planSecretEntries(ctx, orgID, run.ID)
	if err != nil {
		h.writeMutationPreparationError(c, run, err)
		return
	}
	receipt.SensitiveValues = sensitiveValues(slices.Concat(entries, planned))
	repo := repository.NewRunRepository(h.db)
	granted, err := repo.AdmitVerifiedRunnerMutation(ctx, &attempt, repository.RunnerMutationAuthorization{
		Reporter: reporter, PlacementID: proof.PlacementID, RunType: proof.RunType, InvocationSHA256: proof.InvocationSHA256,
		TimeoutLimits: settings.RunTimeoutLimits(os.Getenv), ReportGrace: apikey.JobTokenGrace,
		InputStateSizeBytes: proof.State.SizeBytes, CheckPublicationProfile: checkProfile,
		RecordSecretInputs: func(tx *gorm.DB) error {
			return repository.AppendRunSecretRecord(tx, h.cryptoService, run.ID, "apply", false, entries)
		},
	})
	switch {
	case errors.Is(err, repository.ErrClaimForbidden):
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked, "Forbidden", "the original job reporter is no longer authorized")
	case errors.Is(err, repository.ErrStateGenerationMoved):
		if discardErr := repo.DiscardStaleFirstApply(ctx, run); discardErr != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		repository.NewRunRepository(h.db.WithContext(ctx)).WakeWaitingRuns(run.WorkspaceID)
		writeMutationAdmissionConflict(c)
	case errors.Is(err, repository.ErrClaimConflict), errors.Is(err, repository.ErrInvalidClaim), errors.Is(err, gorm.ErrRecordNotFound):
		writeMutationAdmissionConflict(c)
	case err != nil:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
	default:
		receipt.HoldID = granted.ID.String()
		receipt.PreparationSHA256 = granted.PreparationSHA256
		receipt.ExecutionDeadline = granted.ExecutionDeadline
		receipt.ReportDeadline = granted.ReportDeadline
		jsonapi.WriteMeta(c, http.StatusOK, receipt)
	}
}

// identityRefusal is why the identity configured for a run cannot be used, in words for its user.
type identityRefusal struct{ error }

// writeMutationPreparationError answers a mutation whose environment could not be prepared. The
// executor reads a reason from a 409 only.
func (h *RunnerAgentHandler) writeMutationPreparationError(c *gin.Context, run *models.Run, err error) {
	var unreadable *variable.UnreadableVariableError
	var refusal identityRefusal
	switch {
	case errors.As(err, &unreadable):
		h.writeRunInputError(c, run, err)
	case errors.As(err, &refusal):
		refuseJobArtifacts(c, run.ID, refusal)
	default:
		apierror.Internal(c, "Preparing the mutation environment", err)
	}
}

type mutationInputs struct {
	values   map[string]string
	inputs   map[string]variable.RunVariable
	identity []repository.JobSecretEntry
}

func (h *RunnerAgentHandler) mutationEnvironment(ctx context.Context, run *models.Run, tokenExpires *time.Time) (mutationInputs, error) {
	if err := guardedBindingRefusal(run); err != nil {
		return mutationInputs{}, identityRefusal{err}
	}
	var environment mutationInputs
	if h.variableService != nil {
		if run.ConfigurationVersionID != nil {
			cv, err := h.runConfigurationVersion(run)
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return mutationInputs{}, err
			}
			run.ConfigurationVersion = cv
		}
		if err := h.loadRunInputNames(run); err != nil {
			return mutationInputs{}, err
		}
		inputs, generated, err := h.variableService.GetEnvironmentVariablesWithMetaForRun(ctx, run)
		if err != nil {
			return mutationInputs{}, err
		}
		for key := range generated {
			delete(inputs, key)
		}
		environment.inputs = inputs
		environment.values = make(map[string]string, len(inputs))
		for key, input := range inputs {
			environment.values[key] = input.Value
		}
	}
	if h.oidcTokenService != nil {
		if err := h.db.WithContext(ctx).Preload("Project.Organization").Take(&run.Workspace, "id = ?", run.WorkspaceID).Error; err != nil {
			return mutationInputs{}, err
		}
	}
	env, identity, err := h.tofuWorkloadIdentityEnv(run, environment.values, tokenExpires)
	if err != nil {
		return mutationInputs{}, identityRefusal{err}
	}
	environment.values = env
	environment.identity = identity
	return environment, nil
}

func writeMutationAdmissionConflict(c *gin.Context) {
	jsonapi.WriteCodedError(c, http.StatusConflict, "mutation_admission_refused", "Conflict", "the original mutation is not authorized to start")
}

func preparedMutationAttempt(proof runnercontract.MutationPreparation, orgID, poolID, runnerID, reporterID uuid.UUID) (models.RunnerMutationAttempt, bool) {
	plan, planErr := hex.DecodeString(proof.PlanSHA256)
	engine, engineErr := hex.DecodeString(proof.EngineSHA256)
	invocation, invocationErr := hex.DecodeString(proof.InvocationSHA256)
	runtime, placementValid := runnercontract.ParseMutationRuntimeIdentity(proof.Driver, proof.RuntimeIdentity)
	if (proof.Driver == "container" || proof.Driver == "docker") && runtime.ContainerID != proof.PlacementID {
		return models.RunnerMutationAttempt{}, false
	}
	if !placementValid || len(proof.PlacementID) == 0 || len(proof.PlacementID) > 255 || planErr != nil || len(plan) != sha256.Size || engineErr != nil || len(engine) != sha256.Size ||
		invocationErr != nil || len(invocation) != sha256.Size ||
		proof.PublicationProfile == "" || len(proof.PublicationProfile) > 64 ||
		proof.PublicationQualification == "" || len(proof.PublicationQualification) > 128 ||
		proof.RecoveryReservationID == "" || len(proof.RecoveryReservationID) > 128 {
		return models.RunnerMutationAttempt{}, false
	}
	var holdID uuid.UUID
	if proof.HoldID != "" {
		var err error
		holdID, err = uuid.Parse(proof.HoldID)
		if err != nil || holdID == uuid.Nil {
			return models.RunnerMutationAttempt{}, false
		}
	}
	attempt := models.RunnerMutationAttempt{
		ID:             holdID,
		OrganizationID: orgID, AgentPoolID: poolID, LauncherID: runnerID, ReportingCredentialID: reporterID,
		WorkspaceID: proof.WorkspaceID, RunID: proof.RunID, Attempt: proof.Attempt, PlacementKind: proof.Driver,
		PlacementID: proof.PlacementID, PlacementIdentity: proof.RuntimeIdentity, InputStateGeneration: proof.State.Generation, PlanDigest: plan,
		PublicationProfile: proof.PublicationProfile, PublicationQualification: proof.PublicationQualification,
		RecoveryReservationID: proof.RecoveryReservationID, EngineSHA256: proof.EngineSHA256,
		ExecutionDeadline: proof.ExecutionDeadline, ReportDeadline: proof.ReportDeadline,
	}
	if proof.State.VersionID == "" {
		attempt.InputStateAbsent = true
		return attempt, proof.State.SHA256 == "" && proof.State.SizeBytes == 0
	}
	state, err := hex.DecodeString(proof.State.SHA256)
	attempt.InputStateVersionID = &proof.State.VersionID
	attempt.InputStateDigest = state
	return attempt, err == nil && len(state) == sha256.Size && proof.State.SizeBytes > 0
}

// loadRunInputNames resolves generated defaults without opening the run's Terraform inputs.
func (h *RunnerAgentHandler) loadRunInputNames(run *models.Run) error {
	keys, err := repository.NewRunRepository(h.db).RunVariableKeys(run.ID)
	if err != nil {
		return fmt.Errorf("reading the run's input names: %w", err)
	}
	for _, key := range keys {
		run.Variables = append(run.Variables, models.RunVariable{Key: key})
	}
	return nil
}
