// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/tofu"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (h *RunnerAgentHandler) storeGuardedRunOutput(c *gin.Context, runID string, req runnercontract.JobOutputRequest) {
	c.Header("Cache-Control", "private, no-store")
	principal, original := callingJob(c)
	raw, _ := c.Get("api_key")
	reporter, _ := raw.(*models.APIKey)
	if !original || reporter == nil || principal.Kind != models.JobTypeTofuRun || principal.JobID != runID ||
		req.Stream != "apply" || req.PhaseState != nil || req.Output != "" || len(req.PrivateDiagnostics) > runnercontract.MaxPrivateDiagnosticReportBytes ||
		(req.MutationProgress != nil && len(req.PrivateDiagnostics) != 0) {
		writeRunnerForbidden(c, "the original guarded report is required")
		return
	}
	ctx := c.Request.Context()
	err := h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var run models.Run
		if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Take(&run, "id = ?", runID).Error; err != nil {
			return err
		}
		if run.Attempt != principal.Attempt || run.RunnerID == nil || *run.RunnerID != principal.RunnerID ||
			run.ClaimedPhase != "apply" || (runFinished(&run) && run.Status != models.RunStatusCancelled) {
			return repository.ErrClaimForbidden
		}
		var hold models.RunnerMutationAttempt
		if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Take(&hold, "run_id = ? AND attempt = ?", runID, principal.Attempt).Error; err != nil {
			return err
		}
		var live models.APIKey
		if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Take(&live, "id = ?", reporter.ID).Error; err != nil {
			return err
		}
		now := time.Now()
		if hold.ReportingCredentialID != live.ID || hold.SettledAt != nil || !hold.ReportDeadline.After(now) ||
			live.Kind != models.APIKeyKindJob || live.ExpiresAt == nil || !live.ExpiresAt.After(now) ||
			live.OrganizationID == nil || *live.OrganizationID != hold.OrganizationID {
			return repository.ErrClaimForbidden
		}
		if len(req.PrivateDiagnostics) != 0 {
			crypto := h.atRest()
			if h.storageClient == nil || crypto == nil {
				return errors.New("encrypted private diagnostics storage is unavailable")
			}
			sealed, err := crypto.EncryptAtRest(req.PrivateDiagnostics)
			if err != nil {
				return err
			}
			return h.storageClient.PutStream(ctx, runnercontract.PrivateDiagnosticExcerptKey(run.ID, "apply", run.Attempt),
				bytes.NewReader(sealed), int64(len(sealed)))
		}
		if h.mutationAuthority == nil || req.MutationProgress == nil {
			return repository.ErrClaimForbidden
		}
		key := h.mutationAuthority.Key(ctx, hold.OrganizationID, hold.AgentPoolID, hold.PlacementKind, hold.AuthorityID)
		identity := sha256.Sum256(key)
		progress, verified := req.MutationProgress.Verify(key)
		if !verified || !bytes.Equal(identity[:], hold.AdmissionKeyDigest) || progress.HoldID != hold.ID.String() ||
			progress.RunID != run.ID || progress.Attempt != hold.Attempt || progress.PreparationSHA256 != hold.PreparationSHA256 {
			return repository.ErrClaimForbidden
		}
		row := projectGuardedRunProgress(run, progress, now)
		return repository.NewRunPhaseStateRepository(tx).Upsert(&row)
	})
	if errors.Is(err, repository.ErrClaimForbidden) || errors.Is(err, gorm.ErrRecordNotFound) {
		writeRunnerForbidden(c, "the original guarded report is required")
		return
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Guarded output is temporarily unavailable")
		return
	}
	jsonapi.WriteMeta(c, http.StatusOK, map[string]string{"status": "received"})
}

func projectGuardedRunProgress(run models.Run, progress runnercontract.MutationProgress, now time.Time) models.RunPhaseState {
	planned := guardedPlanActions(run.PlanOutput)
	row := models.RunPhaseState{
		RunID: run.ID, Phase: runnercontract.MutationProgressPhase(run.Attempt),
		Resources: models.ResourceStates{}, ParsedAt: now,
	}
	seen := make(map[string]bool)
	for _, resource := range progress.Resources {
		plan := planned[resource.Address]
		action := plan.action
		replacing := action == "replace" && (resource.Action == "create" || resource.Action == "delete")
		if seen[resource.Address] || action == "" || (action != resource.Action && !replacing) {
			continue
		}
		address := tofu.PublicResourceAddress(resource.Address)
		if address == "" || (resource.Status != "applying" && resource.Status != "completed" && resource.Status != "failed") {
			continue
		}
		seen[resource.Address] = true
		row.Resources = append(row.Resources, models.ResourceState{Address: address, Action: action, Status: resource.Status, ResourceIndex: plan.index})
		row.Summary.Total++
		if resource.Status == "failed" {
			row.Summary.Failed++
		}
		if resource.Status == "completed" {
			switch action {
			case "create":
				row.Summary.Additions++
			case "update":
				row.Summary.Changes++
			case "delete":
				row.Summary.Destructions++
			case "replace":
				row.Summary.Replace++
			}
		}
	}
	return row
}

type guardedPlanResource struct {
	action string
	index  *int
}

func guardedPlanActions(plan models.PlanOutput) map[string]guardedPlanResource {
	planned := make(map[string]guardedPlanResource)
	rows, _ := plan["resource_changes"].([]any)
	for i, row := range rows {
		resource, _ := row.(map[string]any)
		address, _ := resource["address"].(string)
		change, _ := resource["change"].(map[string]any)
		actions, _ := change["actions"].([]any)
		var action string
		switch len(actions) {
		case 1:
			switch verb, _ := actions[0].(string); verb {
			case "create", "update", "delete":
				action = verb
			}
		case 2:
			first, _ := actions[0].(string)
			second, _ := actions[1].(string)
			if (first == "delete" && second == "create") || (first == "create" && second == "delete") {
				action = "replace"
			}
		}
		if action == "" {
			continue
		}
		index := &i
		// Reports identify a raw address. A deposed object can share it with another plan row.
		if _, seen := planned[address]; seen {
			index = nil
		}
		planned[address] = guardedPlanResource{action: action, index: index}
	}
	return planned
}
