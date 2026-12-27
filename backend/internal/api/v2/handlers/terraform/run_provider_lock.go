// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"encoding/hex"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

type providerLockAttributes struct {
	Mode            string             `json:"mode"`
	Level           string             `json:"level"`
	LockFileSHA256  string             `json:"lock-file-sha256"`
	LockFilePresent *bool              `json:"lock-file-present"`
	Plan            *providerLockPhase `json:"plan"`
	Apply           *providerLockPhase `json:"apply"`
}

type providerLockPhase struct {
	Covered   *bool               `json:"covered"`
	Providers []providerLockEntry `json:"providers"`
}

type providerLockEntry struct {
	SourceAddress    string   `json:"source-address"`
	Version          string   `json:"version"`
	Hashes           []string `json:"hashes"`
	Installed        bool     `json:"installed"`
	ConfiguredSource string   `json:"configured-source"`
	InCommittedLock  bool     `json:"in-committed-lock"`
}

// GetProviderLock returns the provider lock record for a run.
// GET /api/v2/runs/:id/provider-lock
func (h *RunHandlerV2) GetProviderLock(c *gin.Context) {
	run, ok := h.authorizeRun(c, c.Param("id"), "read")
	if !ok {
		return
	}
	ctx := c.Request.Context()
	input, found, err := h.runRepo.LatestProviderLockInput(ctx, run.ID, run.Attempt)
	if err == nil && !found {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "This run has no provider lock assignment.")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Reading the provider lock assignment.")
		return
	}
	reports, err := h.runRepo.ProviderLocks(ctx, run.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Reading the provider lock reports.")
		return
	}
	var lockFilePresent *bool
	if present := len(input.LockDigest) > 0; present || input.CommittedProviders != nil {
		lockFilePresent = &present
	}
	doc := jsonapi.Resource[providerLockAttributes]{Type: "provider-locks", ID: run.ID, Attributes: providerLockAttributes{
		Mode: input.ProviderLockMode, Level: input.ProviderLockLevel, LockFileSHA256: hex.EncodeToString(input.LockDigest), LockFilePresent: lockFilePresent,
		Plan: formatProviderLockPhase(reports["plan"], input.CommittedProviders), Apply: formatProviderLockPhase(reports["apply"], input.CommittedProviders),
	}}
	jsonapi.WriteDocument(c, http.StatusOK, doc)
}

func formatProviderLockPhase(report repository.ProviderLockReport, committed map[string]models.ProviderLockSelection) *providerLockPhase {
	if report.Attempt == 0 {
		return nil
	}
	phase := &providerLockPhase{Providers: []providerLockEntry{}}
	covered := true
	for _, p := range report.Observation.Providers {
		selection, ok := committed[p.SourceAddress]
		matched := ok && selection.Version == p.Version
		covered = covered && matched
		phase.Providers = append(phase.Providers, providerLockEntry{SourceAddress: p.SourceAddress, Version: p.Version, Hashes: p.Hashes, Installed: p.Installed, ConfiguredSource: p.ConfiguredSource, InCommittedLock: matched})
	}
	if report.Observation.Initialized && committed != nil {
		phase.Covered = &covered
	}
	return phase
}
