// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// SetHealth gives the handler the records the health views read. pollingEnabled is the operator's
// STACKWEAVER_VCS_POLLING choice, which the orchestrator acts on and the API only reports.
func (h *VCSConnectionHandlerV2) SetHealth(health *repository.VCSConnectionHealthRepository, polls *repository.VCSPollRepository, pollingEnabled bool) {
	h.health = health
	h.polls = polls
	h.pollingEnabled = pollingEnabled
}

// VCSConnectionHealthAttributes describe how a connection's provider calls go. A member is null
// while it is not known. An error is a class and an HTTP status, never text of the provider.
type VCSConnectionHealthAttributes struct {
	Status          models.VCSHealthStatus `json:"status"`
	RateLimit       *int                   `json:"rate-limit"`
	RateRemaining   *int                   `json:"rate-remaining"`
	RateResetAt     *string                `json:"rate-reset-at"`
	RateObservedAt  *string                `json:"rate-observed-at"`
	LastSuccessAt   *string                `json:"last-success-at"`
	LastErrorClass  *string                `json:"last-error-class"`
	LastErrorStatus *int                   `json:"last-error-status"`
	LastErrorAt     *string                `json:"last-error-at"`
	LastWebhookAt   *string                `json:"last-webhook-at"`
	LastPollAt      *string                `json:"last-poll-at"`
	PollingEnabled  bool                   `json:"polling-enabled"`
	PollTargetCount int64                  `json:"poll-target-count"`
}

// VCSPollStateAttributes describe the last commit handled on one branch and how the polls of its
// repository go. Commit, observed-at and advanced-by are null until the branch is first observed.
type VCSPollStateAttributes struct {
	Repository            string  `json:"repository"`
	Branch                string  `json:"branch"`
	Commit                *string `json:"commit"`
	ObservedAt            *string `json:"observed-at"`
	AdvancedBy            *string `json:"advanced-by"`
	NextPollAt            string  `json:"next-poll-at"`
	LastErrorClass        *string `json:"last-error-class"`
	ConsecutiveFailures   int     `json:"consecutive-failures"`
	ComparisonStatus      string  `json:"comparison-status,omitempty"`
	ComparisonResult      string  `json:"comparison-result,omitempty"`
	ComparisonReason      string  `json:"comparison-reason,omitempty"`
	ComparisonBase        string  `json:"comparison-base,omitempty"`
	ComparisonHead        string  `json:"comparison-head,omitempty"`
	ComparisonFinishedAt  *string `json:"comparison-finished-at,omitempty"`
	ComparisonOwed        *int    `json:"comparison-owed,omitempty"`
	ComparisonFinishError string  `json:"comparison-finish-error,omitempty"`
}

// GetHealth reports how the provider calls, webhooks and polls of a connection go.
// GET /api/v2/vcs-connections/:id/health
func (h *VCSConnectionHandlerV2) GetHealth(c *gin.Context) {
	conn := h.readableConnection(c)
	if conn == nil {
		return
	}
	health, err := h.health.Get(c.Request.Context(), conn.ID)
	if err != nil {
		writeHealthError(c, err)
		return
	}
	targets, err := h.polls.CountTargets(c.Request.Context(), conn.ID)
	if err != nil {
		writeHealthError(c, err)
		return
	}
	attrs := VCSConnectionHealthAttributes{
		Status: health.Status(time.Now()), PollingEnabled: h.pollingEnabled, PollTargetCount: targets,
	}
	if health != nil {
		attrs.RateLimit, attrs.RateRemaining = health.RateLimit, health.RateRemaining
		attrs.RateResetAt = jsonapi.FormatTimePtr(health.RateResetAt)
		attrs.RateObservedAt = jsonapi.FormatTimePtr(health.RateObservedAt)
		attrs.LastSuccessAt = jsonapi.FormatTimePtr(health.LastSuccessAt)
		attrs.LastErrorClass = nullIfZero(health.LastErrorClass)
		attrs.LastErrorStatus = nullIfZero(health.LastErrorStatus)
		attrs.LastErrorAt = jsonapi.FormatTimePtr(health.LastErrorAt)
		attrs.LastWebhookAt = jsonapi.FormatTimePtr(health.LastWebhookAt)
		attrs.LastPollAt = jsonapi.FormatTimePtr(health.LastPollAt)
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[VCSConnectionHealthAttributes]{
		ID: conn.ID.String(), Type: "vcs-connection-health", Attributes: attrs,
	})
}

// ListPollStates lists the branches followed through a connection.
// GET /api/v2/vcs-connections/:id/poll-states
func (h *VCSConnectionHandlerV2) ListPollStates(c *gin.Context) {
	conn := h.readableConnection(c)
	if conn == nil {
		return
	}
	page, size := jsonapi.PageParams(c, 20, 100)
	checkpoints, total, err := h.polls.ListConnectionCheckpoints(c.Request.Context(), conn.ID, size, jsonapi.Offset(page, size))
	if err != nil {
		writeHealthError(c, err)
		return
	}
	var comparisons map[uuid.UUID]repository.ComparisonPollState
	if conn.Provider == models.VCSProviderGit {
		ids := make([]uuid.UUID, len(checkpoints))
		for i := range checkpoints {
			ids[i] = checkpoints[i].ID
		}
		comparisons, err = h.polls.Comparisons().LatestForCheckpoints(c.Request.Context(), conn.OrganizationID, ids)
		if err != nil {
			writeHealthError(c, err)
			return
		}
	}
	data := make([]jsonapi.Resource[VCSPollStateAttributes], len(checkpoints))
	for i := range checkpoints {
		cp := &checkpoints[i]
		data[i] = jsonapi.Resource[VCSPollStateAttributes]{
			ID: cp.ID.String(), Type: "vcs-poll-states",
			Attributes: VCSPollStateAttributes{
				Repository:          cp.Target.Repository,
				Branch:              cp.Branch,
				Commit:              nullIfZero(cp.Commit),
				ObservedAt:          jsonapi.FormatTimePtr(cp.ObservedAt),
				AdvancedBy:          nullIfZero(cp.AdvancedBy),
				NextPollAt:          jsonapi.FormatTime(cp.Target.NextPollAt),
				LastErrorClass:      nullIfZero(cp.Target.LastErrorClass),
				ConsecutiveFailures: cp.Target.ConsecutiveFailures,
			},
		}
		if comparison, ok := comparisons[cp.ID]; ok {
			attrs := &data[i].Attributes
			attrs.ComparisonStatus, attrs.ComparisonResult, attrs.ComparisonReason = comparison.Status, comparison.Result, comparison.Reason
			attrs.ComparisonBase, attrs.ComparisonHead = comparison.BaseCommit, comparison.HeadCommit
			attrs.ComparisonFinishedAt = jsonapi.FormatTimePtr(comparison.FinishedAt)
			attrs.ComparisonOwed, attrs.ComparisonFinishError = &comparison.Owed, comparison.FinishError
		}
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, size, total))
}

// readableConnection returns the connection the route names, or nil after writing the error when it
// does not exist or the caller may not read it.
func (h *VCSConnectionHandlerV2) readableConnection(c *gin.Context) *models.VCSConnection {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
		return nil
	}
	conn, err := h.vcsConnectionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "VCS connection not found")
		return nil
	}
	if !h.authorizeVCSConnectionRead(c, conn) {
		return nil
	}
	return conn
}

func writeHealthError(c *gin.Context, err error) {
	logger.Errorf("Reading the health of a VCS connection: %v", err)
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the VCS connection's health")
}

// nullIfZero is nil for a zero value, which the records use for not known.
func nullIfZero[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}
