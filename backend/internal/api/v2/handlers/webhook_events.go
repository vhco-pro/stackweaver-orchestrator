// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/repository"
)

// WebhookEventHandlerV2 handles webhook event listing for debugging.
type WebhookEventHandlerV2 struct {
	eventRepo   *repository.WebhookEventRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
}

func NewWebhookEventHandlerV2(eventRepo *repository.WebhookEventRepository, orgRepo *repository.OrganizationRepository, authService *auth.Service, rbacService *rbac.Service) *WebhookEventHandlerV2 {
	return &WebhookEventHandlerV2{
		eventRepo:   eventRepo,
		orgRepo:     orgRepo,
		authService: authService,
		rbacService: rbacService,
	}
}

// List lists recent webhook events for an organization to those who manage its VCS settings. An
// organization the caller is not a member of is not found, as one that does not exist.
// GET /api/v2/organizations/:name/webhook-events
func (h *WebhookEventHandlerV2) List(c *gin.Context) {
	org, ok := memberOrganization(c, h.orgRepo, h.authService, h.rbacService)
	if !ok || !authorizeManageVCSSettings(c, h.authService, h.rbacService, org.ID, "Organization not found") {
		return
	}

	// Parse pagination
	page, limit := jsonapi.PageParams(c, 50, 100)
	offset := jsonapi.Offset(page, limit)

	events, total, err := h.eventRepo.ListByOrganization(org.ID, limit, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list webhook events")
		return
	}

	// One projection: webhook-events resources with the standard pagination block. No query
	// parameter selects another shape; an unknown parameter is ignored.
	data := make([]jsonapi.Resource[WebhookEventAttributes], len(events))
	for i, event := range events {
		data[i] = jsonapi.Resource[WebhookEventAttributes]{
			ID:   event.ID.String(),
			Type: "webhook-events",
			Attributes: WebhookEventAttributes{
				Source:       event.Source,
				EventType:    event.EventType,
				Provider:     event.Provider,
				Repository:   event.Repository,
				Branch:       event.Branch,
				Commit:       event.Commit,
				Status:       event.Status,
				ResponseCode: event.ResponseCode,
				Message:      event.Message,
				DeliveredAt:  jsonapi.FormatTime(event.DeliveredAt),
				ProcessedAt:  jsonapi.FormatTimePtr(event.ProcessedAt),
			},
		}
		if comparison := event.ComparisonSummary(); comparison != nil {
			data[i].Attributes.ComparisonResult = comparison.Result
			data[i].Attributes.ComparisonReason = comparison.Reason
			data[i].Attributes.ComparisonCounts = &comparison.Counts
		}
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta((offset/limit)+1, limit, total))
}
