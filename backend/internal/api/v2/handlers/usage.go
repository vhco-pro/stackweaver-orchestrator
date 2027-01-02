// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type UsageHandler struct {
	db     *gorm.DB
	orgs   *repository.OrganizationRepository
	admins *platformadmin.Service
}

func NewUsageHandler(db *gorm.DB, orgs *repository.OrganizationRepository, admins *platformadmin.Service) *UsageHandler {
	return &UsageHandler{db: db, orgs: orgs, admins: admins}
}

type usageCapacityAttributes struct {
	Runs    int64   `json:"runs"`
	Jobs    int64   `json:"jobs"`
	Syncs   int64   `json:"syncs"`
	Seconds float64 `json:"seconds"`
	Minutes int64   `json:"minutes"`
}

type usageSummaryAttributes struct {
	Month            string                  `json:"month"`
	OrganizationName string                  `json:"organization-name"`
	MemberCount      int64                   `json:"member-count"`
	Hosted           usageCapacityAttributes `json:"hosted"`
	Own              usageCapacityAttributes `json:"own"`
}

type usageOrganizationAttributes struct {
	OrganizationID string `json:"organization-id"`
	Name           string `json:"name"`
}

const usageMonthLayout = "2006-01"

func (h *UsageHandler) Get(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := h.orgs.WithContext(ctx).GetByName(c.Param("name"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Not Found")
		return
	}
	if err != nil {
		usageReadError(c, "reading the organization for usage", err)
		return
	}

	switch {
	case c.GetString("auth_method") == "session",
		c.GetString("auth_method") == "api_key" && c.GetString("token_kind") == models.APIKeyKindUser:
		raw, _ := c.Get("user_id")
		userID, _ := raw.(uuid.UUID)
		member, err := rbac.UserInOrg(ctx, h.orgs, userID, org.ID)
		if err != nil {
			usageReadError(c, "checking organization membership for usage", err)
			return
		}
		if !member {
			// The answer for an organization that does not exist.
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Not Found")
			return
		}
	case !organizationKeyCanRead(c, org.ID):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "This credential cannot read organization usage")
		return
	}

	h.writeSummary(c, org.ID, org.Name)
}

func organizationKeyCanRead(c *gin.Context, orgID uuid.UUID) bool {
	raw, _ := c.Get("api_key")
	key, ok := raw.(*models.APIKey)
	if c.GetString("auth_method") != "api_key" || !ok || key.Kind != models.APIKeyKindOrg ||
		key.OrganizationID == nil || *key.OrganizationID != orgID ||
		key.IsTeamToken || key.IsTeamScoped() || key.IsProjectScoped() {
		return false
	}
	checker, err := apikey.NewScopeChecker([]string(key.Scopes))
	if err != nil {
		return false
	}
	read, _ := checker.GrantsOrgLevel(orgID, "read")
	return read
}

func (h *UsageHandler) AdminGet(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	// Gin shares the wildcard with the admin organization route, which reads by name.
	organizationID, err := uuid.Parse(c.Param("name"))
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Not Found")
		return
	}

	db := h.db.WithContext(c.Request.Context())
	var org models.Organization
	err = db.Unscoped().Select("name").Take(&org, "id = ?", organizationID).Error
	if err == nil {
		h.writeSummary(c, organizationID, org.Name)
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		usageReadError(c, "reading the organization for usage", err)
		return
	}

	var record models.UsageExecution
	err = db.Select("organization_name").Where("organization_id = ?", organizationID).
		Order("started_at DESC, organization_name").Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Not Found")
		return
	}
	if err != nil {
		usageReadError(c, "reading the recorded organization name", err)
		return
	}
	h.writeSummary(c, organizationID, record.OrganizationName)
}

func (h *UsageHandler) AdminOrganizations(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	orgs, err := repository.UsageOrganizations(h.db.WithContext(c.Request.Context()), c.Query("q"))
	if err != nil {
		usageReadError(c, "reading recorded usage organizations", err)
		return
	}
	out := make([]jsonapi.Resource[usageOrganizationAttributes], 0, len(orgs))
	for _, org := range orgs {
		id := org.OrganizationID.String()
		out = append(out, jsonapi.Resource[usageOrganizationAttributes]{
			Type:       "usage-organizations",
			ID:         id + ":" + org.OrganizationName,
			Attributes: usageOrganizationAttributes{OrganizationID: id, Name: org.OrganizationName},
		})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, out, jsonapi.NewFullPageMeta(len(out)))
}

func (h *UsageHandler) writeSummary(c *gin.Context, organizationID uuid.UUID, name string) {
	month := time.Now().UTC()
	if raw, present := c.GetQuery("month"); present {
		parsed, err := time.Parse(usageMonthLayout, raw)
		if err != nil || len(raw) != len(usageMonthLayout) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Content", "month must have the form YYYY-MM")
			return
		}
		month = parsed
	}

	summary, err := repository.UsageSummary(h.db.WithContext(c.Request.Context()), organizationID, month)
	if err != nil {
		usageReadError(c, "reading the usage summary", err)
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[usageSummaryAttributes]{
		Type: "usage-summaries",
		ID:   organizationID.String(),
		Attributes: usageSummaryAttributes{
			Month: month.Format(usageMonthLayout), OrganizationName: name, MemberCount: summary.MemberCount,
			Hosted: usageCapacityAttributes(summary.Hosted),
			Own:    usageCapacityAttributes(summary.Own),
		},
	})
}

func usageReadError(c *gin.Context, action string, err error) {
	logger.Errorf("usage: %s: %v", action, err)
	jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
}
