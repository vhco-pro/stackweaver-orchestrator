// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type AccountInvitationsHandler struct {
	orgs  *repository.OrganizationRepository
	auth  *auth.Service
	audit coreaudit.Recorder
}

func NewAccountInvitationsHandler(orgs *repository.OrganizationRepository, auth *auth.Service, recorder coreaudit.Recorder) *AccountInvitationsHandler {
	return &AccountInvitationsHandler{orgs: orgs, auth: auth, audit: recorder}
}

func (h *AccountInvitationsHandler) List(c *gin.Context) {
	user, err := h.auth.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	page, size := jsonapi.PageParams(c, 20, 100)
	invitations, total, err := h.orgs.ListInvitations(c.Request.Context(), user.ID, size, jsonapi.Offset(page, size))
	if err != nil {
		logger.Warnf("Listing account invitations: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not list organization invitations")
		return
	}
	data := make([]jsonapi.Resource[OrganizationInvitationAttributes], 0, len(invitations))
	for _, invitation := range invitations {
		data = append(data, jsonapi.Resource[OrganizationInvitationAttributes]{
			ID:   invitation.ID.String(),
			Type: "organization-invitations",
			Attributes: OrganizationInvitationAttributes{
				CreatedAt:        jsonapi.FormatTime(invitation.CreatedAt),
				OrganizationName: invitation.Organization.Name,
			},
		})
	}
	jsonapi.WriteDoc(c, http.StatusOK, jsonapi.Document{Data: data, Meta: jsonapi.NewPaginationMeta(page, size, total)})
}

func (h *AccountInvitationsHandler) Accept(c *gin.Context) {
	user, err := h.auth.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		writeInvitationError(c, gorm.ErrRecordNotFound)
		return
	}
	teams := []jsonapi.ResourceID{}
	member, err := h.orgs.AcceptInvitation(c.Request.Context(), user.ID, id, func(tx *gorm.DB, member *models.OrganizationMember) error {
		assigned, err := repository.NewTeamRepository(tx).GetTeamsByUserID(user.ID, member.OrganizationID)
		if err != nil {
			return fmt.Errorf("reading the accepted membership's teams: %w", err)
		}
		for _, team := range assigned {
			teams = append(teams, jsonapi.ResourceID{ID: team.ID.String(), Type: "teams"})
		}
		return h.record(c, tx, member, "organization_membership.accepted")
	})
	if err != nil {
		writeInvitationError(c, err)
		return
	}
	response := formatOrganizationMembershipResponse(member, member.Organization.Name)
	response.Relationships.Teams.Data = teams
	jsonapi.WriteDocument(c, http.StatusOK, response)
}

func (h *AccountInvitationsHandler) Decline(c *gin.Context) {
	user, err := h.auth.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		writeInvitationError(c, gorm.ErrRecordNotFound)
		return
	}
	err = h.orgs.DeclineInvitation(c.Request.Context(), user.ID, id, func(tx *gorm.DB, member *models.OrganizationMember) error {
		return h.record(c, tx, member, "organization_membership.declined")
	})
	if err != nil {
		writeInvitationError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *AccountInvitationsHandler) record(c *gin.Context, tx *gorm.DB, member *models.OrganizationMember, action string) error {
	id := member.ID.String()
	event := coreaudit.Event{
		Action: action, ResourceType: "organization_membership", Category: coreaudit.CategoryResource,
		ResourceID: &id, ResourceRef: &id, OrganizationID: &member.OrganizationID, Meta: audit.RequestMeta(c),
	}
	if err := h.audit.WithTx(tx).RecordAll(c.Request.Context(), []coreaudit.Event{event}); err != nil {
		return fmt.Errorf("recording the organization invitation action: %w", err)
	}
	return nil
}

func writeInvitationError(c *gin.Context, err error) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization invitation not found")
		return
	}
	logger.Warnf("Resolving organization invitation: %v", err)
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not resolve the organization invitation")
}
