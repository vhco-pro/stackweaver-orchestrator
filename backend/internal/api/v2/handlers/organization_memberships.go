// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// OrganizationMembershipRepository is the subset of `repository.OrganizationRepository` this
// handler depends on. Defined as an interface for the same reason as `auth.UserLookup`, so a test
// can substitute the repository without a live database - here, to break one method: the
// duplicate-email guard's failure branch cannot be staged from outside otherwise, since org
// resolution and the RBAC check both run against the database before the guard is reached, so a
// broken connection never gets that far. The concrete repo satisfies it implicitly. Keep it to the
// methods this file actually calls.
type OrganizationMembershipRepository interface {
	CreateInvitation(ctx context.Context, orgID uuid.UUID, email string, teamIDs []uuid.UUID) (*models.OrganizationMember, error)
	DeleteMemberByID(memberID uuid.UUID, mayRemoveOwner bool) error
	GetByID(id uuid.UUID) (*models.Organization, error)
	GetByName(name string) (*models.Organization, error)
	GetMember(orgID, userID uuid.UUID) (*models.OrganizationMember, error)
	GetMemberByEmail(orgID uuid.UUID, email string) (*models.OrganizationMember, error)
	GetMemberByID(memberID uuid.UUID) (*models.OrganizationMember, error)
	ListMembers(orgID uuid.UUID, limit, offset int, emails []string, status string, query string) ([]models.OrganizationMember, int64, error)
}

type OrganizationMembershipHandlerV2 struct {
	orgRepo     OrganizationMembershipRepository
	teamRepo    *repository.TeamRepository
	authService *auth.Service
	rbacService *rbac.Service
}

func NewOrganizationMembershipHandlerV2(
	orgRepo OrganizationMembershipRepository,
	teamRepo *repository.TeamRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *OrganizationMembershipHandlerV2 {
	return &OrganizationMembershipHandlerV2{
		orgRepo:     orgRepo,
		teamRepo:    teamRepo,
		authService: authService,
		rbacService: rbacService,
	}
}

type CreateOrganizationMembershipRequestV2 struct {
	Data struct {
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			Email string `json:"email" binding:"required"`
		} `json:"attributes"`
		Relationships struct {
			Teams struct {
				Data []struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"teams,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data" binding:"required"`
}

// List lists all organization memberships for an organization
// GET /api/v2/organizations/:name/organization-memberships
func (h *OrganizationMembershipHandlerV2) List(c *gin.Context) {
	organizationName := c.Param("name")
	logger.Debugf("OrganizationMembershipHandlerV2.List - Request for organization: %s", organizationName)

	// Get organization
	org, err := h.orgRepo.GetByName(organizationName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// Parse pagination options
	page, perPage := jsonapi.PageParams(c, 20, 100)
	if perPage < 1 {
		perPage = 20
	}
	offset := (page - 1) * perPage

	emails := c.QueryArray("filter[email]")
	status := c.Query("filter[status]")
	query := c.Query("q")

	// Check if user has permission to list organization memberships (requires manage-membership permission)
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckOrgManageMembership(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list organization memberships. This requires manage-membership permission via team membership (e.g., being in the 'owners' team).")
		return
	}

	// Note: Teams are always included in the response (JSON:API pattern)
	// Only the teams the caller may see are shown: a secret team and its membership stay hidden
	// from a caller who is not in it and does not see every secret team (team visibility rule).
	seesAllTeams, visibleTeams, err := h.rbacService.VisibleTeamIDs(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team visibility")
		return
	}
	// List members
	members, total, err := h.orgRepo.ListMembers(org.ID, perPage, offset, emails, status, query)
	if err != nil {
		logger.Errorf("OrganizationMembershipHandlerV2.List - Failed to list members: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list organization memberships")
		return
	}
	logger.Debugf("OrganizationMembershipHandlerV2.List - Found %d members (total: %d)", len(members), total)

	// Always return JSON:API format (no simple format handling)
	// Always include user data in included array for frontend
	data := make([]*OrgMembershipResource, 0, len(members))
	included := make([]any, 0)
	seenUserIDs := make(map[uuid.UUID]bool)
	seenTeamIDs := make(map[uuid.UUID]bool)

	for _, member := range members {
		membershipData := formatOrganizationMembershipResponse(&member, org.Name)

		// Always include user data in included array (JSON:API pattern for frontend)
		// Include user data even if email/name are empty (for admin users created before auth)
		if member.User.ID != uuid.Nil && !seenUserIDs[member.User.ID] {
			seenUserIDs[member.User.ID] = true
			userData := formatOrganizationMembershipUserResponse(&member.User)
			included = append(included, userData)
		}

		// Fetch teams for this user in this organization
		teams, err := h.teamRepo.WithContext(c.Request.Context()).GetTeamsByUserIDWithSSOProvider(member.User.ID, org.ID)
		if err != nil {
			logger.Warnf("Reading teams for organization membership %s: %v", member.ID, err)
			jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Could not read the membership's teams")
			return
		}

		// Build teams relationship data
		teamsData := make([]jsonapi.ResourceID, 0, len(teams))
		for _, team := range teams {
			if !seesAllTeams && !visibleTeams[team.ID] {
				continue
			}
			teamsData = append(teamsData, jsonapi.ResourceID{ID: team.ID.String(), Type: "teams"})

			// Include team data in included array if not already included
			if !seenTeamIDs[team.ID] {
				seenTeamIDs[team.ID] = true
				included = append(included, formatIncludedTeam(team))
			}
		}

		membershipData.Relationships.Teams = jsonapi.ManyRelationship{Data: teamsData}

		data = append(data, membershipData)
	}

	// NewPaginationMeta computes prev/next itself (offset+perPage < total is exactly
	// page < total-pages). The hand-set variants this replaces type-asserted gin.H on what
	// #756 had already made a struct - a latent panic on any multi-page listing, dodged only
	// because the seeded data fits one page.
	response := jsonapi.Document{
		Data: data,
		Meta: jsonapi.NewPaginationMeta(page, perPage, total),
	}
	if len(included) > 0 {
		response.Included = included
	}

	logger.Debugf("OrganizationMembershipHandlerV2.List - Returning %d memberships with %d included users", len(data), len(included))
	jsonapi.WriteDoc(c, http.StatusOK, response)
}

// Create creates a new organization membership
// POST /api/v2/organizations/:name/organization-memberships
func (h *OrganizationMembershipHandlerV2) Create(c *gin.Context) {
	logger.Debugf("OrganizationMembership Create - Handler called, path: %s, method: %s", c.Request.URL.Path, c.Request.Method)
	organizationName := c.Param("name")
	logger.Debugf("OrganizationMembership Create - Organization name from param: %s", organizationName)

	// Get organization
	org, err := h.orgRepo.GetByName(organizationName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// Get current user
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Check if user has permission to manage organization memberships
	hasPermission, err := h.rbacService.CheckOrgManageMembership(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization admins can create organization memberships")
		return
	}

	var req CreateOrganizationMembershipRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		logger.Debugf("OrganizationMembership Create - JSON binding error: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	logger.Debugf("OrganizationMembership Create - Parsed request: type=%s, email=%s", req.Data.Type, req.Data.Attributes.Email)

	// Validate type
	if req.Data.Type != "organization-memberships" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid type, expected 'organization-memberships'")
		return
	}

	// Validate email
	email := req.Data.Attributes.Email
	if email == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Email is required")
		return
	}
	if !isFullEmail(email) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Enter a valid email address")
		return
	}

	// Refuse an email that already belongs to a member of this organization, matched
	// case-insensitively, before resolving or creating any user. One bounded lookup, not a scan of
	// a page of members: bounded by a magic number, this check silently stopped firing in an
	// organization larger than the page, which is exactly where a duplicate hurts (#798).
	switch existing, err := h.orgRepo.GetMemberByEmail(org.ID, email); {
	case err == nil:
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", duplicateMembershipDetail(&existing.User))
		return
	case !errors.Is(err, gorm.ErrRecordNotFound):
		// Never fall through on an unexpected failure. The previous version ran the whole check
		// under `if err == nil`, so a database error skipped it and went on to create the
		// membership - the same silent outcome as the row cap, by a different trigger.
		logger.Debugf("OrganizationMembership Create - Duplicate-email lookup failed: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check for an existing organization membership")
		return
	}

	teamIDs := make([]uuid.UUID, 0, len(req.Data.Relationships.Teams.Data))
	teams := make([]jsonapi.ResourceID, 0, len(req.Data.Relationships.Teams.Data))
	seen := make(map[uuid.UUID]bool, len(req.Data.Relationships.Teams.Data))
	for _, ref := range req.Data.Relationships.Teams.Data {
		id, err := uuid.Parse(ref.ID)
		if err != nil || ref.Type != "teams" {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Each assignment must name a team in this organization")
			return
		}
		if seen[id] {
			continue
		}
		team, err := h.teamRepo.GetByIDInOrg(c.Request.Context(), org.ID, id)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not read the team assignment")
			return
		}
		if team == nil || !accessRowVisible(c, h.rbacService, user.ID, team) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Each assignment must name a team in this organization")
			return
		}
		if !requireVisibleTeamMembershipManagement(c, h.rbacService, user.ID, team) {
			return
		}
		seen[id] = true
		teamIDs = append(teamIDs, id)
		teams = append(teams, jsonapi.ResourceID{ID: id.String(), Type: "teams"})
	}

	member, err := h.orgRepo.CreateInvitation(c.Request.Context(), org.ID, email, teamIDs)
	switch {
	case errors.Is(err, repository.ErrInvitationExists):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", duplicateMembershipDetail(&member.User))
		return
	case err != nil:
		logger.Warnf("Creating organization invitation: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not create the organization invitation")
		return
	}

	response := formatOrganizationMembershipResponse(member, org.Name)
	response.Relationships.Teams.Data = teams
	jsonapi.WriteDocument(c, http.StatusCreated, response)
}

// GetByID retrieves an organization membership by ID
// GET /api/v2/organization-memberships/:id
func (h *OrganizationMembershipHandlerV2) GetByID(c *gin.Context) {
	memberIDStr := c.Param("id")

	memberID, err := uuid.Parse(memberIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid membership ID format")
		return
	}

	// Note: Teams are always included in the response (JSON:API pattern)
	// Get membership
	member, err := h.orgRepo.GetMemberByID(memberID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization membership not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization membership")
		return
	}

	// Get organization name for response formatting
	org, err := h.orgRepo.GetByID(member.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// AUD-152: the response leaks the member's email + team memberships. JWT/browser
	// identities bypass the org-resolution wall, so gate here: a caller may read their
	// own membership, otherwise they must have manage-membership on the target org
	// (mirroring the List/Create/Update/Delete siblings).
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if member.UserID != user.ID {
		canManage, err := h.rbacService.CheckOrgManageMembership(c.Request.Context(), user.ID, member.OrganizationID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return
		}
		if !canManage {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, member.OrganizationID, "You do not have permission to view this organization membership", "Organization membership not found")
			return
		}
	}

	// Format response - always include user data in included array (JSON:API pattern)
	membershipData := formatOrganizationMembershipResponse(member, org.Name)
	included := make([]any, 0)

	if member.User.ID != uuid.Nil {
		userData := formatOrganizationMembershipUserResponse(&member.User)
		included = append(included, userData)
	}

	// Fetch teams for this user in this organization
	teams, err := h.teamRepo.WithContext(c.Request.Context()).GetTeamsByUserIDWithSSOProvider(member.User.ID, org.ID)
	if err != nil {
		logger.Warnf("Reading teams for organization membership %s: %v", member.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Could not read the membership's teams")
		return
	}

	// Only the teams the caller may see (team visibility rule).
	seesAllTeams, visibleTeams, err := h.rbacService.VisibleTeamIDs(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team visibility")
		return
	}
	// Build teams relationship data
	teamsData := make([]jsonapi.ResourceID, 0, len(teams))
	seenTeamIDs := make(map[uuid.UUID]bool)
	for _, team := range teams {
		if !seesAllTeams && !visibleTeams[team.ID] {
			continue
		}
		teamsData = append(teamsData, jsonapi.ResourceID{ID: team.ID.String(), Type: "teams"})

		// Include team data in included array if not already included
		if !seenTeamIDs[team.ID] {
			seenTeamIDs[team.ID] = true
			included = append(included, formatIncludedTeam(team))
		}
	}

	membershipData.Relationships.Teams = jsonapi.ManyRelationship{Data: teamsData}

	response := jsonapi.Document{Data: membershipData}
	if len(included) > 0 {
		response.Included = included
	}

	jsonapi.WriteDoc(c, http.StatusOK, response)
}

// Update returns the current membership. Teams govern permissions, so the deprecated role is ignored.
// PATCH /api/v2/organization-memberships/:id
func (h *OrganizationMembershipHandlerV2) Update(c *gin.Context) {
	memberID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid membership ID format")
		return
	}

	// Parse JSON:API request
	var req struct {
		Data struct {
			Type       string `json:"type" binding:"required"`
			ID         string `json:"id" binding:"required"`
			Attributes struct {
				Role string `json:"role"`
			} `json:"attributes"`
		} `json:"data" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate type
	if req.Data.Type != "organization-memberships" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid type, expected 'organization-memberships'")
		return
	}

	bodyID, err := uuid.Parse(req.Data.ID)
	if err != nil || bodyID != memberID {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "ID in request body does not match URL parameter")
		return
	}

	// Check if membership exists
	membershipToUpdate, err := h.orgRepo.GetMemberByID(memberID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization membership not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization membership")
		return
	}

	// Get current user
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Get organization to check permissions
	org, err := h.orgRepo.GetByID(membershipToUpdate.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Read permissions, the membership, visibility and assignments from one snapshot. The request's
	// memo can already contain permission rows from before the transaction.
	var membershipData *OrgMembershipResource
	ctx, release := rbac.WithLookupMemo(c.Request.Context())
	defer release()
	var hasPermission bool
	err = h.teamRepo.DB().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		authz := h.rbacService.On(tx)
		var err error
		hasPermission, err = authz.CheckOrgManageMembership(ctx, user.ID, org.ID)
		if err != nil || !hasPermission {
			return err
		}
		membershipToUpdate, err = repository.NewOrganizationRepository(tx).GetMemberByID(memberID)
		if err != nil {
			return fmt.Errorf("reading the membership: %w", err)
		}
		membershipData = formatOrganizationMembershipResponse(membershipToUpdate, org.Name)
		seesAllTeams, visibleTeams, err := authz.VisibleTeamIDs(ctx, user.ID, org.ID)
		if err != nil {
			return fmt.Errorf("resolving team visibility: %w", err)
		}
		teams, err := repository.NewTeamRepository(tx).GetTeamsByUserID(membershipToUpdate.UserID, org.ID)
		if err != nil {
			return fmt.Errorf("loading membership teams: %w", err)
		}
		for _, team := range teams {
			if seesAllTeams || visibleTeams[team.ID] {
				membershipData.Relationships.Teams.Data = append(membershipData.Relationships.Teams.Data, jsonapi.ResourceID{ID: team.ID.String(), Type: "teams"})
			}
		}
		return nil
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization membership not found")
		return
	}
	if err != nil {
		logger.Warn("reading membership teams", "error", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not load membership teams")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, org.ID, "Only members of the 'owners' team can manage organization memberships", "Organization membership not found")
		return
	}

	response := jsonapi.Document{Data: membershipData}
	if membershipToUpdate.User.ID != uuid.Nil {
		response.Included = []any{formatOrganizationMembershipUserResponse(&membershipToUpdate.User)}
	}

	jsonapi.WriteDoc(c, http.StatusOK, response)
}

// Delete deletes an organization membership by ID
// DELETE /api/v2/organization-memberships/:id
func (h *OrganizationMembershipHandlerV2) Delete(c *gin.Context) {
	memberIDStr := c.Param("id")

	memberID, err := uuid.Parse(memberIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid membership ID format")
		return
	}

	// Check if membership exists
	membershipToDelete, err := h.orgRepo.GetMemberByID(memberID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization membership not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization membership")
		return
	}

	// Get current user
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Get organization to check permissions
	org, err := h.orgRepo.GetByID(membershipToDelete.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Check if user has permission to manage organization memberships
	hasPermission, err := h.rbacService.CheckOrgManageMembership(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, org.ID, "Only organization admins can delete organization memberships", "Organization membership not found")
		return
	}

	// The membership takes the user's team memberships with it, so removing an owner needs an owner,
	// as removing them from the owners team does.
	callerIsOwner, err := h.rbacService.IsOrgOwner(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	switch err := h.orgRepo.DeleteMemberByID(memberID, callerIsOwner); {
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization membership not found")
		return
	case errors.Is(err, repository.ErrMemberIsOwner):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization owners can remove an owner or withdraw an invitation to the owners team")
		return
	case errors.Is(err, repository.ErrLastOwner):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", lastOwnerDetail)
		return
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete organization membership")
		return
	}

	c.Status(http.StatusNoContent)
}

// isInvitedPlaceholder reports whether the user row stands for an invitation nobody has accepted.
func isInvitedPlaceholder(user *models.User) bool {
	return strings.HasPrefix(user.ZitadelSubject, "invited-")
}

// duplicateMembershipDetail says why an email cannot be invited again.
func duplicateMembershipDetail(user *models.User) string {
	if isInvitedPlaceholder(user) {
		return fmt.Sprintf("User with email '%s' already has a pending invitation to this organization", user.Email)
	}
	return fmt.Sprintf("User with email '%s' is already a member of this organization", user.Email)
}

// formatOrganizationMembershipResponse formats an OrganizationMember as TFE OrganizationMembership
// orgName is the organization name (TFE uses names, not UUIDs, in relationships)
func formatOrganizationMembershipResponse(member *models.OrganizationMember, orgName string) *OrgMembershipResource {
	status := "active"
	email := "N/A"
	username := "N/A"
	name := "-"
	userID := uuid.Nil.String()

	if member.User.ID != uuid.Nil {
		userID = member.User.ID.String()
		if isInvitedPlaceholder(&member.User) {
			status = "invited"
		}
		if member.User.Email != "" {
			email = member.User.Email
		}
		if member.User.Username != "" {
			username = member.User.Username
		}
		if member.User.Name != "" {
			name = member.User.Name
		}
	}

	return &OrgMembershipResource{
		ID:   member.ID.String(),
		Type: "organization-memberships",
		Attributes: OrgMembershipAttributes{
			Email:     email,
			Status:    status,
			CreatedAt: jsonapi.FormatTime(member.CreatedAt),
			Username:  username,
			Name:      name,
		},
		Relationships: &OrgMembershipRelationships{
			Organization: jsonapi.ToOne(orgName, "organizations"), // TFE uses the name, not the UUID
			User:         jsonapi.ToOne(userID, "users"),
			Teams:        jsonapi.ManyRelationship{Data: []jsonapi.ResourceID{}},
		},
	}
}

// formatOrganizationMembershipUserResponse formats a User for inclusion in organization membership responses
// Handles cases where user email/name might be empty (e.g., admin users created before auth)
func formatOrganizationMembershipUserResponse(user *models.User) jsonapi.Resource[IncludedUserAttributes] {
	// Ensure we always return a valid user object, even if email/name are empty
	// Frontend will handle empty strings by showing "N/A" or "-"
	return jsonapi.Resource[IncludedUserAttributes]{
		ID:   user.ID.String(),
		Type: "users",
		Attributes: IncludedUserAttributes{
			Username: user.Username,
			Email:    user.Email,
			Name:     user.Name,
		},
	}
}

func formatIncludedTeam(team repository.TeamWithSSOProvider) jsonapi.Resource[IncludedTeamAttributes] {
	return jsonapi.Resource[IncludedTeamAttributes]{
		ID:   team.ID.String(),
		Type: "teams",
		Attributes: IncludedTeamAttributes{
			Name:          team.Name,
			Description:   team.Description,
			Visibility:    team.Visibility,
			SSOProviderID: team.SSOProviderID,
		},
	}
}
