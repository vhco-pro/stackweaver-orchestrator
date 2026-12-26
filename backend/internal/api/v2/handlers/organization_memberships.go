// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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
	AddMember(orgID, userID uuid.UUID) error
	AddMemberForEmail(orgID, userID uuid.UUID, email string) error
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
	userRepo    *repository.UserRepository
	teamRepo    *repository.TeamRepository
	authService *auth.Service
	rbacService *rbac.Service
}

func NewOrganizationMembershipHandlerV2(
	orgRepo OrganizationMembershipRepository,
	userRepo *repository.UserRepository,
	teamRepo *repository.TeamRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *OrganizationMembershipHandlerV2 {
	return &OrganizationMembershipHandlerV2{
		orgRepo:     orgRepo,
		userRepo:    userRepo,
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

	// Parse filter options
	var emails []string
	if emailFilter := c.QueryArray("filter[email]"); len(emailFilter) > 0 {
		emails = emailFilter
	}

	var status string
	if statusFilter := c.Query("filter[status]"); statusFilter != "" {
		status = statusFilter
	}

	// Parse search query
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
		teams, err := h.teamRepo.GetTeamsByUserID(member.User.ID, org.ID)
		if err != nil {
			logger.Warnf("OrganizationMembershipHandlerV2.List - Failed to fetch teams for user %s: %v", member.User.ID, err)
			// Continue with empty teams array
			teams = []models.Team{}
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
				included = append(included, jsonapi.Resource[IncludedTeamAttributes]{
					ID:   team.ID.String(),
					Type: "teams",
					Attributes: IncludedTeamAttributes{
						Name:        team.Name,
						Description: team.Description,
						Visibility:  team.Visibility,
					},
				})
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

	// Debug: Log the raw request body
	bodyBytes, _ := io.ReadAll(c.Request.Body)
	c.Request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	logger.Debugf("OrganizationMembership Create - Raw request body: %s", string(bodyBytes))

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

	// Refuse an email that already belongs to a member of this organization, matched
	// case-insensitively, before resolving or creating any user. One bounded lookup, not a scan of
	// a page of members: bounded by a magic number, this check silently stopped firing in an
	// organization larger than the page, which is exactly where a duplicate hurts (#798).
	switch existing, err := h.orgRepo.GetMemberByEmail(org.ID, email); {
	case err == nil:
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("User with email '%s' is already a member of this organization", existing.User.Email))
		return
	case !errors.Is(err, gorm.ErrRecordNotFound):
		// Never fall through on an unexpected failure. The previous version ran the whole check
		// under `if err == nil`, so a database error skipped it and went on to create the
		// membership - the same silent outcome as the row cap, by a different trigger.
		logger.Debugf("OrganizationMembership Create - Duplicate-email lookup failed: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check for an existing organization membership")
		return
	}

	// Get user by email - try exact match first, then case-insensitive
	targetUser, err := h.userRepo.GetByEmail(email)
	switch err {
	case nil:
		logger.Debugf("OrganizationMembership Create - Found user with exact email match: %s", email)
	case gorm.ErrRecordNotFound:
		// Try case-insensitive lookup as fallback
		targetUser, err = h.userRepo.GetByEmailCaseInsensitive(email)
		switch err {
		case nil:
			logger.Debugf("OrganizationMembership Create - Found user with case-insensitive email match: %s", email)
		case gorm.ErrRecordNotFound:
			// TFE behavior: Create a placeholder user for invited memberships
			// The user will be properly populated when they log in via Zitadel
			// Note: We already checked for duplicate email in organization above, so it's safe to create
			logger.Debugf("OrganizationMembership Create - User not found, creating placeholder user for email: %s", email)

			// Create a placeholder user with just the email
			// Generate a temporary ZitadelSubject that we can identify as "invited"
			// Format: "invited-{uuid}" - this will be replaced when they log in
			tempSubject := fmt.Sprintf("invited-%s", uuid.New().String())
			placeholderUser := &models.User{
				Email:          email,
				ZitadelSubject: tempSubject, // Temporary subject, will be updated on first login
			}

			if err := h.userRepo.Create(placeholderUser); err != nil {
				logger.Debugf("OrganizationMembership Create - Failed to create placeholder user: %v", err)
				// Check if error is due to duplicate email (unique constraint violation)
				// This can happen in a race condition where another request creates the user at the same time
				if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "unique constraint") || strings.Contains(err.Error(), "UNIQUE constraint") {
					// Email already exists (race condition), try to find it again with case-insensitive lookup
					targetUser, err = h.userRepo.GetByEmailCaseInsensitive(email)
					if err != nil {
						jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("User with email '%s' already exists. Please try again.", email))
						return
					}
					logger.Debugf("OrganizationMembership Create - Found existing user after duplicate error (race condition): %s", email)
				} else {
					jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to create user for email '%s'", email))
					return
				}
			} else {
				targetUser = placeholderUser
				logger.Debugf("OrganizationMembership Create - Created placeholder user with ID: %s", targetUser.ID.String())
			}
		default:
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to find or create user")
			return
		}
	default:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to find or create user")
		return
	}

	// Check if membership already exists
	existingMember, _ := h.orgRepo.GetMember(org.ID, targetUser.ID)
	if existingMember != nil {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "User is already a member of this organization")
		return
	}

	// Create membership (no role - roles are deprecated, permissions come from team memberships).
	// AddMemberForEmail locks the resolved user row and confirms it still holds the invited
	// address before inserting, so an email change between the resolve above and this insert
	// cannot grant the address to a user who no longer holds it.
	if err := h.orgRepo.AddMemberForEmail(org.ID, targetUser.ID, email); err != nil {
		if errors.Is(err, repository.ErrInviteEmailMoved) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("The address '%s' no longer belongs to the account it matched; try the invitation again.", email))
			return
		}
		// A concurrent invite for the same address can win the insert between the guard above and
		// this write. OrganizationMember is unique on (organization_id, user_id), so the loser gets
		// a constraint violation - and the caller's request was a duplicate, which is 409, not an
		// internal error. The status matches the guard deliberately: which request won a race the
		// caller cannot observe must not change what it is told
		// (docs/internal/guidelines/api/duplicate-and-conflict-status-codes.md).
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("User with email '%s' is already a member of this organization", email))
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create organization membership")
		return
	}

	// Get the created membership
	createdMember, err := h.orgRepo.GetMember(org.ID, targetUser.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve created membership")
		return
	}

	// Load user and organization for response
	createdMember.User = *targetUser
	createdMember.Organization = *org

	// Handle team assignments if provided
	// StackWeaver doesn't support team memberships via organization membership creation yet,
	// but we'll handle the request gracefully. Teams can be managed separately via team members API.
	_ = len(req.Data.Relationships.Teams.Data) // Explicitly ignore for now

	jsonapi.WriteDocument(c, http.StatusCreated, formatOrganizationMembershipResponse(createdMember, org.Name))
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
	teams, err := h.teamRepo.GetTeamsByUserID(member.User.ID, org.ID)
	if err != nil {
		logger.Warnf("OrganizationMembershipHandlerV2.GetByID - Failed to fetch teams for user %s: %v", member.User.ID, err)
		// Continue with empty teams array
		teams = []models.Team{}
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
			included = append(included, jsonapi.Resource[IncludedTeamAttributes]{
				ID:   team.ID.String(),
				Type: "teams",
				Attributes: IncludedTeamAttributes{
					Name:        team.Name,
					Description: team.Description,
					Visibility:  team.Visibility,
				},
			})
		}
	}

	membershipData.Relationships.Teams = jsonapi.ManyRelationship{Data: teamsData}

	response := jsonapi.Document{Data: membershipData}
	if len(included) > 0 {
		response.Included = included
	}

	jsonapi.WriteDoc(c, http.StatusOK, response)
}

// Update updates an organization membership role by ID
// PATCH /api/v2/organization-memberships/:id
func (h *OrganizationMembershipHandlerV2) Update(c *gin.Context) {
	memberIDStr := c.Param("id")

	memberID, err := uuid.Parse(memberIDStr)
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

	// Validate ID matches
	if req.Data.ID != memberIDStr {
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

	// Check if user has permission to manage organization memberships (must be in "owners" team)
	hasPermission, err := h.rbacService.CheckOrgManageMembership(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, org.ID, "Only members of the 'owners' team can manage organization memberships", "Organization membership not found")
		return
	}

	// Roles are deprecated - organization membership updates are no-ops
	// Permissions are now managed via team memberships instead
	// For TFE compatibility, we accept the request but don't update roles
	// If role is provided in request, we ignore it (roles are deprecated)
	if req.Data.Attributes.Role != "" {
		// Log deprecation warning (roles are ignored)
		// In production, you might want to log this to monitoring system
		_ = req.Data.Attributes.Role // Explicitly ignore role field
	}

	// No role update needed - roles are deprecated
	// Just return the existing membership (membership is unchanged, permissions come from teams)
	// Get organization name for response formatting
	org, err = h.orgRepo.GetByID(membershipToUpdate.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Reload membership with user data for response
	updatedMember, err := h.orgRepo.GetMemberByID(memberID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization membership")
		return
	}

	// Format response - always include user data in included array (JSON:API pattern)
	membershipData := formatOrganizationMembershipResponse(updatedMember, org.Name)
	included := make([]any, 0)

	if updatedMember.User.ID != uuid.Nil {
		userData := formatOrganizationMembershipUserResponse(&updatedMember.User)
		included = append(included, userData)
	}

	response := jsonapi.Document{Data: membershipData}
	if len(included) > 0 {
		response.Included = included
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
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization owners can remove an owner from the organization")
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
		if member.User.ZitadelSubject != "" && strings.HasPrefix(member.User.ZitadelSubject, "invited-") {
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
