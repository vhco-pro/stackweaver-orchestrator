// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type TeamMemberHandlerV2 struct {
	teamRepo    *repository.TeamRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
}

func NewTeamMemberHandlerV2(
	teamRepo *repository.TeamRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *TeamMemberHandlerV2 {
	return &TeamMemberHandlerV2{
		teamRepo:    teamRepo,
		orgRepo:     orgRepo,
		authService: authService,
		rbacService: rbacService,
	}
}

// requireTeamMembershipManagement gates team-membership mutations (AUD-003). The owners
// team is only manageable by owners themselves - a ManageTeams/ManageMembership grant is
// not enough, since owners hold every permission and adding yourself would be escalation.
// Other teams accept either org-level grant (TFE semantics). Writes the JSON:API error
// response and returns false when the caller is not allowed.
func (h *TeamMemberHandlerV2) requireTeamMembershipManagement(c *gin.Context, team *models.Team) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}

	// Changing who is in a team takes seeing the team (team_access_visibility.go).
	if !teamVisibleTo(c, h.rbacService, user.ID, team) {
		return false
	}

	return requireVisibleTeamMembershipManagement(c, h.rbacService, user.ID, team)
}

func requireVisibleTeamMembershipManagement(c *gin.Context, permissions *rbac.Service, userID uuid.UUID, team *models.Team) bool {
	ctx := c.Request.Context()
	if team.Name == models.TeamNameOwners {
		isOwner, err := permissions.IsOrgOwner(ctx, userID, team.OrganizationID)
		if err == nil && isOwner {
			return true
		}
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization owners can manage the owners team")
		return false
	}

	if hasPermission, err := permissions.CheckOrgManageTeams(ctx, userID, team.OrganizationID); err == nil && hasPermission {
		return true
	}
	if hasPermission, err := permissions.CheckOrgManageMembership(ctx, userID, team.OrganizationID); err == nil && hasPermission {
		return true
	}
	jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization admins can manage team membership")
	return false
}

// ListOrganizationMemberships handles GET /api/v2/teams/:id/relationships/organization-memberships
// Returns organization memberships for a team (frontend-specific endpoint)
func (h *TeamMemberHandlerV2) ListOrganizationMemberships(c *gin.Context) {
	teamIDStr := c.Param("id")
	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	// Get team
	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve team")
		return
	}

	// AUD-003 (read side): team rosters carry usernames + emails - tenant data.
	// Require the caller to be a member of the team's organization.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, team.OrganizationID)
	if err != nil || !inOrg {
		// To someone outside the organization the team does not exist.
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return
	}
	// The roster of a secret team is for its members and for those who see every secret team.
	if !teamVisibleTo(c, h.rbacService, user.ID, team) {
		return
	}

	// Get organization name for response formatting
	org, err := h.orgRepo.GetByID(team.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Get organization memberships for all team members
	userIDs := make([]uuid.UUID, 0, len(team.Members))
	for _, member := range team.Members {
		userIDs = append(userIDs, member.UserID)
	}

	var orgMemberships []models.OrganizationMember
	if len(userIDs) > 0 {
		orgMemberships, err = h.orgRepo.GetMembersByUserIDs(team.OrganizationID, userIDs)
		if err != nil {
			logger.Errorf("TeamMember ListOrganizationMemberships - Failed to get organization memberships for team %s: %v", teamIDStr, err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization memberships")
			return
		}
	}

	// Always return JSON:API format (no simple format handling)
	// Use formatOrganizationMembershipResponse for consistent formatting
	data := make([]*OrgMembershipResource, len(orgMemberships))
	included := make([]any, 0)
	seenUserIDs := make(map[uuid.UUID]bool)

	for i, membership := range orgMemberships {
		// Use the same formatting function as organization_memberships.go for consistency
		membershipData := formatOrganizationMembershipResponse(&membership, org.Name)
		data[i] = membershipData

		// Include user data in included array (JSON:API pattern)
		if membership.User.ID != uuid.Nil && !seenUserIDs[membership.User.ID] {
			seenUserIDs[membership.User.ID] = true
			included = append(included, jsonapi.Resource[IncludedUserAttributes]{
				ID:   membership.User.ID.String(),
				Type: "users",
				Attributes: IncludedUserAttributes{
					Username: membership.User.Username,
					Email:    membership.User.Email,
					Name:     membership.User.Name,
				},
			})
		}
	}

	response := jsonapi.Document{Data: data, Meta: jsonapi.NewFullPageMeta(len(data))}
	if len(included) > 0 {
		response.Included = included
	}
	jsonapi.WriteDoc(c, http.StatusOK, response)
}

// AddOrganizationMemberships handles POST /api/v2/teams/:id/relationships/organization-memberships
// TFE-compatible: Adds organization memberships to a team
// Reference: go-tfe/team_member.go - TeamMembers.Add with OrganizationMembershipIDs
func (h *TeamMemberHandlerV2) AddOrganizationMemberships(c *gin.Context) {
	teamIDStr := c.Param("id")
	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	// Get team
	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve team")
		return
	}

	// AUD-003: mutating team membership requires team-management permission -
	// without this check any org member could add themselves to the owners team.
	if !h.requireTeamMembershipManagement(c, team) {
		return
	}

	// Parse request body - TFE sends JSON:API format: {"data": [{"type": "...", "id": "..."}, ...]}
	// go-tfe uses jsonapi.MarshalPayloadWithoutIncluded which wraps arrays in {"data": [...]}
	var req struct {
		Data []struct {
			Type string `json:"type" binding:"required"`
			ID   string `json:"id" binding:"required"`
		} `json:"data" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		logger.Debugf("TeamMember AddOrganizationMemberships - JSON parse error: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	logger.Debugf("TeamMember AddOrganizationMemberships - Team ID: %s, Memberships: %d", teamIDStr, len(req.Data))

	// Check the whole batch first, so a stale entry adds nobody.
	membershipIDs := make([]uuid.UUID, 0, len(req.Data))
	for _, membershipRef := range req.Data {
		if membershipRef.Type != "organization-memberships" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid type, expected 'organization-memberships'")
			return
		}

		// Parse membership ID
		membershipID, err := uuid.Parse(membershipRef.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", fmt.Sprintf("Invalid organization membership ID: %s", membershipRef.ID))
			return
		}
		member, err := h.orgRepo.GetMemberByID(membershipID)
		if err == nil && member.OrganizationID != team.OrganizationID {
			err = repository.ErrMembershipInOtherOrganization
		}
		if h.writeAddError(c, team, membershipID, err) {
			return
		}
		membershipIDs = append(membershipIDs, membershipID)
	}
	for _, membershipID := range membershipIDs {
		if h.writeAddError(c, team, membershipID, h.teamRepo.AddOrganizationMembership(c.Request.Context(), team, membershipID, "")) {
			return
		}
	}

	// TFE returns 204 No Content on success
	c.Status(http.StatusNoContent)
}

// writeAddError answers a failed add of one organization membership and returns true.
func (h *TeamMemberHandlerV2) writeAddError(c *gin.Context, team *models.Team, membershipID uuid.UUID, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, repository.ErrTeamNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
	case errors.Is(err, repository.ErrMembershipInOtherOrganization):
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Organization membership must belong to the same organization as the team")
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", fmt.Sprintf("Organization membership not found: %s. This may indicate the membership was deleted or recreated with a different ID.", membershipID))
	default:
		logger.Errorf("Adding organization membership %s to team %s: %v", membershipID, team.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not add user to team")
	}
	return true
}

// RemoveOrganizationMemberships handles DELETE /api/v2/teams/:id/relationships/organization-memberships
// TFE-compatible: Removes organization memberships from a team
func (h *TeamMemberHandlerV2) RemoveOrganizationMemberships(c *gin.Context) {
	teamIDStr := c.Param("id")
	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	// Get team (verify it exists)
	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve team")
		return
	}

	// AUD-003: removing members requires the same permission as adding them -
	// without this check any org member could strip all owners from a team (lockout).
	if !h.requireTeamMembershipManagement(c, team) {
		return
	}

	// Parse request body - TFE sends JSON:API format: {"data": [{"type": "...", "id": "..."}, ...]}
	var req struct {
		Data []struct {
			Type string `json:"type" binding:"required"`
			ID   string `json:"id" binding:"required"`
		} `json:"data" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	membershipIDs := make([]uuid.UUID, 0, len(req.Data))
	for _, ref := range req.Data {
		if ref.Type != "organization-memberships" {
			continue
		}
		if id, err := uuid.Parse(ref.ID); err == nil {
			membershipIDs = append(membershipIDs, id)
		}
	}
	if h.writeRemovalError(c, team, h.teamRepo.RemoveOrganizationMemberships(c.Request.Context(), team, membershipIDs)) {
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *TeamMemberHandlerV2) writeRemovalError(c *gin.Context, team *models.Team, err error) bool {
	switch {
	case errors.Is(err, repository.ErrLastOwner):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", lastOwnerDetail)
	case err != nil:
		logger.Errorf("Removing members from team %s: %v", team.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not remove users from team")
	default:
		return false
	}
	return true
}

// lastOwnerDetail answers a removal that would leave an organization without an owner.
const lastOwnerDetail = "The 'owners' team must keep at least one active member of the organization. Add another owner first."

// AddUsers handles POST /api/v2/teams/:id/relationships/users
// TFE spec: go-tfe TeamMembers.Add with Usernames. go-tfe serializes each username as the JSON:API
// resource id of a "users" resource: {"data":[{"type":"users","id":"<username>"}]}. Stackweaver
// resolves the id as an email within the organization. Reference:
// https://developer.hashicorp.com/terraform/enterprise/api-docs/team-members#add-a-user-to-team
func (h *TeamMemberHandlerV2) AddUsers(c *gin.Context) {
	teamIDStr := c.Param("id")
	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve team")
		return
	}

	if !h.requireTeamMembershipManagement(c, team) {
		return
	}

	// go-tfe sends the username as the resource id: {"data":[{"type":"users","id":"<username>"}]}.
	var req struct {
		Data []struct {
			Type string `json:"type" binding:"required"`
			ID   string `json:"id" binding:"required"`
		} `json:"data" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Check the whole batch first, so a stale entry adds nobody.
	members := make([]*models.OrganizationMember, 0, len(req.Data))
	for _, userRef := range req.Data {
		if userRef.Type != "users" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid type, expected 'users'")
			return
		}
		member, err := h.orgRepo.GetMemberByEmail(team.OrganizationID, userRef.ID)
		if h.writeAddUserError(c, team, userRef.ID, err) {
			return
		}
		members = append(members, member)
	}
	for i, member := range members {
		email := req.Data[i].ID
		if h.writeAddUserError(c, team, email, h.teamRepo.AddOrganizationMembership(c.Request.Context(), team, member.ID, email)) {
			return
		}
	}

	c.Status(http.StatusNoContent)
}

// writeAddUserError answers a failed add of one address and returns true.
func (h *TeamMemberHandlerV2) writeAddUserError(c *gin.Context, team *models.Team, email string, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, repository.ErrTeamNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", fmt.Sprintf("%q is not a member of this organization - add them to the organization before adding them to a team", email))
	case errors.Is(err, repository.ErrInviteEmailMoved):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("The address %q no longer belongs to the account it matched. Try again.", email))
	default:
		logger.Errorf("Adding address to team %s: %v", team.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not add user to team")
	}
	return true
}

// RemoveUsers handles DELETE /api/v2/teams/:id/relationships/users
// TFE spec: go-tfe TeamMembers.Remove with Usernames (same id-as-username serialization as AddUsers).
// Reference:
// https://developer.hashicorp.com/terraform/enterprise/api-docs/team-members#delete-a-user-from-team
func (h *TeamMemberHandlerV2) RemoveUsers(c *gin.Context) {
	teamIDStr := c.Param("id")
	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve team")
		return
	}

	if !h.requireTeamMembershipManagement(c, team) {
		return
	}

	var req struct {
		Data []struct {
			Type string `json:"type" binding:"required"`
			ID   string `json:"id" binding:"required"`
		} `json:"data" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	emails := make([]string, 0, len(req.Data))
	for _, ref := range req.Data {
		if ref.Type == "users" {
			emails = append(emails, ref.ID)
		}
	}
	if h.writeRemovalError(c, team, h.teamRepo.RemoveMembersByEmail(c.Request.Context(), team, emails)) {
		return
	}

	c.Status(http.StatusNoContent)
}
