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
	userRepo    *repository.UserRepository
	authService *auth.Service
	rbacService *rbac.Service
}

func NewTeamMemberHandlerV2(
	teamRepo *repository.TeamRepository,
	orgRepo *repository.OrganizationRepository,
	userRepo *repository.UserRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *TeamMemberHandlerV2 {
	return &TeamMemberHandlerV2{
		teamRepo:    teamRepo,
		orgRepo:     orgRepo,
		userRepo:    userRepo,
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

	ctx := c.Request.Context()
	if team.Name == models.TeamNameOwners {
		isOwner, err := h.rbacService.IsOrgOwner(ctx, user.ID, team.OrganizationID)
		if err == nil && isOwner {
			return true
		}
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization owners can manage the owners team")
		return false
	}

	if hasPermission, err := h.rbacService.CheckOrgManageTeams(ctx, user.ID, team.OrganizationID); err == nil && hasPermission {
		return true
	}
	if hasPermission, err := h.rbacService.CheckOrgManageMembership(ctx, user.ID, team.OrganizationID); err == nil && hasPermission {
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

	// Process each organization membership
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

		// Get organization membership
		membership, err := h.orgRepo.GetMemberByID(membershipID)
		if err != nil {
			if err == gorm.ErrRecordNotFound {
				logger.Errorf("TeamMember AddOrganizationMemberships - Membership %s not found. This may indicate Terraform state is out of sync.", membershipRef.ID)
				jsonapi.WriteError(c, http.StatusNotFound, "Not Found", fmt.Sprintf("Organization membership not found: %s. This may indicate the membership was deleted or recreated with a different ID.", membershipRef.ID))
				return
			}
			logger.Errorf("TeamMember AddOrganizationMemberships - Error getting membership %s: %v", membershipRef.ID, err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization membership")
			return
		}

		// Verify membership belongs to same organization as team
		if membership.OrganizationID != team.OrganizationID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Organization membership must belong to the same organization as the team")
			return
		}

		// Add user to team (via team member)
		// Check if already a member
		existingMembers, _ := h.teamRepo.GetMembers(teamID)
		alreadyMember := false
		for _, member := range existingMembers {
			if member.ID == membership.UserID {
				alreadyMember = true
				break
			}
		}

		if !alreadyMember {
			if err := h.teamRepo.AddMember(teamID, membership.UserID); err != nil {
				if errors.Is(err, repository.ErrNotOrganizationMember) {
					jsonapi.WriteError(c, http.StatusNotFound, "Not Found", fmt.Sprintf("Organization membership not found: %s", membershipRef.ID))
					return
				}
				if errors.Is(err, gorm.ErrRecordNotFound) {
					jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
					return
				}
				logger.Debugf("TeamMember AddOrganizationMemberships - Failed to add member: %v", err)
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to add user to team: %v", err))
				return
			}
			logger.Debugf("TeamMember AddOrganizationMemberships - Added user %s to team %s", membership.UserID.String(), teamIDStr)
		}
	}

	// TFE returns 204 No Content on success
	c.Status(http.StatusNoContent)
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

	userIDs := make([]uuid.UUID, 0, len(req.Data))
	// Process each organization membership
	for _, membershipRef := range req.Data {
		if membershipRef.Type != "organization-memberships" {
			continue
		}

		membershipID, err := uuid.Parse(membershipRef.ID)
		if err != nil {
			logger.Debugf("TeamMember RemoveOrganizationMemberships - Invalid membership ID: %s", membershipRef.ID)
			continue
		}

		// Resolve the membership to a user id only within the team's organization, so a membership
		// id of another organization is answered exactly as a missing one (ErrRecordNotFound) and
		// reads no more than a missing one: a foreign id is neither acted on nor an oracle for
		// memberships elsewhere. A membership that is gone or in another organization is skipped,
		// so the destroy path stays forgiving (a stale id does not fail the request).
		userID, err := h.orgRepo.MemberUserIDInOrg(team.OrganizationID, membershipID)
		if err != nil {
			if err == gorm.ErrRecordNotFound {
				logger.Warnf("TeamMember RemoveOrganizationMemberships - Membership %s not in this team's organization (missing, foreign, or out of sync), continuing", membershipRef.ID)
				continue
			}
			logger.Errorf("TeamMember RemoveOrganizationMemberships - Error resolving membership %s: %v", membershipRef.ID, err)
			continue
		}

		userIDs = append(userIDs, userID)
	}
	if !h.removeMembers(c, team, userIDs) {
		return
	}

	// TFE returns 204 No Content on success
	c.Status(http.StatusNoContent)
}

// removeMembers removes team members by user id, for callers that already hold the membership ids
// (RemoveOrganizationMemberships) and so have no address to recheck.
func (h *TeamMemberHandlerV2) removeMembers(c *gin.Context, team *models.Team, userIDs []uuid.UUID) bool {
	switch err := h.teamRepo.RemoveMembers(team, userIDs); {
	case errors.Is(err, repository.ErrLastOwner):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", lastOwnerDetail)
		return false
	case err != nil:
		logger.Errorf("Removing members from team %s: %v", team.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to remove users from team")
		return false
	}
	return true
}

// removeByEmail removes team members resolved from invited addresses, confirming under a lock that
// each still holds the address it was resolved from (RemoveMembersForEmails) so an email change
// between the resolve and the delete cannot strip the wrong member.
func (h *TeamMemberHandlerV2) removeByEmail(c *gin.Context, team *models.Team, pairs []repository.TeamMemberEmail) bool {
	switch err := h.teamRepo.RemoveMembersForEmails(team, pairs); {
	case errors.Is(err, repository.ErrLastOwner):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", lastOwnerDetail)
		return false
	case err != nil:
		logger.Errorf("Removing members from team %s: %v", team.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to remove users from team")
		return false
	}
	return true
}

// lastOwnerDetail answers a removal that would leave an organization without an owner.
const lastOwnerDetail = "The 'owners' team must keep at least one member. Add another owner first."

// resolveTeamMemberIdentifier resolves a tfe_team_members `usernames` entry to an existing user that
// belongs to the team's organization. TFE addresses team members by a unique username; Stackweaver
// provisions users from Zitadel without a populated username, so the identifier is resolved by EMAIL
// (case-insensitive) - the stable, org-portable identity (documented divergence). The user must
// already be a member of the team's organization (tenant safety: no cross-org resolution, and you add
// existing org members to teams, matching TFE). Returns the user, or writes a JSON:API error + false.
func (h *TeamMemberHandlerV2) resolveTeamMemberIdentifier(c *gin.Context, team *models.Team, identifier string) (*models.User, bool) {
	// One organization-scoped lookup, so the same work runs whether the address is unknown,
	// belongs to a user of another organization, or is a member of this one: a caller cannot tell
	// from the answer or its timing whether an address exists elsewhere. A real lookup failure is
	// a 500, not the membership answer, so it does not tell an operator to fix membership.
	member, err := h.orgRepo.GetMemberByEmail(team.OrganizationID, identifier)
	switch {
	case err == nil:
		return &member.User, true
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", fmt.Sprintf("%q is not a member of this organization - add them to the organization before adding them to a team", identifier))
		return nil, false
	default:
		logger.Errorf("TeamMember resolve %q in org %s: %v", identifier, team.OrganizationID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve the user")
		return nil, false
	}
}

// AddUsers handles POST /api/v2/teams/:id/relationships/users
// TFE spec: go-tfe TeamMembers.Add with Usernames. go-tfe serializes each username as the JSON:API
// resource id of a "users" resource: {"data":[{"type":"users","id":"<username>"}]}. Stackweaver
// resolves the id as an email (see resolveTeamMemberIdentifier). Reference:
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

	for _, userRef := range req.Data {
		if userRef.Type != "users" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid type, expected 'users'")
			return
		}
		user, ok := h.resolveTeamMemberIdentifier(c, team, userRef.ID)
		if !ok {
			return
		}
		// Idempotent: skip if already a member.
		if isMember, _ := h.teamRepo.IsMember(teamID, user.ID); isMember {
			continue
		}
		// AddMemberForEmail locks the resolved user row and confirms it still holds the invited
		// address before inserting, so an email change between the resolve above and this insert
		// cannot add the team membership to a user who no longer holds the address.
		if err := h.teamRepo.AddMemberForEmail(teamID, user.ID, userRef.ID); err != nil {
			// A concurrent add of the same (team, user) can win between the IsMember check above
			// and this insert; the unique (team_id, user_id) index then rejects the loser. The
			// request asked for that membership, which now exists, so it is idempotent, not a 500.
			if repository.IsUniqueViolation(err) {
				continue
			}
			if errors.Is(err, repository.ErrInviteEmailMoved) {
				jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("The address %q no longer belongs to the account it matched; try again", userRef.ID))
				return
			}
			if errors.Is(err, repository.ErrNotOrganizationMember) {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", fmt.Sprintf("User %q is not a member of this organization - add them to the organization before adding them to a team", userRef.ID))
				return
			}
			if errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
				return
			}
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to add user to team: %v", err))
			return
		}
		logger.Debugf("TeamMember AddUsers - Added user %s to team %s", user.ID.String(), teamIDStr)
	}

	c.Status(http.StatusNoContent)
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

	pairs := make([]repository.TeamMemberEmail, 0, len(req.Data))
	for _, userRef := range req.Data {
		if userRef.Type != "users" {
			continue
		}
		// Resolve by email but do NOT require current org membership on removal - a user removed from
		// the org should still be strippable from the team, and destroy paths must be forgiving.
		user, err := h.userRepo.GetByEmailCaseInsensitive(userRef.ID)
		if err != nil || user == nil {
			logger.Warnf("TeamMember RemoveUsers - No user for %q (may already be gone), continuing", userRef.ID)
			continue
		}
		// Carry the address so the removal confirms the user still holds it under a lock, and does
		// not strip a member whose address changed between this resolve and the delete.
		pairs = append(pairs, repository.TeamMemberEmail{UserID: user.ID, Email: userRef.ID})
	}
	if !h.removeByEmail(c, team, pairs) {
		return
	}

	c.Status(http.StatusNoContent)
}
