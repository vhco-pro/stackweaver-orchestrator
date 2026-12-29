// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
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
)

type TeamHandlerV2 struct {
	teamRepo    *repository.TeamRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
}

func NewTeamHandlerV2(teamRepo *repository.TeamRepository, orgRepo *repository.OrganizationRepository, authService *auth.Service, rbacService *rbac.Service) *TeamHandlerV2 {
	return &TeamHandlerV2{
		teamRepo:    teamRepo,
		orgRepo:     orgRepo,
		authService: authService,
		rbacService: rbacService,
	}
}

type CreateTeamRequestV2 struct {
	Data struct {
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			Name                       string                   `json:"name" binding:"required"`
			Description                string                   `json:"description"`
			Visibility                 string                   `json:"visibility"`
			AllowMemberTokenManagement *bool                    `json:"allow-member-token-management"`
			SSOTeamID                  jsonapi.Nullable[string] `json:"sso-team-id"`
			OrganizationAccess         map[string]interface{}   `json:"organization-access"`
		} `json:"attributes" binding:"required"`
		Relationships struct {
			Organization struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"organization"`
		} `json:"relationships,omitempty"`
	} `json:"data" binding:"required"`
}

type UpdateTeamRequestV2 struct {
	Data teamUpdateData `json:"data" binding:"required"`
}

type teamUpdateData struct {
	Type       string `json:"type" binding:"required"`
	Attributes struct {
		Name                       string                   `json:"name"`
		Description                string                   `json:"description"`
		Visibility                 string                   `json:"visibility"`
		AllowMemberTokenManagement *bool                    `json:"allow-member-token-management"`
		SSOTeamID                  jsonapi.Nullable[string] `json:"sso-team-id"`
		OrganizationAccess         map[string]interface{}   `json:"organization-access"`
	} `json:"attributes"`
}

type updateTeamByIDRequest struct {
	Data struct {
		teamUpdateData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data" binding:"required"`
}

// updateOrganizationAccessFromRequest updates organization access from request map,
// handling mutual exclusivity for radio button groups
func (h *TeamHandlerV2) updateOrganizationAccessFromRequest(orgAccess *models.TeamOrganizationAccess, reqAccess map[string]interface{}) {
	// Update organization access permissions from request
	if v, ok := reqAccess["manage-policies"].(bool); ok {
		orgAccess.ManagePolicies = v
	}
	if v, ok := reqAccess["manage-policy-overrides"].(bool); ok {
		orgAccess.ManagePolicyOverrides = v
	}
	if v, ok := reqAccess["manage-vcs-settings"].(bool); ok {
		orgAccess.ManageVCSSettings = v
	}
	if v, ok := reqAccess["manage-providers"].(bool); ok {
		orgAccess.ManageProviders = v
	}
	if v, ok := reqAccess["manage-modules"].(bool); ok {
		orgAccess.ManageModules = v
	}
	if v, ok := reqAccess["manage-run-tasks"].(bool); ok {
		orgAccess.ManageRunTasks = v
	}
	if v, ok := reqAccess["access-secret-teams"].(bool); ok {
		orgAccess.AccessSecretTeams = v
	}
	if v, ok := reqAccess["manage-agent-pools"].(bool); ok {
		orgAccess.ManageAgentPools = v
	}

	// Ansible permissions: manage-ansible and read-ansible are mutually exclusive parent toggles
	hadAllAnsible := orgAccess.ManageAnsible || orgAccess.ReadAnsible
	if v, ok := reqAccess["manage-ansible"].(bool); ok {
		orgAccess.ManageAnsible = v
		if v {
			orgAccess.ReadAnsible = false
			// Parent toggle sets all sub-permissions
			orgAccess.ManageAnsiblePlaybooks = true
			orgAccess.ReadAnsiblePlaybooks = true
			orgAccess.ManageAnsibleInventories = true
			orgAccess.ReadAnsibleInventories = true
			orgAccess.ManageAnsibleCredentials = true
			orgAccess.ReadAnsibleCredentials = true
			orgAccess.ManageAnsibleJobTemplates = true
			orgAccess.ReadAnsibleJobTemplates = true
			orgAccess.ManageAnsibleJobs = true
			orgAccess.ReadAnsibleJobs = true
			orgAccess.ManageAnsibleSchedules = true
			orgAccess.ReadAnsibleSchedules = true
		}
	}
	if v, ok := reqAccess["read-ansible"].(bool); ok {
		orgAccess.ReadAnsible = v
		if v {
			orgAccess.ManageAnsible = false
			// Parent toggle sets all read sub-permissions, clears manage
			orgAccess.ManageAnsiblePlaybooks = false
			orgAccess.ReadAnsiblePlaybooks = true
			orgAccess.ManageAnsibleInventories = false
			orgAccess.ReadAnsibleInventories = true
			orgAccess.ManageAnsibleCredentials = false
			orgAccess.ReadAnsibleCredentials = true
			orgAccess.ManageAnsibleJobTemplates = false
			orgAccess.ReadAnsibleJobTemplates = true
			orgAccess.ManageAnsibleJobs = false
			orgAccess.ReadAnsibleJobs = true
			orgAccess.ManageAnsibleSchedules = false
			orgAccess.ReadAnsibleSchedules = true
		}
	}
	if hadAllAnsible && !orgAccess.ManageAnsible && !orgAccess.ReadAnsible {
		// The parent toggle set the sub-permissions, so they go with it. The request may grant
		// single ones again below.
		orgAccess.ManageAnsiblePlaybooks, orgAccess.ReadAnsiblePlaybooks = false, false
		orgAccess.ManageAnsibleInventories, orgAccess.ReadAnsibleInventories = false, false
		orgAccess.ManageAnsibleCredentials, orgAccess.ReadAnsibleCredentials = false, false
		orgAccess.ManageAnsibleJobTemplates, orgAccess.ReadAnsibleJobTemplates = false, false
		orgAccess.ManageAnsibleJobs, orgAccess.ReadAnsibleJobs = false, false
		orgAccess.ManageAnsibleSchedules, orgAccess.ReadAnsibleSchedules = false, false
	}

	// Fine-grained per-resource Ansible permissions
	// Each manage/read pair is mutually exclusive per resource type
	if v, ok := reqAccess["manage-ansible-playbooks"].(bool); ok {
		orgAccess.ManageAnsiblePlaybooks = v
		if v {
			orgAccess.ReadAnsiblePlaybooks = false
		}
	}
	if v, ok := reqAccess["read-ansible-playbooks"].(bool); ok {
		orgAccess.ReadAnsiblePlaybooks = v
		if v {
			orgAccess.ManageAnsiblePlaybooks = false
		}
	}
	if v, ok := reqAccess["manage-ansible-inventories"].(bool); ok {
		orgAccess.ManageAnsibleInventories = v
		if v {
			orgAccess.ReadAnsibleInventories = false
		}
	}
	if v, ok := reqAccess["read-ansible-inventories"].(bool); ok {
		orgAccess.ReadAnsibleInventories = v
		if v {
			orgAccess.ManageAnsibleInventories = false
		}
	}
	if v, ok := reqAccess["manage-ansible-credentials"].(bool); ok {
		orgAccess.ManageAnsibleCredentials = v
		if v {
			orgAccess.ReadAnsibleCredentials = false
		}
	}
	if v, ok := reqAccess["read-ansible-credentials"].(bool); ok {
		orgAccess.ReadAnsibleCredentials = v
		if v {
			orgAccess.ManageAnsibleCredentials = false
		}
	}
	if v, ok := reqAccess["manage-ansible-job-templates"].(bool); ok {
		orgAccess.ManageAnsibleJobTemplates = v
		if v {
			orgAccess.ReadAnsibleJobTemplates = false
		}
	}
	if v, ok := reqAccess["read-ansible-job-templates"].(bool); ok {
		orgAccess.ReadAnsibleJobTemplates = v
		if v {
			orgAccess.ManageAnsibleJobTemplates = false
		}
	}
	if v, ok := reqAccess["manage-ansible-jobs"].(bool); ok {
		orgAccess.ManageAnsibleJobs = v
		if v {
			orgAccess.ReadAnsibleJobs = false
		}
	}
	if v, ok := reqAccess["read-ansible-jobs"].(bool); ok {
		orgAccess.ReadAnsibleJobs = v
		if v {
			orgAccess.ManageAnsibleJobs = false
		}
	}
	if v, ok := reqAccess["manage-ansible-schedules"].(bool); ok {
		orgAccess.ManageAnsibleSchedules = v
		if v {
			orgAccess.ReadAnsibleSchedules = false
		}
	}
	if v, ok := reqAccess["read-ansible-schedules"].(bool); ok {
		orgAccess.ReadAnsibleSchedules = v
		if v {
			orgAccess.ManageAnsibleSchedules = false
		}
	}

	// The TFE permissions are independent attributes, though the broader of a group includes the
	// narrower: the tfe provider sends every one of them and plans a diff on any that reads back
	// differently, and TFE has a team with manage-organization-access hold the other two as well.
	for name, field := range map[string]*bool{
		"manage-projects":            &orgAccess.ManageProjects,
		"read-projects":              &orgAccess.ReadProjects,
		"manage-workspaces":          &orgAccess.ManageWorkspaces,
		"read-workspaces":            &orgAccess.ReadWorkspaces,
		"manage-organization-access": &orgAccess.ManageOrganizationAccess,
		"manage-teams":               &orgAccess.ManageTeams,
		"manage-membership":          &orgAccess.ManageMembership,
	} {
		if v, ok := reqAccess[name].(bool); ok {
			*field = v
		}
	}
}

// formatTeamResponse formats a team in TFE-compatible JSON:API format
// userID is optional - if provided, permissions will be calculated based on user's role
func formatTeamOrganizationAccess(a *models.TeamOrganizationAccess) TeamOrganizationAccessAttributes {
	var orgAccess TeamOrganizationAccessAttributes
	if a != nil {
		orgAccess = TeamOrganizationAccessAttributes{
			ManagePolicies:            a.ManagePolicies,
			ManagePolicyOverrides:     a.ManagePolicyOverrides,
			ManageWorkspaces:          a.ManageWorkspaces,
			ManageVCSSettings:         a.ManageVCSSettings,
			ManageProviders:           a.ManageProviders,
			ManageModules:             a.ManageModules,
			ManageRunTasks:            a.ManageRunTasks,
			ManageProjects:            a.ManageProjects,
			ReadWorkspaces:            a.ReadWorkspaces,
			ReadProjects:              a.ReadProjects,
			ManageMembership:          a.ManageMembership,
			ManageTeams:               a.ManageTeams,
			ManageOrganizationAccess:  a.ManageOrganizationAccess,
			AccessSecretTeams:         a.AccessSecretTeams,
			ManageAgentPools:          a.ManageAgentPools,
			ManageAnsible:             a.ManageAnsible,
			ReadAnsible:               a.ReadAnsible,
			ManageAnsiblePlaybooks:    a.ManageAnsiblePlaybooks,
			ReadAnsiblePlaybooks:      a.ReadAnsiblePlaybooks,
			ManageAnsibleInventories:  a.ManageAnsibleInventories,
			ReadAnsibleInventories:    a.ReadAnsibleInventories,
			ManageAnsibleCredentials:  a.ManageAnsibleCredentials,
			ReadAnsibleCredentials:    a.ReadAnsibleCredentials,
			ManageAnsibleJobTemplates: a.ManageAnsibleJobTemplates,
			ReadAnsibleJobTemplates:   a.ReadAnsibleJobTemplates,
			ManageAnsibleJobs:         a.ManageAnsibleJobs,
			ReadAnsibleJobs:           a.ReadAnsibleJobs,
			ManageAnsibleSchedules:    a.ManageAnsibleSchedules,
			ReadAnsibleSchedules:      a.ReadAnsibleSchedules,
		}
	}
	return orgAccess
}

func formatTeamResponse(team *models.Team, orgName string, userID ...uuid.UUID) *TeamResource {
	_ = orgName // kept for call-site compatibility; the org rides in the URL, not the payload
	visibility := team.Visibility
	if visibility == "" {
		visibility = "secret" // TFE default is "secret", not "organization"
	}

	orgAccess := formatTeamOrganizationAccess(team.OrganizationAccess)

	usersData := make([]jsonapi.ResourceID, len(team.Members))
	for i, member := range team.Members {
		usersData[i] = jsonapi.ResourceID{ID: member.UserID.String(), Type: "users"}
	}

	teamID := team.ID.String()
	return &TeamResource{
		ID:   teamID,
		Type: "teams",
		Attributes: TeamAttributes{
			Name:                       team.Name,
			Visibility:                 visibility,
			UsersCount:                 len(team.Members),
			AllowMemberTokenManagement: team.AllowMemberTokenManagement,
			OrganizationAccess:         orgAccess,
			SSOTeamID:                  team.SSOTeamID,
			// Permissions default to none; the handler overwrites them for the caller.
		},
		Relationships: &TeamRelationships{
			Users: jsonapi.ManyRelationship{Data: usersData},
			// Filled by the show handler when include=organization-memberships is requested.
			OrganizationMemberships: jsonapi.ManyRelationship{Data: []jsonapi.ResourceID{}},
		},
		Links: jsonapi.SelfLink{Self: "/api/v2/teams/" + teamID},
	}
}

// calculateTeamPermissions says what the caller may do to the team, by the rules the write handlers
// apply: allowTeamUpdate, organizationAccessChange, the delete handlers,
// TeamMemberHandlerV2.requireTeamMembershipManagement and TeamTokenHandlerV2.resolveTeamOwner. A
// check that fails grants nothing.
func (h *TeamHandlerV2) calculateTeamPermissions(ctx context.Context, userID, orgID uuid.UUID, teamName string) TeamPermissions {
	may := func(check func(context.Context, uuid.UUID, uuid.UUID) (bool, error)) bool {
		allowed, err := check(ctx, userID, orgID)
		return err == nil && allowed
	}
	owner := may(h.rbacService.IsOrgOwner)
	if teamName == models.TeamNameOwners {
		// Only an owner changes the owners team, and nobody deletes it or changes what it may do.
		return TeamPermissions{CanUpdateMembership: owner, CanUpdateAPIToken: owner, CanUpdateVisibility: owner}
	}
	manageTeams := may(h.rbacService.CheckOrgManageTeams)
	return TeamPermissions{
		CanUpdateMembership:         may(h.rbacService.CheckOrgManageMembership),
		CanDestroy:                  manageTeams && !models.IsSystemTeamName(teamName),
		CanUpdateOrganizationAccess: may(h.rbacService.CheckOrgManageOrganizationAccess),
		CanUpdateAPIToken:           owner,
		CanUpdateVisibility:         manageTeams,
	}
}

// List lists teams for an organization
// GET /api/v2/organizations/:name/teams
// requireOrgMembership resolves the caller and writes 401/403 (returning false) unless
// they are a member of orgID. JWT/browser identities bypass the org-resolution wall, so
// this per-handler check is the only tenant-isolation defense for them - the team read
// endpoints otherwise leak member usernames/emails and team topology cross-tenant
// (AUD-153/154).
func (h *TeamHandlerV2) requireOrgMembership(c *gin.Context, orgID uuid.UUID, missing string) (uuid.UUID, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return uuid.Nil, false
	}
	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, orgID)
	if err != nil || !inOrg {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, "You must be a member of this organization", missing)
		return uuid.Nil, false
	}
	return user.ID, true
}

// maySetSecret reports whether the caller may turn team secret: it would otherwise read back as
// missing to them. A caller who sees every secret team or is a member of this team keeps sight of
// it; anyone else is refused with a message that names the permission.
func (h *TeamHandlerV2) maySetSecret(c *gin.Context, userID uuid.UUID, team *models.Team) bool {
	seesAll, err := h.rbacService.SeesSecretTeams(c.Request.Context(), userID, team.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team visibility")
		return false
	}
	if seesAll {
		return true
	}
	mine, err := h.rbacService.TeamsInOrg(c.Request.Context(), userID, team.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team memberships")
		return false
	}
	for i := range mine {
		if mine[i].ID == team.ID {
			return true
		}
	}
	jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Making this team secret needs the Access Secret Teams permission or membership of the team.")
	return false
}

// teamVisible reports whether the caller may read team, and answers a team the caller does not
// see as one that does not exist (team_access_visibility.go).
func (h *TeamHandlerV2) teamVisible(c *gin.Context, userID uuid.UUID, team *models.Team) bool {
	return teamVisibleTo(c, h.rbacService, userID, team)
}

func (h *TeamHandlerV2) List(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	userID, ok := h.requireOrgMembership(c, org.ID, "Organization not found")
	if !ok {
		return
	}

	// Parse pagination
	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	// A member sees the visible teams and the secret teams they belong to (team_access_visibility.go).
	viewer, err := newTeamViewer(c.Request.Context(), h.rbacService, userID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list teams")
		return
	}
	teams, total, err := h.teamRepo.WithContext(c.Request.Context()).ListMatching(
		org.ID, c.Query("q"), viewer.all, viewer.memberTeamIDs(), perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not list teams")
		return
	}

	// Format response
	data := make([]*TeamResource, len(teams))
	for i := range teams {
		// Calculate permissions for this team
		permissions := h.calculateTeamPermissions(c.Request.Context(), userID, org.ID, teams[i].Name)
		teamResp := formatTeamResponse(&teams[i], orgName)
		// Override permissions in response
		teamResp.Attributes.Permissions = permissions
		data[i] = teamResp
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, perPage, total))
}

// Get returns a single team by name within an organization
// GET /api/v2/organizations/:name/teams/:name
func (h *TeamHandlerV2) Get(c *gin.Context) {
	orgName := c.Param("name")
	teamName := c.Param("teamName")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	userID, ok := h.requireOrgMembership(c, org.ID, "Organization not found")
	if !ok {
		return
	}

	team, err := h.teamRepo.GetByName(org.ID, teamName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return
	}
	if !h.teamVisible(c, userID, team) {
		return
	}

	// Calculate permissions
	permissions := h.calculateTeamPermissions(c.Request.Context(), userID, org.ID, team.Name)
	teamResp := formatTeamResponse(team, orgName)
	teamResp.Attributes.Permissions = permissions

	jsonapi.WriteDocument(c, http.StatusOK, teamResp)
}

// Create creates a new team
// POST /api/v2/organizations/:name/teams
func (h *TeamHandlerV2) Create(c *gin.Context) {
	orgName := c.Param("name")

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// Check if user has permission to manage teams
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization admins can create teams")
		return
	}

	var req CreateTeamRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "teams" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'teams'")
		return
	}

	attrs := req.Data.Attributes

	// Validate name
	if len(attrs.Name) == 0 || len(attrs.Name) > 255 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Validation Error", "Name must be between 1 and 255 characters")
		return
	}

	// The system teams are created with the organization, never through the API.
	if models.IsSystemTeamName(attrs.Name) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", fmt.Sprintf("The '%s' team is created automatically by the system and cannot be created manually.", attrs.Name))
		return
	}

	// Validate visibility (TFE default is "secret")
	visibility := attrs.Visibility
	if visibility == "" {
		visibility = "secret"
	}
	if visibility != "organization" && visibility != "secret" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Validation Error", "Visibility must be 'organization' or 'secret'")
		return
	}

	// A secret team the creator would not then see (they are not a member yet, and do not see
	// every secret team) would read back as missing: refuse it with a message that names the
	// permission, rather than create a team the caller cannot use. Owners and holders of the
	// secret-teams permission are unaffected.
	if visibility == "secret" {
		if seesAll, err := h.rbacService.SeesSecretTeams(c.Request.Context(), user.ID, org.ID); err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team visibility")
			return
		} else if !seesAll {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Creating a secret team needs the Access Secret Teams permission; create a visible team, or ask an owner.")
			return
		}
	}

	if _, ok := h.organizationAccessChange(c, user.ID, org.ID, attrs.Name, nil, attrs.OrganizationAccess); !ok {
		return
	}

	// Check for duplicate name
	existing, _ := h.teamRepo.GetByName(org.ID, attrs.Name)
	if existing != nil {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Team with this name already exists in this organization")
		return
	}

	// Set allow_member_token_management (default to true)
	allowTokenMgmt := true
	if attrs.AllowMemberTokenManagement != nil {
		allowTokenMgmt = *attrs.AllowMemberTokenManagement
	}

	team := &models.Team{
		OrganizationID:             org.ID,
		Name:                       attrs.Name,
		Description:                attrs.Description,
		Visibility:                 visibility,
		AllowMemberTokenManagement: allowTokenMgmt,
		SSOTeamID:                  ssoTeamID(attrs.SSOTeamID.Value),
	}

	if err := h.teamRepo.Create(team); err != nil {
		if repository.IsUniqueViolationOn(err, "idx_org_team") {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "Team with this name already exists in this organization")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create team")
		return
	}

	// Create or update organization access
	if attrs.OrganizationAccess != nil {
		orgAccess, err := h.teamRepo.GetOrCreateOrganizationAccess(team.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create organization access")
			return
		}

		// Update organization access permissions from request
		loaded := *orgAccess
		h.updateOrganizationAccessFromRequest(orgAccess, attrs.OrganizationAccess)

		if err := h.teamRepo.UpdateOrganizationAccess(&loaded, orgAccess); err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update organization access")
			return
		}
	} else {
		// Create default organization access (all false)
		_, err := h.teamRepo.GetOrCreateOrganizationAccess(team.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create organization access")
			return
		}
	}

	// Load team with relationships
	team, err = h.teamRepo.GetByID(team.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve created team")
		return
	}

	// Calculate permissions (user is admin since they created the team)
	permissions := h.calculateTeamPermissions(c.Request.Context(), user.ID, org.ID, team.Name)
	teamResp := formatTeamResponse(team, orgName)
	teamResp.Attributes.Permissions = permissions

	jsonapi.WriteDocument(c, http.StatusCreated, teamResp)
}

// ssoTeamID is the stored form of an identity provider group: nil when there is none, because the
// column is unique and two teams without a group must not collide on an empty string.
func ssoTeamID(group string) *string {
	if group == "" {
		return nil
	}
	return &group
}

// allowTeamUpdate applies the rules that protect the system teams: they keep their names, no other
// team takes one, and only an owner updates the owners team, as with its membership
// (TeamMemberHandlerV2.requireTeamMembershipManagement). newName is empty when the request does not
// change the name. It writes the JSON:API error and returns false when the update is refused.
func (h *TeamHandlerV2) allowTeamUpdate(c *gin.Context, userID uuid.UUID, team *models.Team, newName string) bool {
	if newName != "" && newName != team.Name && (models.IsSystemTeamName(team.Name) || models.IsSystemTeamName(newName)) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "The 'owners' and 'viewers' teams are required system teams. They cannot be renamed, and no other team can take their names.")
		return false
	}
	if team.Name != models.TeamNameOwners {
		return true
	}
	owner, err := h.rbacService.IsOrgOwner(c.Request.Context(), userID, team.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !owner {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Only organization owners can update the owners team")
		return false
	}
	return true
}

// organizationAccessChange judges a request's organization access against what the team has now, nil
// for none. edited is the access to write, nil when the request changes nothing; it writes the JSON:API
// error and returns ok false when the request is refused.
//
// Changing the access needs the manage-organization-access permission (the owners team has it),
// because it decides what the team's members may do across the organization. A caller without it may
// still send access that grants what the team already has, as the tfe provider and the web app do on
// every update. Nothing is written then, so the request cannot bring back access an owner took away
// meanwhile.
func (h *TeamHandlerV2) organizationAccessChange(c *gin.Context, userID, orgID uuid.UUID, teamName string, current *models.TeamOrganizationAccess, requested map[string]any) (edited *models.TeamOrganizationAccess, ok bool) {
	var before models.TeamOrganizationAccess
	if current != nil {
		before = *current
	}
	after := before
	h.updateOrganizationAccessFromRequest(&after, requested)
	if reflect.DeepEqual(before, after) {
		return nil, true
	}
	same := h.rbacService.SameOrganizationAccess(&before, &after)
	if teamName == models.TeamNameOwners && same {
		return nil, true
	}
	if teamName == models.TeamNameOwners {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "The 'owners' team permissions cannot be modified. The owners team must always have full permissions.")
		return nil, false
	}
	allowed, err := h.rbacService.CheckOrgManageOrganizationAccess(c.Request.Context(), userID, orgID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, false
	}
	if allowed {
		return &after, true
	}
	if same {
		return nil, true
	}
	jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Changing a team's organization access requires the 'Manage organization access' permission")
	return nil, false
}

// Update updates a team
// PATCH /api/v2/organizations/:name/teams/:name
func (h *TeamHandlerV2) Update(c *gin.Context) {
	orgName := c.Param("name")
	teamName := c.Param("teamName")

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	team, err := h.teamRepo.GetByName(org.ID, teamName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return
	}
	// Changing a team takes seeing it (team_access_visibility.go).
	if !h.teamVisible(c, user.ID, team) {
		return
	}

	// Check if user has permission to manage teams
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, team.OrganizationID, "Only organization admins can update teams", "Team not found")
		return
	}

	var req UpdateTeamRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "teams" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'teams'")
		return
	}

	attrs := req.Data.Attributes

	if !h.allowTeamUpdate(c, user.ID, team, attrs.Name) {
		return
	}
	editedAccess, ok := h.organizationAccessChange(c, user.ID, org.ID, team.Name, team.OrganizationAccess, attrs.OrganizationAccess)
	if !ok {
		return
	}

	// The edit is made on a copy: only what it changes is written (TeamRepository.Update).
	loaded := *team
	// Update fields if provided
	if attrs.Name != "" {
		// Check for duplicate name if name is changing
		if attrs.Name != team.Name {
			existing, _ := h.teamRepo.GetByName(org.ID, attrs.Name)
			if existing != nil {
				jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Team with this name already exists in this organization")
				return
			}
		}
		team.Name = attrs.Name
	}
	if attrs.Description != "" {
		team.Description = attrs.Description
	}
	if attrs.Visibility == "secret" && team.Visibility != "secret" && !h.maySetSecret(c, user.ID, team) {
		return
	}
	if attrs.Visibility != "" {
		if attrs.Visibility != "organization" && attrs.Visibility != "secret" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Validation Error", "Visibility must be 'organization' or 'secret'")
			return
		}
		team.Visibility = attrs.Visibility
	}

	// Update allow_member_token_management if provided
	if attrs.AllowMemberTokenManagement != nil {
		team.AllowMemberTokenManagement = *attrs.AllowMemberTokenManagement
	}

	// Update sso_team_id if provided; null or empty clears it.
	if attrs.SSOTeamID.Present {
		team.SSOTeamID = ssoTeamID(attrs.SSOTeamID.Value)
	}

	if err := h.teamRepo.WithContext(c.Request.Context()).Update(&loaded, team, editedAccess); err != nil {
		if repository.IsUniqueViolationOn(err, "idx_org_team") {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "Team with this name already exists in this organization")
			return
		}
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update team")
		return
	}

	// Load team with relationships
	team, err = h.teamRepo.GetByID(team.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve updated team")
		return
	}

	// Calculate permissions
	permissions := h.calculateTeamPermissions(c.Request.Context(), user.ID, org.ID, team.Name)
	teamResp := formatTeamResponse(team, orgName)
	teamResp.Attributes.Permissions = permissions

	jsonapi.WriteDocument(c, http.StatusOK, teamResp)
}

// Delete deletes a team
// DELETE /api/v2/organizations/:name/teams/:name
func (h *TeamHandlerV2) Delete(c *gin.Context) {
	orgName := c.Param("name")
	teamName := c.Param("teamName")

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	team, err := h.teamRepo.GetByName(org.ID, teamName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return
	}
	// Changing a team takes seeing it (team_access_visibility.go).
	if !h.teamVisible(c, user.ID, team) {
		return
	}

	// Prevent deletion of "owners" and "viewers" teams - they are required system teams
	if models.IsSystemTeamName(team.Name) {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, team.OrganizationID, fmt.Sprintf("The '%s' team is a required system team and cannot be deleted.", team.Name), "Team not found")
		return
	}

	// Check if user has permission to manage teams
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, team.OrganizationID, "Only organization admins can delete teams", "Team not found")
		return
	}

	if err := h.teamRepo.Delete(team.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete team")
		return
	}

	c.Status(http.StatusNoContent)
}

// GetByID returns a single team by ID (TFE-compatible)
// GET /api/v2/teams/:id
func (h *TeamHandlerV2) GetByID(c *gin.Context) {
	teamIDStr := c.Param("id")
	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return
	}

	// Get organization name for response formatting
	org, err := h.orgRepo.GetByID(team.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Read by its id, a team the caller does not see does not exist: one of another organization,
	// or a secret one of their own.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	userID := user.ID
	if !h.teamVisible(c, userID, team) {
		return
	}

	// Parse include options
	includeParam := c.Query("include")
	includeUsers := false
	includeOrgMemberships := false
	if includeParam != "" {
		includes := strings.Split(includeParam, ",")
		for _, inc := range includes {
			inc = strings.TrimSpace(inc)
			switch inc {
			case "users":
				includeUsers = true
			case "organization-memberships":
				includeOrgMemberships = true
			}
		}
	}

	// Calculate permissions
	permissions := h.calculateTeamPermissions(c.Request.Context(), userID, org.ID, team.Name)
	teamResp := formatTeamResponse(team, org.Name)
	teamResp.Attributes.Permissions = permissions

	// Build included resources and relationships
	included := make([]any, 0)
	orgMembershipsData := make([]jsonapi.ResourceID, 0)

	// Always get organization memberships for all team members (TFE always includes this relationship)
	// Query organization memberships directly for all team member user IDs
	// This ensures consistent ordering regardless of team member order
	userIDs := make([]uuid.UUID, 0, len(team.Members))
	for _, member := range team.Members {
		userIDs = append(userIDs, member.UserID)
	}

	var orgMemberships []models.OrganizationMember
	if len(userIDs) > 0 {
		// Get all organization memberships in one query, ordered by ID
		// This ensures consistent ordering and prevents drift
		var err error
		orgMemberships, err = h.orgRepo.GetMembersByUserIDs(team.OrganizationID, userIDs)
		if err != nil {
			// Log error but continue - relationship will be empty
			logger.Errorf("Failed to get organization memberships for team %s: %v", teamID, err)
		} else {
			// Debug: Log if we found fewer memberships than team members (data inconsistency)
			if len(orgMemberships) != len(userIDs) {
				// Find which user IDs don't have memberships
				foundUserIDs := make(map[uuid.UUID]bool)
				for _, om := range orgMemberships {
					foundUserIDs[om.UserID] = true
				}
				missingUserIDs := make([]uuid.UUID, 0)
				for _, userID := range userIDs {
					if !foundUserIDs[userID] {
						missingUserIDs = append(missingUserIDs, userID)
					}
				}
				logger.Warnf("Team %s has %d members but only %d organization memberships found. Missing memberships for user IDs: %v",
					teamID, len(userIDs), len(orgMemberships), missingUserIDs)
			}
			// Log membership IDs being returned (for debugging drift)
			membershipIDs := make([]string, len(orgMemberships))
			for i, om := range orgMemberships {
				membershipIDs[i] = om.ID.String()
			}
			logger.Debugf("Team %s returning organization membership IDs: %v", teamID, membershipIDs)
		}
	}

	// Build relationships and included in sorted order (already sorted by ID from query)
	// CRITICAL: Only include memberships that actually exist - this prevents drift
	for _, orgMember := range orgMemberships {
		// Add to relationships data (always include in relationships)
		orgMembershipsData = append(orgMembershipsData, jsonapi.ResourceID{
			ID:   orgMember.ID.String(),
			Type: "organization-memberships",
		})
		// Add to included resources only if requested
		if includeOrgMemberships {
			membershipData := formatOrganizationMembershipResponse(&orgMember, org.Name)
			included = append(included, membershipData)
		}
	}

	// Always update relationships (TFE always includes this relationship)
	teamResp.Relationships.OrganizationMemberships = jsonapi.ManyRelationship{Data: orgMembershipsData}

	// If users are requested, add them to included
	if includeUsers {
		for _, teamMember := range team.Members {
			if teamMember.User.ID != uuid.Nil {
				// tfe_team_members addresses members by username, but Stackweaver provisions users from
				// Zitadel without a populated username and resolves the resource by EMAIL. Echo the email
				// as the username when no explicit username is set, so the provider's read round-trips
				// with the emails it sent (otherwise every apply drifts on an empty username).
				username := teamMember.User.Username
				if username == "" {
					username = teamMember.User.Email
				}
				included = append(included, jsonapi.Resource[IncludedUserAttributes]{
					ID:   teamMember.User.ID.String(),
					Type: "users",
					Attributes: IncludedUserAttributes{
						Username: username,
						Email:    teamMember.User.Email,
						Name:     teamMember.User.Name,
					},
				})
			}
		}
	}

	response := jsonapi.Document{Data: teamResp}
	if len(included) > 0 {
		response.Included = included
	}

	jsonapi.WriteDoc(c, http.StatusOK, response)
}

// UpdateByID updates a team by ID (TFE-compatible)
// PATCH /api/v2/teams/:id
func (h *TeamHandlerV2) UpdateByID(c *gin.Context) {
	teamIDStr := c.Param("id")
	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return
	}
	// Changing a team takes seeing it (team_access_visibility.go).
	if !h.teamVisible(c, user.ID, team) {
		return
	}

	// Get organization for authorization check
	org, err := h.orgRepo.GetByID(team.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Check if user has permission to manage teams
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, team.OrganizationID, "Only organization admins can update teams", "Team not found")
		return
	}

	var req updateTeamByIDRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "teams" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'teams'")
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, team.ID) {
		return
	}

	attrs := req.Data.Attributes

	if !h.allowTeamUpdate(c, user.ID, team, attrs.Name) {
		return
	}
	editedAccess, ok := h.organizationAccessChange(c, user.ID, org.ID, team.Name, team.OrganizationAccess, attrs.OrganizationAccess)
	if !ok {
		return
	}

	// The edit is made on a copy: only what it changes is written (TeamRepository.Update).
	loaded := *team
	// Update fields if provided
	if attrs.Name != "" {
		// Check for duplicate name if name is changing
		if attrs.Name != team.Name {
			existing, _ := h.teamRepo.GetByName(org.ID, attrs.Name)
			if existing != nil {
				jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Team with this name already exists in this organization")
				return
			}
		}
		team.Name = attrs.Name
	}
	if attrs.Description != "" {
		team.Description = attrs.Description
	}
	if attrs.Visibility == "secret" && team.Visibility != "secret" && !h.maySetSecret(c, user.ID, team) {
		return
	}
	if attrs.Visibility != "" {
		if attrs.Visibility != "organization" && attrs.Visibility != "secret" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Validation Error", "Visibility must be 'organization' or 'secret'")
			return
		}
		team.Visibility = attrs.Visibility
	}

	// Update allow_member_token_management if provided
	if attrs.AllowMemberTokenManagement != nil {
		team.AllowMemberTokenManagement = *attrs.AllowMemberTokenManagement
	}

	// Update sso_team_id if provided; null or empty clears it.
	if attrs.SSOTeamID.Present {
		team.SSOTeamID = ssoTeamID(attrs.SSOTeamID.Value)
	}

	if err := h.teamRepo.WithContext(c.Request.Context()).Update(&loaded, team, editedAccess); err != nil {
		if repository.IsUniqueViolationOn(err, "idx_org_team") {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "Team with this name already exists in this organization")
			return
		}
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update team")
		return
	}

	// Load team with relationships
	team, err = h.teamRepo.GetByID(team.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve updated team")
		return
	}

	// Calculate permissions
	permissions := h.calculateTeamPermissions(c.Request.Context(), user.ID, org.ID, team.Name)
	teamResp := formatTeamResponse(team, org.Name)
	teamResp.Attributes.Permissions = permissions

	jsonapi.WriteDocument(c, http.StatusOK, teamResp)
}

// DeleteByID deletes a team by ID (TFE-compatible)
// DELETE /api/v2/teams/:id
func (h *TeamHandlerV2) DeleteByID(c *gin.Context) {
	teamIDStr := c.Param("id")
	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return
	}
	// Changing a team takes seeing it (team_access_visibility.go).
	if !h.teamVisible(c, user.ID, team) {
		return
	}

	// Get organization for authorization check
	org, err := h.orgRepo.GetByID(team.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Prevent deletion of "owners" and "viewers" teams - they are required system teams
	if models.IsSystemTeamName(team.Name) {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, team.OrganizationID, fmt.Sprintf("The '%s' team is a required system team and cannot be deleted.", team.Name), "Team not found")
		return
	}

	// Check if user has permission to manage teams
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, team.OrganizationID, "Only organization admins can delete teams", "Team not found")
		return
	}

	if err := h.teamRepo.Delete(team.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete team")
		return
	}

	c.Status(http.StatusNoContent)
}
