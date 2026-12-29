// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type TeamWorkspaceAccessHandlerV2 struct {
	teamRepo      *repository.TeamRepository
	workspaceRepo *repository.WorkspaceRepository
	projectRepo   *repository.ProjectRepository
	orgRepo       *repository.OrganizationRepository
	authService   *auth.Service
	rbacService   *rbac.Service
	// orgResolver answers the org wall's questions for the TFE-shaped routes whose
	// target arrives in the body or a filter param rather than the URL (#806).
	orgResolver middleware.OrgResolver
}

func NewTeamWorkspaceAccessHandlerV2(
	teamRepo *repository.TeamRepository,
	workspaceRepo *repository.WorkspaceRepository,
	projectRepo *repository.ProjectRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	orgResolver middleware.OrgResolver,
) *TeamWorkspaceAccessHandlerV2 {
	return &TeamWorkspaceAccessHandlerV2{
		teamRepo:      teamRepo,
		workspaceRepo: workspaceRepo,
		projectRepo:   projectRepo,
		orgRepo:       orgRepo,
		authService:   authService,
		rbacService:   rbacService,
		orgResolver:   orgResolver,
	}
}

type CreateTeamWorkspaceAccessRequestV2 struct {
	Data struct {
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			// Fixed access level (optional: "admin", "read", "plan", "write", "custom")
			Access *string `json:"access,omitempty"`

			// Custom permissions (top-level attributes in JSON:API, not nested)
			// These are sent as top-level attributes when using custom permissions
			Runs             *string `json:"runs,omitempty"`              // "read", "plan", "apply"
			Variables        *string `json:"variables,omitempty"`         // "none", "read", "write"
			StateVersions    *string `json:"state-versions,omitempty"`    // "none", "read", "read-outputs", "write"
			SentinelMocks    *string `json:"sentinel-mocks,omitempty"`    // "none", "read"
			WorkspaceLocking *bool   `json:"workspace-locking,omitempty"` // boolean
			RunTasks         *bool   `json:"run-tasks,omitempty"`         // boolean
		} `json:"attributes"`
		Relationships struct {
			Team struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"team"`
			Workspace struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"workspace,omitempty"` // TFE-compatible: workspace in relationships
		} `json:"relationships"`
	} `json:"data" binding:"required"`
}

type UpdateTeamWorkspaceAccessRequestV2 struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			// Fixed access level (optional: "admin", "read", "plan", "write", "custom")
			Access *string `json:"access,omitempty"`

			// Custom permissions (top-level attributes in JSON:API, not nested)
			// These are sent as top-level attributes when using custom permissions
			Runs             *string `json:"runs,omitempty"`              // "read", "plan", "apply"
			Variables        *string `json:"variables,omitempty"`         // "none", "read", "write"
			StateVersions    *string `json:"state-versions,omitempty"`    // "none", "read", "read-outputs", "write"
			SentinelMocks    *string `json:"sentinel-mocks,omitempty"`    // "none", "read"
			WorkspaceLocking *bool   `json:"workspace-locking,omitempty"` // boolean
			RunTasks         *bool   `json:"run-tasks,omitempty"`         // boolean
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

func defaultTeamWorkspacePermissions() TeamWorkspacePermissions {
	return TeamWorkspacePermissions{
		Runs:          "read",
		Variables:     "none",
		StateVersions: "none",
		SentinelMocks: "none",
	}
}

// formatTeamWorkspaceAccessResponse formats a team workspace access in TFE-compatible JSON:API format
// TFE uses type "team-workspaces" (not "team-workspace-accesses")
func formatTeamWorkspaceAccessResponse(access *models.TeamWorkspaceAccess) jsonapi.Resource[TeamWorkspaceAccessAttributes] {
	attributes := TeamWorkspaceAccessAttributes{}

	// Check if we have custom permissions (any permission field is set)
	hasCustomPermissions := access.Runs != nil || access.Variables != nil || access.StateVersions != nil ||
		access.SentinelMocks != nil || access.WorkspaceLocking != nil || access.RunTasks != nil

	// TFE behavior: If custom permissions are set, access should be "custom"
	// If fixed access level is set, use that
	if hasCustomPermissions {
		// Custom permissions: set access to "custom", with TFE's defaults where unspecified
		attributes.Access = "custom"
		permissions := defaultTeamWorkspacePermissions()
		if access.Runs != nil {
			permissions.Runs = *access.Runs
		}
		if access.Variables != nil {
			permissions.Variables = *access.Variables
		}
		if access.StateVersions != nil {
			permissions.StateVersions = *access.StateVersions
		}
		if access.SentinelMocks != nil {
			permissions.SentinelMocks = *access.SentinelMocks
		}
		if access.WorkspaceLocking != nil {
			permissions.WorkspaceLocking = *access.WorkspaceLocking
		}
		if access.RunTasks != nil {
			permissions.RunTasks = *access.RunTasks
		}
		attributes.Permissions = &permissions
	} else if access.Access != nil {
		// Fixed access level: use the access value
		attributes.Access = *access.Access
	}

	return jsonapi.Resource[TeamWorkspaceAccessAttributes]{
		ID:         access.ID.String(),
		Type:       "team-workspaces", // TFE uses "team-workspaces" as the resource type
		Attributes: attributes,
		Relationships: TeamAndWorkspaceRelationships{
			Team:      jsonapi.ToOne(access.TeamID.String(), "teams"),
			Workspace: jsonapi.ToOne(access.WorkspaceID, "workspaces"),
		},
		Links: jsonapi.SelfLink{
			Self: "/api/v2/team-workspaces/" + access.ID.String(), // TFE-compatible self link
		},
	}
}

// List lists team access for a workspace
// GET /api/v2/team-workspaces?filter[workspace][id]=ws-... (TFE-compatible)
// GET /api/v2/workspaces/:id/relationships/team-access (legacy)
func (h *TeamWorkspaceAccessHandlerV2) List(c *gin.Context) {
	workspaceID := c.Query("filter[workspace][id]")
	if workspaceID == "" {
		workspaceID = c.Param("id")
	}
	h.list(c, workspaceID, false)
}

func (h *TeamWorkspaceAccessHandlerV2) ListEffective(c *gin.Context) {
	h.list(c, c.Param("id"), true)
}

func (h *TeamWorkspaceAccessHandlerV2) list(c *gin.Context, workspaceID string, effective bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Verify workspace exists
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Get organization for authorization check
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Token-side authorization (#806). The TFE shape of this route carries its target in
	// the request body / a filter param, so the wall classified it agnostic and resolved
	// no org - neither the token's org binding nor its scope was checked. The
	// authorization below answers "may this USER do this?", so without this an
	// org-A-bound token reaches any org-B its owner belongs to.
	if !middleware.AuthorizeBodyResolvedOrg(c, h.orgResolver, func(middleware.OrgResolver) (uuid.UUID, error) {
		return org.ID, nil
	}) {
		return
	}

	// Verify user has access to the organization (team-based)
	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, org.ID)
	if err != nil || !inOrg {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "You must be a member of this organization (via team membership)", "Workspace not found")
		return
	}

	// Callers who see every secret team see every access row; everyone else sees rows for
	// organization-visible teams plus secret teams they belong to, of a workspace they can read.
	// See team_access_visibility.go for the TFE rule this implements.
	viewer, ok := h.teamAccessReader(c, user.ID, org.ID, workspace)
	if !ok {
		return
	}

	if effective {
		writeEffectiveTeamAccess(c, h.teamRepo, viewer, org.ID, project.ID, workspace.ID)
		return
	}

	// Get team access for workspace
	accessList, err := h.teamRepo.GetWorkspaceAccess(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve team access")
		return
	}

	// Format response, hiding rows the caller is not entitled to see
	data := make([]jsonapi.Resource[TeamWorkspaceAccessAttributes], 0, len(accessList))
	for i := range accessList {
		if !viewer.sees(&accessList[i].Team) {
			continue
		}
		data = append(data, formatTeamWorkspaceAccessResponse(&accessList[i]))
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// Create creates team access for a workspace
// POST /api/v2/team-workspaces (TFE-compatible - team and workspace in relationships)
// POST /api/v2/workspaces/:id/relationships/team-access (legacy - workspace ID in URL)
func (h *TeamWorkspaceAccessHandlerV2) Create(c *gin.Context) {
	// Legacy: workspace ID comes from URL param
	// TFE-compatible: workspace ID comes from relationships
	workspaceID := c.Param("id") // May be empty for TFE route

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	var req CreateTeamWorkspaceAccessRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	// TFE uses "team-workspaces" as the type, but we also accept "team-workspace-accesses" for backward compatibility
	if req.Data.Type != "team-workspaces" && req.Data.Type != "team-workspace-accesses" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'team-workspaces' or 'team-workspace-accesses'")
		return
	}

	// Get team ID from relationships
	// TFE-compatible: team and workspace are in relationships
	// Legacy: workspace ID is in URL param, only team is in relationships
	var teamIDStr string
	var workspaceIDFromReq string

	if req.Data.Relationships.Team.Data.ID != "" {
		teamIDStr = req.Data.Relationships.Team.Data.ID
	}

	// Check if workspace is in relationships (TFE-compatible format)
	if req.Data.Relationships.Workspace.Data.ID != "" {
		workspaceIDFromReq = req.Data.Relationships.Workspace.Data.ID
	}

	// If workspace is in relationships, use it; otherwise use URL param (legacy)
	if workspaceIDFromReq != "" {
		workspaceID = workspaceIDFromReq
	} else if workspaceID == "" {
		// Neither URL param nor relationships provided
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Workspace must be provided either in URL or relationships")
		return
	}

	// Verify workspace exists
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Get organization for authorization check
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Token-side authorization (#806). The TFE shape of this route carries its target in
	// the request body / a filter param, so the wall classified it agnostic and resolved
	// no org - neither the token's org binding nor its scope was checked. The
	// authorization below answers "may this USER do this?", so without this an
	// org-A-bound token reaches any org-B its owner belongs to.
	if !middleware.AuthorizeBodyResolvedOrg(c, h.orgResolver, func(middleware.OrgResolver) (uuid.UUID, error) {
		return org.ID, nil
	}) {
		return
	}

	// Check if user has permission to manage teams (team workspace access requires team management permission)
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Only organization admins can manage team workspace access", "Workspace not found")
		return
	}
	// Managing teams decides who is on one; what a team may do to a workspace is its administrators' call.
	admin, err := h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !admin {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Only administrators of this workspace can change a team's access to it", "Workspace not found")
		return
	}

	if teamIDStr == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "team relationship is required")
		return
	}

	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	// The team is one of the workspace's organization; one of another organization is answered
	// as one that does not exist.
	team, err := h.teamRepo.GetByID(teamID)
	if err != nil || team.OrganizationID != org.ID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return
	}
	// Granting a team access takes seeing the team (team_access_visibility.go).
	if !teamVisibleTo(c, h.rbacService, user.ID, team) {
		return
	}

	// Validate: either access OR custom permissions, not both (unless access is "custom")
	attrs := req.Data.Attributes
	hasAccess := attrs.Access != nil && *attrs.Access != ""

	// Check if custom permissions are provided (top-level attributes, not nested)
	hasCustomPermissions := attrs.Runs != nil || attrs.Variables != nil || attrs.StateVersions != nil ||
		attrs.SentinelMocks != nil || attrs.WorkspaceLocking != nil || attrs.RunTasks != nil

	// When using custom permissions, provider sends access="custom" AND permission attributes
	// This is valid - "custom" access means use the permission attributes
	isCustomAccess := hasAccess && *attrs.Access == "custom"

	if hasAccess && hasCustomPermissions && !isCustomAccess {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Cannot provide both 'access' and custom permission attributes unless access is 'custom'. Use either 'access' OR custom permission attributes")
		return
	}

	if !hasAccess && !hasCustomPermissions {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Must provide either 'access' or custom permission attributes")
		return
	}

	// Build TeamWorkspaceAccess model
	accessEntry := &models.TeamWorkspaceAccess{
		TeamID:      teamID,
		WorkspaceID: workspaceID,
	}

	// Set access level or custom permissions
	// If access is "custom", ignore it and use permissions block instead
	if hasAccess && !isCustomAccess {
		access := *attrs.Access
		// Validate access level (excluding "custom" which is handled separately)
		if access != "admin" && access != "read" && access != "plan" && access != "write" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "access must be one of: admin, read, plan, write, custom")
			return
		}
		accessEntry.Access = &access
	} else if hasCustomPermissions || isCustomAccess {
		// Custom permissions: access should be nil in database, permission attributes will be used
		// When access="custom" is sent, we ignore it and use the permission attributes
		// Parse custom permissions (all fields are required when using custom permissions)

		// Runs permission (required for custom)
		if attrs.Runs == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "runs is required when using custom permissions")
			return
		}
		runsVal := *attrs.Runs
		if runsVal != "read" && runsVal != "plan" && runsVal != "apply" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "runs must be one of: read, plan, apply")
			return
		}
		accessEntry.Runs = &runsVal

		// Variables permission (required for custom)
		if attrs.Variables == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "variables is required when using custom permissions")
			return
		}
		variablesVal := *attrs.Variables
		if variablesVal != "none" && variablesVal != "read" && variablesVal != "write" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "variables must be one of: none, read, write")
			return
		}
		accessEntry.Variables = &variablesVal

		// State versions permission (required for custom)
		if attrs.StateVersions == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state-versions is required when using custom permissions")
			return
		}
		stateVersionsVal := *attrs.StateVersions
		if stateVersionsVal != "none" && stateVersionsVal != "read" && stateVersionsVal != "read-outputs" && stateVersionsVal != "write" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state-versions must be one of: none, read, read-outputs, write")
			return
		}
		accessEntry.StateVersions = &stateVersionsVal

		// Sentinel mocks permission (required for custom)
		if attrs.SentinelMocks == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "sentinel-mocks is required when using custom permissions")
			return
		}
		sentinelMocksVal := *attrs.SentinelMocks
		if sentinelMocksVal != "none" && sentinelMocksVal != "read" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "sentinel-mocks must be one of: none, read")
			return
		}
		accessEntry.SentinelMocks = &sentinelMocksVal

		// Workspace locking (required for custom)
		if attrs.WorkspaceLocking == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "workspace-locking is required when using custom permissions")
			return
		}
		accessEntry.WorkspaceLocking = attrs.WorkspaceLocking

		// Run tasks (required for custom)
		if attrs.RunTasks == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "run-tasks is required when using custom permissions")
			return
		}
		accessEntry.RunTasks = attrs.RunTasks

		// When using custom permissions, Access field should be nil (not "custom")
		// The "custom" value is only used in API responses, not stored in DB
		accessEntry.Access = nil
	}

	// Check if access already exists
	existingAccess, _ := h.teamRepo.GetWorkspaceAccessByTeamAndWorkspace(teamID, workspaceID)
	if existingAccess != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Team has already been assigned to this workspace")
		return
	}

	// Create access entry
	if err := h.teamRepo.WithContext(c.Request.Context()).CreateWorkspaceAccess(accessEntry); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
			return
		}
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Team has already been assigned to this workspace")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not create team workspace access")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatTeamWorkspaceAccessResponse(accessEntry))
}

// accessFromRoute loads the team workspace access a by-id request addresses. Two route shapes
// share the by-id handlers and name their parameters differently:
//
//	/api/v2/team-workspaces/:id                                    :id is the access (TFE)
//	/api/v2/workspaces/:id/relationships/team-access/:access_id    :id is the workspace
//
// Get, Update and Delete all resolve the access here, so they cannot disagree about which
// parameter holds it. The workspace-scoped shape names a workspace, and an access of another
// workspace is not found under it; the TFE shape names none, so there is nothing to compare.
//
// When there is no access to return, the response has been written and ok is false.
func (h *TeamWorkspaceAccessHandlerV2) accessFromRoute(c *gin.Context, userID uuid.UUID) (access *models.TeamWorkspaceAccess, ok bool) {
	accessIDStr, workspaceID := c.Param("id"), ""
	if scoped := c.Param("access_id"); scoped != "" {
		accessIDStr, workspaceID = scoped, c.Param("id")
	}

	accessID, err := uuid.Parse(accessIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid access ID format")
		return nil, false
	}

	access, err = h.teamRepo.GetWorkspaceAccessByID(accessID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return nil, false
	}

	if workspaceID != "" && access.WorkspaceID != workspaceID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return nil, false
	}
	if !accessRowVisible(c, h.rbacService, userID, &access.Team) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return nil, false
	}

	return access, true
}

// teamAccessReader decides whether the caller may read the team access of workspace: a caller
// who can manage teams may, as may anyone who can read the workspace. It returns what the caller
// sees of the organization's teams, which decides the rows shown (team_access_visibility.go). It
// writes the JSON:API error and returns false when refused.
func (h *TeamWorkspaceAccessHandlerV2) teamAccessReader(c *gin.Context, userID, orgID uuid.UUID, workspace *models.Workspace) (viewer teamViewer, ok bool) {
	ctx := c.Request.Context()
	if isTeamAdmin, err := h.rbacService.CheckOrgManageTeams(ctx, userID, orgID); err != nil || !isTeamAdmin {
		canRead, err := h.rbacService.CheckWorkspacePermission(ctx, userID, workspace.ID, rbac.PermissionWorkspaceRead, workspace.ProjectID)
		if err != nil || !canRead {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to read this workspace")
			return teamViewer{}, false
		}
	}
	viewer, err := newTeamViewer(ctx, h.rbacService, userID, orgID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team memberships")
		return teamViewer{}, false
	}
	return viewer, true
}

// Get retrieves a team workspace access by ID
// GET /api/v2/team-workspaces/:id (TFE-compatible)
// GET /api/v2/workspaces/:id/relationships/team-access/:access_id (legacy)
func (h *TeamWorkspaceAccessHandlerV2) Get(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Verify workspace exists and user has access
	workspace, err := h.workspaceRepo.GetByID(access.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, org.ID)
	if err != nil || !inOrg {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "You must be a member of this organization (via team membership)", "Team workspace access not found")
		return
	}
	// The same rule as the listing: a workspace the caller can read, and a team it may see.
	viewer, ok := h.teamAccessReader(c, user.ID, org.ID, workspace)
	if !ok {
		return
	}
	if !viewer.sees(&access.Team) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatTeamWorkspaceAccessResponse(access))
}

// Update updates team workspace access
// PATCH /api/v2/team-workspaces/:id (TFE-compatible)
// PATCH /api/v2/workspaces/:id/relationships/team-access/:access_id (legacy)
func (h *TeamWorkspaceAccessHandlerV2) Update(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Get workspace to get project ID
	workspace, err := h.workspaceRepo.GetByID(access.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Get organization for authorization check
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	var req UpdateTeamWorkspaceAccessRequestV2
	bindErr := c.ShouldBindJSON(&req)
	updated, err := h.teamRepo.WithContext(c.Request.Context()).EditWorkspaceAccess(access,
		func(tx *gorm.DB, current *models.TeamWorkspaceAccess) bool {
			permissions := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(tx),
				repository.NewTeamRepository(tx), repository.NewProjectRepository(tx))
			return applyTeamWorkspaceAccessPatch(c, permissions, user.ID, org.ID, workspace, current, req, bindErr)
		})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return
	}
	if err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not update team workspace access")
		return
	}
	if updated != nil {
		jsonapi.WriteDocument(c, http.StatusOK, formatTeamWorkspaceAccessResponse(updated))
	}
}

func applyTeamWorkspaceAccessPatch(c *gin.Context, permissions *rbac.Service, userID, orgID uuid.UUID,
	workspace *models.Workspace, access *models.TeamWorkspaceAccess, req UpdateTeamWorkspaceAccessRequestV2, bindErr error,
) bool {
	// Check if user has permission to manage teams (team workspace access requires team management permission)
	hasPermission, err := permissions.CheckOrgManageTeams(c.Request.Context(), userID, orgID)
	if err != nil || !hasPermission {
		apierror.RefuseInProject(c, permissions, userID, workspace.ProjectID, "Only organization admins can update team workspace access", "Team workspace access not found")
		return false
	}
	// Managing teams decides who is on one; what a team may do to a workspace is its administrators' call.
	admin, err := permissions.CheckWorkspaceAdminPermission(c.Request.Context(), userID, workspace.ID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !admin {
		apierror.RefuseInProject(c, permissions, userID, workspace.ProjectID, "Only administrators of this workspace can change a team's access to it", "Team workspace access not found")
		return false
	}

	if bindErr != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", bindErr.Error())
		return false
	}

	// Validate JSON:API format
	// TFE uses "team-workspaces" as the type, but we also accept "team-workspace-accesses" for backward compatibility
	if req.Data.Type != "team-workspaces" && req.Data.Type != "team-workspace-accesses" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'team-workspaces' or 'team-workspace-accesses'")
		return false
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, access.ID) {
		return false
	}

	// Validate: either access OR custom permissions, not both (unless access is "custom")
	attrs := req.Data.Attributes
	hasAccess := attrs.Access != nil && *attrs.Access != ""

	// Check if custom permissions are provided (top-level attributes, not nested)
	hasCustomPermissions := attrs.Runs != nil || attrs.Variables != nil || attrs.StateVersions != nil ||
		attrs.SentinelMocks != nil || attrs.WorkspaceLocking != nil || attrs.RunTasks != nil

	// When using custom permissions, provider sends access="custom" AND permission attributes
	isCustomAccess := hasAccess && *attrs.Access == "custom"

	if hasAccess && hasCustomPermissions && !isCustomAccess {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Cannot provide both 'access' and custom permission attributes unless access is 'custom'. Use either 'access' OR custom permission attributes")
		return false
	}

	// Update access level or custom permissions
	if hasAccess && !isCustomAccess {
		accessVal := *attrs.Access
		// Validate access level (excluding "custom" which is handled separately)
		if accessVal != "admin" && accessVal != "read" && accessVal != "plan" && accessVal != "write" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "access must be one of: admin, read, plan, write, custom")
			return false
		}
		// Clear custom permissions and set access
		access.Access = &accessVal
		access.Runs = nil
		access.Variables = nil
		access.StateVersions = nil
		access.SentinelMocks = nil
		access.WorkspaceLocking = nil
		access.RunTasks = nil
	} else if hasCustomPermissions || isCustomAccess {
		if access.Access != nil {
			if !isCustomAccess {
				jsonapi.WriteError(c, http.StatusConflict, "Conflict", "This grant has a fixed access level. Reopen the grant to see its current access.")
				return false
			}
			defaults := defaultTeamWorkspacePermissions()
			access.Runs = &defaults.Runs
			access.Variables = &defaults.Variables
			access.StateVersions = &defaults.StateVersions
			access.SentinelMocks = &defaults.SentinelMocks
			access.WorkspaceLocking = &defaults.WorkspaceLocking
			access.RunTasks = &defaults.RunTasks
		}

		// Parse custom permissions (top-level attributes)
		if attrs.Runs != nil {
			runsVal := *attrs.Runs
			if runsVal != "read" && runsVal != "plan" && runsVal != "apply" {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "runs must be one of: read, plan, apply")
				return false
			}
			access.Runs = &runsVal
		}

		if attrs.Variables != nil {
			variablesVal := *attrs.Variables
			if variablesVal != "none" && variablesVal != "read" && variablesVal != "write" {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "variables must be one of: none, read, write")
				return false
			}
			access.Variables = &variablesVal
		}

		if attrs.StateVersions != nil {
			stateVersionsVal := *attrs.StateVersions
			if stateVersionsVal != "none" && stateVersionsVal != "read" && stateVersionsVal != "read-outputs" && stateVersionsVal != "write" {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state-versions must be one of: none, read, read-outputs, write")
				return false
			}
			access.StateVersions = &stateVersionsVal
		}

		if attrs.SentinelMocks != nil {
			sentinelMocksVal := *attrs.SentinelMocks
			if sentinelMocksVal != "none" && sentinelMocksVal != "read" {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "sentinel-mocks must be one of: none, read")
				return false
			}
			access.SentinelMocks = &sentinelMocksVal
		}

		if attrs.WorkspaceLocking != nil {
			access.WorkspaceLocking = attrs.WorkspaceLocking
		}

		if attrs.RunTasks != nil {
			access.RunTasks = attrs.RunTasks
		}

		// Clear access level when using custom permissions
		access.Access = nil
	}

	return true
}

// Delete deletes team workspace access
// DELETE /api/v2/team-workspaces/:id (TFE-compatible)
// DELETE /api/v2/workspaces/:id/relationships/team-access/:access_id (legacy)
func (h *TeamWorkspaceAccessHandlerV2) Delete(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Get workspace to get project ID
	workspace, err := h.workspaceRepo.GetByID(access.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Get organization for authorization check
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Check if user has permission to manage teams (team workspace access requires team management permission)
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Only organization admins can delete team workspace access", "Team workspace access not found")
		return
	}
	// Managing teams decides who is on one; what a team may do to a workspace is its administrators' call.
	admin, err := h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !admin {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Only administrators of this workspace can change a team's access to it", "Team workspace access not found")
		return
	}

	if err := h.teamRepo.DeleteWorkspaceAccess(access.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete team workspace access")
		return
	}

	c.Status(http.StatusNoContent)
}
