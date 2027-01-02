// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/notification"
)

// NotificationConfigurationHandlerV2 serves the TFE-compatible workspace notification-configuration
// endpoints (tfe_notification_configuration). Delivery is handled by the orchestrator poll; this handler
// owns CRUD + the verify action.
type NotificationConfigurationHandlerV2 struct {
	repo          *repository.NotificationConfigurationRepository
	workspaceRepo *repository.WorkspaceRepository
	projectRepo   *repository.ProjectRepository
	orgRepo       *repository.OrganizationRepository
	teamRepo      *repository.TeamRepository
	authService   *auth.Service
	rbacService   *rbac.Service
	cryptoService *crypto.CryptoService
	notifier      *notification.Service
}

func NewNotificationConfigurationHandlerV2(
	repo *repository.NotificationConfigurationRepository,
	workspaceRepo *repository.WorkspaceRepository,
	projectRepo *repository.ProjectRepository,
	orgRepo *repository.OrganizationRepository,
	teamRepo *repository.TeamRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	cryptoService *crypto.CryptoService,
	notifier *notification.Service,
) *NotificationConfigurationHandlerV2 {
	return &NotificationConfigurationHandlerV2{
		repo:          repo,
		workspaceRepo: workspaceRepo,
		projectRepo:   projectRepo,
		orgRepo:       orgRepo,
		teamRepo:      teamRepo,
		authService:   authService,
		rbacService:   rbacService,
		cryptoService: cryptoService,
		notifier:      notifier,
	}
}

func ncError(c *gin.Context, status int, title, detail string) {
	jsonapi.WriteError(c, status, title, detail)
}

func validateNotificationName(c *gin.Context, name *string) bool {
	if name != nil && utf8.RuneCountInString(*name) > 255 {
		jsonapi.WriteAttributeError(c, "Invalid Attribute", "name", "name must be at most 255 characters")
		return false
	}
	return true
}

// ncRequest is the JSON:API create/update body (type: notification-configurations).
type ncRequest struct {
	Data notificationConfigurationData `json:"data"`
}

type notificationConfigurationData struct {
	Type       string `json:"type"`
	Attributes struct {
		Name            *string  `json:"name"`
		DestinationType *string  `json:"destination-type"`
		URL             *string  `json:"url"`
		Token           *string  `json:"token"`
		Enabled         *bool    `json:"enabled"`
		Triggers        []string `json:"triggers"`
		EmailAddresses  []string `json:"email-addresses"`
	} `json:"attributes"`
}

type updateNotificationConfigurationRequest struct {
	Data struct {
		notificationConfigurationData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data"`
}

// formatNotificationConfig renders a config with the destination visible to its caller.
func (h *NotificationConfigurationHandlerV2) formatNotificationConfig(nc *models.NotificationConfiguration, showDestination bool) jsonapi.Resource[NotificationConfigAttributes] {
	destination, err := models.OpenNotificationURL(h.cryptoService, nc.URL)
	if err != nil {
		logger.Warnf("Opening the URL of notification configuration %s: %v", nc.ID, err)
		destination = "***"
	} else if !showDestination && destination != "" {
		parsed, err := url.Parse(destination)
		destination = "***"
		if err == nil && parsed.Host != "" && (parsed.Scheme == "https" || parsed.Scheme == "http") {
			destination = parsed.Scheme + "://" + parsed.Host + "/***"
		}
	}
	triggers := []string(nc.Triggers)
	if triggers == nil {
		triggers = []string{}
	}
	emails := []string(nc.EmailAddresses)
	if emails == nil {
		emails = []string{}
	}
	// subscribable is polymorphic: the workspace, project or team the config is bound to. Every scope
	// MUST have a branch here: an unhandled one emits "subscribable": null, a valid-looking 200 that
	// silently breaks the provider round-trip rather than failing loudly.
	var subscribable *jsonapi.Relationship
	switch {
	case nc.WorkspaceID != nil:
		r := jsonapi.ToOne(*nc.WorkspaceID, "workspaces")
		subscribable = &r
	case nc.ProjectID != nil:
		r := jsonapi.ToOne(nc.ProjectID.String(), "projects")
		subscribable = &r
	case nc.TeamID != nil:
		r := jsonapi.ToOne(nc.TeamID.String(), "teams")
		subscribable = &r
	}
	return jsonapi.Resource[NotificationConfigAttributes]{
		ID:   nc.ID,
		Type: "notification-configurations",
		Attributes: NotificationConfigAttributes{
			Name:            nc.Name,
			DestinationType: string(nc.Destination),
			URL:             destination,
			Enabled:         nc.Enabled,
			Triggers:        triggers,
			EmailAddresses:  emails,
			CreatedAt:       jsonapi.FormatTime(nc.CreatedAt),
			UpdatedAt:       jsonapi.FormatTime(nc.UpdatedAt),
		},
		Relationships: NotificationConfigRelationships{Subscribable: subscribable},
	}
}

// authWorkspace loads a workspace and checks the caller's permission: read access to see its
// configurations, and admin access to manage them, as for the workspace's other settings. notFound is
// the answer for one that does not exist to the caller, as in authTeamAs.
func (h *NotificationConfigurationHandlerV2) authWorkspace(c *gin.Context, workspaceID string, write bool, notFound string) (*models.Workspace, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		ncError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	ws, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		ncError(c, http.StatusNotFound, "Not Found", notFound)
		return nil, false
	}
	var ok bool
	if write {
		ok, err = h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, ws.ID, ws.ProjectID)
	} else {
		ok, err = h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, ws.ID, rbac.PermissionWorkspaceRead, ws.ProjectID)
	}
	if err != nil || !ok {
		apierror.RefuseInProject(c, h.rbacService, user.ID, ws.ProjectID, "You do not have permission to manage this workspace's notifications", notFound)
		return nil, false
	}
	return ws, true
}

// applyAttributes copies the attributes a request carries onto a config, encrypting the token, and
// leaves the rest as they are. On create that means an absent `enabled` stays false, which is the
// default the TFE API documents for the attribute (go-tfe refuses to send a create without it, and
// the tfe provider's own default is false).
func (h *NotificationConfigurationHandlerV2) applyAttributes(nc *models.NotificationConfiguration, data *notificationConfigurationData) error {
	a := data.Attributes
	if a.Name != nil {
		nc.Name = *a.Name
	}
	if a.DestinationType != nil {
		nc.Destination = models.NotificationDestinationType(*a.DestinationType)
	}
	if a.URL != nil {
		sealed, err := models.SealNotificationURL(h.cryptoService, *a.URL)
		if err != nil {
			return fmt.Errorf("sealing the notification destination: %w", err)
		}
		nc.URL = sealed
	}
	if a.Triggers != nil && !sameNotificationTriggers(nc.Triggers, a.Triggers) {
		nc.Triggers = models.StringArray(a.Triggers)
	}
	if a.EmailAddresses != nil {
		nc.EmailAddresses = models.StringArray(a.EmailAddresses)
	}
	if a.Enabled != nil {
		nc.Enabled = *a.Enabled
	}
	// Token is write-only: encrypt when provided; leave untouched on update when omitted.
	if a.Token != nil && *a.Token != "" {
		if h.cryptoService == nil {
			return errors.New("token encryption unavailable")
		}
		enc, err := h.cryptoService.Encrypt(*a.Token)
		if err != nil {
			return err
		}
		nc.Token = enc
	}
	return nil
}

// Delivery matches triggers by membership. Keep the saved order for equivalent requests.
func sameNotificationTriggers(stored, requested []string) bool {
	if slices.Equal(stored, requested) {
		return true
	}
	stored, requested = slices.Clone(stored), slices.Clone(requested)
	slices.Sort(stored)
	slices.Sort(requested)
	return slices.Equal(slices.Compact(stored), slices.Compact(requested))
}

// Create handles POST /workspaces/:id/notification-configurations
func (h *NotificationConfigurationHandlerV2) Create(c *gin.Context) {
	ws, ok := h.authWorkspace(c, c.Param("id"), true, "Workspace not found")
	if !ok {
		return
	}
	nc, ok := h.buildFromRequest(c)
	if !ok {
		return
	}
	nc.WorkspaceID = &ws.ID
	h.createAndRespond(c, nc)
}

// CreateForProject handles POST /projects/:id/notification-configurations
func (h *NotificationConfigurationHandlerV2) CreateForProject(c *gin.Context) {
	project, ok := h.authProject(c, true)
	if !ok {
		return
	}
	nc, ok := h.buildFromRequest(c)
	if !ok {
		return
	}
	nc.ProjectID = &project.ID
	h.createAndRespond(c, nc)
}

// CreateForTeam handles POST /teams/:id/notification-configurations
// (tfe_team_notification_configuration). Its only meaningful trigger is change_request:created.
func (h *NotificationConfigurationHandlerV2) CreateForTeam(c *gin.Context) {
	team, ok := h.authTeam(c, true)
	if !ok {
		return
	}
	nc, ok := h.buildFromRequest(c)
	if !ok {
		return
	}
	nc.TeamID = &team.ID
	h.createAndRespond(c, nc)
}

// buildFromRequest parses + validates the create body into a new (scope-less) config.
func (h *NotificationConfigurationHandlerV2) buildFromRequest(c *gin.Context) (*models.NotificationConfiguration, bool) {
	var req ncRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		ncError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return nil, false
	}
	if req.Data.Attributes.Name == nil || *req.Data.Attributes.Name == "" {
		ncError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "name is required")
		return nil, false
	}
	if !validateNotificationName(c, req.Data.Attributes.Name) {
		return nil, false
	}
	if req.Data.Attributes.DestinationType == nil {
		ncError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "destination-type is required")
		return nil, false
	}
	if refuseUnusableNotificationURL(c, &req.Data) {
		return nil, false
	}
	nc := &models.NotificationConfiguration{}
	if err := h.applyAttributes(nc, &req.Data); err != nil {
		ncError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to prepare notification configuration")
		return nil, false
	}
	return nc, true
}

// refuseUnusableNotificationURL answers a request whose url no delivery could be sent to. An empty
// url clears the destination.
func refuseUnusableNotificationURL(c *gin.Context, data *notificationConfigurationData) bool {
	u := data.Attributes.URL
	if u == nil || *u == "" || validTaskURL(*u) {
		return false
	}
	jsonapi.WriteAttributeError(c, "Invalid Attribute", "url", "url must be an http or https address")
	return true
}

func validateRunEmailRecipients(c *gin.Context, nc *models.NotificationConfiguration) bool {
	if nc.Destination == models.NotificationDestinationEmail && nc.TeamID == nil {
		if _, err := notification.RunEmailRecipients(nc.EmailAddresses); err != nil {
			ncError(c, http.StatusUnprocessableEntity, "Invalid Attribute", err.Error())
			return false
		}
	}
	return true
}

func (h *NotificationConfigurationHandlerV2) createAndRespond(c *gin.Context, nc *models.NotificationConfiguration) {
	if !validateRunEmailRecipients(c, nc) {
		return
	}
	if err := h.repo.Create(nc); err != nil {
		ncError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create notification configuration")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	jsonapi.WriteDocument(c, http.StatusCreated, h.formatNotificationConfig(nc, true))
}

// List handles GET /workspaces/:id/notification-configurations
func (h *NotificationConfigurationHandlerV2) List(c *gin.Context) {
	ws, ok := h.authWorkspace(c, c.Param("id"), false, "Workspace not found")
	if !ok {
		return
	}
	configs, err := h.repo.ListByWorkspace(ws.ID)
	h.respondList(c, configs, err)
}

// ListForProject handles GET /projects/:id/notification-configurations
func (h *NotificationConfigurationHandlerV2) ListForProject(c *gin.Context) {
	project, ok := h.authProject(c, false)
	if !ok {
		return
	}
	configs, err := h.repo.ListByProject(project.ID)
	h.respondList(c, configs, err)
}

// ListForTeam handles GET /teams/:id/notification-configurations
func (h *NotificationConfigurationHandlerV2) ListForTeam(c *gin.Context) {
	team, ok := h.authTeam(c, false)
	if !ok {
		return
	}
	configs, err := h.repo.ListByTeam(team.ID)
	h.respondList(c, configs, err)
}

func (h *NotificationConfigurationHandlerV2) respondList(c *gin.Context, configs []models.NotificationConfiguration, err error) {
	if err != nil {
		ncError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list notification configurations")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	showDestination := len(configs) > 0 && h.mayReadDestination(c, &configs[0])
	data := make([]jsonapi.Resource[NotificationConfigAttributes], 0, len(configs))
	for i := range configs {
		data = append(data, h.formatNotificationConfig(&configs[i], showDestination))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// authProject loads the project named by :id and checks the caller's permission (org-manage-projects for
// write, read access to the project for read), mirroring the project tag-bindings handler.
func (h *NotificationConfigurationHandlerV2) authProject(c *gin.Context, write bool) (*models.Project, bool) {
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		ncError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
		return nil, false
	}
	return h.authProjectByID(c, projectID, write, "Project not found")
}

func (h *NotificationConfigurationHandlerV2) authProjectByID(c *gin.Context, projectID uuid.UUID, write bool, notFound string) (*models.Project, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		ncError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		ncError(c, http.StatusNotFound, "Not Found", notFound)
		return nil, false
	}
	if write {
		ok, err := h.rbacService.CheckOrgManageProjects(c.Request.Context(), user.ID, project.OrganizationID)
		if err != nil || !ok {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to manage this project's notifications", notFound)
			return nil, false
		}
	} else {
		ok, err := h.rbacService.CheckResourcePermission(c.Request.Context(), user.ID,
			rbac.ResourceTypeProject, project.ID.String(), rbac.PermissionProjectRead, &project.ID)
		if err != nil || !ok {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to read this project", notFound)
			return nil, false
		}
	}
	return project, true
}

// authTeam loads the team named by :id and checks the caller's permission.
func (h *NotificationConfigurationHandlerV2) authTeam(c *gin.Context, write bool) (*models.Team, bool) {
	teamID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		ncError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID")
		return nil, false
	}
	return h.authTeamByID(c, teamID, write)
}

// authTeamByID mirrors authProjectByID's asymmetry: managing a team's notifications is an org-admin
// action (org:manage-teams), while reading them only requires membership of the organization.
func (h *NotificationConfigurationHandlerV2) authTeamByID(c *gin.Context, teamID uuid.UUID, write bool) (*models.Team, bool) {
	return h.authTeamAs(c, teamID, write, "Team not found")
}

// authTeamAs is authTeamByID with the answer for a team that does not exist to the caller: the
// team's own for a route that names the team, the configuration's for one that names a
// configuration of it, so that route says no more than it does for an id that names nothing.
func (h *NotificationConfigurationHandlerV2) authTeamAs(c *gin.Context, teamID uuid.UUID, write bool, notFound string) (*models.Team, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		ncError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	team, err := h.teamRepo.GetByID(teamID)
	if err != nil {
		ncError(c, http.StatusNotFound, "Not Found", notFound)
		return nil, false
	}
	// A team the caller does not see is answered as a team that does not exist, so its
	// notification settings are neither read nor changed through its id (team visibility rule).
	// A key scoped to a project acts within that project, and a team's notification settings are no
	// part of one: to such a key they do not exist, whatever its owner sees.
	if rbac.ProjectScoped(c.Request.Context()) {
		ncError(c, http.StatusNotFound, "Not Found", notFound)
		return nil, false
	}
	// One whose visibility could not be decided is answered the same way, and logged.
	sees, err := h.rbacService.SeesTeam(c.Request.Context(), user.ID, team)
	if err != nil {
		logger.Warnf("team notifications: deciding whether user %s sees team %s failed: %v", user.ID, team.ID, err)
	}
	if err != nil || !sees {
		ncError(c, http.StatusNotFound, "Not Found", notFound)
		return nil, false
	}
	if write {
		ok, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, team.OrganizationID)
		if err != nil || !ok {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, team.OrganizationID, "You do not have permission to manage this team's notifications", notFound)
			return nil, false
		}
	} else {
		inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, team.OrganizationID)
		if err != nil || !inOrg {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, team.OrganizationID, "You must be a member of this organization", notFound)
			return nil, false
		}
	}
	return team, true
}

// loadForCaller loads a config by id and authorizes the caller against its scope (workspace, project or
// team).
func (h *NotificationConfigurationHandlerV2) loadForCaller(c *gin.Context, write bool) (*models.NotificationConfiguration, bool) {
	nc, err := h.repo.GetByID(c.Param("id"))
	if err != nil {
		ncError(c, http.StatusNotFound, "Not Found", "Notification configuration not found")
		return nil, false
	}
	switch {
	case nc.WorkspaceID != nil:
		if _, ok := h.authWorkspace(c, *nc.WorkspaceID, write, "Notification configuration not found"); !ok {
			return nil, false
		}
	case nc.ProjectID != nil:
		if _, ok := h.authProjectByID(c, *nc.ProjectID, write, "Notification configuration not found"); !ok {
			return nil, false
		}
	case nc.TeamID != nil:
		if _, ok := h.authTeamAs(c, *nc.TeamID, write, "Notification configuration not found"); !ok {
			return nil, false
		}
	default:
		ncError(c, http.StatusInternalServerError, "Internal Server Error", "Notification configuration has no scope")
		return nil, false
	}
	return nc, true
}

// mayReadDestination checks the permission needed to change this subscription, after the caller
// has been authorized to read it. The org wall would also have to allow a write with this key.
func (h *NotificationConfigurationHandlerV2) mayReadDestination(c *gin.Context, nc *models.NotificationConfiguration) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		return false
	}
	ctx := rbac.DescribingChange(c.Request.Context())
	switch {
	case nc.WorkspaceID != nil:
		ws, err := h.workspaceRepo.GetByID(*nc.WorkspaceID)
		if err != nil || !middleware.TokenMayWriteOrg(c, ws.Project.OrganizationID) {
			return false
		}
		ok, err := h.rbacService.CheckWorkspaceAdminPermission(ctx, user.ID, ws.ID, ws.ProjectID)
		return ok && err == nil
	case nc.ProjectID != nil:
		project, err := h.projectRepo.GetByID(*nc.ProjectID)
		if err != nil || !middleware.TokenMayWriteOrg(c, project.OrganizationID) {
			return false
		}
		ok, err := h.rbacService.CheckOrgManageProjects(ctx, user.ID, project.OrganizationID)
		return ok && err == nil
	case nc.TeamID != nil:
		team, err := h.teamRepo.GetByID(*nc.TeamID)
		if err != nil || !middleware.TokenMayWriteOrg(c, team.OrganizationID) {
			return false
		}
		ok, err := h.rbacService.CheckOrgManageTeams(ctx, user.ID, team.OrganizationID)
		return ok && err == nil
	default:
		return false
	}
}

// Read handles GET /notification-configurations/:id
func (h *NotificationConfigurationHandlerV2) Read(c *gin.Context) {
	nc, ok := h.loadForCaller(c, false)
	if !ok {
		return
	}
	c.Header("Cache-Control", "private, no-store")
	jsonapi.WriteDocument(c, http.StatusOK, h.formatNotificationConfig(nc, h.mayReadDestination(c, nc)))
}

// Update handles PATCH /notification-configurations/:id
func (h *NotificationConfigurationHandlerV2) Update(c *gin.Context) {
	nc, ok := h.loadForCaller(c, true)
	if !ok {
		return
	}
	var req updateNotificationConfigurationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		ncError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, nc.ID, "resource") {
		return
	}
	if !validateNotificationName(c, req.Data.Attributes.Name) {
		return
	}
	if refuseUnusableNotificationURL(c, &req.Data.notificationConfigurationData) {
		return
	}
	loaded := *nc
	if err := h.applyAttributes(nc, &req.Data.notificationConfigurationData); err != nil {
		ncError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to prepare notification configuration")
		return
	}
	if !validateRunEmailRecipients(c, nc) {
		return
	}
	if err := h.repo.Update(&loaded, nc, h.cryptoService); err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		ncError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update notification configuration")
		return
	}
	c.Header("Cache-Control", "private, no-store")
	jsonapi.WriteDocument(c, http.StatusOK, h.formatNotificationConfig(nc, true))
}

// Delete handles DELETE /notification-configurations/:id
func (h *NotificationConfigurationHandlerV2) Delete(c *gin.Context) {
	nc, ok := h.loadForCaller(c, true)
	if !ok {
		return
	}
	if err := h.repo.Delete(nc.ID); err != nil {
		ncError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete notification configuration")
		return
	}
	c.Status(http.StatusNoContent)
}

// Verify handles POST /notification-configurations/:id/actions/verify (sends a test delivery).
func (h *NotificationConfigurationHandlerV2) Verify(c *gin.Context) {
	nc, ok := h.loadForCaller(c, true)
	if !ok {
		return
	}
	rc := notification.RunContext{
		RunID:         "run-verify",
		WorkspaceName: "verify",
		Status:        models.RunStatusPending,
		Operation:     models.RunOperationPlanAndApply,
		Message:       "Verification notification from Stackweaver",
		UpdatedAt:     time.Now(),
	}
	// Fill scope/org names best-effort for the payload.
	switch {
	case nc.WorkspaceID != nil:
		if ws, err := h.workspaceRepo.GetByID(*nc.WorkspaceID); err == nil {
			rc.WorkspaceID = ws.ID
			rc.WorkspaceName = ws.Name
			rc.Organization = ws.Project.Organization.Name
			rc.OrganizationID = ws.Project.OrganizationID
		}
	case nc.ProjectID != nil:
		if p, err := h.projectRepo.GetByID(*nc.ProjectID); err == nil {
			rc.ProjectID = p.ID
			rc.WorkspaceName = p.Name
			rc.Organization = p.Organization.Name
			rc.OrganizationID = p.OrganizationID
		}
	case nc.TeamID != nil:
		// A team config has no workspace of its own; the notifier turns this into a synthetic
		// change-request event, so only the org name is meaningful here.
		if team, err := h.teamRepo.GetByID(*nc.TeamID); err == nil {
			rc.WorkspaceName = team.Name
			if org, oerr := h.orgRepo.GetByID(team.OrganizationID); oerr == nil {
				rc.Organization = org.Name
			}
		}
	}
	if err := h.notifier.Verify(c.Request.Context(), nc, rc); err != nil {
		if errors.Is(err, notification.ErrRunEmailBudgetExhausted) {
			ncError(c, http.StatusTooManyRequests, "Too Many Requests", err.Error())
			return
		}
		ncError(c, http.StatusBadGateway, "Delivery Failed", err.Error())
		return
	}
	c.Header("Cache-Control", "private, no-store")
	jsonapi.WriteDocument(c, http.StatusOK, h.formatNotificationConfig(nc, true))
}
