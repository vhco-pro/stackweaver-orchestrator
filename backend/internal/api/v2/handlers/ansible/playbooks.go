// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	vcs "github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// PlaybookHandler handles Ansible playbook API endpoints
type PlaybookHandler struct {
	playbookRepo *repository.AnsiblePlaybookRepository
	templateRepo *repository.AnsibleJobTemplateRepository
	jobRepo      *repository.AnsibleJobRepository
	scheduleRepo *repository.AnsibleScheduleRepository
	projectRepo  *repository.ProjectRepository
	orgRepo      *repository.OrganizationRepository
	authService  *auth.Service
	rbacService  *rbac.Service
	// workItems creates the playbook's snapshot syncs as work items (#933, D2).
	workItems         *ansible.WorkItemService
	vcsRegistry       *vcs.ProviderRegistry
	vcsConnectionRepo *repository.VCSConnectionRepository
	levelRefs         *levelrefs.Checker
	// credentialRepo backs the template multi-credential endpoints (wired via
	// SetCredentialRepo).
	credentialRepo *repository.AnsibleCredentialRepository
	// agentPoolRepo backs the agent pool org-ownership check on template
	// create/update (wired via SetAgentPoolRepo).
	agentPoolRepo *repository.AgentPoolRepository
	// jobService owns the rule about what a job template may name
	// (JobService.CheckTemplateReferents): it is what later launches the template.
	jobService *ansible.JobService
	// providers resolves a connection's VCS provider for the playbook file listing. It is the
	// registry in production; a test serves a fixed listing through it.
	providers providerSource
	// snapshots is the object storage the published playbook snapshots are read from.
	snapshots storage.Client
}

// providerSource is the one method of vcs.ProviderRegistry the playbook file listing calls,
// declared where it is used so a test can stand in for the provider.
type providerSource interface {
	GetProvider(conn *models.VCSConnection) (vcs.ProviderService, error)
}

// NewPlaybookHandler creates a new playbook handler
func NewPlaybookHandler(
	playbookRepo *repository.AnsiblePlaybookRepository,
	templateRepo *repository.AnsibleJobTemplateRepository,
	jobRepo *repository.AnsibleJobRepository,
	scheduleRepo *repository.AnsibleScheduleRepository,
	projectRepo *repository.ProjectRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	workItems *ansible.WorkItemService,
	vcsRegistry *vcs.ProviderRegistry,
	vcsConnectionRepo *repository.VCSConnectionRepository,
	jobService *ansible.JobService,
) *PlaybookHandler {
	h := &PlaybookHandler{
		jobService:        jobService,
		playbookRepo:      playbookRepo,
		templateRepo:      templateRepo,
		jobRepo:           jobRepo,
		scheduleRepo:      scheduleRepo,
		projectRepo:       projectRepo,
		orgRepo:           orgRepo,
		authService:       authService,
		rbacService:       rbacService,
		workItems:         workItems,
		vcsRegistry:       vcsRegistry,
		vcsConnectionRepo: vcsConnectionRepo,
	}
	if vcsRegistry != nil {
		h.providers = vcsRegistry
	}
	return h
}

// SetAgentPoolRepo wires the agent pool repository used to verify pool
// ownership on template create/update.
func (h *PlaybookHandler) SetAgentPoolRepo(repo *repository.AgentPoolRepository) {
	h.agentPoolRepo = repo
}

// validateAgentPoolInOrg verifies the referenced agent pool belongs to orgID -
// a template carrying another org's pool would route every launch (manual,
// scheduled, webhook, workflow) onto that org's self-hosted runners. Writes a
// 400 response and returns false when the pool is missing or foreign.
func (h *PlaybookHandler) validateAgentPoolInOrg(c *gin.Context, poolID, orgID uuid.UUID) bool {
	if h.agentPoolRepo == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Agent pool validation unavailable")
		return false
	}
	pool, err := h.agentPoolRepo.GetCustomerByID(poolID, false)
	if err != nil || pool.OrganizationID != orgID {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Agent pool not found in this organization")
		return false
	}
	return true
}

// normalizeSourceMode validates the requested playbook source mode, defaulting to
// "cached" for empty or unrecognized values.
func normalizeSourceMode(mode string) string {
	if mode == models.PlaybookSourceModeFresh {
		return models.PlaybookSourceModeFresh
	}
	return models.PlaybookSourceModeCached
}

// normalizeJobSliceCount clamps the slice count to [1, 50] - AWX warns that
// very high node counts degrade the scheduler.
func normalizeJobSliceCount(n int) int {
	if n < 1 {
		return 1
	}
	if n > 50 {
		return 50
	}
	return n
}

// generateHostConfigKey returns a random 32-hex-char provisioning callback key.
func generateHostConfigKey() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// maybeRegisterADOWebhook registers Azure DevOps service hook subscriptions for a specific repo
// in a background goroutine (vcs.RegisterRepoWebhooksInBackground). A registration it cannot make,
// such as one without STACKWEAVER_WEBHOOK_BASE_URL, is logged as a warning.
//
// It takes the connection, not its identifier: the registration is made with the connection's
// token, so the caller hands over a connection it has already held to the playbook's
// organization (vcsConnectionAccepted, storedVCSConnection, resolveDiscoveryContext).
func (h *PlaybookHandler) maybeRegisterADOWebhook(conn *models.VCSConnection, repoPath string) {
	vcs.RegisterRepoWebhooksInBackground(h.vcsRegistry, conn, repoPath, "playbook")
}

// vcsConnectionAccepted loads the VCS connection a playbook of the project is about to name, and
// answers the request when the playbook may not name it. It reports whether the handler may go
// on to store the identifier.
//
// The rule is ansible.PlaybookVCSConnection, the one every later use of the stored identifier
// applies again. A connection of another organization gets the same 400 as one that does not
// exist.
func (h *PlaybookHandler) vcsConnectionAccepted(c *gin.Context, projectID, connectionID uuid.UUID) (*models.VCSConnection, bool) {
	if h.vcsConnectionRepo == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "VCS connection validation unavailable")
		return nil, false
	}
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(c.Request.Context())
	conn, err := ansible.PlaybookVCSConnection(scope, projectID, connectionID)
	if !referentsAccepted(c, err, "Failed to check the VCS connection") {
		return nil, false
	}
	return conn, true
}

// storedVCSConnection loads the connection a stored playbook names, for a use that follows a
// write which did not change it. It is nil when the playbook names none or names one outside its
// organization, which a row stored before the write path checked may.
func (h *PlaybookHandler) storedVCSConnection(ctx context.Context, playbook *models.AnsiblePlaybook) *models.VCSConnection {
	if playbook.VCSConnectionID == nil || h.vcsConnectionRepo == nil {
		return nil
	}
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx)
	conn, err := ansible.PlaybookVCSConnection(scope, playbook.ProjectID, *playbook.VCSConnectionID)
	if err != nil {
		return nil
	}
	return conn
}

// CreatePlaybookRequest represents the request to create a playbook
type CreatePlaybookRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name          string `json:"name"`
			Description   string `json:"description"`
			VCSRepository string `json:"vcs-repository"` // Repository full name (e.g., "owner/repo")
			VCSBranch     string `json:"vcs-branch"`     // Branch to use (defaults to "main")
			PlaybookPath  string `json:"playbook-path"`  // Path to playbook file in repo
			SourceMode    string `json:"source-mode"`    // "cached" (default) or "fresh"
		} `json:"attributes"`
		Relationships struct {
			Project struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project,omitempty"`
			VCSConnection struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"vcs-connection,omitempty"`
		} `json:"relationships"`
	} `json:"data"`
}

// UpdatePlaybookRequest represents the request to update a playbook
type UpdatePlaybookRequest struct {
	Data struct {
		Type       string `json:"type"`
		ID         string `json:"id"`
		Attributes struct {
			Name          *string `json:"name,omitempty"`
			Description   *string `json:"description,omitempty"`
			VCSRepository *string `json:"vcs-repository,omitempty"`
			VCSBranch     *string `json:"vcs-branch,omitempty"`
			PlaybookPath  *string `json:"playbook-path,omitempty"`
			SourceMode    *string `json:"source-mode,omitempty"`
		} `json:"attributes"`
		Relationships struct {
			VCSConnection struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"vcs-connection,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data"`
}

// CreateJobTemplateRequest represents the request to create a job template
type CreateJobTemplateRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name            string                    `json:"name"`
			Description     string                    `json:"description"`
			ExtraVars       models.InventoryVariables `json:"extra-vars"`
			Limit           string                    `json:"limit"`
			Tags            string                    `json:"tags"`
			SkipTags        string                    `json:"skip-tags"`
			Verbosity       int                       `json:"verbosity"`
			Forks           int                       `json:"forks"`
			BecomeEnabled   bool                      `json:"become-enabled"`
			DiffMode        bool                      `json:"diff-mode"`
			ScheduleEnabled bool                      `json:"schedule-enabled"`
			ScheduleCron    string                    `json:"schedule-cron"`
			// Lifecycle controls; Enabled is a pointer so an omitted field keeps
			// the default (enabled) without a zero-value footgun.
			Enabled           *bool `json:"enabled"`
			TimeoutSeconds    int   `json:"timeout-seconds"`
			AllowSimultaneous bool  `json:"allow-simultaneous"`
			RetentionDays     *int  `json:"retention-days"`
			JobSliceCount     int   `json:"job-slice-count"`
			// The template's run image and identity binding (#933, D6, D8); empty inherits.
			RunImageID        *string `json:"run-image-id"`
			IdentityBindingID *string `json:"identity-binding-id"`
		} `json:"attributes"`
		Relationships struct {
			Project struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project,omitempty"`
			Playbook struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"playbook"`
			Inventory struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"inventory"`
			// Credentials is the template's credential set (AWX-style: at most one
			// per type, vault credentials may repeat with distinct vault IDs).
			// Omitting it on update leaves the set untouched; sending an empty
			// array clears it.
			Credentials struct {
				Data []struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"credentials,omitempty"`
			AgentPool struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"agent-pool,omitempty"`
		} `json:"relationships"`
	} `json:"data"`
}

// UpdateJobTemplateRequest represents the request to update a job template
type UpdateJobTemplateRequest struct {
	Data struct {
		Type       string `json:"type"`
		ID         string `json:"id"`
		Attributes struct {
			Name              *string                    `json:"name,omitempty"`
			Description       *string                    `json:"description,omitempty"`
			ExtraVars         *models.InventoryVariables `json:"extra-vars,omitempty"`
			Limit             *string                    `json:"limit,omitempty"`
			Tags              *string                    `json:"tags,omitempty"`
			SkipTags          *string                    `json:"skip-tags,omitempty"`
			Verbosity         *int                       `json:"verbosity,omitempty"`
			Forks             *int                       `json:"forks,omitempty"`
			BecomeEnabled     *bool                      `json:"become-enabled,omitempty"`
			DiffMode          *bool                      `json:"diff-mode,omitempty"`
			ScheduleEnabled   *bool                      `json:"schedule-enabled,omitempty"`
			ScheduleCron      *string                    `json:"schedule-cron,omitempty"`
			Enabled           *bool                      `json:"enabled,omitempty"`
			TimeoutSeconds    *int                       `json:"timeout-seconds,omitempty"`
			RunImageID        *string                    `json:"run-image-id,omitempty"`
			IdentityBindingID *string                    `json:"identity-binding-id,omitempty"`
			AllowSimultaneous *bool                      `json:"allow-simultaneous,omitempty"`
			// A negative value clears the override (inherit the org setting).
			RetentionDays   *int  `json:"retention-days,omitempty"`
			JobSliceCount   *int  `json:"job-slice-count,omitempty"`
			AllowCallbacks  *bool `json:"allow-callbacks,omitempty"`
			LaunchOnWebhook *bool `json:"launch-on-webhook,omitempty"`
		} `json:"attributes"`
		Relationships struct {
			Playbook struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"playbook,omitempty"`
			Inventory struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"inventory,omitempty"`
			// Credentials is the template's credential set (AWX-style: at most one
			// per type, vault credentials may repeat with distinct vault IDs).
			// Omitting it on update leaves the set untouched; sending an empty
			// array clears it.
			Credentials struct {
				Data []struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"credentials,omitempty"`
			AgentPool struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"agent-pool,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data"`
}

// ListPlaybooks lists all playbooks for a project
// GET /api/v2/projects/:id/ansible/playbooks
func (h *PlaybookHandler) ListPlaybooks(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
		return
	}

	// RBAC: check project-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		"",
		rbac.PermissionAnsiblePlaybookRead,
		&projectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list playbooks in this project")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	playbooks, total, err := h.playbookRepo.ListByProject(projectID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list playbooks")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, h.playbooksResponse(c.Request.Context(), playbooks), jsonapi.NewPaginationMeta(page, perPage, total))
}

// ListPlaybooksByOrganization lists all playbooks for an organization
// GET /api/v2/organizations/:name/ansible/playbooks
func (h *PlaybookHandler) ListPlaybooksByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// RBAC: check org-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list playbooks in this organization")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	playbooks, total, err := h.playbookRepo.ListByOrganization(org.ID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list playbooks")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, h.playbooksResponse(c.Request.Context(), playbooks), jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetPlaybook retrieves a playbook by ID
// GET /api/v2/ansible/playbooks/:id
func (h *PlaybookHandler) GetPlaybook(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	playbook, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	}

	// RBAC: check resource-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		playbook.ID.String(),
		rbac.PermissionAnsiblePlaybookRead,
		&playbook.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to view this playbook")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, h.playbookResponse(c.Request.Context(), playbook))
}

// CreatePlaybookByOrganization creates a new playbook (org-scoped, TFE-compatible pattern)
// POST /api/v2/organizations/:name/ansible/playbooks
func (h *PlaybookHandler) CreatePlaybookByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// RBAC: check org-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create playbooks in this organization")
		return
	}

	var req CreatePlaybookRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Determine project ID - from request body or default to first project in org
	var projectID uuid.UUID
	if req.Data.Relationships.Project.Data != nil && req.Data.Relationships.Project.Data.ID != "" {
		pid, err := uuid.Parse(req.Data.Relationships.Project.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
			return
		}
		// Validate project belongs to organization
		project, err := h.projectRepo.GetByID(pid)
		if err != nil || project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found or does not belong to this organization")
			return
		}
		projectID = pid
	} else {
		// Use first project in organization (TFE-compatible behavior)
		projects, _, err := h.projectRepo.ListByOrganization(org.ID, 1, 0)
		if err != nil || len(projects) == 0 {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Organization must have at least one project to create playbooks")
			return
		}
		projectID = projects[0].ID
	}

	playbook := &models.AnsiblePlaybook{
		ProjectID:     projectID,
		Name:          req.Data.Attributes.Name,
		Description:   req.Data.Attributes.Description,
		VCSRepository: req.Data.Attributes.VCSRepository,
		VCSBranch:     req.Data.Attributes.VCSBranch,
		PlaybookPath:  req.Data.Attributes.PlaybookPath,
		SourceMode:    normalizeSourceMode(req.Data.Attributes.SourceMode),
	}

	if playbook.PlaybookPath == "" {
		playbook.PlaybookPath = "site.yml"
	}
	if playbook.VCSBranch == "" {
		playbook.VCSBranch = "main"
	}

	// Parse VCS connection ID (required for playbook creation). The connection must belong to
	// the playbook's organization: everything that later syncs or runs the playbook clones
	// with it.
	var vcsConn *models.VCSConnection
	if req.Data.Relationships.VCSConnection.Data != nil {
		vid, err := uuid.Parse(req.Data.Relationships.VCSConnection.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
			return
		}
		conn, ok := h.vcsConnectionAccepted(c, projectID, vid)
		if !ok {
			return
		}
		vcsConn = conn
		playbook.VCSConnectionID = &vid
	}

	if err := h.playbookRepo.Create(playbook); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create playbook")
		return
	}

	// Register ADO webhooks if this playbook is linked to an Azure DevOps repository
	h.maybeRegisterADOWebhook(vcsConn, playbook.VCSRepository)

	// Auto-trigger sync for VCS-backed playbooks
	h.enqueueInitialSync(playbook)

	jsonapi.WriteDocument(c, http.StatusCreated, h.playbookResponse(c.Request.Context(), playbook))
}

// UpdatePlaybook updates a playbook
// PATCH /api/v2/ansible/playbooks/:id
func (h *PlaybookHandler) UpdatePlaybook(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	playbook, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		playbook.ID.String(),
		rbac.PermissionAnsiblePlaybookWrite,
		&playbook.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to update this playbook")
		return
	}

	var req UpdatePlaybookRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if req.Data.Attributes.Name != nil {
		playbook.Name = *req.Data.Attributes.Name
	}
	if req.Data.Attributes.Description != nil {
		playbook.Description = *req.Data.Attributes.Description
	}
	if req.Data.Attributes.VCSRepository != nil {
		playbook.VCSRepository = *req.Data.Attributes.VCSRepository
	}
	if req.Data.Attributes.VCSBranch != nil {
		playbook.VCSBranch = *req.Data.Attributes.VCSBranch
	}
	if req.Data.Attributes.PlaybookPath != nil {
		playbook.PlaybookPath = *req.Data.Attributes.PlaybookPath
	}
	if req.Data.Attributes.SourceMode != nil {
		playbook.SourceMode = normalizeSourceMode(*req.Data.Attributes.SourceMode)
	}

	// Handle VCS connection relationship update. The loaded connection is replaced together
	// with its identifier: the playbook came from GetByID with the connection attached, and a
	// save writes the attached row's identifier back over the one set here.
	if req.Data.Relationships.VCSConnection.Data != nil {
		if req.Data.Relationships.VCSConnection.Data.ID == "" {
			// Explicitly setting to null
			playbook.VCSConnectionID = nil
			playbook.VCSConnection = nil
		} else {
			vid, err := uuid.Parse(req.Data.Relationships.VCSConnection.Data.ID)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
				return
			}
			conn, ok := h.vcsConnectionAccepted(c, playbook.ProjectID, vid)
			if !ok {
				return
			}
			playbook.VCSConnectionID = &vid
			playbook.VCSConnection = conn
		}
	}

	if err := h.playbookRepo.Update(playbook); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update playbook")
		return
	}

	// Register ADO webhooks if this playbook is linked to an Azure DevOps repository. The
	// connection is loaded again within the playbook's organization: an update that does not
	// change it must not register with a connection the playbook may not use.
	h.maybeRegisterADOWebhook(h.storedVCSConnection(c.Request.Context(), playbook), playbook.VCSRepository)

	jsonapi.WriteDocument(c, http.StatusOK, h.playbookResponse(c.Request.Context(), playbook))
}

// DeletePlaybook deletes a playbook
// DELETE /api/v2/ansible/playbooks/:id
func (h *PlaybookHandler) DeletePlaybook(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	// Fetch playbook to get ProjectID for RBAC check
	playbook, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		playbook.ID.String(),
		rbac.PermissionAnsiblePlaybookWrite,
		&playbook.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to delete this playbook")
		return
	}

	// ?force=true cancels the unfinished jobs that use the playbook and cascades over the job
	// templates built on it, with their jobs, schedules and workflow nodes, and the schedules that
	// target the playbook. It deletes resources well beyond the playbook itself, so it additionally
	// requires org-level Ansible manage. The playbook has no direct org, so resolve it via its
	// project.
	if c.Query("force") == "true" {
		project, err := h.projectRepo.GetByID(playbook.ProjectID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve organization for force delete")
			return
		}
		canManage, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, project.OrganizationID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return
		}
		if !canManage {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Force delete requires organization-level Ansible management permission")
			return
		}
		if err := h.playbookRepo.ForceDelete(id); err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
				return
			}
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		c.Status(http.StatusNoContent)
		return
	}

	// Job templates built on the playbook and jobs that use it and have not finished block the
	// delete; the repository counts them under the playbook's row lock. Jobs that ran the playbook
	// keep their history, logs, results and events with the playbook link cleared
	// (fk_ansible_playbooks_jobs is SET NULL) and the playbook name they recorded at launch, as AWX
	// keeps the jobs of a deleted template. Schedules that target the playbook are nulled the same
	// way.
	if err := h.playbookRepo.Delete(id); err != nil {
		var inUse *repository.PlaybookInUseError
		if errors.As(err, &inUse) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", playbookInUseDetail(inUse))
			return
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
			return
		}
		// A reference the row lock does not cover is refused by its foreign key.
		if detail, ok := deleteConflictDetail(err, playbookConflicts); ok {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
			return
		}

		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete playbook")
		return
	}

	c.Status(http.StatusNoContent)
}

// SyncPlaybook syncs a playbook from VCS
// POST /api/v2/ansible/playbooks/:id/actions/sync
func (h *PlaybookHandler) SyncPlaybook(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	playbook, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		playbook.ID.String(),
		rbac.PermissionAnsiblePlaybookWrite,
		&playbook.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to sync this playbook")
		return
	}

	// Check if playbook has VCS configuration
	if playbook.VCSConnectionID == nil || playbook.VCSRepository == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Playbook has no VCS connection configured")
		return
	}

	// Update sync status to syncing
	if err := h.playbookRepo.UpdateSyncStatus(playbook.ID, "syncing", ""); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update sync status")
		return
	}
	playbook.LastSyncStatus, playbook.LastSyncError = "syncing", ""

	// Request the snapshot work item
	if h.workItems != nil {
		if _, err := h.workItems.RequestPlaybookSnapshot(c.Request.Context(), playbook, "manual"); err != nil {
			// Revert status when the sync cannot be requested
			h.setSyncStatus(playbook, "failed", "Failed to request the sync: "+err.Error())

			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to request the sync")
			return
		}
	}

	jsonapi.WriteDocument(c, http.StatusAccepted, h.playbookResponse(c.Request.Context(), playbook))
}

// ListTemplates lists all job templates for a project
// GET /api/v2/projects/:id/ansible/job-templates
func (h *PlaybookHandler) ListTemplates(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
		return
	}

	// RBAC: check project-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJobTemplate,
		"",
		rbac.PermissionAnsibleJobTemplateRead,
		&projectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list job templates in this project")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	templates, total, err := h.templateRepo.ListByProject(projectID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list job templates")
		return
	}

	resources, err := h.templateResources(c, templates)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the job templates' runs")
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, resources, jsonapi.NewPaginationMeta(page, perPage, total))
}

// ListTemplatesByOrganization lists all job templates for an organization
// GET /api/v2/organizations/:name/ansible/job-templates
func (h *PlaybookHandler) ListTemplatesByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// RBAC: check org-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list job templates in this organization")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	// filter[playbook-id] narrows the list to one playbook's templates, so its detail page reads
	// them all without paging through the organization's.
	var playbookID *uuid.UUID
	if raw := c.Query("filter[playbook-id]"); raw != "" {
		id, parseErr := uuid.Parse(raw)
		if parseErr != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid filter[playbook-id]: must be a UUID")
			return
		}
		playbookID = &id
	}
	templates, total, err := h.templateRepo.ListByOrganizationAndPlaybook(org.ID, playbookID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list job templates")
		return
	}

	resources, err := h.templateResources(c, templates)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the job templates' runs")
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, resources, jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetTemplate retrieves a job template by ID
// GET /api/v2/ansible/job-templates/:id
func (h *PlaybookHandler) GetTemplate(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}

	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}

	// RBAC: check resource-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJobTemplate,
		template.ID.String(),
		rbac.PermissionAnsibleJobTemplateRead,
		&template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to view this job template")
		return
	}

	h.writeTemplate(c, http.StatusOK, template)
}

// CreateTemplateByOrganization creates a new job template (org-scoped, TFE-compatible pattern)
// POST /api/v2/organizations/:name/ansible/job-templates
func (h *PlaybookHandler) CreateTemplateByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// RBAC: check org-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create job templates in this organization")
		return
	}

	var req CreateJobTemplateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Determine project ID - from request body or default to first project in org
	var projectID uuid.UUID
	if req.Data.Relationships.Project.Data != nil && req.Data.Relationships.Project.Data.ID != "" {
		pid, err := uuid.Parse(req.Data.Relationships.Project.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
			return
		}
		// Validate project belongs to organization
		project, err := h.projectRepo.GetByID(pid)
		if err != nil || project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found or does not belong to this organization")
			return
		}
		projectID = pid
	} else {
		// Use first project in organization (TFE-compatible behavior)
		projects, _, err := h.projectRepo.ListByOrganization(org.ID, 1, 0)
		if err != nil || len(projects) == 0 {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Organization must have at least one project to create job templates")
			return
		}
		projectID = projects[0].ID
	}

	// Parse playbook ID
	playbookID, err := uuid.Parse(req.Data.Relationships.Playbook.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	// Parse inventory ID
	inventoryID, err := uuid.Parse(req.Data.Relationships.Inventory.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	// Parse credential ID (optional)
	var credentialIDs []uuid.UUID
	for _, ref := range req.Data.Relationships.Credentials.Data {
		cid, err := uuid.Parse(ref.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
			return
		}
		credentialIDs = append(credentialIDs, cid)
	}

	// Parse agent pool ID (optional)
	var agentPoolID *uuid.UUID
	if req.Data.Relationships.AgentPool.Data != nil {
		apid, err := uuid.Parse(req.Data.Relationships.AgentPool.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid agent pool ID")
			return
		}
		if !h.validateAgentPoolInOrg(c, apid, org.ID) {
			return
		}
		agentPoolID = &apid
	}

	if detail := settings.CheckRunTimeout("timeout-seconds", req.Data.Attributes.TimeoutSeconds); detail != "" {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", detail)
		return
	}
	if !h.templateReferentsAccepted(c, projectID, &playbookID, &inventoryID, credentialIDs, "Failed to create job template") {
		return
	}

	template := &models.AnsibleJobTemplate{
		ProjectID:         projectID,
		PlaybookID:        playbookID,
		InventoryID:       inventoryID,
		AgentPoolID:       agentPoolID,
		Name:              req.Data.Attributes.Name,
		Description:       req.Data.Attributes.Description,
		ExtraVars:         req.Data.Attributes.ExtraVars,
		Limit:             req.Data.Attributes.Limit,
		Tags:              req.Data.Attributes.Tags,
		SkipTags:          req.Data.Attributes.SkipTags,
		Verbosity:         req.Data.Attributes.Verbosity,
		Forks:             req.Data.Attributes.Forks,
		BecomeEnabled:     req.Data.Attributes.BecomeEnabled,
		DiffMode:          req.Data.Attributes.DiffMode,
		ScheduleEnabled:   req.Data.Attributes.ScheduleEnabled,
		ScheduleCron:      req.Data.Attributes.ScheduleCron,
		TimeoutSeconds:    req.Data.Attributes.TimeoutSeconds,
		AllowSimultaneous: req.Data.Attributes.AllowSimultaneous,
		RetentionDays:     req.Data.Attributes.RetentionDays,
		JobSliceCount:     normalizeJobSliceCount(req.Data.Attributes.JobSliceCount),
	}
	if req.Data.Attributes.Enabled != nil {
		template.Disabled = !*req.Data.Attributes.Enabled
	}

	if template.Forks == 0 {
		template.Forks = 5
	}
	if !h.applyTemplateLevelRefs(c, template, org.ID, req.Data.Attributes.RunImageID, req.Data.Attributes.IdentityBindingID) {
		return
	}
	if !h.checkTemplateIdentityOffered(c, template, nil, nil) {
		return
	}

	if err := h.templateRepo.Create(template); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create job template")
		return
	}

	h.applyTemplateCredentials(c, template, credentialIDs)

	h.writeSavedTemplate(c, http.StatusCreated, template)
}

// SetLevelRefs sets the checker of the run image and identity binding a template selects.
func (h *PlaybookHandler) SetLevelRefs(c *levelrefs.Checker) { h.levelRefs = c }

// applyTemplateLevelRefs sets the run image (an Ansible one) and identity binding a template selects
// (#933, D0, D6, D8), writing the 422 and returning false on an invalid one.
func (h *PlaybookHandler) applyTemplateLevelRefs(c *gin.Context, t *models.AnsibleJobTemplate, orgID uuid.UUID, runImage, binding *string) bool {
	if runImage == nil && binding == nil {
		return true
	}
	if h.levelRefs == nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "run images and identity bindings are not configured")
		return false
	}
	img, set, err := h.levelRefs.RunImage(orgID, models.RunImageKindAnsible, runImage)
	if err == nil && set {
		t.RunImageID = img
	}
	if err == nil {
		var b *uuid.UUID
		if b, set, err = h.levelRefs.IdentityBinding(orgID, binding); err == nil && set {
			t.IdentityBindingID = b
		}
	}
	if err != nil {
		if errors.Is(err, levelrefs.ErrInvalid) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	return true
}

// checkTemplateIdentityOffered refuses a save that leaves the template an identity binding the pool
// its jobs run on does not offer (#933, D8, AC44), with the 422 a job of it would get: a binding of
// another pool, set here or inherited from the project or organization, or a move to a pool that
// does not offer it. An update that changes neither the binding nor the pool (beforeBinding,
// beforePool, captured when the template was loaded) is not checked, so an unrelated edit is never
// refused; a create passes nil for both and is always checked. It writes the response and returns
// false on a refusal.
func (h *PlaybookHandler) checkTemplateIdentityOffered(c *gin.Context, t *models.AnsibleJobTemplate, beforeBinding, beforePool **uuid.UUID) bool {
	if beforeBinding != nil && sameUUID(*beforeBinding, t.IdentityBindingID) && sameUUID(*beforePool, t.AgentPoolID) {
		return true
	}
	if h.levelRefs == nil {
		return true
	}
	project, err := h.projectRepo.GetByID(t.ProjectID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	binding := settings.EffectiveTemplateIdentity(t, project, &project.Organization).Value
	pool := settings.EffectiveJobPool(t, project).Value
	if err := h.levelRefs.Offered(project.OrganizationID, binding, pool); err != nil {
		if errors.Is(err, repository.ErrBindingNotOffered) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	return true
}

func sameUUID(a, b *uuid.UUID) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

// UpdateTemplate updates a job template
// PATCH /api/v2/ansible/job-templates/:id
func (h *PlaybookHandler) UpdateTemplate(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}

	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}
	beforeBinding, beforePool := template.IdentityBindingID, template.AgentPoolID

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJobTemplate,
		template.ID.String(),
		rbac.PermissionAnsibleJobTemplateWrite,
		&template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to update this job template")
		return
	}

	var req UpdateJobTemplateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Debug logging: Check what relationships were received
	logger.Debugf("UpdateTemplate: Received request - Inventory.Data: %v, Credentials.Data: %d",
		req.Data.Relationships.Inventory.Data != nil, len(req.Data.Relationships.Credentials.Data))
	if req.Data.Relationships.Inventory.Data != nil {
		logger.Debugf("UpdateTemplate: Inventory ID in request: %s", req.Data.Relationships.Inventory.Data.ID)
	}
	if len(req.Data.Relationships.Credentials.Data) > 0 {
		logger.Debugf("UpdateTemplate: %d credential(s) in request", len(req.Data.Relationships.Credentials.Data))
	}

	if req.Data.Attributes.Name != nil {
		template.Name = *req.Data.Attributes.Name
	}
	if req.Data.Attributes.Description != nil {
		template.Description = *req.Data.Attributes.Description
	}
	if req.Data.Attributes.ExtraVars != nil {
		template.ExtraVars = *req.Data.Attributes.ExtraVars
	}
	if req.Data.Attributes.Limit != nil {
		template.Limit = *req.Data.Attributes.Limit
	}
	if req.Data.Attributes.Tags != nil {
		template.Tags = *req.Data.Attributes.Tags
	}
	if req.Data.Attributes.SkipTags != nil {
		template.SkipTags = *req.Data.Attributes.SkipTags
	}
	if req.Data.Attributes.Verbosity != nil {
		template.Verbosity = *req.Data.Attributes.Verbosity
	}
	if req.Data.Attributes.Forks != nil {
		template.Forks = *req.Data.Attributes.Forks
	}
	if req.Data.Attributes.BecomeEnabled != nil {
		template.BecomeEnabled = *req.Data.Attributes.BecomeEnabled
	}
	if req.Data.Attributes.DiffMode != nil {
		template.DiffMode = *req.Data.Attributes.DiffMode
	}
	if req.Data.Attributes.ScheduleEnabled != nil {
		template.ScheduleEnabled = *req.Data.Attributes.ScheduleEnabled
	}
	if req.Data.Attributes.ScheduleCron != nil {
		template.ScheduleCron = *req.Data.Attributes.ScheduleCron
	}
	if req.Data.Attributes.Enabled != nil {
		template.Disabled = !*req.Data.Attributes.Enabled
	}
	if req.Data.Attributes.TimeoutSeconds != nil {
		if detail := settings.CheckRunTimeout("timeout-seconds", *req.Data.Attributes.TimeoutSeconds); detail != "" {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", detail)
			return
		}
		template.TimeoutSeconds = *req.Data.Attributes.TimeoutSeconds
	}
	if req.Data.Attributes.RunImageID != nil || req.Data.Attributes.IdentityBindingID != nil {
		project, err := h.projectRepo.GetByID(template.ProjectID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load the template's project")
			return
		}
		if !h.applyTemplateLevelRefs(c, template, project.OrganizationID, req.Data.Attributes.RunImageID, req.Data.Attributes.IdentityBindingID) {
			return
		}
	}
	if req.Data.Attributes.AllowSimultaneous != nil {
		template.AllowSimultaneous = *req.Data.Attributes.AllowSimultaneous
	}
	if req.Data.Attributes.RetentionDays != nil {
		if *req.Data.Attributes.RetentionDays < 0 {
			template.RetentionDays = nil // inherit the organization setting
		} else {
			template.RetentionDays = req.Data.Attributes.RetentionDays
		}
	}
	if req.Data.Attributes.JobSliceCount != nil {
		template.JobSliceCount = normalizeJobSliceCount(*req.Data.Attributes.JobSliceCount)
	}
	if req.Data.Attributes.LaunchOnWebhook != nil {
		template.LaunchOnWebhook = *req.Data.Attributes.LaunchOnWebhook
	}
	if req.Data.Attributes.AllowCallbacks != nil {
		template.AllowCallbacks = *req.Data.Attributes.AllowCallbacks
		if template.AllowCallbacks && template.HostConfigKey == "" {
			key, err := generateHostConfigKey()
			if err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to generate host config key")
				return
			}
			template.HostConfigKey = key
		}
	}

	// Handle playbook relationship update. The organization is the tenant boundary: the UI
	// lists playbooks org-wide and a template may name a playbook of a sibling project, so the
	// check below holds the playbook to the organization, not to the project.
	var newPlaybookID *uuid.UUID
	if req.Data.Relationships.Playbook.Data != nil {
		pbid, err := uuid.Parse(req.Data.Relationships.Playbook.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
			return
		}
		template.PlaybookID = pbid
		newPlaybookID = &pbid
	}

	// Handle inventory relationship update
	var newInventoryID *uuid.UUID
	if req.Data.Relationships.Inventory.Data != nil {
		iid, err := uuid.Parse(req.Data.Relationships.Inventory.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
			return
		}
		logger.Debugf("UpdateTemplate: Setting InventoryID from %s to %s", template.InventoryID.String(), iid.String())
		template.InventoryID = iid
		newInventoryID = &iid
	} else {
		logger.Debugf("UpdateTemplate: Inventory relationship not provided in request (Data is nil)")
	}

	// Handle agent pool relationship update
	if req.Data.Relationships.AgentPool.Data != nil {
		if req.Data.Relationships.AgentPool.Data.ID == "" {
			// Explicitly setting to null (remove agent pool assignment)
			template.AgentPoolID = nil
		} else {
			apid, err := uuid.Parse(req.Data.Relationships.AgentPool.Data.ID)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid agent pool ID")
				return
			}
			if !h.validateAgentPoolInOrg(c, apid, template.Project.OrganizationID) {
				return
			}
			template.AgentPoolID = &apid
		}
	}

	// Credential set update. Omitting the relationship leaves the set alone;
	// sending it (including an empty array) replaces it wholesale.
	credentialsProvided := req.Data.Relationships.Credentials.Data != nil
	var credentialIDs []uuid.UUID
	if credentialsProvided {
		for _, ref := range req.Data.Relationships.Credentials.Data {
			cid, err := uuid.Parse(ref.ID)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
				return
			}
			credentialIDs = append(credentialIDs, cid)
		}
	}

	// What the update changes the template to name is held to the template's organization
	// before anything is written. A relationship the request left out is not checked.
	if !h.templateReferentsAccepted(c, template.ProjectID, newPlaybookID, newInventoryID, credentialIDs, "Failed to update job template") {
		return
	}
	if !h.checkTemplateIdentityOffered(c, template, &beforeBinding, &beforePool) {
		return
	}

	logger.Debugf("UpdateTemplate: Before Save - InventoryID: %s", template.InventoryID.String())
	if err := h.templateRepo.Update(template); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update job template")
		return
	}

	// Replace the credential set when the caller sent one.
	if credentialsProvided {
		existing, listErr := h.templateRepo.ListCredentials(template.ID)
		if listErr != nil {
			logger.Warnf("Failed to list credentials for template %s: %v", template.ID, listErr)
		} else {
			for _, cred := range existing {
				if err := h.templateRepo.DetachCredential(template.ID, cred.ID); err != nil {
					logger.Warnf("Failed to detach credential %s from template %s: %v", cred.ID, template.ID, err)
				}
			}
		}
		h.applyTemplateCredentials(c, template, credentialIDs)
	}

	// Reload the template from database to get updated relationships
	updatedTemplate, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to reload updated job template")
		return
	}

	logger.Debugf("UpdateTemplate: After reload - InventoryID: %s", updatedTemplate.InventoryID.String())

	h.writeSavedTemplate(c, http.StatusOK, updatedTemplate)
}

// DeleteTemplate deletes a job template
// DELETE /api/v2/ansible/job-templates/:id
func (h *PlaybookHandler) DeleteTemplate(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}

	// Fetch template to get ProjectID for RBAC check
	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJobTemplate,
		template.ID.String(),
		rbac.PermissionAnsibleJobTemplateWrite,
		&template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to delete this job template")
		return
	}

	// Cascade delete: first delete all schedules that reference this template
	if err := h.scheduleRepo.DeleteByJobTemplate(id); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete associated schedules")
		return
	}

	// Then delete all jobs that were created from this template
	if err := h.jobRepo.DeleteByTemplateID(id); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete associated jobs")
		return
	}

	// Finally delete the template itself
	if err := h.templateRepo.Delete(id); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete job template")
		return
	}

	c.Status(http.StatusNoContent)
}

// formatPlaybookResponse formats a playbook for JSON:API response
//
// conn is the connection the response describes by its provider and account name, or nil for
// none. It is the caller's to supply and is not taken from the association the playbook was
// loaded with: that association is whatever row the playbook names, and a playbook row stored
// before a write checked its connection may name one of another organization. A handler
// supplies the connection held to the playbook's organization (PlaybookHandler.playbookResponse).
//
// subject and author describe the published snapshot's commit (PlaybookHandler.playbookResponse).
func formatPlaybookResponse(playbook *models.AnsiblePlaybook, conn *models.VCSConnection, subject, author string) jsonapi.Resource[PlaybookAttributes] {
	vcsProvider := ""
	vcsAccountName := ""
	if conn != nil {
		vcsProvider = string(conn.Provider)
		vcsAccountName = conn.AccountName
	}

	attributes := PlaybookAttributes{
		Name:                playbook.Name,
		Description:         playbook.Description,
		VCSRepository:       playbook.VCSRepository,
		VCSBranch:           playbook.VCSBranch,
		VCSProvider:         vcsProvider,
		VCSAccountName:      vcsAccountName,
		PlaybookPath:        playbook.PlaybookPath,
		SourceMode:          playbook.SourceMode,
		LastSyncStatus:      playbook.LastSyncStatus,
		LastSyncCommit:      playbook.LastSyncCommit,
		LastSyncError:       playbook.LastSyncError,
		CachedCommit:        playbook.CachedCommit,
		CachedCommitSubject: subject,
		CachedCommitAuthor:  author,
		SnapshotCurrent:     playbook.SnapshotCurrent(),
		CachedSizeBytes:     playbook.CachedSizeBytes,
		CreatedAt:           jsonapi.FormatTime(playbook.CreatedAt),
		UpdatedAt:           jsonapi.FormatTime(playbook.UpdatedAt),
	}
	if playbook.LastSyncAt != nil {
		v := jsonapi.FormatTime(*playbook.LastSyncAt)
		attributes.LastSyncAt = &v
	}
	if playbook.CachedAt != nil {
		v := jsonapi.FormatTime(*playbook.CachedAt)
		attributes.CachedAt = &v
	}

	relationships := PlaybookRelationships{
		Project: jsonapi.ToOne(playbook.ProjectID.String(), "projects"),
	}
	if playbook.VCSConnectionID != nil {
		r := jsonapi.ToOne(playbook.VCSConnectionID.String(), "vcs-connections")
		relationships.VCSConnection = &r
	}

	return jsonapi.Resource[PlaybookAttributes]{
		ID:            playbook.ID.String(),
		Type:          "ansible-playbooks",
		Attributes:    attributes,
		Relationships: relationships,
	}
}

// playbookResponse formats a playbook, describing its VCS connection only when that connection
// belongs to the playbook's organization (storedVCSConnection). It is how every handler renders
// a playbook, a list included.
func (h *PlaybookHandler) playbookResponse(ctx context.Context, playbook *models.AnsiblePlaybook) jsonapi.Resource[PlaybookAttributes] {
	var subject, author string
	if playbook.PublishedSnapshotID != nil {
		var err error
		if subject, author, err = h.playbookRepo.PublishedCommit(*playbook.PublishedSnapshotID); err != nil {
			// The description is informative: the playbook still renders without it.
			logger.Warnf("playbook %s: %v", playbook.ID, err)
		}
	}
	return formatPlaybookResponse(playbook, h.storedVCSConnection(ctx, playbook), subject, author)
}

// playbooksResponse formats multiple playbooks for JSON:API response
func (h *PlaybookHandler) playbooksResponse(ctx context.Context, playbooks []models.AnsiblePlaybook) []jsonapi.Resource[PlaybookAttributes] {
	result := make([]jsonapi.Resource[PlaybookAttributes], len(playbooks))
	for i := range playbooks {
		result[i] = h.playbookResponse(ctx, &playbooks[i])
	}
	return result
}

// templateReferentsAccepted holds what a job template is about to name to the organization of
// its project, and answers the request when it may not name it. It reports whether the handler
// may go on to store the template.
//
// The rule is the job service's (JobService.CheckTemplateReferents), since the job service is
// what launches the template later. A nil playbook or inventory is one the request does not
// change. A row of another organization gets the same 400 as one that does not exist.
func (h *PlaybookHandler) templateReferentsAccepted(c *gin.Context, projectID uuid.UUID, playbookID, inventoryID *uuid.UUID, credentialIDs []uuid.UUID, failure string) bool {
	err := h.jobService.CheckTemplateReferents(c.Request.Context(), projectID, playbookID, inventoryID, credentialIDs)
	return referentsAccepted(c, err, failure)
}

// formatJobTemplateResponse formats a job template for JSON:API response
// applyTemplateCredentials replaces a template's credential set with the given
// IDs, enforcing the AWX one-credential-per-type rule via AttachCredential.
//
// The set is the template's only record of what it runs with, so a rejected
// credential is a real error rather than something to log past - but the
// template row itself is already saved by the time this runs, so a failure is
// reported without unwinding it. Callers pass the parsed relationship IDs, and
// have held them to the template's organization first (templateReferentsAccepted):
// nothing here compares organizations.
func (h *PlaybookHandler) applyTemplateCredentials(c *gin.Context, template *models.AnsibleJobTemplate, credentialIDs []uuid.UUID) {
	if h.credentialRepo == nil || len(credentialIDs) == 0 {
		return
	}
	for _, id := range credentialIDs {
		cred, err := h.credentialRepo.GetByID(id)
		if err != nil {
			logger.Warnf("Failed to load credential %s for template %s: %v", id, template.ID, err)
			continue
		}
		if err := h.templateRepo.AttachCredential(template.ID, cred); err != nil {
			logger.Warnf("Failed to attach credential %s to template %s: %v", id, template.ID, err)
		}
	}
	_ = c
}

func formatJobTemplateResponse(template *models.AnsibleJobTemplate) jsonapi.Resource[JobTemplateAttributes] {
	relationships := JobTemplateRelationships{
		Project:   jsonapi.ToOne(template.ProjectID.String(), "projects"),
		Playbook:  jsonapi.ToOne(template.PlaybookID.String(), "ansible-playbooks"),
		Inventory: jsonapi.ToOne(template.InventoryID.String(), "ansible-inventories"),
	}
	if len(template.Credentials) > 0 {
		refs := make([]jsonapi.ResourceID, 0, len(template.Credentials))
		for _, cred := range template.Credentials {
			refs = append(refs, jsonapi.ResourceID{ID: cred.ID.String(), Type: "ansible-credentials"})
		}
		relationships.Credentials = &jsonapi.ManyRelationship{Data: refs}
	}
	if template.AgentPoolID != nil {
		r := jsonapi.ToOne(template.AgentPoolID.String(), "agent-pools")
		relationships.AgentPool = &r
	}

	return jsonapi.Resource[JobTemplateAttributes]{
		ID:   template.ID.String(),
		Type: "ansible-job-templates",
		Attributes: JobTemplateAttributes{
			Name:              template.Name,
			Description:       template.Description,
			ExtraVars:         template.ExtraVars,
			Limit:             template.Limit,
			Tags:              template.Tags,
			SkipTags:          template.SkipTags,
			Verbosity:         template.Verbosity,
			Forks:             template.Forks,
			BecomeEnabled:     template.BecomeEnabled,
			DiffMode:          template.DiffMode,
			ScheduleEnabled:   template.ScheduleEnabled,
			ScheduleCron:      template.ScheduleCron,
			Enabled:           !template.Disabled,
			TimeoutSeconds:    template.TimeoutSeconds,
			RunImageID:        levelrefs.UUIDString(template.RunImageID),
			IdentityBindingID: levelrefs.UUIDString(template.IdentityBindingID),
			AllowSimultaneous: template.AllowSimultaneous,
			RetentionDays:     template.RetentionDays,
			JobSliceCount:     template.JobSliceCount,
			AllowCallbacks:    template.AllowCallbacks,
			LaunchOnWebhook:   template.LaunchOnWebhook,
			HostConfigKey:     template.HostConfigKey,
			CreatedAt:         jsonapi.FormatTime(template.CreatedAt),
			UpdatedAt:         jsonapi.FormatTime(template.UpdatedAt),
		},
		Relationships: relationships,
	}
}

// recentTemplateRuns is how many runs a job template resource reports.
const recentTemplateRuns = 8

// templateResources formats job templates with their recent runs. Template and job read grants
// are independent, so a template's runs are shown only to a caller who may read the jobs of its
// project, checked once per project; for anyone else recent-runs is null. Every template's runs
// come from one query.
func (h *PlaybookHandler) templateResources(c *gin.Context, templates []models.AnsibleJobTemplate) ([]jsonapi.Resource[JobTemplateAttributes], error) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		return nil, fmt.Errorf("reading the caller: %w", err)
	}
	readsJobs := make(map[uuid.UUID]bool)
	var visible []uuid.UUID
	for i := range templates {
		project := templates[i].ProjectID
		ok, seen := readsJobs[project]
		if !seen {
			if ok, err = h.rbacService.CheckAnsibleResourcePermission(c.Request.Context(), user.ID,
				rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobRead, &project); err != nil {
				return nil, fmt.Errorf("checking job read in project %s: %w", project, err)
			}
			readsJobs[project] = ok
		}
		if ok {
			visible = append(visible, templates[i].ID)
		}
	}
	runs, err := h.jobRepo.RecentTemplateRuns(visible, recentTemplateRuns)
	if err != nil {
		return nil, err
	}
	result := make([]jsonapi.Resource[JobTemplateAttributes], len(templates))
	for i := range templates {
		result[i] = formatJobTemplateResponse(&templates[i])
		if !readsJobs[templates[i].ProjectID] {
			continue
		}
		list := make([]TemplateRunAttributes, 0, len(runs[templates[i].ID]))
		for _, run := range runs[templates[i].ID] {
			attrs := TemplateRunAttributes{ID: run.ID.String(), Status: run.Status, CreatedAt: jsonapi.FormatTime(run.CreatedAt), JobCount: run.JobCount}
			if run.FinishedAt != nil {
				v := jsonapi.FormatTime(*run.FinishedAt)
				attrs.FinishedAt = &v
			}
			list = append(list, attrs)
		}
		result[i].Attributes.RecentRuns = &list
	}
	return result, nil
}

// writeTemplate answers with one job template and its recent runs.
func (h *PlaybookHandler) writeTemplate(c *gin.Context, status int, template *models.AnsibleJobTemplate) {
	resources, err := h.templateResources(c, []models.AnsibleJobTemplate{*template})
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the job template's runs")
		return
	}
	jsonapi.WriteDocument(c, status, resources[0])
}

// writeSavedTemplate answers a create or update. The change is already saved, so a failed read of
// the run history or of the caller's job permission must not report it as failed: a client that
// retried a reported create would create the template twice. The response then carries
// recent-runs as null, and the error is logged.
func (h *PlaybookHandler) writeSavedTemplate(c *gin.Context, status int, template *models.AnsibleJobTemplate) {
	resources, err := h.templateResources(c, []models.AnsibleJobTemplate{*template})
	if err != nil {
		logger.Warnf("job template %s saved; reading its recent runs for the response: %v", template.ID, err)
		jsonapi.WriteDocument(c, status, formatJobTemplateResponse(template))
		return
	}
	jsonapi.WriteDocument(c, status, resources[0])
}
