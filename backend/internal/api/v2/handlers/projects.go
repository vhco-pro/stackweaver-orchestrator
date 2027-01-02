// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/pagination"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	terraform "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type ProjectHandlerV2 struct {
	projectRepo     *repository.ProjectRepository
	orgRepo         *repository.OrganizationRepository
	teamRepo        *repository.TeamRepository
	agentPoolRepo   *repository.AgentPoolRepository
	tagRepo         *repository.TagBindingRepository
	authService     *auth.Service
	activityService *activity.Service
	rbacService     *rbac.Service
	levelRefs       *levelrefs.Checker
	// recorder writes the project's create, update and delete events; nil records nothing.
	recorder coreaudit.Recorder
}

// SetRecorder sets the audit recorder the project writers use.
func (h *ProjectHandlerV2) SetRecorder(r coreaudit.Recorder) { h.recorder = r }

// SetLevelRefs sets the checker of the run images and identity binding a project selects.
func (h *ProjectHandlerV2) SetLevelRefs(c *levelrefs.Checker) { h.levelRefs = c }

func NewProjectHandlerV2(projectRepo *repository.ProjectRepository, orgRepo *repository.OrganizationRepository, teamRepo *repository.TeamRepository, agentPoolRepo *repository.AgentPoolRepository, tagRepo *repository.TagBindingRepository, authService *auth.Service, activityService *activity.Service, rbacService *rbac.Service) *ProjectHandlerV2 {
	return &ProjectHandlerV2{
		projectRepo:     projectRepo,
		orgRepo:         orgRepo,
		teamRepo:        teamRepo,
		agentPoolRepo:   agentPoolRepo,
		tagRepo:         tagRepo,
		authService:     authService,
		activityService: activityService,
		rbacService:     rbacService,
	}
}

// applyProjectSettings applies tfe_project_settings attributes (default execution mode + default agent
// pool + setting-overwrites) onto a project. Returns a user-facing error message + false if invalid.
// A workspace that does not overwrite its own execution mode inherits these at run time.
func (h *ProjectHandlerV2) applyProjectSettings(project *models.Project, attrs projectSettingsAttrs) (string, bool) {
	// setting-overwrites: a `false` flag clears the project's own value (reverts to the remote default).
	if attrs.SettingOverwrites != nil {
		if attrs.SettingOverwrites.DefaultExecutionMode != nil && !*attrs.SettingOverwrites.DefaultExecutionMode {
			project.DefaultExecutionMode = "remote"
			project.DefaultAgentPoolID = nil
			project.SettingsOverwritten = false
		}
		if attrs.SettingOverwrites.DefaultAgentPool != nil && !*attrs.SettingOverwrites.DefaultAgentPool {
			project.DefaultAgentPoolID = nil
		}
	}

	if attrs.DefaultExecutionMode != nil {
		mode := *attrs.DefaultExecutionMode
		switch mode {
		case "remote", "agent", "local":
		default:
			return "default-execution-mode must be one of: remote, agent, local", false
		}
		project.DefaultExecutionMode = mode
		// Explicitly setting the execution mode marks the project as overwriting (both flags, as TFE does).
		project.SettingsOverwritten = true
		// Leaving agent mode clears any stale default pool.
		if mode != "agent" {
			project.DefaultAgentPoolID = nil
		}
	}

	if attrs.DefaultAgentPoolID != nil {
		if *attrs.DefaultAgentPoolID == "" {
			project.DefaultAgentPoolID = nil
		} else {
			poolID, err := uuid.Parse(*attrs.DefaultAgentPoolID)
			if err != nil {
				return "default-agent-pool-id is not a valid ID", false
			}
			// The pool must exist and belong to the project's organization (tenant safety).
			pool, err := h.agentPoolRepo.GetCustomerByID(poolID, false)
			if err != nil || pool == nil || pool.OrganizationID != project.OrganizationID {
				return "default agent pool not found in this organization", false
			}
			project.DefaultAgentPoolID = &poolID
		}
	}

	// TFE requires an agent pool when the default execution mode is agent. Deleting the default pool
	// leaves agent mode without one, which must not refuse a save of other settings.
	touched := attrs.SettingOverwrites != nil || attrs.DefaultExecutionMode != nil || attrs.DefaultAgentPoolID != nil
	if touched && project.DefaultExecutionMode == "agent" && project.DefaultAgentPoolID == nil {
		return "default-agent-pool-id is required when default-execution-mode is agent", false
	}

	// The project's level of the level rule (core/settings): the OpenTofu version a workspace
	// without its own inherits. Empty resets to inherit from the organization. It is not a TFE execution
	// setting, so it never marks the project overwritten.
	if attrs.TofuVersion != nil {
		project.TofuVersion = strings.TrimSpace(*attrs.TofuVersion)
	}
	// The project's run images, one per engine, and its identity binding (#933, D6, D8). Empty
	// clears the selection to inherit from the organization.
	if attrs.TofuRunImageID != nil || attrs.AnsibleRunImageID != nil || attrs.IdentityBindingID != nil {
		if h.levelRefs == nil {
			return "run images and identity bindings are not configured", false
		}
		for _, ref := range []struct {
			kind string
			raw  *string
			dst  **uuid.UUID
		}{
			{models.RunImageKindTofu, attrs.TofuRunImageID, &project.TofuRunImageID},
			{models.RunImageKindAnsible, attrs.AnsibleRunImageID, &project.AnsibleRunImageID},
		} {
			id, set, err := h.levelRefs.RunImage(project.OrganizationID, ref.kind, ref.raw)
			if err != nil {
				return err.Error(), false
			}
			if set {
				*ref.dst = id
			}
		}
		id, set, err := h.levelRefs.IdentityBinding(project.OrganizationID, attrs.IdentityBindingID)
		if err != nil {
			return err.Error(), false
		}
		if set {
			project.IdentityBindingID = id
		}
	}
	return "", true
}

// projectSettingsAttrs is the subset of UpdateProjectRequestV2 attributes carrying project settings.
type projectSettingsAttrs struct {
	DefaultExecutionMode *string
	DefaultAgentPoolID   *string
	SettingOverwrites    *projectSettingOverwritesReq
	TofuVersion          *string
	TofuRunImageID       *string
	AnsibleRunImageID    *string
	IdentityBindingID    *string
}

// maxImageCollections bounds the collections a project takes from the job image.
const maxImageCollections = 50

// collectionName is a collection's full name as Ansible reads it: namespace.name, each an identifier.
var collectionName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*$`)

// setImageCollections sets the project's image collections to names, sorted and without duplicates. An
// invalid list is answered with 422 naming the entry, and reported as false (#1600, D1).
func setImageCollections(c *gin.Context, project *models.Project, names []string) bool {
	refuse := func(i int, reason string) bool {
		jsonapi.WriteAttributeError(c, "Invalid Project Settings", fmt.Sprintf("ansible-image-collections/%d", i), fmt.Sprintf("ansible-image-collections: %q is %s", names[i], reason))
		return false
	}
	out := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	for i, name := range names {
		if !collectionName.MatchString(name) {
			return refuse(i, "not a collection name; write namespace.name, for example azure.azcollection")
		}
		if seen[name] {
			continue
		}
		if len(out) == maxImageCollections {
			return refuse(i, fmt.Sprintf("one more than the %d collections a project can name", maxImageCollections))
		}
		seen[name] = true
		out = append(out, name)
	}
	slices.Sort(out)
	project.AnsibleImageCollections = out
	return true
}

// projectSettingOverwritesReq is TFE's setting-overwrites object on a project update.
type projectSettingOverwritesReq struct {
	DefaultExecutionMode *bool `json:"default-execution-mode,omitempty"`
	DefaultAgentPool     *bool `json:"default-agent-pool,omitempty"`
}

// tagBindingsRel captures the `tag-bindings` relationship in a project request. The tfe
// provider serialises the `tags` map here with the key/value INLINE in each relationship-data member's
// attributes (a non-standard JSON:API shape - the attributes are not sideloaded into top-level
// `included`).
type tagBindingsRel struct {
	TagBindings *struct {
		Data jsonapi.NotNull[[]projectTagBinding] `json:"data"`
	} `json:"tag-bindings,omitempty"`
}

type projectTagBinding struct {
	Attributes TagBindingAttributes `json:"attributes"`
}

// bindings validates the replacement set. A nil slice keeps the current tags.
func (t *tagBindingsRel) bindings(c *gin.Context) ([]models.TagBinding, bool) {
	if t == nil || t.TagBindings == nil || !t.TagBindings.Data.Present {
		return nil, true
	}
	data := t.TagBindings.Data
	if data.Null {
		jsonapi.WriteNullRefused(c, "tag-bindings.data", "use an empty array to clear the tags")
		return nil, false
	}
	out := make([]models.TagBinding, 0, len(data.Value))
	for _, binding := range data.Value {
		out = append(out, models.TagBinding{Key: binding.Attributes.Key, Value: binding.Attributes.Value})
	}
	return out, !apierror.TagBindingsRefused(c, out, "/data/relationships/tag-bindings")
}

// CreateProjectRequestV2 uses JSON:API format (TFE-compatible)
type CreateProjectRequestV2 struct {
	Data struct {
		Type       string `json:"type" binding:"required"` // Must be "projects"
		Attributes struct {
			Name             string                          `json:"name" binding:"required"`
			Description      string                          `json:"description"`
			ProviderLockMode terraform.ProviderLockModeInput `json:"provider-lock-mode,omitempty" doc:"Use inherit or readonly."`
			terraform.UnsupportedAutoDestroyOptions
			// Stackweaver extension: the collections the project's jobs take from the job image.
			AnsibleImageCollections []string `json:"ansible-image-collections" doc:"Collections the project's Ansible jobs take from the job image instead of from the repository's requirements: at most 50 names, each namespace.name. Duplicates are removed and the list is stored sorted. Omitted, null or an empty array names none."`
		} `json:"attributes" binding:"required"`
		Relationships *tagBindingsRel `json:"relationships,omitempty"`
	} `json:"data" binding:"required"`
}

// UpdateProjectRequestV2 uses JSON:API format (TFE-compatible)
type UpdateProjectRequestV2 struct {
	Data projectUpdateData `json:"data" binding:"required"`
}

type projectUpdateData struct {
	Type       string `json:"type" binding:"required"` // Must be "projects"
	Attributes struct {
		Name        *string `json:"name,omitempty"`
		Description *string `json:"description,omitempty"`
		terraform.UnsupportedAutoDestroyOptions
		// TFE tfe_project_settings: default workspace execution settings.
		DefaultExecutionMode *string                  `json:"default-execution-mode,omitempty"`
		DefaultAgentPoolID   jsonapi.Nullable[string] `json:"default-agent-pool-id,omitempty"`
		// SettingOverwrites is computed by TFE; clearing a flag reverts to org defaults. Stackweaver
		// has no org-default-settings yet, so `false` clears the project's own value (back to remote).
		SettingOverwrites *projectSettingOverwritesReq `json:"setting-overwrites,omitempty"`
		// Stackweaver extensions: the project's level of the level rule. Null, empty or zero inherits.
		TofuVersion       *string                         `json:"tofu-version,omitempty"`
		ProviderLockMode  terraform.ProviderLockModeInput `json:"provider-lock-mode,omitempty" doc:"Use inherit or readonly."`
		RunTimeout        *int                            `json:"run-timeout,omitempty"`
		TofuRunImageID    jsonapi.Nullable[string]        `json:"tofu-run-image-id,omitempty"`
		AnsibleRunImageID jsonapi.Nullable[string]        `json:"ansible-run-image-id,omitempty"`
		IdentityBindingID jsonapi.Nullable[string]        `json:"identity-binding-id,omitempty"`
		// The collections the project's jobs take from the job image.
		AnsibleImageCollections *[]string `json:"ansible-image-collections,omitempty" doc:"Collections the project's Ansible jobs take from the job image instead of from the repository's requirements: at most 50 names, each namespace.name. Duplicates are removed and the list is stored sorted. The array replaces the stored list, and an empty array clears it. Omitted or null keeps it."`
	} `json:"attributes"`
	Relationships *tagBindingsRel `json:"relationships,omitempty"`
}

func (d projectUpdateData) auditChanges() map[string]any {
	changes := map[string]any{}
	if d.Attributes.Name != nil && *d.Attributes.Name != "" {
		changes["name"] = *d.Attributes.Name
	}
	if d.Attributes.Description != nil {
		changes["description"] = *d.Attributes.Description
	}
	return changes
}

type updateProjectByIDRequest struct {
	Data struct {
		projectUpdateData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data" binding:"required"`
}

// formatProjectResponse formats a project in TFE-compatible JSON:API format
// orgName is the organization name (not UUID) as TFE uses organization name as the primary identifier
func formatProjectResponse(project *models.Project, orgName string) jsonapi.Resource[ProjectAttributes] {
	// TFE tfe_project_settings: default workspace execution settings on the project. setting-overwrites
	// tells the provider which values the project specifies itself (vs. deferring to org defaults) -
	// mirrors the per-workspace overwrite logic (a non-remote mode / a set pool is an explicit overwrite).
	execMode := project.DefaultExecutionMode
	if execMode == "" {
		execMode = "remote"
	}
	relationships := &ProjectRelationships{
		// TFE uses organization name as primary identifier
		Organization: jsonapi.ToOne(orgName, "organizations"),
	}
	if project.DefaultAgentPoolID != nil {
		relationships.DefaultAgentPool = jsonapi.ToOne(project.DefaultAgentPoolID.String(), "agent-pools")
	}
	return jsonapi.Resource[ProjectAttributes]{
		ID:   project.ID.String(),
		Type: "projects",
		Attributes: ProjectAttributes{
			Name:                 project.Name,
			Description:          project.Description,
			IsUnified:            false, // StackWeaver projects are not unified
			DefaultExecutionMode: execMode,
			SettingOverwrites: ProjectSettingOverwrites{
				// The provider sets both overwrite flags together, so they mirror one stored flag.
				DefaultExecutionMode: project.SettingsOverwritten,
				DefaultAgentPool:     project.SettingsOverwritten,
			},
			TofuVersion:             project.TofuVersion,
			RunTimeout:              project.RunTimeout,
			ProviderLockMode:        cmp.Or(project.ProviderLockMode, "inherit"),
			TofuRunImageID:          levelrefs.UUIDString(project.TofuRunImageID),
			AnsibleRunImageID:       levelrefs.UUIDString(project.AnsibleRunImageID),
			IdentityBindingID:       levelrefs.UUIDString(project.IdentityBindingID),
			AnsibleImageCollections: append([]string{}, project.AnsibleImageCollections...),
			CreatedAt:               jsonapi.FormatTime(project.CreatedAt),
			UpdatedAt:               jsonapi.FormatTime(project.UpdatedAt),
		},
		Relationships: relationships,
		Links: jsonapi.SelfLink{
			Self: "/api/v2/projects/" + project.ID.String(),
		},
	}
}

// projectTeamAccessScope applies the target gates before evaluating any proposed grant.
func (h *ProjectHandlerV2) projectTeamAccessScope(c *gin.Context, userID, orgID uuid.UUID) repository.ReadScope {
	if !middleware.TokenMayWriteOrg(c, orgID) {
		return repository.ReadScope{}
	}
	ctx := rbac.DescribingChange(c.Request.Context())
	allowed, err := h.rbacService.CheckOrgManageTeams(ctx, userID, orgID)
	if err != nil {
		logger.Warnf("Project permissions: checking team management in %s: %v", orgID, err)
		return repository.ReadScope{}
	}
	if !allowed {
		return repository.ReadScope{}
	}
	scope, err := h.rbacService.ProjectAdminScope(ctx, userID, orgID)
	if err != nil {
		logger.Warnf("Project permissions: checking project administration in %s: %v", orgID, err)
		return repository.ReadScope{}
	}
	return scope
}

func (h *ProjectHandlerV2) projectResponse(c *gin.Context, userID uuid.UUID, project *models.Project, orgName string) jsonapi.Resource[ProjectAttributes] {
	response := formatProjectResponse(project, orgName)
	response.Attributes.Permissions.CanManageTeamAccess = h.projectTeamAccessScope(c, userID, project.OrganizationID).HasProject(project.ID)
	return response
}

func (h *ProjectHandlerV2) projectResponseWithCounts(c *gin.Context, userID uuid.UUID, project *models.Project, orgName string) jsonapi.Resource[ProjectAttributes] {
	response := h.projectResponse(c, userID, project, orgName)

	// Add resource counts to attributes
	counts := []struct {
		dst **int
		n   int
	}{
		{&response.Attributes.WorkspacesCount, len(project.Workspaces)},
		{&response.Attributes.InventoriesCount, len(project.Inventories)},
		{&response.Attributes.PlaybooksCount, len(project.Playbooks)},
		{&response.Attributes.JobTemplatesCount, len(project.JobTemplates)},
		{&response.Attributes.WorkflowsCount, len(project.Workflows)},
		{&response.Attributes.CredentialsCount, len(project.Credentials)},
	}
	for _, c := range counts {
		n := c.n
		*c.dst = &n
	}

	return response
}

// List returns all projects for an organization
// GET /api/v2/organizations/:name/projects
func (h *ProjectHandlerV2) List(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// Get user for permission checking
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	page, perPage := pagination.Parse(c, 20)
	if perPage > 100 {
		perPage = 100
	}
	// A page number far past the collection gives no negative offset, which would list the first
	// page again.
	offset := jsonapi.Offset(page, perPage)

	ctx := c.Request.Context()
	scope := repository.ReadScope{OrganizationID: org.ID}
	varsetOwners := c.Query("filter[permissions][create-variable-sets]") == "true"
	switch {
	case varsetOwners:
		if middleware.TokenMayWriteOrg(c, org.ID) {
			scope, err = h.rbacService.VariableSetCreateProjectScope(ctx, user.ID, org.ID)
		}
	case c.Query("filter[permissions][update]") == "true":
		if middleware.TokenMayWriteOrg(c, org.ID) {
			scope, err = h.rbacService.ProjectAdminScope(ctx, user.ID, org.ID)
		}
	default:
		scope.All, err = h.rbacService.CheckOrgReadProjects(ctx, user.ID, org.ID)
		if err == nil && !scope.All {
			scope, err = h.rbacService.ProjectReadScope(ctx, user.ID, org.ID)
		}
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking project permissions")
		return
	}

	var names []string
	if filter := c.Query("filter[names]"); filter != "" {
		names = strings.Split(filter, ",")
		if len(names) > 1 {
			// Project names can contain commas. Also match the full filter value.
			names = append(names, filter)
		}
	}
	projects, total, err := h.projectRepo.WithContext(ctx).ListReadableMatching(scope, names, c.Query("q"), perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Listing projects")
		return
	}

	if varsetOwners {
		// Variable set writers may lack general project read access. Return only picker fields.
		type ownerAttributes struct {
			Name string `json:"name"`
		}
		owners := make([]jsonapi.Resource[ownerAttributes], 0, len(projects))
		for _, project := range projects {
			owners = append(owners, jsonapi.Resource[ownerAttributes]{
				ID:         project.ID.String(),
				Type:       "projects",
				Attributes: ownerAttributes{Name: project.Name},
			})
		}
		jsonapi.WriteDocumentMeta(c, http.StatusOK, owners, jsonapi.NewPaginationMeta(page, perPage, total))
		return
	}

	// Format projects in JSON:API format
	teamAccess := h.projectTeamAccessScope(c, user.ID, org.ID)
	formattedProjects := make([]jsonapi.Resource[ProjectAttributes], len(projects))
	for i := range projects {
		formattedProjects[i] = formatProjectResponse(&projects[i], org.Name)
		formattedProjects[i].Attributes.Permissions.CanManageTeamAccess = teamAccess.HasProject(projects[i].ID)
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formattedProjects, jsonapi.NewPaginationMeta(page, perPage, total))
}

// Get returns a single project by organization name and project name
// GET /api/v2/organizations/:name/projects/:name
func (h *ProjectHandlerV2) Get(c *gin.Context) {
	orgName := c.Param("name")
	projectName := c.Param("project_name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	project, err := h.projectRepo.GetByOrganizationAndName(org.ID, projectName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}

	// AUD-046: gate the read on org membership, mirroring GetByID. Without this the
	// by-name read leaked project configuration cross-tenant to any authenticated user.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	// Read access to the project, as Terraform Enterprise judges it: a grant on the project, "view
	// all projects" or "manage all projects", or the owners team.
	if !h.authorizeProjectRead(c, user.ID, project) {
		return
	}

	// Get project with all resources for counts
	projectWithResources, err := h.projectRepo.GetByIDWithResources(project.ID)
	if err != nil {
		// Fallback to project without resources if preload fails
		projectWithResources = project
	}

	jsonapi.WriteDocument(c, http.StatusOK, h.projectResponseWithCounts(c, user.ID, projectWithResources, org.Name))
}

// authorizeProjectRead writes the refusal and returns false unless the caller may read the project.
func (h *ProjectHandlerV2) authorizeProjectRead(c *gin.Context, userID uuid.UUID, project *models.Project) bool {
	allowed, err := h.rbacService.CheckResourcePermission(c.Request.Context(), userID,
		rbac.ResourceTypeProject, project.ID.String(), rbac.PermissionProjectRead, &project.ID)
	if err != nil || !allowed {
		apierror.RefuseInOrganization(c, h.rbacService, userID, project.OrganizationID, "You do not have permission to read this project", "Project not found")
		return false
	}
	return true
}

// GetByID returns a single project by ID (TFE-compatible)
// GET /api/v2/projects/:id
func (h *ProjectHandlerV2) GetByID(c *gin.Context) {
	projectIDStr := c.Param("id")

	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID format")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	project, err := h.projectRepo.GetByIDWithResources(projectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}

	// Verify user has access to the organization
	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Read access to the project, as Terraform Enterprise judges it: a grant on the project, "view
	// all projects" or "manage all projects", or the owners team.
	if !h.authorizeProjectRead(c, user.ID, project) {
		return
	}

	data := h.projectResponseWithCounts(c, user.ID, project, org.Name)
	resp := jsonapi.Document{Data: data}
	// TFE ?include=effective-tag-bindings - the provider's tfe_project resource + data.tfe_project read
	// the project's tags this way. A project's effective tags equal its own bindings.
	if includeHasEffectiveTagBindings(c) {
		bindings, _ := h.tagRepo.ListByProject(project.ID)
		if rels, ok := data.Relationships.(*ProjectRelationships); ok {
			rels.EffectiveTagBindings = TagBindingsRelationship(bindings, "effective-tag-bindings")
			rels.TagBindings = TagBindingsRelationship(bindings, "tag-bindings")
		}
		resp.Included = IncludedTagBindingResources(bindings, "effective-tag-bindings")
	}
	jsonapi.WriteDoc(c, http.StatusOK, resp)
}

// includeHasEffectiveTagBindings reports whether the request asked to include effective tag bindings.
// go-tfe sends the include value with underscores (`effective_tag_bindings`); accept the hyphenated
// form too for robustness.
func includeHasEffectiveTagBindings(c *gin.Context) bool {
	inc := c.Query("include")
	return strings.Contains(inc, "effective_tag_bindings") || strings.Contains(inc, "effective-tag-bindings")
}

// Create creates a new project in an organization
// POST /api/v2/organizations/:name/projects
func (h *ProjectHandlerV2) Create(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Check if user has permission to create projects (team-based)
	// Project creation requires org-level manage-projects permission via team membership
	hasManageProjects, err := h.rbacService.CheckOrgManageProjects(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	if !hasManageProjects {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create projects. Project creation requires organization-level manage-projects permission via team membership.")
		return
	}

	var req CreateProjectRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "projects" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'projects'")
		return
	}

	attrs := req.Data.Attributes

	// Validate name length
	if len(attrs.Name) == 0 || len(attrs.Name) > 200 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Validation Error", "Name must be between 1 and 200 characters")
		return
	}
	if attrs.RefuseAutoDestroy(c) {
		return
	}

	// Check for duplicate name in organization (race condition protection)
	existing, _ := h.projectRepo.GetByOrganizationAndName(org.ID, attrs.Name)
	if existing != nil {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Project with this name already exists in this organization")
		return
	}

	project := &models.Project{
		OrganizationID: org.ID,
		Name:           attrs.Name,
		Description:    attrs.Description,
	}
	if !terraform.ApplyProviderLockMode(c, &project.ProviderLockMode, attrs.ProviderLockMode, false) {
		return
	}
	if !setImageCollections(c, project, attrs.AnsibleImageCollections) {
		return
	}

	tags, ok := req.Data.Relationships.bindings(c)
	if !ok {
		return
	}
	if err := h.projectRepo.WithContext(c.Request.Context()).CreateWithTagBindings(project, tags); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
			return
		}
		// Handle duplicate key constraint violation (race condition)
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "23505") {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Project with this name already exists in this organization")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create project")
		return
	}

	// Automatically grant "owners" team admin access to the new project
	// This ensures owners have full access to all projects for granular permissions (runs, state, variables)
	ownersTeam, err := h.teamRepo.GetByName(org.ID, "owners")
	if err == nil && ownersTeam != nil {
		// Check if project access already exists (idempotent)
		existingAccess, err := h.teamRepo.GetProjectAccessByTeamAndProject(ownersTeam.ID, project.ID)
		if err == gorm.ErrRecordNotFound || existingAccess == nil {
			// Project access doesn't exist, create it with "admin" level
			adminAccess := "admin"
			projectAccess := &models.TeamProjectAccess{
				TeamID:    ownersTeam.ID,
				ProjectID: project.ID,
				Access:    &adminAccess,
			}
			if err := h.teamRepo.CreateProjectAccess(projectAccess); err != nil {
				// Log error but don't fail project creation - access can be granted later
				// This is a best-effort operation to ensure owners have access
				_ = err // Explicitly ignore error - project creation should not fail if access grant fails
			}
		}
	}

	// Record the create with the ID its insert allocated.
	if h.recorder != nil {
		ev := audit.ResourceEvent("create", "project", project.ID.String(), project.Name, nil, audit.Scope{OrganizationID: &org.ID, ProjectID: &project.ID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "create project", err)
		}
	}

	jsonapi.WriteDocument(c, http.StatusCreated, h.projectResponse(c, user.ID, project, org.Name))
}

// Update updates a project by organization name and project name
// PATCH /api/v2/organizations/:name/projects/:name
func (h *ProjectHandlerV2) Update(c *gin.Context) {
	orgName := c.Param("name")
	projectName := c.Param("project_name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	project, err := h.projectRepo.GetByOrganizationAndName(org.ID, projectName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}

	// Check if user has permission to update project
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Check org-level permission (team-based) - project management is org-level
	hasOrgManage, err := h.rbacService.CheckOrgManageProjects(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	if !hasOrgManage {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to update projects. Project management requires organization-level manage-projects permission via team membership.", "Project not found")
		return
	}

	var req UpdateProjectRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "projects" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'projects'")
		return
	}

	attrs := req.Data.Attributes
	if attrs.RefuseAutoDestroy(c) {
		return
	}
	// The edit is made on a copy: only what it changes is written (ProjectRepository.Update).
	loaded := *project

	if attrs.Name != nil && *attrs.Name != "" {
		// Check if new name conflicts with existing project in organization
		if *attrs.Name != project.Name {
			existing, _ := h.projectRepo.GetByOrganizationAndName(org.ID, *attrs.Name)
			if existing != nil {
				jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Project with this name already exists in this organization")
				return
			}
		}
		project.Name = *attrs.Name
	}
	if attrs.Description != nil {
		project.Description = *attrs.Description
	}
	if msg, ok := h.applyProjectSettings(project, projectSettingsAttrs{
		DefaultExecutionMode: attrs.DefaultExecutionMode,
		DefaultAgentPoolID:   attrs.DefaultAgentPoolID.Pointer(),
		SettingOverwrites:    attrs.SettingOverwrites,
		TofuVersion:          attrs.TofuVersion,
		TofuRunImageID:       attrs.TofuRunImageID.Pointer(),
		AnsibleRunImageID:    attrs.AnsibleRunImageID.Pointer(),
		IdentityBindingID:    attrs.IdentityBindingID.Pointer(),
	}); !ok {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Project Settings", msg)
		return
	}
	if !terraform.ApplyProviderLockMode(c, &project.ProviderLockMode, attrs.ProviderLockMode, false) {
		return
	}
	if !applyRunTimeout(c, "Invalid Project Settings", &project.RunTimeout, attrs.RunTimeout) {
		return
	}
	if attrs.AnsibleImageCollections != nil && !setImageCollections(c, project, *attrs.AnsibleImageCollections) {
		return
	}

	tags, ok := req.Data.Relationships.bindings(c)
	if !ok {
		return
	}
	if err := h.projectRepo.WithContext(c.Request.Context()).UpdateWithTagBindings(&loaded, project, tags); err != nil {
		if repository.IsUniqueViolationOn(err, "idx_org_project") {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "Project with this name already exists in this organization")
			return
		}
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update project")
		return
	}

	// Record the committed update.
	if h.recorder != nil {
		ev := audit.ResourceEvent("update", "project", project.ID.String(), project.Name, req.Data.auditChanges(), audit.Scope{OrganizationID: &org.ID, ProjectID: &project.ID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "update project", err)
		}
	}

	jsonapi.WriteDocument(c, http.StatusOK, h.projectResponse(c, user.ID, project, org.Name))
}

func writeProjectOwns(c *gin.Context, owns *repository.ProjectOwnsError) {
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The project still owns "+strings.Join(owns.Kinds, ", ")+". Move those resources where supported, or delete them, before deleting the project.")
}

// Delete deletes a project by organization name and project name
// DELETE /api/v2/organizations/:name/projects/:name
func (h *ProjectHandlerV2) Delete(c *gin.Context) {
	orgName := c.Param("name")
	projectName := c.Param("project_name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	project, err := h.projectRepo.GetByOrganizationAndName(org.ID, projectName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}

	// Check if user has permission to delete project
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Check org-level permission (team-based: CheckOrgManageProjects checks for "owners" team and manage-projects permission)
	hasOrgManage, err := h.rbacService.CheckOrgManageProjects(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	if !hasOrgManage {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to delete projects. Project deletion requires organization-level manage-projects permission via team membership (e.g., being in the 'owners' team).", "Project not found")
		return
	}

	// The event is recorded only when this request's delete removed the project.
	removed, err := h.projectRepo.WithContext(c.Request.Context()).Tombstone(project.ID, user.ID)
	if err != nil {
		if apierror.TombstoneConflict(c, err) {
			return
		}
		if owns := (*repository.ProjectOwnsError)(nil); errors.As(err, &owns) {
			writeProjectOwns(c, owns)
			return
		}
		apierror.Internal(c, "There was a problem deleting the project.", err)
		return
	}
	if !removed {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}
	if h.recorder != nil {
		ev := audit.ResourceEvent("delete", "project", project.ID.String(), project.Name, nil, audit.Scope{OrganizationID: &org.ID, ProjectID: &project.ID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "delete project", err)
		}
	}

	c.Status(http.StatusNoContent)
}

// UpdateByID updates a project by ID (TFE-compatible: go-tfe Projects.Update → PATCH /projects/:id).
// Serves both tfe_project (name/description) and tfe_project_settings (default-execution-mode,
// default-agent-pool-id, setting-overwrites).
// PATCH /api/v2/projects/:id
func (h *ProjectHandlerV2) UpdateByID(c *gin.Context) {
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID format")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Project management is an org-level permission (team-based), same as the by-name Update.
	hasOrgManage, err := h.rbacService.CheckOrgManageProjects(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasOrgManage {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to update projects in this organization", "Project not found")
		return
	}

	var patch updateProjectByIDRequest
	if err := c.ShouldBindJSON(&patch); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if patch.Data.Type != "projects" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'projects'")
		return
	}
	if !jsonapi.ValidatePatchUUID(c, patch.Data.ID, project.ID) {
		return
	}
	req := UpdateProjectRequestV2{Data: patch.Data.projectUpdateData}

	attrs := req.Data.Attributes
	if attrs.RefuseAutoDestroy(c) {
		return
	}
	loaded := *project
	if attrs.Name != nil && *attrs.Name != "" && *attrs.Name != project.Name {
		if existing, _ := h.projectRepo.GetByOrganizationAndName(org.ID, *attrs.Name); existing != nil {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Project with this name already exists in this organization")
			return
		}
		project.Name = *attrs.Name
	}
	if attrs.Description != nil {
		project.Description = *attrs.Description
	}
	if msg, ok := h.applyProjectSettings(project, projectSettingsAttrs{
		DefaultExecutionMode: attrs.DefaultExecutionMode,
		DefaultAgentPoolID:   attrs.DefaultAgentPoolID.Pointer(),
		SettingOverwrites:    attrs.SettingOverwrites,
		TofuVersion:          attrs.TofuVersion,
		TofuRunImageID:       attrs.TofuRunImageID.Pointer(),
		AnsibleRunImageID:    attrs.AnsibleRunImageID.Pointer(),
		IdentityBindingID:    attrs.IdentityBindingID.Pointer(),
	}); !ok {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Project Settings", msg)
		return
	}
	if !terraform.ApplyProviderLockMode(c, &project.ProviderLockMode, attrs.ProviderLockMode, false) {
		return
	}
	if !applyRunTimeout(c, "Invalid Project Settings", &project.RunTimeout, attrs.RunTimeout) {
		return
	}
	if attrs.AnsibleImageCollections != nil && !setImageCollections(c, project, *attrs.AnsibleImageCollections) {
		return
	}

	tags, ok := req.Data.Relationships.bindings(c)
	if !ok {
		return
	}
	if err := h.projectRepo.WithContext(c.Request.Context()).UpdateWithTagBindings(&loaded, project, tags); err != nil {
		if repository.IsUniqueViolationOn(err, "idx_org_project") {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "Project with this name already exists in this organization")
			return
		}
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update project")
		return
	}

	// Record the committed update.
	if h.recorder != nil {
		ev := audit.ResourceEvent("update", "project", project.ID.String(), project.Name, req.Data.auditChanges(), audit.Scope{OrganizationID: &org.ID, ProjectID: &project.ID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "update project", err)
		}
	}

	jsonapi.WriteDocument(c, http.StatusOK, h.projectResponse(c, user.ID, project, org.Name))
}

// DeleteByID deletes a project by ID (TFE-compatible)
// DELETE /api/v2/projects/:id
func (h *ProjectHandlerV2) DeleteByID(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID format")
		return
	}

	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}

	// Get organization for validation and activity logging
	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Check if user has permission to delete project
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Check org-level permission (team-based: CheckOrgManageProjects checks for "owners" team and manage-projects permission)
	hasOrgManage, err := h.rbacService.CheckOrgManageProjects(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	if !hasOrgManage {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to delete projects. Project deletion requires organization-level manage-projects permission via team membership (e.g., being in the 'owners' team).", "Project not found")
		return
	}

	// The event is recorded only when this request's delete removed the project.
	removed, err := h.projectRepo.WithContext(c.Request.Context()).Tombstone(project.ID, user.ID)
	if err != nil {
		if apierror.TombstoneConflict(c, err) {
			return
		}
		if owns := (*repository.ProjectOwnsError)(nil); errors.As(err, &owns) {
			writeProjectOwns(c, owns)
			return
		}
		apierror.Internal(c, "There was a problem deleting the project.", err)
		return
	}
	if !removed {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}
	if h.recorder != nil {
		ev := audit.ResourceEvent("delete", "project", project.ID.String(), project.Name, nil, audit.Scope{OrganizationID: &org.ID, ProjectID: &project.ID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "delete project", err)
		}
	}

	c.Status(http.StatusNoContent)
}
