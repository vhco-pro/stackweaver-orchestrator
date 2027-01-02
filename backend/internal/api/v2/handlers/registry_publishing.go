// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/vcsbinding"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
	"golang.org/x/mod/semver"
	"gorm.io/gorm"
)

// RegistryPublishingHandler handles module publishing operations
type RegistryPublishingHandler struct {
	moduleRepo        *repository.ModuleRepository
	moduleVersionRepo *repository.ModuleVersionRepository
	orgRepo           *repository.OrganizationRepository
	vcsConnectionRepo *repository.VCSConnectionRepository
	authService       *auth.Service
	rbacService       *rbac.Service
	githubAppManager  *vcs.GitHubAppManager
	publisher         *registry.ModulePublisher
	publishLimiter    *RegistryPublishLimiter
	workItems         *coreansible.WorkItemService // requests module_tag_snapshot captures (#938)
	git               *gitConnectionAPI
	providers         vcsbinding.ProviderSource
}

// SetRegistryPublishLimiter shares the API process's limit with the other registry publish paths.
func (h *RegistryPublishingHandler) SetRegistryPublishLimiter(limiter *RegistryPublishLimiter) {
	h.publishLimiter = limiter
}

// SetWorkItems sets the service that requests a tag's capture.
func (h *RegistryPublishingHandler) SetWorkItems(s *coreansible.WorkItemService) { h.workItems = s }

// SetVCSConnections shares the providers and Generic Git admission gate.
func (h *RegistryPublishingHandler) SetVCSConnections(connections *VCSConnectionHandlerV2) {
	h.git = connections.git
	h.providers = connections.providers
}

func NewRegistryPublishingHandler(
	moduleRepo *repository.ModuleRepository,
	moduleVersionRepo *repository.ModuleVersionRepository,
	orgRepo *repository.OrganizationRepository,
	vcsConnectionRepo *repository.VCSConnectionRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	githubAppManager *vcs.GitHubAppManager,
	publisher *registry.ModulePublisher,
) *RegistryPublishingHandler {
	return &RegistryPublishingHandler{
		moduleRepo:        moduleRepo,
		moduleVersionRepo: moduleVersionRepo,
		orgRepo:           orgRepo,
		vcsConnectionRepo: vcsConnectionRepo,
		authService:       authService,
		rbacService:       rbacService,
		githubAppManager:  githubAppManager,
		publisher:         publisher,
	}
}

// requireModuleManage gates registry-module mutations (AUD-004): only a caller with
// org manage-modules permission may create/publish/delete modules. Returns the
// authenticated user + org on success; writes the JSON:API error and returns ok=false
// otherwise. JWT identities bypass the org wall, so this per-handler check is what
// actually enforces tenant isolation on the publish plane.
func (h *RegistryPublishingHandler) requireModuleManage(c *gin.Context, orgName string) (*models.User, *models.Organization, bool) {
	user, org, ok := h.resolveUserAndOrg(c, orgName)
	if !ok {
		return nil, nil, false
	}
	hasPermission, err := h.rbacService.CheckOrgManageModules(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to manage modules in this organization")
		return nil, nil, false
	}
	return user, org, true
}

// requireModuleRead gates registry-module reads on org membership (AUD-004): module
// listings expose VCS repo wiring and publish topology, so a non-member of the org
// must not read them.
func (h *RegistryPublishingHandler) requireModuleRead(c *gin.Context, orgName string) (*models.User, *models.Organization, bool) {
	user, org, ok := h.resolveUserAndOrg(c, orgName)
	if !ok {
		return nil, nil, false
	}
	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, org.ID)
	if err != nil || !inOrg {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You are not a member of this organization")
		return nil, nil, false
	}
	return user, org, true
}

// resolveUserAndOrg fetches the authenticated user and the named organization,
// writing the appropriate 401/404 on failure.
func (h *RegistryPublishingHandler) resolveUserAndOrg(c *gin.Context, orgName string) (*models.User, *models.Organization, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, nil, false
	}
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil, nil, false
	}
	return user, org, true
}

// CreateRegistryModuleRequest is the registry-modules document a module is created from (#858,
// D6). Its attributes keep the snake_case spelling the registry-modules resource answers with (D3).
type CreateRegistryModuleRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			Name            string     `json:"name" binding:"required"`
			Provider        string     `json:"provider" binding:"required"`
			Description     string     `json:"description"`
			VCSConnectionID *uuid.UUID `json:"vcs_connection_id,omitempty"`
			VCSRepositoryID *string    `json:"vcs-repository-id,omitempty"`
			VCSRepository   string     `json:"vcs_repository,omitempty"`
			AutoPublishTags *bool      `json:"auto_publish_tags"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *CreateRegistryModuleRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// CreateModule handles POST /api/v2/organizations/:name/registry/modules
func (h *RegistryPublishingHandler) CreateModule(c *gin.Context) {
	orgName := c.Param("name")

	// AUD-004: creating a module requires org manage-modules permission.
	user, org, ok := h.requireModuleManage(c, orgName)
	if !ok {
		return
	}

	var body CreateRegistryModuleRequest
	if !jsonapi.BindDocument(c, &body, "registry-modules") {
		return
	}
	req := body.Data.Attributes
	if utf8.RuneCountInString(req.Provider) > 50 {
		jsonapi.WriteAttributeError(c, "Invalid Attribute", "provider", "provider must be at most 50 characters")
		return
	}
	if utf8.RuneCountInString(req.Name) > 255 {
		jsonapi.WriteAttributeError(c, "Invalid Attribute", "name", "name must be at most 255 characters")
		return
	}

	// A sent auto_publish_tags is stored as sent. When the key is absent the module publishes from
	// tags exactly when it has a VCS connection to publish from, which is the rule the create
	// dialog applies; a manual module is then not stored as tag-based.
	autoPublishTags := req.VCSConnectionID != nil
	if req.AutoPublishTags != nil {
		autoPublishTags = *req.AutoPublishTags
	}

	// Validate VCS connection if provided: it must be a connection of this organization. The
	// organization is part of the lookup, so a connection of another organization and one that
	// does not exist get one answer. They used to get a 403 and a 400, which told a caller
	// which connection identifiers are real.
	ctx := c.Request.Context()
	var initial *registry.InitialGitTags
	var genericGit bool
	var connection *models.VCSConnection
	if req.VCSConnectionID != nil {
		scope := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx)
		conn, err := scope.VCSConnection(*req.VCSConnectionID, org.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "VCS connection not found")
			return
		}
		connection = conn
		genericGit = conn.Provider == models.VCSProviderGit
		if genericGit {
			if err := gitremote.CheckRepository(req.VCSRepository); err != nil {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Git Repository", err.Error())
				return
			}
			if autoPublishTags {
				initial, ok = h.readInitialGitTags(c, conn, req.VCSRepository)
				if !ok {
					return
				}
			}
		}
	}

	binding, ok := vcsbinding.Resolve(c, h.providers, connection, req.VCSRepository, req.VCSRepositoryID)
	if !ok {
		return
	}

	// Create module
	module, err := h.publisher.CreateModule(
		ctx,
		org.ID,
		req.Name,
		req.Provider,
		req.Description,
		req.VCSConnectionID,
		*binding,
		autoPublishTags,
		user.ID,
		initial,
	)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "VCS connection not found")
		return
	}
	if err != nil {
		if errors.Is(err, registry.ErrModuleExists) {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict,
				fmt.Sprintf("Module %s/%s already exists in this organization", req.Name, req.Provider))
			return
		}
		if genericGit {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "The Git-backed module could not be created.")
			return
		}
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// A module that publishes from tags starts with the latest one GitHub has.
	if autoPublishTags && !genericGit && req.VCSConnectionID != nil && req.VCSRepository != "" && h.githubAppManager != nil && h.githubAppManager.IsEnabled() {
		// Get VCS connection
		vcsConn, err := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx).VCSConnection(*req.VCSConnectionID, org.ID)
		if err == nil && vcsConn.InstallationID != "" {
			// Parse repository owner and name
			parts := strings.Split(req.VCSRepository, "/")
			if len(parts) == 2 {
				owner, repoName := parts[0], parts[1]

				// Get GitHub service
				githubService := h.githubAppManager.GetService()

				// Fetch latest tag
				latestTag, err := githubService.GetLatestTag(ctx, vcsConn.InstallationID, owner, repoName)
				if err == nil && latestTag != nil {
					tagName := latestTag.GetName()

					// Extract version from tag
					version := registry.ExtractVersionFromTag(tagName)

					// Validate version
					if err := registry.ValidateSemanticVersion(version); err == nil {
						// Queue a capture of the latest tag; the version is published from its snapshot.
						if !h.moduleVersionRepo.Exists(module.ID, version) {
							if err := h.PublishFromGitTag(ctx, module.ID, tagName, req.VCSRepository); err != nil {
								logger.Infof("Failed to queue the latest version %s of module %s: %v", version, module.Name, err)
							} else {
								logger.Infof("Queued the capture of tag %s for module %s", tagName, module.Name)
							}
						}
					}
				}
			}
		}
	}

	// Create webhook if VCS-connected and auto-publish enabled
	// TODO: Create webhook for tag push events
	// This will be implemented when we extend the webhook handler
	_ = req.VCSConnectionID != nil && autoPublishTags && h.githubAppManager != nil && h.githubAppManager.IsEnabled()

	jsonapi.WriteDocument(c, http.StatusCreated, publishedModuleResource(module))
}

type UpdateRegistryModuleRequest struct {
	Data *struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type" binding:"required"`
		Attributes struct {
			VCSConnectionID jsonapi.NotNull[uuid.UUID] `json:"vcs_connection_id,omitempty"`
			VCSRepository   *string                    `json:"vcs_repository,omitempty"`
			VCSRepositoryID jsonapi.NotNull[string]    `json:"vcs-repository-id,omitempty"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

func (r *UpdateRegistryModuleRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// UpdateModule changes a module's repository while preserving its registry address and versions.
func (h *RegistryPublishingHandler) UpdateModule(c *gin.Context) {
	_, org, ok := h.requireModuleManage(c, c.Param("name"))
	if !ok {
		return
	}
	module, err := h.moduleRepo.GetByOrganizationAndName(org.ID, c.Param("module_name"), c.Param("provider"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Module not found")
		return
	}
	var req UpdateRegistryModuleRequest
	if !jsonapi.BindDocument(c, &req, "registry-modules") {
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, module.ID) {
		return
	}
	attrs := req.Data.Attributes
	if attrs.VCSConnectionID.Null {
		jsonapi.WriteNullRefused(c, "data.attributes.vcs_connection_id", "supply the module's VCS connection")
		return
	}
	if attrs.VCSRepositoryID.Null {
		jsonapi.WriteNullRefused(c, "data.attributes.vcs-repository-id", "omit the ID to keep the repository binding")
		return
	}
	connectionID, name := module.VCSConnectionID, module.VCSRepository
	if attrs.VCSConnectionID.Present {
		connectionID = attrs.VCSConnectionID.Pointer()
	}
	if attrs.VCSRepository != nil {
		name = *attrs.VCSRepository
	}
	keepsBinding := !attrs.VCSRepositoryID.Present && name == module.VCSRepository && reflect.DeepEqual(connectionID, module.VCSConnectionID)
	if keepsBinding && !attrs.VCSConnectionID.Present {
		jsonapi.WriteDocument(c, http.StatusOK, publishedModuleResource(module))
		return
	}
	if connectionID == nil || name == "" {
		jsonapi.WriteAttributeError(c, "Invalid repository settings", "vcs_repository", "Supply the repository and its VCS connection.")
		return
	}
	ctx := c.Request.Context()
	conn, err := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx).VCSConnection(*connectionID, org.ID)
	if err != nil {
		jsonapi.WriteAttributeError(c, "Invalid repository settings", "vcs_connection_id", "VCS connection not found.")
		return
	}
	if keepsBinding {
		jsonapi.WriteDocument(c, http.StatusOK, publishedModuleResource(module))
		return
	}
	if conn.Provider == models.VCSProviderGit {
		if err := gitremote.CheckRepository(name); err != nil {
			jsonapi.WriteAttributeError(c, "Invalid repository settings", "vcs_repository", err.Error())
			return
		}
	}
	binding, ok := vcsbinding.Resolve(c, h.providers, conn, name, attrs.VCSRepositoryID.Pointer())
	if !ok {
		return
	}
	err = h.moduleRepo.UpdateRepository(ctx, module, conn, binding.ConfiguredName, binding.ID, binding.CurrentName)
	if apierror.StateMutationConflict(c, err) {
		return
	}
	if errors.Is(err, repository.ErrVCSConnectionUnavailable) {
		jsonapi.WriteAttributeError(c, "Invalid repository settings", "vcs_connection_id", "VCS connection not found.")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not save the module repository.")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, publishedModuleResource(module))
}

// DeleteModule handles DELETE /api/v2/organizations/:name/registry/modules/:module_name/:provider
func (h *RegistryPublishingHandler) DeleteModule(c *gin.Context) {
	orgName := c.Param("name")
	moduleName := c.Param("module_name")
	provider := c.Param("provider")

	// AUD-004: publishing/deleting a module requires org manage-modules permission.
	_, org, ok := h.requireModuleManage(c, orgName)
	if !ok {
		return
	}

	// Get module
	module, err := h.moduleRepo.GetByOrganizationAndName(org.ID, moduleName, provider)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Module not found")
		return
	}

	// The repository removes the versions and their download rows in the same transaction. It
	// does not rely on a database cascade: AutoMigrate does not create one, so on a fresh install
	// this used to fail with a foreign-key violation for any module that had been published.
	if err := h.moduleRepo.WithContext(c.Request.Context()).Delete(module.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	c.Status(http.StatusNoContent)
}

// DeleteAllModules handles DELETE /api/v2/organizations/:name/registry/modules
func (h *RegistryPublishingHandler) DeleteAllModules(c *gin.Context) {
	orgName := c.Param("name")

	// AUD-004: wiping an org's module registry requires org manage-modules permission.
	_, org, ok := h.requireModuleManage(c, orgName)
	if !ok {
		return
	}

	// Drain the listing rather than taking one capped page of it. This used to load 1000 and
	// stop, so an organization holding more kept the remainder while the caller was told the
	// registry had been emptied - the operator's next action then rests on a false belief. A
	// limit where the contract implies completeness is bad enough on a read; on a destructive
	// path it is worse (#772).
	//
	// Deleting always removes the rows the previous page returned, so re-reading from offset 0
	// each time is correct and cannot skip a module the way an advancing offset would. The loop
	// terminates because every pass deletes what it read; the counter is a guard against a
	// delete that silently fails to remove anything, which would otherwise spin forever.
	const deleteBatch = 100
	moduleRepo := h.moduleRepo.WithContext(c.Request.Context())
	deleted := 0
	for {
		modules, _, err := moduleRepo.List(&org.ID, "", nil, deleteBatch, 0)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		if len(modules) == 0 {
			break
		}

		before := deleted
		for _, module := range modules {
			if err := moduleRepo.Delete(module.ID); err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Deleting module %s: %v", module.Name, err))
				return
			}
			deleted++
		}
		if deleted == before {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error",
				fmt.Sprintf("Deleted %d module(s) but the listing did not shrink; aborting rather than looping", deleted))
			return
		}
	}

	// Nothing to answer with: the modules are gone, as with the other registry deletes (#858, D6).
	c.Status(http.StatusNoContent)
}

// ListModules handles GET /api/v2/organizations/:name/registry/modules
func (h *RegistryPublishingHandler) ListModules(c *gin.Context) {
	orgName := c.Param("name")

	// AUD-004: module listings expose VCS wiring - require org membership.
	_, org, ok := h.requireModuleRead(c, orgName)
	if !ok {
		return
	}

	// This one caps rows, so it cannot use NewFullPageMeta - stating a total equal to the rows
	// returned would claim an organization has exactly 100 modules when it has more. The
	// repository already counts the full set and this call was discarding it. Reporting that
	// total obliges the handler to honour page[number] as well; see PageParams for why serving
	// page 1 for every page is the worse of the two failures.
	page, perPage := jsonapi.PageParams(c, 100, 100)
	modules, total, err := h.moduleRepo.List(&org.ID, "", nil, perPage, jsonapi.Offset(page, perPage))
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	// Format response
	data := make([]jsonapi.Resource[PublishedModuleAttributes], len(modules))
	for i, m := range modules {
		// Get latest version for this module
		var latestVersion string
		var publishedAt time.Time
		var downloads int

		if len(m.Versions) > 0 { // newest first
			latestVersion = m.Versions[0].Version
			publishedAt = m.Versions[0].PublishedAt
			downloads = m.Versions[0].Downloads
		}

		published := jsonapi.FormatTime(publishedAt)
		listAttrs := publishedModuleResource(&m).Attributes
		listAttrs.LatestVersion, listAttrs.PublishedAt, listAttrs.Downloads = &latestVersion, &published, &downloads
		data[i] = jsonapi.Resource[PublishedModuleAttributes]{
			ID:         m.ID.String(),
			Type:       "registry-modules",
			Attributes: listAttrs,
		}
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetModule handles GET /api/v2/organizations/:name/registry/modules/:name/:provider
func (h *RegistryPublishingHandler) GetModule(c *gin.Context) {
	orgName := c.Param("name")
	moduleName := c.Param("module_name")
	provider := c.Param("provider")

	// AUD-004: module detail exposes VCS wiring - require org membership.
	_, org, ok := h.requireModuleRead(c, orgName)
	if !ok {
		return
	}

	module, err := h.moduleRepo.GetByOrganizationAndName(org.ID, moduleName, provider)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Module not found")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, publishedModuleResource(module))
}

func publishedModuleResource(module *models.Module) jsonapi.Resource[PublishedModuleAttributes] {
	attrs := PublishedModuleAttributes{
		Attributes: vcsbinding.Describe(module.VCSRepository, module.VCSConnectionID, module.VCSRepositoryID, module.VCSRepositoryCurrent, module.VCSRepositoryStatus),
		Name:       module.Name, Provider: module.Provider, Description: module.Description,
		VCSRepository: module.VCSRepository, AutoPublishTags: module.AutoPublishTags,
	}
	if module.VCSConnectionID != nil {
		attrs.VCSConnectionID = module.VCSConnectionID.String()
		if module.VCSConnection != nil && module.VCSConnection.OrganizationID == module.OrganizationID {
			attrs.VCSProvider = string(module.VCSConnection.Provider)
			attrs.VCSAccountName = module.VCSConnection.AccountName
		}
	} else {
		if module.VCSDetachedProvider != nil {
			attrs.VCSProvider = string(*module.VCSDetachedProvider)
		}
		if module.VCSDetachedAccountName != nil {
			attrs.VCSAccountName = *module.VCSDetachedAccountName
		}
	}
	return jsonapi.Resource[PublishedModuleAttributes]{ID: module.ID.String(), Type: "registry-modules", Attributes: attrs}
}

// ListModuleVersions handles GET /api/v2/organizations/:name/registry/modules/:module_name/:provider/versions
func (h *RegistryPublishingHandler) ListModuleVersions(c *gin.Context) {
	orgName := c.Param("name")
	moduleName := c.Param("module_name")
	provider := c.Param("provider")

	// AUD-004: module version listings are tenant data - require org membership.
	_, org, ok := h.requireModuleRead(c, orgName)
	if !ok {
		return
	}

	// Get module
	module, err := h.moduleRepo.GetByOrganizationAndName(org.ID, moduleName, provider)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Module not found")
		return
	}

	// Get versions
	versions, err := h.moduleVersionRepo.ListByModule(module.ID)
	if err != nil {
		logger.Errorf("Error listing versions for module %s/%s/%s: %v", orgName, moduleName, provider, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	logger.Infof("ListModuleVersions: Found %d version(s) for module %s/%s/%s", len(versions), orgName, moduleName, provider)

	// Format response (sort by published_at DESC - latest first)
	data := make([]jsonapi.Resource[PublishedModuleVersionAttributes], len(versions))
	for i, v := range versions {
		// Convert JSONB fields to proper format
		var inputs, outputs, dependencies, resources, submodules interface{}
		if v.Inputs != nil {
			inputs = v.Inputs
		}
		if v.Outputs != nil {
			outputs = v.Outputs
		}
		if v.Dependencies != nil {
			dependencies = v.Dependencies
		}
		if v.Resources != nil {
			resources = v.Resources
		}
		if v.Submodules != nil {
			submodules = v.Submodules
		}

		data[i] = jsonapi.Resource[PublishedModuleVersionAttributes]{
			ID:   v.ID.String(),
			Type: "module-versions",
			Attributes: PublishedModuleVersionAttributes{
				Version:      v.Version,
				Source:       v.Source,
				Readme:       v.Readme, // Return raw markdown for frontend Shiki rendering
				PublishedAt:  jsonapi.FormatTime(v.PublishedAt),
				Downloads:    v.Downloads,
				Inputs:       inputs,
				Outputs:      outputs,
				Dependencies: dependencies,
				Resources:    resources,
				Submodules:   submodules,
				TarballSize:  v.TarballSize,
			},
		}
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// PublishVersion handles POST /api/v2/organizations/:name/registry/modules/:name/:provider/versions
func (h *RegistryPublishingHandler) PublishVersion(c *gin.Context) {
	orgName := c.Param("name")
	moduleName := c.Param("module_name")
	provider := c.Param("provider")

	// AUD-004: publishing/deleting a module requires org manage-modules permission.
	_, org, ok := h.requireModuleManage(c, orgName)
	if !ok {
		return
	}

	// Get module
	module, err := h.moduleRepo.GetByOrganizationAndName(org.ID, moduleName, provider)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Module not found")
		return
	}

	finish, ok := h.publishLimiter.admit(c, org.ID)
	if !ok {
		return
	}
	defer finish()

	if !parseRegistryUpload(c) {
		return
	}

	// Check if storage_path is provided (direct S3/MinIO upload)
	storagePath := c.PostForm("storage_path")
	if storagePath != "" {
		// TODO: Implement direct storage path registration
		jsonapi.WriteError(c, http.StatusNotImplemented, "Not Implemented", "Direct storage path registration not yet implemented")
		return
	}

	// Get version from form
	version := c.PostForm("version")
	if version == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "version is required")
		return
	}

	// Get tarball file
	file, err := c.FormFile("file")
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "file is required")
		return
	}

	// Open uploaded file
	src, err := file.Open()
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	defer func() {
		if err := src.Close(); err != nil {
			logger.Warnf("Failed to close source file: %v", err)
		}
	}()

	ctx := c.Request.Context()
	moduleVersion, err := h.publisher.PublishVersionFromTarball(
		ctx,
		module.ID,
		version,
		src,
		file.Size,
	)
	if errors.Is(err, registry.ErrVersionExists) {
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, err.Error())
		return
	}
	if writeRegistryPublishLimit(c, err) {
		return
	}
	if errors.Is(err, registry.ErrArchiveTooLarge) {
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge), err.Error())
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, jsonapi.Resource[PublishedModuleVersionAckAttributes]{
		ID:   moduleVersion.ID.String(),
		Type: "registry-module-versions",
		Attributes: PublishedModuleVersionAckAttributes{
			Version:     moduleVersion.Version,
			PublishedAt: jsonapi.FormatTime(moduleVersion.PublishedAt),
		},
	})
}

const (
	registryStorageLimitTitle = "Registry Storage Limit Reached"
	registryPublishDeadline   = 15 * time.Minute
)

func writeRegistryPublishLimit(c *gin.Context, err error) bool {
	if errors.Is(err, repository.ErrStorageQuotaReached) {
		apierror.WriteStorageQuotaReached(c)
		return true
	}
	var limit *repository.ErrRegistryStorageLimitReached
	if !errors.As(err, &limit) {
		return false
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, registryStorageLimitTitle, limit.Error())
	return true
}

func (h *RegistryPublishingHandler) readInitialGitTags(c *gin.Context, conn *models.VCSConnection, repositoryPath string) (*registry.InitialGitTags, bool) {
	if h.git == nil || h.workItems == nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Reading Git Tags", "The Git server's tags could not be read.")
		return nil, false
	}
	done := h.git.admit(c, conn.OrganizationID, false)
	if done == nil {
		return nil, false
	}
	defer done()
	tags, err := h.initialGitTags(c.Request.Context(), conn, repositoryPath)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Reading Git Tags", "The Git server's tags could not be read.")
		return nil, false
	}
	return tags, true
}

// initialGitTags selects one tag by version, breaking ties by the raw tag name.
func (h *RegistryPublishingHandler) initialGitTags(ctx context.Context, conn *models.VCSConnection, repositoryPath string) (*registry.InitialGitTags, error) {
	list, err := h.git.provider.Tags(ctx, conn, "", repositoryPath, "")
	if err != nil {
		return nil, err
	}
	best, version := "", ""
	for _, tag := range list.Names {
		if registry.ValidateSemanticVersion(tag) != nil {
			continue
		}
		candidate := "v" + registry.ExtractVersionFromTag(tag)
		if order := semver.Compare(candidate, version); order > 0 || (order == 0 && tag < best) {
			best, version = tag, candidate
		}
	}
	return &registry.InitialGitTags{Names: models.TagNames(list.Names), Queue: func(tx *gorm.DB, module *models.Module) error {
		if best == "" {
			return nil
		}
		commit := list.Commits[best]
		if (len(commit) != 40 && len(commit) != 64) || !gitargs.CommitSHARe.MatchString(commit) {
			return errors.New("the Git tag names no commit")
		}
		return h.workItems.RequestObservedModuleTagSnapshot(ctx, tx, module, best, commit)
	}}, nil
}

// PublishFromGitTag queues the publication of a module version from a Git tag
// (vcsdispatch.Dispatcher.PublishTag).
func (h *RegistryPublishingHandler) PublishFromGitTag(ctx context.Context, moduleID uuid.UUID, tagName, repositoryFullName string) error {
	return h.dispatcher().PublishTag(ctx, moduleID, tagName, repositoryFullName)
}

// dispatcher publishes tags with the handler's repositories.
func (h *RegistryPublishingHandler) dispatcher() *vcsdispatch.Dispatcher {
	return &vcsdispatch.Dispatcher{
		Connections: h.vcsConnectionRepo, Modules: h.moduleRepo, ModuleVersions: h.moduleVersionRepo, WorkItems: h.workItems,
	}
}

// DeleteModuleVersion handles DELETE /api/v2/organizations/:name/registry/modules/:module_name/:provider/versions/:version
func (h *RegistryPublishingHandler) DeleteModuleVersion(c *gin.Context) {
	orgName := c.Param("name")
	moduleName := c.Param("module_name")
	provider := c.Param("provider")
	versionStr := c.Param("version")

	// AUD-004: publishing/deleting a module requires org manage-modules permission.
	_, org, ok := h.requireModuleManage(c, orgName)
	if !ok {
		return
	}

	// Get module
	module, err := h.moduleRepo.GetByOrganizationAndName(org.ID, moduleName, provider)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Module not found")
		return
	}

	// Get version
	version, err := h.moduleVersionRepo.GetByModuleAndVersion(module.ID, versionStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Version not found")
		return
	}

	// Delete version
	if err := h.moduleVersionRepo.WithContext(c.Request.Context()).Delete(version.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	logger.Infof("Deleted module version %s/%s/%s@%s", orgName, moduleName, provider, versionStr)
	c.Status(http.StatusNoContent)
}
