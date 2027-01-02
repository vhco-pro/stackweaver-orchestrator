// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/capturemanifest"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
)

type ConfigurationVersionHandlerV2 struct {
	configVersionRepo *repository.ConfigurationVersionRepository
	workspaceRepo     *repository.WorkspaceRepository
	authService       *auth.Service
	storageClient     storage.Client
	rbacService       *rbac.Service // used by the download endpoint's normal-bearer leg
}

// uploadAddressLifetime is how long a configuration version's upload address is taken after the
// version was created. The address carries its own authorization, so one that was never used does
// not stay good for ever.
const uploadAddressLifetime = time.Hour

func NewConfigurationVersionHandlerV2(
	configVersionRepo *repository.ConfigurationVersionRepository,
	workspaceRepo *repository.WorkspaceRepository,
	authService *auth.Service,
	storageClient storage.Client,
	rbacService *rbac.Service,
) *ConfigurationVersionHandlerV2 {
	return &ConfigurationVersionHandlerV2{
		configVersionRepo: configVersionRepo,
		workspaceRepo:     workspaceRepo,
		authService:       authService,
		storageClient:     storageClient,
		rbacService:       rbacService,
	}
}

type CreateConfigurationVersionRequestV2 struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			AutoQueueRuns *bool `json:"auto-queue-runs,omitempty"`
			Speculative   *bool `json:"speculative,omitempty"`
			Provisional   *bool `json:"provisional,omitempty"`
		} `json:"attributes"`
	} `json:"data"`
}

// Create creates a new configuration version (TFE-compatible)
// POST /api/v2/workspaces/:id/configuration-versions
// Returns a configuration version with an upload URL
func (h *ConfigurationVersionHandlerV2) Create(c *gin.Context) {
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	// Verify workspace exists
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}
	if !h.authorizeWorkspaceRuns(c, workspace) {
		return
	}
	overQuota, err := repository.StorageOverQuota(h.workspaceRepo.DB().WithContext(c.Request.Context()),
		workspace.Project.OrganizationID, repository.DeploymentStorageQuota())
	if err != nil {
		logger.Errorf("checking the storage quota for workspace %s: %v", workspace.ID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if overQuota {
		apierror.WriteStorageQuotaReached(c)
		return
	}

	var req CreateConfigurationVersionRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		// If JSON parsing fails, use defaults
		req.Data.Attributes.AutoQueueRuns = new(bool)
		req.Data.Attributes.Speculative = new(bool)
		*req.Data.Attributes.Speculative = false
	}

	autoQueueRuns := false
	if req.Data.Attributes.AutoQueueRuns != nil {
		autoQueueRuns = *req.Data.Attributes.AutoQueueRuns
	}

	speculative := false
	if req.Data.Attributes.Speculative != nil {
		speculative = *req.Data.Attributes.Speculative
	}

	authMethod, _ := c.Get("auth_method")
	method, _ := authMethod.(string)
	configSource := configurationVersionSource(method, c.GetHeader("User-Agent"), c.GetHeader("X-Terraform-Integration"))

	// Create configuration version
	configVersion := &models.ConfigurationVersion{
		WorkspaceID:   workspaceID,
		Status:        models.ConfigurationVersionStatusPending,
		Source:        configSource, // TFE-compatible: "tfe-api", "tfe-ui", "tfe-cli", "tfe-vcs" (indicates how config version was created)
		AutoQueueRuns: autoQueueRuns,
		Speculative:   speculative,
		Provisional:   req.Data.Attributes.Provisional != nil && *req.Data.Attributes.Provisional,
	}

	if err := h.configVersionRepo.Create(configVersion); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create configuration version")
		return
	}

	// Generate upload URL with temporary token (TFE-compatible format)
	// Terraform CLI doesn't send Authorization header for upload URLs, so we use
	// a temporary token in the URL query parameter (similar to pre-signed URLs)
	host := c.GetHeader("Host")
	if host == "" {
		host = c.Request.Host
	}
	scheme := requestScheme(c)
	// Include upload token in URL query parameter
	uploadURL := fmt.Sprintf("%s://%s/api/v2/configuration-versions/%s/upload?token=%s",
		scheme, host, configVersion.ID, configVersion.UploadToken)

	logger.Infof("Created config version %s for workspace %s", configVersion.ID, workspaceID)

	// Format in TFE-compatible JSON:API format
	jsonapi.WriteDocument(c, http.StatusCreated, configurationVersionResource(configVersion.ID, ConfigurationVersionAttributes{
		Status:        configVersion.Status,
		UploadURL:     uploadURL,
		Source:        configVersion.Source,
		AutoQueueRuns: configVersion.AutoQueueRuns,
		Speculative:   configVersion.Speculative,
		Provisional:   configVersion.Provisional,
		CreatedAt:     jsonapi.FormatTime(configVersion.CreatedAt),
	}, workspace.ID, uploadURL))
}

// authorizeWorkspaceRuns writes the JSON:API error and returns false unless the caller may create
// runs in the workspace. A new configuration version is what a run without one plans, so creating
// one takes the same Plan permission as RunHandlerV2.Create.
func (h *ConfigurationVersionHandlerV2) authorizeWorkspaceRuns(c *gin.Context, ws *models.Workspace) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	ctx := c.Request.Context()
	allowed, err := h.rbacService.CheckRunPermission(ctx, user.ID, ws.ID, ws.ProjectID, "plan")
	if err != nil {
		apierror.Internal(c, "Checking permission to queue plans", err)
		return false
	}
	if !allowed {
		apierror.RefuseInProject(c, h.rbacService, user.ID, ws.ProjectID, runPermissionRefusal(ctx, queuePlanRefusal), "Workspace not found")
		return false
	}
	return true
}

// authorizeWorkspaceRead checks workspace read access. An individual version lookup also
// accepts Plan so the CLI can read the configuration version it uploaded.
func (h *ConfigurationVersionHandlerV2) authorizeWorkspaceRead(c *gin.Context, workspaceID, missing string, allowPlan bool) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	ws, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return false
	}
	ctx := c.Request.Context()
	allowed, err := h.rbacService.CheckWorkspacePermission(ctx, user.ID, ws.ID, rbac.PermissionWorkspaceRead, ws.ProjectID)
	if err == nil && !allowed && allowPlan {
		allowed, err = h.rbacService.CheckRunPermission(ctx, user.ID, ws.ID, ws.ProjectID, "plan")
	}
	if err != nil || !allowed {
		apierror.RefuseInProject(c, h.rbacService, user.ID, ws.ProjectID, "You do not have permission to read this workspace", missing)
		return false
	}
	return true
}

// Get retrieves a configuration version by ID (TFE-compatible)
// GET /api/v2/configuration-versions/:id
func (h *ConfigurationVersionHandlerV2) Get(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid configuration version ID")
		return
	}

	configVersion, err := h.configVersionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Configuration version not found")
		return
	}
	if !h.authorizeWorkspaceRead(c, configVersion.WorkspaceID, "Configuration version not found", true) {
		return
	}

	// Use absolute URL based on request host
	host := c.GetHeader("Host")
	if host == "" {
		host = c.Request.Host
	}
	scheme := requestScheme(c)
	uploadURL := fmt.Sprintf("%s://%s/api/v2/configuration-versions/%s/upload", scheme, host, configVersion.ID)

	jsonapi.WriteDocument(c, http.StatusOK, configurationVersionResource(configVersion.ID, ConfigurationVersionAttributes{
		Status:        configVersion.Status,
		UploadURL:     uploadURL,
		Source:        configVersion.Source,
		AutoQueueRuns: configVersion.AutoQueueRuns,
		Speculative:   configVersion.Speculative,
		Provisional:   configVersion.Provisional,
		CreatedAt:     jsonapi.FormatTime(configVersion.CreatedAt),
		UpdatedAt:     jsonapi.FormatTime(configVersion.UpdatedAt),
		Members:       capturemanifest.Of(configVersion.CaptureManifest),
	}, configVersion.WorkspaceID, uploadURL))
}

// Upload handles configuration file upload (TFE-compatible)
// PUT /api/v2/configuration-versions/:id/upload?token=<upload_token>
// Terraform sends the configuration as raw binary data (tar.gz) in the request body
// Authentication is done via token in query parameter (not Authorization header)
func (h *ConfigurationVersionHandlerV2) Upload(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid configuration version ID")
		return
	}

	// Validate upload token from query parameter
	uploadToken := c.Query("token")
	if uploadToken == "" {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Upload token required")
		return
	}

	configVersion, err := h.configVersionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Configuration version not found")
		return
	}

	// Verify upload token matches. AUD-072: constant-time compare so a timing side channel can't
	// be used to recover the token byte-by-byte (ConstantTimeCompare is also length-safe).
	if subtle.ConstantTimeCompare([]byte(configVersion.UploadToken), []byte(uploadToken)) != 1 {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Invalid upload token")
		return
	}
	// The address is good for uploadAddressLifetime from the version's creation. Checked after
	// the token, so only the holder of the address learns that it expired.
	if time.Since(configVersion.CreatedAt) > uploadAddressLifetime {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "The upload address of this configuration version has expired; create a new configuration version and upload to its address")
		return
	}
	logger.Infof("Receiving the upload of configuration version %s", configVersion.ID)

	if configVersion.Status != models.ConfigurationVersionStatusPending {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", fmt.Sprintf("Configuration version is not in pending status (current: %s)", configVersion.Status))
		return
	}

	// Read uploaded file (Terraform sends configuration as tar.gz)
	// Store in MinIO so runners can access it
	// TFE expects raw binary data in PUT request body
	// An archive that is stored encrypted is held in memory, so it has the installation's size at most.
	storageKey := models.ConfigurationTarballKey(configVersion.ID)
	if limit := storage.SealedLimit(h.storageClient, storageKey); limit > 0 {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
	}
	uploadData, err := c.GetRawData()
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", (&storage.SealedSizeError{Max: tooLarge.Limit}).Error())
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", fmt.Sprintf("Failed to read upload data: %v", err))
		return
	}

	if len(uploadData) == 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "No upload data provided")
		return
	}

	// Store configuration files in MinIO
	// Path: configuration-versions/{config_version_id}/config.tar.gz
	if h.storageClient == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Storage client not initialized")
		return
	}

	if err := h.storageClient.Put(c.Request.Context(), storageKey, uploadData); err != nil {
		apierror.Internal(c, "Failed to store configuration files", err)
		return
	}

	// Update status to uploaded. AUD-023: this is the "status" step of the create -> upload ->
	// status sequence, and object storage is not transactional with the DB. The store above
	// succeeded, so if this status write fails we would otherwise leave the object orphaned behind
	// a configuration version stuck in "pending" (a run would never pick it up, and it is not under
	// a prefix the workspace-delete prune covers). Compensate by best-effort deleting the object we
	// just stored so a client retry starts clean, mirroring the org-bootstrap cleanup pattern.
	configVersion.Status = models.ConfigurationVersionStatusUploaded
	configVersion.UpdatedAt = time.Now()
	if err := h.configVersionRepo.Update(configVersion); err != nil {
		if delErr := h.storageClient.Delete(c.Request.Context(), storageKey); delErr != nil {
			logger.Warnf("Failed to clean up stored config after status update failure for %s: %s", configVersion.ID, failure.Class(delErr))
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update configuration version")
		return
	}

	logger.Infof("Successfully stored configuration file (%d bytes) for config version %s", len(uploadData), configVersion.ID)

	// TFE returns 200 OK with the updated configuration version
	// Use absolute URL based on request host
	host := c.GetHeader("Host")
	if host == "" {
		host = c.Request.Host
	}
	scheme := requestScheme(c)
	uploadURL := fmt.Sprintf("%s://%s/api/v2/configuration-versions/%s/upload", scheme, host, configVersion.ID)
	jsonapi.WriteDocument(c, http.StatusOK, configurationVersionResource(configVersion.ID, ConfigurationVersionAttributes{
		Status:        configVersion.Status,
		UploadURL:     uploadURL,
		Source:        configVersion.Source,
		AutoQueueRuns: configVersion.AutoQueueRuns,
		Speculative:   configVersion.Speculative,
		Provisional:   configVersion.Provisional,
		CreatedAt:     jsonapi.FormatTime(configVersion.CreatedAt),
		UpdatedAt:     jsonapi.FormatTime(configVersion.UpdatedAt),
	}, configVersion.WorkspaceID, uploadURL))
}

// ListByWorkspace lists configuration versions for a workspace (TFE-compatible)
// GET /api/v2/workspaces/:id/configuration-versions
func (h *ConfigurationVersionHandlerV2) ListByWorkspace(c *gin.Context) {
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}
	if !h.authorizeWorkspaceRead(c, workspaceID, "Workspace not found", false) {
		return
	}

	configVersions, err := h.configVersionRepo.GetByWorkspaceID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list configuration versions")
		return
	}

	data := make([]jsonapi.Resource[ConfigurationVersionAttributes], len(configVersions))
	for i, cv := range configVersions {
		uploadURL := fmt.Sprintf("/api/v2/configuration-versions/%s/upload", cv.ID)
		data[i] = configurationVersionResource(cv.ID, ConfigurationVersionAttributes{
			Status:        cv.Status,
			UploadURL:     uploadURL,
			Source:        cv.Source,
			AutoQueueRuns: cv.AutoQueueRuns,
			Speculative:   cv.Speculative,
			Provisional:   cv.Provisional,
			CreatedAt:     jsonapi.FormatTime(cv.CreatedAt),
			UpdatedAt:     jsonapi.FormatTime(cv.UpdatedAt),
			Members:       capturemanifest.Of(cv.CaptureManifest),
		}, cv.WorkspaceID, uploadURL)
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// configurationVersionSource names who uploaded a configuration version: tfe-ui for a browser
// session, tfe-cli for the OpenTofu or Terraform CLI, and tfe-api for any other caller, such as
// the tfe provider or a script. The run page shows a run queued from it as "via UI", "via CLI"
// or "via API". OpenTofu's cloud and remote backends send User-Agent OpenTofu/<version>;
// Terraform's cloud backend keeps go-tfe's User-Agent and sends X-Terraform-Integration.
func configurationVersionSource(authMethod, userAgent, integration string) string {
	switch {
	case authMethod == "session":
		return "tfe-ui"
	case authMethod == "api_key" && (strings.HasPrefix(userAgent, "OpenTofu/") || integration != ""):
		return "tfe-cli"
	default:
		return "tfe-api"
	}
}
