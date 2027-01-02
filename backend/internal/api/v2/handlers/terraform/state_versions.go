// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // TFE's integrity check of a pushed state is an MD5, not a security boundary
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/pagination"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

type StateVersionHandlerV2 struct {
	stateVersionRepo  *repository.StateVersionRepository
	workspaceRepo     *repository.WorkspaceRepository
	projectRepo       *repository.ProjectRepository
	authService       *auth.Service
	rbacService       *rbac.Service
	stateService      *state.Service
	storageClient     storage.Client
	stateOutputRepo   *repository.StateVersionOutputRepository
	stateResourceRepo *repository.StateVersionResourceRepository
}

func NewStateVersionHandlerV2(
	stateVersionRepo *repository.StateVersionRepository,
	workspaceRepo *repository.WorkspaceRepository,
	projectRepo *repository.ProjectRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	stateService *state.Service,
	storageClient storage.Client,
	stateOutputRepo *repository.StateVersionOutputRepository,
	stateResourceRepo *repository.StateVersionResourceRepository,
) *StateVersionHandlerV2 {
	return &StateVersionHandlerV2{
		stateVersionRepo:  stateVersionRepo,
		workspaceRepo:     workspaceRepo,
		projectRepo:       projectRepo,
		authService:       authService,
		rbacService:       rbacService,
		stateService:      stateService,
		storageClient:     storageClient,
		stateOutputRepo:   stateOutputRepo,
		stateResourceRepo: stateResourceRepo,
	}
}

// outputCrypto returns the encryption-at-rest service used to decrypt sensitive
// materialized output values, or nil when encryption is disabled.
func (h *StateVersionHandlerV2) outputCrypto() *crypto.CryptoService {
	if h.stateService == nil {
		return nil
	}
	return h.stateService.Crypto()
}

// CreateStateVersionRequestV2 is the document go-tfe marshals for StateVersionCreateOptions
// (#858, D7): md5 and serial are required, the state travels base64-encoded, and a run
// relationship names the run the state belongs to. The two-step upload flow
// (hosted-state-upload-url) is not served, so the state is required here.
type CreateStateVersionRequestV2 struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			Lineage          *string `json:"lineage"`
			MD5              *string `json:"md5" binding:"required"`
			Serial           *int64  `json:"serial" binding:"required"`
			State            *string `json:"state"`
			Force            *bool   `json:"force"`
			JSONState        *string `json:"json-state"`
			JSONStateOutputs *string `json:"json-state-outputs"`
		} `json:"attributes"`
		Relationships struct {
			Run *jsonapi.Relationship `json:"run"`
		} `json:"relationships"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *CreateStateVersionRequestV2) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// RemoveResourceRequest is the state-versions document that removes one resource from the
// latest state, which writes a new state version.
type RemoveResourceRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			Address        string `json:"address" binding:"required"`
			StateVersionID string `json:"state-version-id,omitempty" doc:"The state version the caller looked at. When another version is current, the request is refused with 409."`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *RemoveResourceRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

const stateVersionsType = "state-versions"

// stateVersionResourceWithOutputIDs projects the TFE attributes, committer and relationships.
// A nil slice omits the output relationship.
func (h *StateVersionHandlerV2) stateVersionResourceWithOutputIDs(c *gin.Context, v *models.StateVersion, outputIDs []string) jsonapi.Resource[StateVersionAttributes] {
	status := v.Status
	if status == "" {
		status = "finalized"
	}
	rels := StateVersionRelationships{Workspace: jsonapi.ToOne(v.WorkspaceID, "workspaces")}
	if v.RunID != nil && *v.RunID != "" {
		r := jsonapi.ToOne(*v.RunID, "runs")
		rels.Run = &r
	}
	if outputIDs != nil {
		linkage := make([]jsonapi.ResourceID, 0, len(outputIDs))
		for _, id := range outputIDs {
			linkage = append(linkage, jsonapi.ResourceID{ID: id, Type: "state-version-outputs"})
		}
		rels.Outputs = &jsonapi.ManyRelationship{Data: linkage}
	}
	return jsonapi.Resource[StateVersionAttributes]{
		ID:   v.ID,
		Type: stateVersionsType,
		Attributes: StateVersionAttributes{
			HostedStateDownloadURL: h.hostedStateDownloadURL(c, v),
			Serial:                 v.Serial,
			Lineage:                v.Lineage,
			CreatedAt:              jsonapi.FormatTime(v.CreatedAt),
			Status:                 status,
			Size:                   v.Size,
			ResourcesProcessed:     v.ResourcesProcessed == nil || *v.ResourcesProcessed,
			StateVersion:           v.Version,
			VCSCommitSHA:           v.CommitHash,
			Committer:              v.Committer,
		},
		Relationships: rels,
	}
}

// requestScheme is the scheme the client used to reach the API: the one a TLS-terminating proxy
// reports in X-Forwarded-Proto (only http or https is taken, the leftmost value), else the
// connection's own. Behind an https ingress the API sees plain HTTP, and an http:// URL handed
// back sends the client through a redirect that drops its credential.
func requestScheme(c *gin.Context) string {
	first, _, _ := strings.Cut(c.GetHeader("X-Forwarded-Proto"), ",")
	if scheme := strings.ToLower(strings.TrimSpace(first)); scheme == "http" || scheme == "https" {
		return scheme
	}
	if c.Request.TLS != nil {
		return "https"
	}
	return "http"
}

// hostedStateDownloadURL returns the API URL for downloading state (TFE hosted-state-download-url).
// Terraform fetches state from this URL; it must be reachable (use API URL, not internal MinIO).
func (h *StateVersionHandlerV2) hostedStateDownloadURL(c *gin.Context, v *models.StateVersion) string {
	host := c.GetHeader("Host")
	if host == "" {
		host = c.Request.Host
	}
	return fmt.Sprintf("%s://%s/api/v2/state-versions/%s/download", requestScheme(c), host, v.ID)
}

// ListByWorkspace lists state versions for a workspace (TFE-compatible)
// GET /api/v2/workspaces/:id/state-versions
func (h *StateVersionHandlerV2) ListByWorkspace(c *gin.Context) {
	if c.Query("view") == "diagram" {
		h.diagramHistory(c)
		return
	}
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	// Verify workspace exists and get project ID
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Check permission: state versions read
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// A caller outside the workspace's organization gets the answer for a workspace that does not
	// exist; a member who may not read state is told so by the check that follows.
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	inside, err := apierror.InsideOrganization(c, h.rbacService, user.ID, project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !inside {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	hasPermission, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, workspaceID, workspace.ProjectID, "read")
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view state versions", "Workspace not found")
		return
	}

	page, perPage := pagination.Parse(c, 20)
	if perPage > 100 {
		perPage = 100
	}
	offset := jsonapi.Offset(page, perPage)

	versions, total, err := h.stateVersionRepo.ListByWorkspace(workspaceID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list state versions")
		return
	}

	data := make([]jsonapi.Resource[StateVersionAttributes], 0, len(versions))
	for i := range versions {
		version := &versions[i]
		outputIDs, err := h.stateOutputRepo.ListIDsByStateVersion(version.ID)
		if err != nil {
			apierror.Internal(c, "Reading state outputs", err)
			return
		}
		data = append(data, h.stateVersionResourceWithOutputIDs(c, version, outputIDs))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, perPage, total))
}

// CurrentStateVersion returns the latest state version for a workspace (TFE-compatible).
// GET /api/v2/workspaces/:id/current-state-version
// Terraform remote backend uses this plus hosted-state-download-url to pull state; missing URL caused tfe_* drift.
func (h *StateVersionHandlerV2) CurrentStateVersion(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	if h.serveRecoveryState(c, workspace, "") {
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	ok, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspaceID, rbac.PermissionFullStateRead, workspace.ProjectID)
	if err == nil && !ok && h.queuesRemoteRuns(c.Request.Context(), user.ID, workspace) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "The workspace has no current state version, or you do not have permission to read it")
		return
	}
	if err != nil || !ok {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view state version", "Workspace not found")
		return
	}

	h.serveOrdinaryState(c, workspaceID, func(tx *gorm.DB) {
		version, err := repository.NewStateVersionRepository(tx).GetLatest(workspaceID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "No state version for this workspace")
			return
		}
		if err != nil {
			apierror.Internal(c, "Failed to verify current state version", err)
			return
		}
		var outputs *repository.StateVersionOutputRepository
		if h.stateOutputRepo != nil {
			outputs = repository.NewStateVersionOutputRepository(tx)
		}
		h.writeVersionWithProcessing(c, version, outputs, tx)
	})
}

// queuesRemoteRuns reports whether the caller may queue plans that Stackweaver runs. The Terraform CLI
// reads the current state at init and before a remote plan, and goes on without it only after a 404,
// which is what TFE answers a caller who may not read it. A local workspace is left out: the CLI would
// plan there from an empty state and create everything again.
func (h *StateVersionHandlerV2) queuesRemoteRuns(ctx context.Context, userID uuid.UUID, workspace *models.Workspace) bool {
	if workspace.ExecutionMode == settings.ExecutionModeLocal {
		return false
	}
	mayPlan, err := h.rbacService.CheckRunPermission(ctx, userID, workspace.ID, workspace.ProjectID, "plan")
	return err == nil && mayPlan
}

// Get returns a single state version by ID (TFE-compatible)
// GET /api/v2/state-versions/:id
func (h *StateVersionHandlerV2) Get(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid state version ID")
		return
	}

	version, err := h.stateVersionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "State version not found")
		return
	}

	// Get workspace for permission check
	workspace, err := h.workspaceRepo.GetByID(version.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Check permission: state versions read
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, version.WorkspaceID, workspace.ProjectID, "read")
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view state version", "State version not found")
		return
	}

	h.writeVersionWithProcessing(c, version, h.stateOutputRepo, nil)
}

// Download streams the raw state JSON for a state version (TFE hosted-state-download-url target).
// GET /api/v2/state-versions/:id/download
func (h *StateVersionHandlerV2) Download(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid state version ID")
		return
	}

	version, err := h.stateVersionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "State version not found")
		return
	}

	workspace, err := h.workspaceRepo.GetByID(version.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	if h.serveRecoveryState(c, workspace, id) {
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	ok, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, version.WorkspaceID, rbac.PermissionFullStateRead, workspace.ProjectID)
	if err != nil || !ok {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to download state", "State version not found")
		return
	}

	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	h.serveOrdinaryState(c, version.WorkspaceID, func(tx *gorm.DB) {
		if h.stateService == nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "State storage unavailable")
			return
		}
		var raw []byte
		var err error
		ctx := c.Request.Context()
		capacity := h.stateService.PublicationCapacity()
		if capacity == nil {
			raw, err = h.stateService.ReadAdmittedVersionObject(ctx, tx, version.ID)
		} else {
			profile, profileErr := capacity.Qualified(workspace.StatePublicationProfile)
			if apierror.StatePublication(c, profileErr) {
				return
			}
			limit, done, leaseErr := capacity.AcquireStateRead(profile, version.Size, false)
			if apierror.StatePublication(c, leaseErr) {
				return
			}
			release = done
			raw, err = h.stateService.ReadBoundedAdmittedVersionObject(ctx, tx, version.ID, limit)
		}
		if apierror.StatePublication(c, err) || apierror.StateUnreadable(c, err) || apierror.StateMissing(c, err) {
			return
		}
		if errors.Is(err, state.ErrStorageUnavailable) {
			jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Storage client not initialized")
			return
		}
		if err != nil {
			logger.Warnf("State version %s download: %v", id, err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load state")
			return
		}
		if ctx.Err() == nil {
			c.Data(http.StatusOK, "application/json", raw)
		}
	})
}

func (h *StateVersionHandlerV2) serveOrdinaryState(c *gin.Context, workspaceID string, serve func(*gorm.DB)) {
	ctx := c.Request.Context()
	err := h.stateVersionRepo.WithOrdinaryStateRead(ctx, workspaceID, func(tx *gorm.DB) error {
		serve(tx)
		if c.Writer.Written() {
			c.Writer.Flush()
		}
		return nil
	})
	if err != nil && !c.Writer.Written() && ctx.Err() == nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		apierror.Internal(c, "Failed to verify state availability", err)
	}
}

// GetOutputs returns outputs for a state version (TFE-compatible)
// GET /api/v2/state-versions/:id/outputs
func (h *StateVersionHandlerV2) GetOutputs(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid state version ID")
		return
	}

	version, err := h.stateVersionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "State version not found")
		return
	}

	// Get workspace for permission check
	workspace, err := h.workspaceRepo.GetByID(version.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Check permission: state versions read-outputs (allows reading outputs even if full state is restricted)
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, version.WorkspaceID, workspace.ProjectID, "read-outputs")
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view state version outputs", "State version not found")
		return
	}

	// TFE-compatible: mask sensitive values (return nil); see current-state-version-outputs.
	if !processVersion(c, h.stateService, version, nil) {
		return
	}
	writeMaterializedOutputs(c, h.stateService, h.stateOutputRepo, version, canReadFullState(c, h.rbacService, user.ID, workspace))
}

// CurrentStateVersionOutputs serves the outputs of a workspace's current (latest) state
// version from the materialized table (TFE current-state-version-outputs parity). Gated by
// the lower "read-outputs" permission so output values can be read without state-read access.
// GET /api/v2/workspaces/:id/current-state-version-outputs
func (h *StateVersionHandlerV2) CurrentStateVersionOutputs(c *gin.Context) {
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	ok, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID, "read-outputs")
	if err != nil || !ok {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view outputs", "Workspace not found")
		return
	}
	version, err := h.stateVersionRepo.GetLatest(workspace.ID)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		apierror.Internal(c, "Reading current state version", err)
		return
	}
	if err != nil || version == nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "No state version for this workspace")
		return
	}
	if !processVersion(c, h.stateService, version, nil) {
		return
	}
	writeMaterializedOutputs(c, h.stateService, h.stateOutputRepo, version, canReadFullState(c, h.rbacService, user.ID, workspace))
}

// CurrentStateVersionResources serves the resources of a workspace's current (latest) state
// version from the materialized table. Optional ?mode=managed|data filters; default all.
// Backs the workspace Resources and Data Sources tabs without parsing the raw state blob.
// GET /api/v2/workspaces/:id/current-state-version-resources
func (h *StateVersionHandlerV2) CurrentStateVersionResources(c *gin.Context) {
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	ok, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID, "read")
	if err != nil || !ok {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view resources", "Workspace not found")
		return
	}
	version, err := h.stateVersionRepo.GetLatest(workspace.ID)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		apierror.Internal(c, "Reading current state version", err)
		return
	}
	if err != nil || version == nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "No state version for this workspace")
		return
	}
	if !processVersion(c, h.stateService, version, nil) {
		return
	}
	mode := c.Query("mode")
	resources := []jsonapi.Resource[StateVersionResourceAttributes]{}
	if h.stateResourceRepo != nil {
		rows, listErr := h.stateResourceRepo.ListByStateVersion(version.ID, mode)
		if listErr != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list resources")
			return
		}
		resources = buildMaterializedResources(rows)
	}
	jsonapi.WriteDocument(c, http.StatusOK, resources)
}

// buildMaterializedResources renders state-version-resources JSON:API objects from rows.
func buildMaterializedResources(rows []models.StateVersionResource) []jsonapi.Resource[StateVersionResourceAttributes] {
	result := []jsonapi.Resource[StateVersionResourceAttributes]{}
	for _, r := range rows {
		result = append(result, jsonapi.Resource[StateVersionResourceAttributes]{
			ID:   r.ID,
			Type: "state-version-resources",
			Attributes: StateVersionResourceAttributes{
				Address:       r.Address,
				Mode:          r.Mode,
				Type:          r.Type,
				Name:          r.Name,
				Provider:      r.Provider,
				Module:        r.Module,
				InstanceCount: r.InstanceCount,

				StateVersionID: r.StateVersionID,
			},
		})
	}
	return result
}

// writeMaterializedOutputs holds the output allowance until the response is encoded.
func writeMaterializedOutputs(c *gin.Context, service *state.Service, repo *repository.StateVersionOutputRepository, version *models.StateVersion, fullState bool) {
	if repo == nil || version == nil {
		apierror.Internal(c, "Reading state outputs", errors.New("state outputs unavailable"))
		return
	}
	ctx := c.Request.Context()
	footprint, err := repo.Footprint(ctx, version.ID, fullState)
	if errors.Is(err, repository.ErrOutputFootprintBusy) {
		apierror.StatePublication(c, state.ErrPublicationCapacity)
		return
	}
	if err != nil {
		apierror.Internal(c, "Measuring state outputs", err)
		return
	}
	var capacity *state.PublicationCapacity
	if service != nil {
		capacity = service.PublicationCapacity()
	}
	release, err := capacity.AcquireOutputRead(footprint.Rows, footprint.ColumnBytes)
	if errors.Is(err, state.ErrOutputReadSize) {
		advice := "Ask someone with permission to read the state to retrieve the outputs."
		if fullState {
			advice = "Download the state to read its outputs."
		}
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "State output list too large", err.Error()+". "+advice)
		return
	}
	if apierror.StatePublication(c, err) {
		return
	}
	defer release()
	outputs := make([]jsonapi.Resource[StateVersionOutputAttributes], 0, footprint.Rows)
	err = repo.EachMaskedOutput(ctx, version.ID, fullState, footprint, func(row models.StateVersionOutput) {
		outputs = append(outputs, materializedOutput(row, true, nil))
	})
	if errors.Is(err, repository.ErrProjectionGrew) || errors.Is(err, repository.ErrOutputFootprintBusy) {
		err = state.ErrPublicationCapacity
	}
	if apierror.StatePublication(c, err) {
		return
	}
	if err != nil {
		apierror.Internal(c, "Reading state outputs", err)
		return
	}
	if !fullState {
		withholdSensitiveTypes(outputs)
	}
	jsonapi.WriteDocument(c, http.StatusOK, outputs)
}

// buildMaterializedOutputs renders TFE state-version-outputs from materialized rows.
// It passes stored JSON values through to the response encoder and opens encrypted values
// only when the response includes them.
func buildMaterializedOutputs(outs []models.StateVersionOutput, maskSensitive bool, cryptoSvc *crypto.CryptoService) []jsonapi.Resource[StateVersionOutputAttributes] {
	result := make([]jsonapi.Resource[StateVersionOutputAttributes], 0, len(outs))
	for _, o := range outs {
		result = append(result, materializedOutput(o, maskSensitive, cryptoSvc))
	}
	return result
}

func materializedOutput(o models.StateVersionOutput, maskSensitive bool, cryptoSvc *crypto.CryptoService) jsonapi.Resource[StateVersionOutputAttributes] {
	attrs := StateVersionOutputAttributes{Name: o.Name, Sensitive: o.Sensitive}
	if !maskSensitive || !o.Sensitive {
		raw := o.Value
		if o.ValueEncrypted {
			raw = ""
			if cryptoSvc != nil {
				if plain, err := cryptoSvc.Decrypt(o.Value); err == nil {
					raw = plain
				}
			}
		}
		if value := json.RawMessage(raw); json.Valid(value) {
			attrs.Value = value
		}
	}
	if o.Type != "" {
		var t any
		if err := json.Unmarshal([]byte(o.Type), &t); err == nil {
			attrs.Type, attrs.DetailedType = outputShortType(t), t
		}
	}
	return jsonapi.Resource[StateVersionOutputAttributes]{
		ID:         o.ID,
		Type:       "state-version-outputs",
		Attributes: attrs,
	}
}

// outputShortType is the name TFE gives an output's type, from the type a state file records: a
// string for a primitive, else an array whose first element names the collection.
func outputShortType(t any) string {
	name, _ := t.(string)
	if parts, ok := t.([]any); ok && len(parts) > 0 {
		name, _ = parts[0].(string)
	}
	switch name {
	case "bool":
		return "boolean"
	case "list", "set", "tuple":
		return "array"
	case "object":
		return "map"
	default:
		return name
	}
}

// withholdSensitiveTypes hides the full type of each sensitive output, for a caller who may not
// read the state: an object's type names its keys. It is "dynamic" and not null, even for an output
// stored without a type, because the CLI answers one null detailed-type by reading the whole state.
func withholdSensitiveTypes(outputs []jsonapi.Resource[StateVersionOutputAttributes]) {
	for i := range outputs {
		if attrs := &outputs[i].Attributes; attrs.Sensitive {
			attrs.DetailedType = "dynamic"
		}
	}
}

// canReadFullState reports whether the user may read the workspace's whole state. A failed check
// counts as no.
func canReadFullState(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, workspace *models.Workspace) bool {
	allowed, err := rbacService.CheckWorkspacePermission(c.Request.Context(), userID, workspace.ID, rbac.PermissionFullStateRead, workspace.ProjectID)
	return err == nil && allowed
}

// decryptOutput replaces a value encrypted at rest by its plain text.
func decryptOutput(output *models.StateVersionOutput, cryptoSvc *crypto.CryptoService) error {
	if !output.ValueEncrypted {
		return nil
	}
	if cryptoSvc == nil {
		return fmt.Errorf("decrypting the state output without a configured key: %w", state.ErrUnreadableState)
	}
	plain, err := cryptoSvc.Decrypt(output.Value)
	if err != nil {
		return fmt.Errorf("decrypting the state output: %w: %w", state.ErrUnreadableState, err)
	}
	output.Value, output.ValueEncrypted = plain, false
	return nil
}

// GetOutput returns one output, the only endpoint that answers a sensitive output's value (TFE).
// A value marked sensitive takes the permission to read the full state, which holds it in plain
// text; any other output takes read-outputs, as the output lists do.
// GET /api/v2/state-version-outputs/:id
func (h *StateVersionHandlerV2) GetOutput(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	output, err := h.stateOutputRepo.GetWithStateVersion(c.Param("id"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "State version output not found")
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to read the state version output", err)
		return
	}
	workspace, err := h.workspaceRepo.GetByID(output.StateVersion.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "State version output not found")
		return
	}

	permission := rbac.PermissionStateVersions
	if output.Sensitive {
		permission = rbac.PermissionFullStateRead
	}
	allowed, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspace.ID, permission, workspace.ProjectID)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return
	}
	if !allowed {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view this output", "State version output not found")
		return
	}
	if apierror.StateUnreadable(c, decryptOutput(output, h.outputCrypto())) {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, buildMaterializedOutputs([]models.StateVersionOutput{*output}, false, nil)[0])
}

// Create creates a new state version for a workspace (TFE-compatible). As in TFE the caller must hold
// the workspace's lock. While a run holds the state lock nobody creates one here, also not in the
// run's name: the state of a run comes from its runner (RunnerAgentHandler.UploadState).
// POST /api/v2/workspaces/:id/state-versions
func (h *StateVersionHandlerV2) Create(c *gin.Context) {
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

	_, _, recovering := stateRecoveryIdentity(c)
	var user *models.User
	var releaseRecovery func()
	var recoveryProfile runnercontract.PublicationProfile
	if recovering {
		profile, release, ok := h.preflightRecoveryStateUpload(c, workspace)
		if !ok {
			return
		}
		releaseRecovery = release
		recoveryProfile = profile
		defer release()
	} else {
		// Check permission: state versions write
		user, err = h.authService.GetUserFromContext(c)
		if err != nil {
			jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
			return
		}

		hasPermission, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, workspaceID, workspace.ProjectID, "write")
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return
		}
		if !hasPermission {
			apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to create state versions", "Workspace not found")
			return
		}
	}

	var req CreateStateVersionRequestV2
	if !jsonapi.BindDocument(c, &req, stateVersionsType) {
		return
	}
	attrs := req.Data.Attributes
	runID, ok := jsonapi.RelationshipID(c, req.Data.Relationships.Run, "run", "runs")
	if !ok {
		return
	}
	// The run is one of this workspace's own; any other is not found, as one that does not exist.
	if runID != "" {
		belongs, err := h.stateVersionRepo.RunInWorkspace(runID, workspaceID)
		if err != nil {
			apierror.Internal(c, "Failed to check the run", err)
			return
		}
		if !belongs {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Run not found")
			return
		}
	}
	if attrs.State == nil || *attrs.State == "" {
		// go-tfe uses this detail to retry the supported inline upload.
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "param is missing or the value is empty: state")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(*attrs.State)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state is not base64: "+err.Error())
		return
	}
	sum := md5.Sum(raw) //nolint:gosec // TFE's integrity check of the pushed state is an MD5, not a security boundary
	if !strings.EqualFold(hex.EncodeToString(sum[:]), *attrs.MD5) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "md5 does not match the state")
		return
	}
	stateData, err := readStatePushMetadata(raw)
	if errors.Is(err, errExtraStateJSON) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state is not a JSON state document: "+err.Error())
		return
	}

	serial := int(*attrs.Serial)
	processed := false
	stateVersion := &models.StateVersion{
		WorkspaceID:        workspaceID,
		Serial:             &serial,
		MD5:                strings.ToLower(*attrs.MD5),
		Size:               int64(len(raw)),
		Status:             "finalized",
		ResourcesProcessed: &processed,
	}
	lineage, valid := stateData["lineage"].(string)
	if !valid && stateData["lineage"] != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state lineage must be a string")
		return
	}
	if attrs.Lineage != nil && *attrs.Lineage != "" {
		if lineage != "" && lineage != *attrs.Lineage {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "lineage does not match the state")
			return
		}
		lineage = *attrs.Lineage
	}
	stateVersion.Lineage = lineage
	if runID != "" {
		stateVersion.RunID = &runID
	}
	if recovering {
		h.publishRecoveryState(c, stateVersion, raw, recoveryProfile, releaseRecovery)
		return
	}
	if stateData["serial"] != nil {
		number, _ := stateData["serial"].(json.Number)
		stateSerial, err := number.Int64()
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state serial must be an integer")
			return
		}
		if stateSerial != *attrs.Serial {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "serial does not match the state")
			return
		}
	}
	ctx := c.Request.Context()
	if h.stateService == nil {
		apierror.Internal(c, "Failed to create state version", errors.New("state storage unavailable"))
		return
	}
	// A state beyond the profile could be stored but never downloaded again.
	capacity := h.stateService.PublicationCapacity()
	if apierror.StatePublication(c, capacity.RefuseOversized(workspace.StatePublicationProfile, int64(len(raw)))) {
		return
	}
	// The object is written first, under a key of its own: a failed write then leaves no version row
	// and does not raise the workspace's state generation.
	staged, err := h.stateService.StageState(ctx, workspaceID, raw)
	if err != nil {
		apierror.Internal(c, "Failed to create state version", err)
		return
	}
	holder := lockHolder(c, user)
	var lockConflict string
	var compareErr error
	err = h.stateService.PublishStaged(ctx, staged, func(tx *gorm.DB) (bool, error) {
		fresh, err := repository.NewWorkspaceRepository(tx).GetByID(workspaceID)
		if err != nil {
			return false, err
		}
		// Somebody may have chosen a smaller profile meanwhile.
		if err := capacity.RefuseOversized(fresh.StatePublicationProfile, int64(len(raw))); err != nil {
			return false, err
		}
		lock, err := repository.NewStateLockRepository(tx).GetByWorkspace(workspaceID)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return false, err
		}
		switch {
		case lock != nil:
			lockConflict = fmt.Sprintf("The state is locked by run %s; until it ends, only its runner stores a state", derefString(lock.LockedBy))
			return false, nil
		case !holder.Holds(fresh):
			lockConflict = "Creating a state version requires the workspace to be locked by you, with the same user, team or project token. Lock the workspace first."
			return false, nil
		}
		if err := repository.RefuseRunHoldingState(tx, workspaceID); err != nil {
			if errors.Is(err, repository.ErrWorkspaceLockedByRun) {
				lockConflict = "The state is locked by a run in progress; a state version can be created once it has finished."
				return false, nil
			}
			return false, err
		}
		matchesCurrent := func(current *models.StateVersion) (bool, error) {
			if len(current.ObjectDigest) != 0 {
				digest := sha256.Sum256(raw)
				return bytes.Equal(digest[:], current.ObjectDigest), nil
			}
			stored, err := h.stateService.ReadAdmittedVersionObject(ctx, tx, current.ID)
			compareErr = err
			return bytes.Equal(stored, raw), err
		}
		staged.Bind(stateVersion)
		_, err = repository.NewStateVersionRepository(tx).CreateNextVersionWithForce(stateVersion, attrs.Force != nil && *attrs.Force, matchesCurrent)
		return err == nil, err
	})
	switch {
	case apierror.StateMutationConflict(c, err), apierror.StateUnreadable(c, compareErr):
		return
	case errors.Is(err, state.ErrPublicationSize):
		apierror.StatePublication(c, err)
		return
	case errors.Is(err, repository.ErrStateSerialRegression):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "incoming state serial is older than the current state version")
		return
	case compareErr != nil:
		apierror.Internal(c, "Could not read the current state for comparison. Use force only to replace it intentionally.", err)
		return
	case err != nil:
		apierror.Internal(c, "Failed to create state version", err)
		return
	case lockConflict != "":
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", lockConflict)
		return
	}
	h.stateService.ProcessStoredState(ctx, stateVersion.ID)
	stored, err := h.stateVersionRepo.GetByID(stateVersion.ID)
	if err != nil {
		stored = stateVersion
	}
	h.writeCreatedVersion(c, stored)
}

var errExtraStateJSON = errors.New("state must contain one JSON state document")

// readStatePushMetadata validates the document while reading just the fields the push checks.
func readStatePushMetadata(raw []byte) (map[string]any, error) {
	decoder := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	object, err := decoder.ReadToken()
	if err != nil {
		return nil, err
	}
	metadata := make(map[string]any, 2)
	switch byte(object.Kind()) {
	case '{':
		for decoder.PeekKind() != '}' {
			key, err := decoder.ReadToken()
			if err != nil {
				return nil, err
			}
			name := key.String()
			value, err := decoder.ReadValue()
			if err != nil {
				return nil, err
			}
			if name != "lineage" && name != "serial" {
				continue
			}
			switch byte(value.Kind()) {
			case 'n':
				metadata[name] = nil
			case '0':
				metadata[name] = json.Number(string(value))
			case '"':
				var text string
				if err := json.Unmarshal(value, &text); err != nil {
					return nil, err
				}
				metadata[name] = text
			default:
				metadata[name] = false // A present value of another type.
			}
		}
		if _, err := decoder.ReadToken(); err != nil {
			return nil, err
		}
	case 'n':
		// Null has no metadata, as when decoded into a map.
	default:
		return nil, errors.New("expected a JSON object")
	}
	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errExtraStateJSON
	}
	return metadata, nil
}

// derefString reads an optional identifier for a message.
func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// RemoveResource removes a resource from the latest state version by address
// POST /api/v2/workspaces/:id/state-versions/remove-resource
func (h *StateVersionHandlerV2) RemoveResource(c *gin.Context) {
	logger.Debugf("StateVersionHandlerV2 RemoveResource - Request received for workspace: %s", c.Param("id"))
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	// Verify workspace exists and get project ID
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Check permission: state versions write
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, workspaceID, workspace.ProjectID, "write")
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to modify state", "Workspace not found")
		return
	}

	var body RemoveResourceRequest
	if !jsonapi.BindDocument(c, &body, stateVersionsType) {
		return
	}
	req := body.Data.Attributes

	// Remove resource from state
	if h.stateService == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "State service not initialized")
		return
	}

	ctx := c.Request.Context()
	version, err := h.stateService.RemoveResource(ctx, workspaceID, workspace.ProjectID, req.Address, req.StateVersionID)
	if err != nil {
		if apierror.StateMutationConflict(c, err) || apierror.StateUnreadable(c, err) || apierror.StateMissing(c, err) {
			return
		}
		if errors.Is(err, repository.ErrWorkspaceProjectChanged) {
			writeWorkspaceProjectChanged(c)
			return
		}
		// Only these errors carry a text for the caller. A storage error names the platform's account.
		if errors.Is(err, state.ErrResourceNotFound) || errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", err.Error())
			return
		}

		var locked *repository.StateLockedError
		if errors.As(err, &locked) || errors.Is(err, repository.ErrWorkspaceLockedByRun) || errors.Is(err, state.ErrStateChanged) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
			return
		}

		if errors.Is(err, state.ErrSerialOverflow) {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}

		apierror.Internal(c, "Failed to remove the resource from the state", err)
		return
	}

	h.writeCreatedVersion(c, version)
}

// Delete deletes a state version (StackWeaver-specific feature)
// DELETE /api/v2/state-versions/:id
func (h *StateVersionHandlerV2) Delete(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid state version ID")
		return
	}

	// Get state version
	version, err := h.stateVersionRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "State version not found")
		return
	}

	// Get workspace for permission check
	workspace, err := h.workspaceRepo.GetByID(version.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Deleting a version removes history that nobody can upload again, so it takes workspace write and
	// not the state-versions level of custom access.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, version.WorkspaceID, rbac.PermissionWorkspaceWrite, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to delete state version", "State version not found")
		return
	}

	// Delete state version
	if h.stateService == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "State service not initialized")
		return
	}

	if err := h.stateService.DeleteStateVersion(c.Request.Context(), id); err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		var locked *repository.StateLockedError
		if errors.As(err, &locked) || errors.Is(err, repository.ErrWorkspaceLockedByRun) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
			return
		}

		apierror.Internal(c, "Failed to delete the state version", err)
		return
	}

	// Return success (204 No Content)
	c.Status(http.StatusNoContent)
}

func (h *StateVersionHandlerV2) writeVersion(c *gin.Context, v *models.StateVersion, repo *repository.StateVersionOutputRepository) {
	outputIDs, err := repo.ListIDsByStateVersion(v.ID)
	if err != nil {
		apierror.Internal(c, "Reading state outputs", err)
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, h.stateVersionResourceWithOutputIDs(c, v, outputIDs))
}

func (h *StateVersionHandlerV2) writeCreatedVersion(c *gin.Context, v *models.StateVersion) {
	outputIDs, err := h.stateOutputRepo.ListIDsByStateVersion(v.ID)
	if err != nil {
		logger.Warnf("Reading outputs for stored state version %s: %v", v.ID, err)
		outputIDs = nil
	}
	jsonapi.WriteDocument(c, http.StatusCreated, h.stateVersionResourceWithOutputIDs(c, v, outputIDs))
}

// writeVersionWithProcessing keeps the download URL available for a stored state even when
// indexing fails or the state exceeds the publication profile. The metadata marks the version
// as unprocessed and omits output linkage. Requests that ask for outputs still report the error.
func (h *StateVersionHandlerV2) writeVersionWithProcessing(c *gin.Context, v *models.StateVersion, repo *repository.StateVersionOutputRepository, tx *gorm.DB) {
	err := ensureProcessed(c, h.stateService, v, tx)
	unindexed := errors.Is(err, state.ErrNotIndexable) || errors.Is(err, state.ErrPublicationSize)
	if unindexed && !slices.Contains(strings.Split(c.Query("include"), ","), "outputs") {
		logger.Warnf("Serving state version %s without its outputs: %v", v.ID, err)
		jsonapi.WriteDocument(c, http.StatusOK, h.stateVersionResourceWithOutputIDs(c, v, nil))
		return
	}
	if !answeredProcessing(c, v, err) {
		h.writeVersion(c, v, repo)
	}
}

func processVersion(c *gin.Context, svc *state.Service, v *models.StateVersion, tx *gorm.DB) bool {
	return !answeredProcessing(c, v, ensureProcessed(c, svc, v, tx))
}

// ensureProcessed processes v when it is not, on tx when the caller holds one, and marks it.
func ensureProcessed(c *gin.Context, svc *state.Service, v *models.StateVersion, tx *gorm.DB) error {
	if v.ResourcesProcessed == nil || *v.ResourcesProcessed {
		return nil
	}
	if svc == nil {
		return errors.New("state processing unavailable")
	}
	var err error
	if tx == nil {
		err = svc.EnsureProcessed(c.Request.Context(), v.ID)
	} else {
		err = svc.EnsureProcessedWithDB(c.Request.Context(), tx, v.ID)
	}
	if err != nil {
		return err
	}
	v.ResourcesProcessed = new(bool)
	*v.ResourcesProcessed = true
	return nil
}

// answeredProcessing reports why a state version could not be processed. It writes nothing if err is nil.
func answeredProcessing(c *gin.Context, v *models.StateVersion, err error) bool {
	if err == nil {
		return false
	}
	if apierror.StateUnreadable(c, err) || apierror.StateMissing(c, err) {
		return true
	}
	logger.Warnf("Processing state version %s: %v", v.ID, err)
	if errors.Is(err, state.ErrPublicationCapacity) {
		c.Header("Retry-After", "1")
	}
	jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "State processing unavailable")
	return true
}
