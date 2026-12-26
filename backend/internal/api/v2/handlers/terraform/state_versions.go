// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"crypto/md5" //nolint:gosec // TFE's integrity check of a pushed state is an MD5, not a security boundary
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
			Address string `json:"address" binding:"required"`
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

// stateVersionResource is the one projection of a state version every endpoint answers with
// (#858, D7): TFE's attributes, which go-tfe decodes into a StateVersion, plus the committer
// Stackweaver records beside them, and the workspace, run and outputs relationships.
func (h *StateVersionHandlerV2) stateVersionResource(c *gin.Context, v *models.StateVersion) jsonapi.Resource[StateVersionAttributes] {
	return h.stateVersionResourceWithOutputs(c, v, h.stateOutputRepo)
}

func (h *StateVersionHandlerV2) stateVersionResourceWithOutputs(c *gin.Context, v *models.StateVersion, outputs *repository.StateVersionOutputRepository) jsonapi.Resource[StateVersionAttributes] {
	status := v.Status
	if status == "" {
		status = "finalized"
	}
	rels := StateVersionRelationships{
		Workspace: jsonapi.ToOne(v.WorkspaceID, "workspaces"),
		Outputs:   jsonapi.ManyRelationship{Data: []jsonapi.ResourceID{}},
	}
	if v.RunID != nil && *v.RunID != "" {
		r := jsonapi.ToOne(*v.RunID, "runs")
		rels.Run = &r
	}
	for _, o := range materializedOutputs(outputs, v, false) {
		rels.Outputs.Data = append(rels.Outputs.Data, jsonapi.ResourceID{ID: o.ID, Type: o.Type})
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
	offset := (page - 1) * perPage

	versions, total, err := h.stateVersionRepo.ListByWorkspace(workspaceID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list state versions")
		return
	}

	data := make([]jsonapi.Resource[StateVersionAttributes], 0, len(versions))
	for i := range versions {
		data = append(data, h.stateVersionResource(c, &versions[i]))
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
		jsonapi.WriteDocument(c, http.StatusOK, h.stateVersionResourceWithOutputs(c, version, outputs))
	})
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

	jsonapi.WriteDocument(c, http.StatusOK, h.stateVersionResource(c, version))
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
		if apierror.StatePublication(c, err) {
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
	outputs := materializedOutputs(h.stateOutputRepo, version, canReadFullState(c, h.rbacService, user.ID, workspace))

	jsonapi.WriteDocument(c, http.StatusOK, outputs)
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
	if err != nil || version == nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "No state version for this workspace")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, materializedOutputs(h.stateOutputRepo, version, canReadFullState(c, h.rbacService, user.ID, workspace)))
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
	if err != nil || version == nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "No state version for this workspace")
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
			},
		})
	}
	return result
}

// materializedOutputs returns TFE-compatible outputs for a state version, read from the
// materialized state_version_outputs table (State Storage Rework - the single source of truth).
// Sensitive values are null; fullState says whether the caller may read the state, and so the full
// type of a sensitive output.
func materializedOutputs(repo *repository.StateVersionOutputRepository, version *models.StateVersion, fullState bool) []jsonapi.Resource[StateVersionOutputAttributes] {
	if repo == nil || version == nil {
		return []jsonapi.Resource[StateVersionOutputAttributes]{}
	}
	outs, err := repo.ListByStateVersion(version.ID)
	if err != nil {
		return []jsonapi.Resource[StateVersionOutputAttributes]{}
	}
	// Masked, so the encryption key a sensitive value needs is not passed.
	outputs := buildMaterializedOutputs(outs, true, nil)
	if !fullState {
		withholdSensitiveTypes(outputs)
	}
	return outputs
}

// buildMaterializedOutputs renders TFE state-version-outputs JSON:API objects from the
// materialized rows. Value/Type are stored JSON-encoded, so they are decoded back into
// real JSON values for the response. Values encrypted at rest (#95, sensitive outputs)
// are decrypted with cryptoSvc first; if a value is encrypted and cannot be decrypted
// (no key) it is nulled so ciphertext never leaks. Sensitive values are nulled when
// maskSensitive.
func buildMaterializedOutputs(outs []models.StateVersionOutput, maskSensitive bool, cryptoSvc *crypto.CryptoService) []jsonapi.Resource[StateVersionOutputAttributes] {
	result := []jsonapi.Resource[StateVersionOutputAttributes]{}
	for _, o := range outs {
		raw := o.Value
		if o.ValueEncrypted {
			if cryptoSvc == nil {
				raw = ""
			} else if dec, err := cryptoSvc.Decrypt(o.Value); err == nil {
				raw = dec
			} else {
				raw = "" // never emit ciphertext
			}
		}
		var value any
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &value)
		}
		if maskSensitive && o.Sensitive {
			value = nil
		}
		attrs := StateVersionOutputAttributes{Name: o.Name, Value: value, Sensitive: o.Sensitive}
		if o.Type != "" {
			var t any
			if err := json.Unmarshal([]byte(o.Type), &t); err == nil {
				attrs.Type, attrs.DetailedType = outputShortType(t), t
			}
		}
		result = append(result, jsonapi.Resource[StateVersionOutputAttributes]{
			ID:         o.ID,
			Type:       "state-version-outputs",
			Attributes: attrs,
		})
	}
	return result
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
		return errors.New("the output is encrypted and no encryption key is configured")
	}
	plain, err := cryptoSvc.Decrypt(output.Value)
	if err != nil {
		return fmt.Errorf("decrypting the output value: %w", err)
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
	if err := decryptOutput(output, h.outputCrypto()); err != nil {
		apierror.Internal(c, "Failed to read the state version output", err)
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, buildMaterializedOutputs([]models.StateVersionOutput{*output}, false, nil)[0])
}

// Create creates a new state version for a workspace (TFE-compatible)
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
	var recoveryProfile runnercontract.PublicationProfile
	if recovering {
		profile, release, ok := h.preflightRecoveryStateUpload(c, workspace)
		if !ok {
			return
		}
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
	var stateData map[string]interface{}
	if err := json.Unmarshal(raw, &stateData); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state is not a JSON state document: "+err.Error())
		return
	}

	serial := int(*attrs.Serial)
	processed := true
	stateVersion := &models.StateVersion{
		WorkspaceID:        workspaceID,
		Serial:             &serial,
		MD5:                strings.ToLower(*attrs.MD5),
		Size:               int64(len(raw)),
		Status:             "finalized",
		ResourcesProcessed: &processed,
	}
	if attrs.Lineage != nil {
		stateVersion.Lineage = *attrs.Lineage
	}
	if runID != "" {
		stateVersion.RunID = &runID
	}
	if recovering {
		h.publishRecoveryState(c, stateVersion, raw, stateData, recoveryProfile)
		return
	}
	ctx := c.Request.Context()
	var lockConflict string
	var storeErr error
	err = h.stateVersionRepo.WithOrdinaryStateWrite(ctx, workspaceID, func(tx *gorm.DB) error {
		fresh, err := repository.NewWorkspaceRepository(tx).GetByID(workspaceID)
		if err != nil {
			return err
		}
		lock, err := repository.NewStateLockRepository(tx).GetByWorkspace(workspaceID)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		lockedByRun := runID != "" && lock != nil && lock.LockedBy != nil && *lock.LockedBy == runID
		lockedByCaller := fresh.Locked && fresh.LockedBy != nil && *fresh.LockedBy == user.ID
		switch {
		case lock != nil && !lockedByRun:
			lockConflict = fmt.Sprintf("The state is locked by run %s; a state version is created only by the run that holds the lock", derefString(lock.LockedBy))
			return nil
		case !lockedByCaller && !lockedByRun:
			lockConflict = "Creating a state version requires the workspace to be locked by you, or its state to be locked by the run the document names. Lock the workspace first."
			return nil
		}
		versions := repository.NewStateVersionRepository(tx)
		next, err := versions.CreateNextVersion(stateVersion)
		if err != nil {
			return err
		}
		if h.stateService != nil {
			storeErr = h.stateService.PutStateObject(ctx, workspaceID, next, raw)
			if storeErr != nil {
				return versions.Delete(stateVersion.ID)
			}
		}
		return nil
	})
	switch {
	case apierror.StateMutationConflict(c, err):
		return
	case errors.Is(err, repository.ErrStateSerialRegression):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "incoming state serial is older than the current state version")
		return
	case err != nil || storeErr != nil:
		apierror.Internal(c, "Failed to create state version", errors.Join(err, storeErr))
		return
	case lockConflict != "":
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", lockConflict)
		return
	}
	if h.stateService != nil {
		if err := h.stateService.Materialize(stateVersion.ID, stateData); err != nil {
			logger.Warnf("Failed to materialize outputs/resources for state version %s: %v", stateVersion.ID, err)
			processed = false
			_ = h.stateVersionRepo.SetResourcesProcessed(stateVersion.ID, false)
		}
	}

	stored, err := h.stateVersionRepo.GetByID(stateVersion.ID)
	if err != nil {
		stored = stateVersion
	}
	jsonapi.WriteDocument(c, http.StatusCreated, h.stateVersionResource(c, stored))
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

	if err := h.stateService.RemoveResourceFromState(c.Request.Context(), workspaceID, req.Address); err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		// Check if it's a "not found" error
		if strings.Contains(err.Error(), "not found") {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", err.Error())
			return
		}

		// Check if it's a "locked" error
		if strings.Contains(err.Error(), "locked") {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
			return
		}

		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	// Removing a resource writes a new state version; answer with it, read back as the latest
	// (RemoveResourceFromState saves it and returns only an error).
	latest, err := h.stateVersionRepo.GetLatest(workspaceID)
	if err != nil || latest == nil {
		apierror.Internal(c, "Failed to read the state version the removal wrote", err)
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, h.stateVersionResource(c, latest))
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

	// Check permission: state versions write
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	hasPermission, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, version.WorkspaceID, workspace.ProjectID, "write")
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
		// Check if it's a "locked" error
		if strings.Contains(err.Error(), "locked") {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
			return
		}

		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	// Return success (204 No Content)
	c.Status(http.StatusNoContent)
}
