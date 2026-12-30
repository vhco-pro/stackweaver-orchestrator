// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"context"
	"crypto/md5" //nolint:gosec // legacy state versions carry the MD5 Terraform pushed
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/pagination"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform/workspacediagram"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/vhco-pro/stackgraph/pkg/mapping"
	"gorm.io/gorm"
)

var diagramMappings = sync.OnceValues(mapping.LoadEmbedded)

// diagramReadTimeout bounds the storage read of one graph; the browser gives up after 12 seconds.
const diagramReadTimeout = 10 * time.Second

// diagramWork holds the organizations a replica is reading and drawing a graph for. One graph each and
// two in all: an organization cannot keep the others waiting, and two of the largest states with their
// graphs stay near 150 MiB.
var diagramWork = organizationSlots{total: 2}

type organizationSlots struct {
	total int
	mu    sync.Mutex
	held  map[uuid.UUID]bool
}

// acquire takes a slot for an organization without waiting. The caller releases it once.
func (s *organizationSlots) acquire(organization uuid.UUID) (release func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[organization] || len(s.held) >= s.total {
		return nil, false
	}
	if s.held == nil {
		s.held = make(map[uuid.UUID]bool)
	}
	s.held[organization] = true
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.held, organization)
	}), true
}

type diagramResponse struct {
	Status  string                  `json:"status"`
	Scope   string                  `json:"scope,omitempty"`
	Version *diagramVersion         `json:"version,omitempty"`
	Graph   *workspacediagram.Graph `json:"graph,omitempty"`
}

type diagramVersion struct {
	ID        string `json:"id"`
	Number    int    `json:"number"`
	CreatedAt string `json:"createdAt"`
}

type diagramAvailability struct {
	Available bool   `json:"available"`
	Scope     string `json:"scope,omitempty"`
}

func diagramScope(c *gin.Context) string {
	value, _ := c.Get(auth.BrowserSessionContextKey)
	session, ok := value.(*models.BrowserSession)
	if !ok {
		return ""
	}
	// This is the display identifier already returned by the browser session endpoint.
	return session.ID.String()
}

func (h *StateVersionHandlerV2) diagramAccess(c *gin.Context, page bool) (*models.Workspace, diagramAvailability, bool) {
	c.Header("Cache-Control", "private, no-store")
	ctx := c.Request.Context()
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Authentication required")
		return nil, diagramAvailability{}, false
	}
	workspace, err := h.workspaceRepo.WithContext(ctx).GetByID(c.Param("id"))
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, diagramNoWorkspace)
		return nil, diagramAvailability{}, false
	case err != nil:
		diagramUnavailable(c, "workspace-access-unavailable", "Workspace access unavailable")
		return nil, diagramAvailability{}, false
	}
	permissions := []rbac.Permission{rbac.PermissionFullStateRead}
	if page {
		permissions = append(permissions, rbac.PermissionWorkspaceRead)
	}
	for _, permission := range permissions {
		ok, err := h.rbacService.CheckWorkspacePermission(ctx, user.ID, workspace.ID, permission, workspace.ProjectID)
		if err != nil {
			diagramUnavailable(c, "workspace-access-unavailable", "Workspace access unavailable")
			return nil, diagramAvailability{}, false
		}
		if !ok {
			// A caller outside the organization gets the answer for a workspace that does not exist.
			apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Full state access required", diagramNoWorkspace)
			return nil, diagramAvailability{}, false
		}
	}
	return workspace, diagramAvailability{Available: h.stateService != nil, Scope: diagramScope(c)}, true
}

const diagramNoWorkspace = "Workspace not found"

func diagramUnavailable(c *gin.Context, code, title string) {
	c.Header("Retry-After", "1")
	jsonapi.WriteCodedError(c, http.StatusServiceUnavailable, code, title, title)
}

// DiagramAvailability checks the live grant without reading state storage.
func (h *StateVersionHandlerV2) DiagramAvailability(c *gin.Context) {
	if _, access, ok := h.diagramAccess(c, true); ok {
		jsonapi.WriteMeta(c, http.StatusOK, access)
	}
}

// Diagram reads only the selected version and returns a bounded graph projection.
func (h *StateVersionHandlerV2) Diagram(c *gin.Context) {
	workspace, access, ok := h.diagramAccess(c, false)
	if !ok {
		return
	}
	if !access.Available {
		diagramUnavailable(c, "state-version-bytes-unavailable", "State storage unavailable")
		return
	}
	// The same guard as a state download: no graph while a state recovery owns the workspace.
	h.serveOrdinaryState(c, workspace.ID, func(tx *gorm.DB) {
		versions := repository.NewStateVersionRepository(tx)
		selected := c.Query("version")
		var version *models.StateVersion
		var err error
		if selected == "" {
			version, err = versions.GetLatest(workspace.ID)
		} else {
			version, err = versions.GetByID(selected)
		}
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound) && selected == "":
			jsonapi.WriteMeta(c, http.StatusOK, diagramResponse{Status: "no-state", Scope: access.Scope})
			return
		case errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && version.WorkspaceID != workspace.ID):
			jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "State version not found")
			return
		case err != nil:
			diagramUnavailable(c, "state-version-lookup-unavailable", "State version unavailable")
			return
		}
		response, ok := h.projectDiagram(c, tx, workspace, version)
		if !ok {
			return
		}
		// Access can be revoked while the graph is computed.
		if _, fresh, ok := h.diagramAccess(c, false); ok {
			response.Scope = fresh.Scope
			jsonapi.WriteMeta(c, http.StatusOK, response)
		}
	})
}

// projectDiagram reads one version's state and draws it. It returns false after it has written an
// error answer itself. It never logs or answers with anything read from the state.
func (h *StateVersionHandlerV2) projectDiagram(c *gin.Context, tx *gorm.DB, workspace *models.Workspace, version *models.StateVersion) (diagramResponse, bool) {
	response := diagramResponse{Status: "unverified", Version: &diagramVersion{
		ID: version.ID, Number: version.Version, CreatedAt: jsonapi.FormatTime(version.CreatedAt),
	}}
	// A published version is read against its exact digest. An older one is drawn only when the
	// push recorded a digest and a size to check it against.
	legacy := version.PublicationID == nil
	if legacy && (len(version.MD5) != 32 || version.Size <= 0) {
		return response, true
	}
	if version.Size > workspacediagram.MaxBytes {
		response.Status = "too-large"
		return response, true
	}

	// The slot covers reading and drawing only, never a wait for the database or for a client taking
	// the answer.
	release, ok := diagramWork.acquire(workspace.Project.OrganizationID)
	if !ok {
		diagramUnavailable(c, "diagram-busy", "Diagram is busy")
		return response, false
	}
	defer release()

	ctx, cancel := context.WithTimeout(c.Request.Context(), diagramReadTimeout)
	defer cancel()
	limit := int64(workspacediagram.MaxBytes)
	if capacity := h.stateService.PublicationCapacity(); capacity != nil {
		profile, err := capacity.Qualified(workspace.StatePublicationProfile)
		if apierror.StatePublication(c, err) {
			return response, false
		}
		known, releaseRead, err := capacity.AcquireStateRead(profile, version.Size, false)
		if errors.Is(err, state.ErrPublicationSize) {
			response.Status = "too-large"
			return response, true
		}
		if apierror.StatePublication(c, err) {
			return response, false
		}
		defer releaseRead()
		limit = min(limit, known)
	}
	raw, err := h.stateService.ReadBoundedAdmittedVersionObject(ctx, tx, version.ID, limit)
	if err != nil {
		release()
	}
	switch {
	case errors.Is(err, state.ErrPublicationSize):
		response.Status = "too-large"
		return response, true
	case apierror.StateUnreadable(c, err) || apierror.StateMissing(c, err):
		return response, false
	case err != nil:
		logger.Warnf("Reading state version %s for its diagram: %v", version.ID, err)
		diagramUnavailable(c, "state-version-bytes-unavailable", "Saved state unavailable")
		return response, false
	}
	if legacy {
		digest := md5.Sum(raw) //nolint:gosec // the digest Terraform recorded at the push
		if int64(len(raw)) != version.Size || !strings.EqualFold(version.MD5, hex.EncodeToString(digest[:])) {
			return response, true
		}
	}

	registry, err := diagramMappings()
	if err != nil {
		logger.Warnf("Loading the diagram resource mappings: %v", err)
		diagramUnavailable(c, "state-version-bytes-unavailable", "Diagram unavailable")
		return response, false
	}
	graph, err := workspacediagram.Project(ctx, raw, registry)
	release()
	switch {
	case ctx.Err() != nil:
		diagramUnavailable(c, "diagram-busy", "Diagram is busy")
		return response, false
	case errors.Is(err, workspacediagram.ErrLimit):
		response.Status = "too-large"
	case errors.Is(err, workspacediagram.ErrEncrypted):
		response.Status = "encrypted"
	case err != nil:
		response.Status = "unsupported"
	default:
		response.Status, response.Graph = "ready", &graph
	}
	return response, true
}

type diagramHistoryMeta struct {
	jsonapi.PaginationMeta
	Anchor string `json:"anchor,omitempty"`
	Before string `json:"before,omitempty"`
	Scope  string `json:"scope,omitempty"`
}

type diagramHistoryAttributes struct {
	Version   int    `json:"state-version"`
	CreatedAt string `json:"created-at"`
}

func (h *StateVersionHandlerV2) diagramHistory(c *gin.Context) {
	workspace, access, ok := h.diagramAccess(c, false)
	if !ok {
		return
	}
	page, size := pagination.Parse(c, 20)
	size = min(size, 100)
	anchor, before := c.Query("anchor"), c.Query("before")
	if (page > 1 && (anchor == "" || before == "")) || (page == 1 && (anchor != "" || before != "")) {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid diagram history cursor")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	versions, anchor, err := h.stateVersionRepo.WithContext(ctx).RetainedPage(workspace.ID, anchor, before, size+1)
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteCodedError(c, http.StatusConflict, "diagram-history-changed", "History changed", "Refresh saved versions")
		return
	case err != nil:
		diagramUnavailable(c, "state-version-lookup-unavailable", "State history unavailable")
		return
	}
	hasNext := len(versions) > size
	meta := diagramHistoryMeta{
		PaginationMeta: jsonapi.NewLookaheadPageMeta(page, size, hasNext),
		Anchor:         anchor,
		Scope:          access.Scope,
	}
	if hasNext {
		versions = versions[:size]
		meta.Before = versions[size-1].ID
	}
	out := make([]jsonapi.Resource[diagramHistoryAttributes], 0, len(versions))
	for _, v := range versions {
		out = append(out, jsonapi.Resource[diagramHistoryAttributes]{
			ID: v.ID, Type: stateVersionsType,
			Attributes: diagramHistoryAttributes{Version: v.Version, CreatedAt: jsonapi.FormatTime(v.CreatedAt)},
		})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, out, meta)
}
