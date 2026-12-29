// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// VCSConnectionScopeRequest sets either or both members of a connection's scope.
type VCSConnectionScopeRequest struct {
	Data *struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			OrganizationScoped *bool `json:"organization-scoped,omitempty"`
		} `json:"attributes"`
		Relationships struct {
			AllowedProjects *jsonapi.ManyRelationship `json:"allowed-projects,omitempty"`
		} `json:"relationships"`
	} `json:"data" binding:"required"`
}

func (r *VCSConnectionScopeRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// VCSAllowedProjectsRequest adds or removes project identifiers.
type VCSAllowedProjectsRequest struct {
	Data []jsonapi.ResourceID `json:"data" binding:"required"`
}

// UpdateConnection routes scope edits and Generic Git credential edits through their own validators.
func (h *VCSConnectionHandlerV2) UpdateConnection(c *gin.Context) {
	conn := h.manageableConnection(c)
	if conn == nil {
		return
	}
	if conn.Provider == models.VCSProviderGit && !h.authorizeGitAdminKey(c, conn.OrganizationID) {
		return
	}
	raw, err := c.GetRawData()
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			jsonapi.WriteBodyTooLarge(c)
			return
		}
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Reading the request body")
		return
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(raw))
	var shape struct {
		Data struct {
			Attributes    map[string]json.RawMessage `json:"attributes"`
			Relationships map[string]json.RawMessage `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &shape); err == nil {
		_, flag := shape.Data.Attributes["organization-scoped"]
		_, projects := shape.Data.Relationships["allowed-projects"]
		if flag || projects {
			attributes := len(shape.Data.Attributes)
			if flag {
				attributes--
			}
			if attributes > 0 {
				gitValidationError(c, "Edit project scope separately from Git credential settings.")
				return
			}
			h.UpdateScope(c)
			return
		}
	}
	if conn.Provider != models.VCSProviderGit && len(shape.Data.Attributes) == 0 {
		h.UpdateScope(c)
		return
	}
	h.UpdateGenericGit(c)
}

// UpdateScope sets the organization flag and replaces the allowed projects supplied in the request.
func (h *VCSConnectionHandlerV2) UpdateScope(c *gin.Context) {
	h.changeScope(c, true)
}

// AddAllowedProjects adds projects to a connection's scope.
func (h *VCSConnectionHandlerV2) AddAllowedProjects(c *gin.Context) {
	h.changeScope(c, false)
}

// RemoveAllowedProjects removes projects from a connection's scope.
func (h *VCSConnectionHandlerV2) RemoveAllowedProjects(c *gin.Context) {
	h.changeScope(c, false)
}

func (h *VCSConnectionHandlerV2) manageableConnection(c *gin.Context) *models.VCSConnection {
	conn, _ := h.readableConnection(c)
	if conn == nil || !authorizeManageVCSSettings(c, h.authService, h.rbacService, conn.OrganizationID, "VCS connection not found") {
		return nil
	}
	return conn
}

type invalidVCSProject string

func (e invalidVCSProject) Error() string { return fmt.Sprintf("Project %s was not found", string(e)) }

func (h *VCSConnectionHandlerV2) changeScope(c *gin.Context, replace bool) {
	conn := h.manageableConnection(c)
	if conn == nil || conn.Provider == models.VCSProviderGit && !h.authorizeGitAdminKey(c, conn.OrganizationID) {
		return
	}
	var flag *bool
	var refs []jsonapi.ResourceID
	if replace {
		var req VCSConnectionScopeRequest
		if !jsonapi.BindDocument(c, &req, vcsConnectionsType) {
			return
		}
		if c.Request.Method == http.MethodPatch && !jsonapi.ValidatePatchUUID(c, req.Data.ID, conn.ID) {
			return
		}
		flag = req.Data.Attributes.OrganizationScoped
		if rel := req.Data.Relationships.AllowedProjects; rel != nil {
			if rel.Data == nil {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "allowed-projects must carry a data array")
				return
			}
			refs = rel.Data
		}
	} else {
		var req VCSAllowedProjectsRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "The body must contain a data array of project identifiers")
			return
		}
		refs = req.Data
	}
	rawIDs, ok := identifiers(c, refs, "projects")
	if !ok {
		return
	}
	ids := make([]uuid.UUID, 0, len(rawIDs))
	for _, raw := range rawIDs {
		id, err := uuid.Parse(raw)
		if err != nil {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", invalidVCSProject(raw).Error())
			return
		}
		ids = append(ids, id)
	}

	ctx := coreaudit.ContextWithMeta(c.Request.Context(), audit.RequestMeta(c))
	updated, err := h.vcsConnectionRepo.UpdateScope(ctx, conn.ID, conn.OrganizationID, func(tx *gorm.DB, current *models.VCSConnection) error {
		wasOrganizationScoped := current.IsOrganizationScoped()
		previous := slices.Clone(current.AllowedProjects)
		if err := applyVCSConnectionScope(tx, current, flag, refs != nil, c.Request.Method, ids); err != nil {
			return err
		}
		if current.IsOrganizationScoped() {
			return nil
		}
		if wasOrganizationScoped || slices.ContainsFunc(previous, func(p models.Project) bool {
			return !slices.ContainsFunc(current.AllowedProjects, func(allowed models.Project) bool { return allowed.ID == p.ID })
		}) {
			return h.checkVCSConnectionUsers(c, tx, current)
		}
		return nil
	})
	var invalid invalidVCSProject
	var conflict *VCSConnectionScopeConflict
	switch {
	case errors.As(err, &conflict):
		jsonapi.WriteErrorMeta(c, http.StatusConflict, "Conflict", conflict.Error(), conflict)
	case errors.Is(err, repository.ErrVCSConnectionScopeBusy):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "An allowed project is being updated. Please try again.")
	case errors.As(err, &invalid):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", invalid.Error())
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "VCS connection not found")
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Updating VCS connection scope")
	case replace:
		updated.AllowedProjects = slices.DeleteFunc(updated.AllowedProjects, func(project models.Project) bool {
			return project.DeletedAt.Valid
		})
		if resource, ok := h.readVCSConnectionResource(c, updated, vcsConnectionAudience{manages: true}); ok {
			jsonapi.WriteDocument(c, http.StatusOK, resource)
		}
	default:
		c.Status(http.StatusNoContent)
	}
}

func applyVCSConnectionScope(tx *gorm.DB, conn *models.VCSConnection, flag *bool, setProjects bool, method string, ids []uuid.UUID) error {
	if flag != nil {
		conn.OrganizationScoped = flag
	}
	if !setProjects {
		return nil
	}

	projects := make([]models.Project, 0, len(ids))
	if len(ids) != 0 {
		if err := tx.Where("organization_id = ? AND id IN ?", conn.OrganizationID, ids).Find(&projects).Error; err != nil {
			return fmt.Errorf("looking up allowed projects: %w", err)
		}
	}
	if method == http.MethodPatch {
		// The scope editor only sees live projects. Keep grants that can take effect again on restore.
		for _, project := range conn.AllowedProjects {
			if project.DeletedAt.Valid {
				projects = append(projects, project)
			}
		}
	}
	for _, id := range ids {
		if !slices.ContainsFunc(projects, func(p models.Project) bool { return p.ID == id }) {
			return invalidVCSProject(id.String())
		}
	}
	switch method {
	case http.MethodPatch:
		conn.AllowedProjects = projects
	case http.MethodPost:
		for _, p := range projects {
			if !slices.ContainsFunc(conn.AllowedProjects, func(existing models.Project) bool { return existing.ID == p.ID }) {
				conn.AllowedProjects = append(conn.AllowedProjects, p)
			}
		}
	case http.MethodDelete:
		conn.AllowedProjects = slices.DeleteFunc(conn.AllowedProjects, func(p models.Project) bool { return slices.Contains(ids, p.ID) })
	}
	return nil
}
