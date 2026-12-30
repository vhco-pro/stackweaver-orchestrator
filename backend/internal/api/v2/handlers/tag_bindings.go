// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// TagBindingHandlerV2 serves the TFE-compatible tag-binding endpoints on projects and workspaces:
//
//	GET/PATCH /projects/:id/tag-bindings          GET /projects/:id/effective-tag-bindings
//	GET/PATCH /workspaces/:id/tag-bindings        GET /workspaces/:id/effective-tag-bindings
//	GET/POST/PATCH /projects/:id/relationships/tag-bindings
//	GET/POST/DELETE /workspaces/:id/relationships/tags
type TagBindingHandlerV2 struct {
	tagRepo       *repository.TagBindingRepository
	projectRepo   *repository.ProjectRepository
	workspaceRepo *repository.WorkspaceRepository
	orgRepo       *repository.OrganizationRepository
	authService   *auth.Service
	rbacService   *rbac.Service
}

func NewTagBindingHandlerV2(tagRepo *repository.TagBindingRepository, projectRepo *repository.ProjectRepository, workspaceRepo *repository.WorkspaceRepository, orgRepo *repository.OrganizationRepository, authService *auth.Service, rbacService *rbac.Service) *TagBindingHandlerV2 {
	return &TagBindingHandlerV2{
		tagRepo:       tagRepo,
		projectRepo:   projectRepo,
		workspaceRepo: workspaceRepo,
		orgRepo:       orgRepo,
		authService:   authService,
		rbacService:   rbacService,
	}
}

func tagErr(c *gin.Context, status int, title, detail string) {
	jsonapi.WriteError(c, status, title, detail)
}

// formatTagBindings renders a list of tag bindings as JSON:API. resourceType is "tag-bindings" or
// "effective-tag-bindings". Effective bindings get a synthetic id (their key) since they are computed.
func formatTagBindings(bindings []models.TagBinding, resourceType string) jsonapi.Document {
	data := make([]jsonapi.Resource[TagBindingAttributes], 0, len(bindings))
	for i := range bindings {
		b := bindings[i]
		id := b.ID
		if id == "" {
			id = b.Key // effective bindings are synthetic
		}
		data = append(data, jsonapi.Resource[TagBindingAttributes]{
			ID:         id,
			Type:       resourceType,
			Attributes: TagBindingAttributes{Key: b.Key, Value: b.Value},
		})
	}
	// Every caller lists the resource's bindings in full, so one page holding all of them is
	// the honest block. Building it here rather than at the six call sites keeps the GET and
	// PATCH responses identical in shape, which is what they were before.
	return jsonapi.Document{Data: data, Meta: jsonapi.NewFullPageMeta(len(data))}
}

// tagBindingsRequest is the PATCH body - a JSON:API list of tag-bindings (go-tfe AddTagBindings).
type tagBindingsRequest struct {
	Data []struct {
		Type       string `json:"type"`
		Attributes struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"attributes"`
	} `json:"data"`
}

func (r tagBindingsRequest) toBindings() []models.TagBinding {
	out := make([]models.TagBinding, 0, len(r.Data))
	for _, d := range r.Data {
		out = append(out, models.TagBinding{Key: d.Attributes.Key, Value: d.Attributes.Value})
	}
	return out
}

// TagBindingsRelationship renders the tag-bindings / effective-tag-bindings relationship object for a
// project/workspace response (a list of {type,id} linkages).
func TagBindingsRelationship(bindings []models.TagBinding, resourceType string) jsonapi.ManyRelationship {
	data := make([]jsonapi.ResourceID, 0, len(bindings))
	for i := range bindings {
		id := bindings[i].ID
		if id == "" {
			id = bindings[i].Key
		}
		data = append(data, jsonapi.ResourceID{ID: id, Type: resourceType})
	}
	return jsonapi.ManyRelationship{Data: data}
}

// IncludedTagBindingResources renders tag-bindings as JSON:API `included` resource objects (for
// ?include= responses).
func IncludedTagBindingResources(bindings []models.TagBinding, resourceType string) []jsonapi.Resource[TagBindingAttributes] {
	out := make([]jsonapi.Resource[TagBindingAttributes], 0, len(bindings))
	for i := range bindings {
		b := bindings[i]
		id := b.ID
		if id == "" {
			id = b.Key
		}
		out = append(out, jsonapi.Resource[TagBindingAttributes]{
			ID:         id,
			Type:       resourceType,
			Attributes: TagBindingAttributes{Key: b.Key, Value: b.Value},
		})
	}
	return out
}

// ---- project auth helpers ---------------------------------------------------

func (h *TagBindingHandlerV2) authProject(c *gin.Context, write bool) (*models.Project, bool) {
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		tagErr(c, http.StatusBadRequest, "Bad Request", "Invalid project ID format")
		return nil, false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		tagErr(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		tagErr(c, http.StatusNotFound, "Not Found", "Project not found")
		return nil, false
	}
	if write {
		ok, err := h.rbacService.CheckOrgManageProjects(c.Request.Context(), user.ID, project.OrganizationID)
		if err != nil {
			tagErr(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return nil, false
		}
		if !ok {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to manage this project's tags", "Project not found")
			return nil, false
		}
	} else {
		ok, err := h.rbacService.CheckResourcePermission(c.Request.Context(), user.ID,
			rbac.ResourceTypeProject, project.ID.String(), rbac.PermissionProjectRead, &project.ID)
		if err != nil || !ok {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to read this project", "Project not found")
			return nil, false
		}
	}
	return project, true
}

// ---- workspace auth helpers -------------------------------------------------

func (h *TagBindingHandlerV2) authWorkspace(c *gin.Context, write bool) (*models.Workspace, bool) {
	workspaceID := c.Param("id")
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		tagErr(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	ws, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		tagErr(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return nil, false
	}
	var ok bool
	if write {
		// Tags are workspace settings, which need admin access.
		ok, err = h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, ws.ID, ws.ProjectID)
	} else {
		ok, err = h.rbacService.CheckResourcePermission(c.Request.Context(), user.ID, rbac.ResourceTypeTerraformWorkspace, ws.ID, rbac.PermissionWorkspaceRead, &ws.ProjectID)
	}
	if err != nil {
		tagErr(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, false
	}
	if !ok {
		apierror.RefuseInProject(c, h.rbacService, user.ID, ws.ProjectID, "You do not have permission to access this workspace's tags", "Workspace not found")
		return nil, false
	}
	return ws, true
}

// ---- project endpoints ------------------------------------------------------

// GetProjectTagBindings - GET /projects/:id/tag-bindings
func (h *TagBindingHandlerV2) GetProjectTagBindings(c *gin.Context) {
	project, ok := h.authProject(c, false)
	if !ok {
		return
	}
	bindings, err := h.tagRepo.ListByProject(project.ID)
	if err != nil {
		tagErr(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list tag bindings")
		return
	}
	jsonapi.WriteDoc(c, http.StatusOK, formatTagBindings(bindings, "tag-bindings"))
}

// GetProjectEffectiveTagBindings - GET /projects/:id/effective-tag-bindings
// A project is top-level, so its effective bindings equal its own.
func (h *TagBindingHandlerV2) GetProjectEffectiveTagBindings(c *gin.Context) {
	project, ok := h.authProject(c, false)
	if !ok {
		return
	}
	bindings, err := h.tagRepo.ListByProject(project.ID)
	if err != nil {
		tagErr(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list effective tag bindings")
		return
	}
	jsonapi.WriteDoc(c, http.StatusOK, formatTagBindings(bindings, "effective-tag-bindings"))
}

// PatchProjectTagBindings adds bindings by key and returns the resulting set for go-tfe v1.
func (h *TagBindingHandlerV2) PatchProjectTagBindings(c *gin.Context) {
	h.writeProjectBindings(c, false, http.StatusOK)
}

// AddProjectTagBindings adds bindings through the project relationship.
func (h *TagBindingHandlerV2) AddProjectTagBindings(c *gin.Context) {
	h.writeProjectBindings(c, false, http.StatusNoContent)
}

// ReplaceProjectTagBindings replaces the set through the project relationship.
func (h *TagBindingHandlerV2) ReplaceProjectTagBindings(c *gin.Context) {
	h.writeProjectBindings(c, true, http.StatusNoContent)
}

func (h *TagBindingHandlerV2) writeProjectBindings(c *gin.Context, replace bool, status int) {
	project, ok := h.authProject(c, true)
	if !ok {
		return
	}
	tags, ok := readTagBindings(c)
	if !ok {
		return
	}
	repo := h.tagRepo.WithContext(c.Request.Context())
	write := repo.AddForProject
	if replace {
		write = repo.ReplaceForProject
	}
	if err := write(project.ID, tags); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			tagErr(c, http.StatusNotFound, "Not Found", "Project not found")
			return
		}
		apierror.Internal(c, "Could not update project tag bindings", err)
		return
	}
	if status == http.StatusNoContent {
		c.Status(status)
		return
	}
	bindings, err := repo.ListByProject(project.ID)
	if err != nil {
		apierror.Internal(c, "Could not read the updated project tag bindings", err)
		return
	}
	jsonapi.WriteDoc(c, status, formatTagBindings(bindings, "tag-bindings"))
}

func readTagBindings(c *gin.Context) ([]models.TagBinding, bool) {
	var req tagBindingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		tagErr(c, http.StatusBadRequest, "Bad Request", err.Error())
		return nil, false
	}
	if req.Data == nil {
		jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Invalid Tag", jsonapi.PointedDetail{
			Detail: "Supply a list of tag bindings.", Pointer: "/data",
		})
		return nil, false
	}
	tags := req.toBindings()
	return tags, !apierror.TagBindingsRefused(c, tags, "/data")
}

// ---- workspace endpoints ----------------------------------------------------

// GetWorkspaceTagBindings - GET /workspaces/:id/tag-bindings
func (h *TagBindingHandlerV2) GetWorkspaceTagBindings(c *gin.Context) {
	var bindings []models.TagBinding
	if !h.readWorkspaceTags(c, "Could not list workspace tag bindings", func(ws *models.Workspace, repo *repository.TagBindingRepository) error {
		var err error
		bindings, err = repo.ListByWorkspace(ws.ID)
		return err
	}) {
		return
	}
	jsonapi.WriteDoc(c, http.StatusOK, formatTagBindings(bindings, "tag-bindings"))
}

// GetWorkspaceEffectiveTagBindings - GET /workspaces/:id/effective-tag-bindings
// A workspace's effective bindings are its own merged with those inherited from its project.
func (h *TagBindingHandlerV2) GetWorkspaceEffectiveTagBindings(c *gin.Context) {
	var bindings []models.TagBinding
	if !h.readWorkspaceTags(c, "Could not list effective workspace tag bindings", func(ws *models.Workspace, repo *repository.TagBindingRepository) error {
		var err error
		bindings, err = repo.EffectiveForWorkspace(ws.ID)
		return err
	}) {
		return
	}
	data := make([]jsonapi.Resource[terraform.TagBindingAttributes], 0, len(bindings))
	for _, b := range bindings {
		data = append(data, terraform.EffectiveTagBindingResource(b, b.Key))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// PatchWorkspaceTagBindings adds or updates the workspace's bindings by key.
func (h *TagBindingHandlerV2) PatchWorkspaceTagBindings(c *gin.Context) {
	ws, ok := h.authWorkspace(c, true)
	if !ok {
		return
	}
	tags, ok := readTagBindings(c)
	if !ok {
		return
	}
	bindings, err := h.tagRepo.WithContext(c.Request.Context()).AddForWorkspaceAndList(ws, tags)
	if err != nil {
		workspaceTagWriteError(c, err)
		return
	}
	jsonapi.WriteDoc(c, http.StatusOK, formatTagBindings(bindings, "tag-bindings"))
}

// TagAttributes is the flat tag resource read by go-tfe.
type TagAttributes struct {
	Name string `json:"name"`
}

// ListWorkspaceTags lists the workspace's flat tags with optional name filtering.
func (h *TagBindingHandlerV2) ListWorkspaceTags(c *gin.Context) {
	var tags []models.TagBinding
	if !h.readWorkspaceTags(c, "Could not list workspace tags", func(ws *models.Workspace, repo *repository.TagBindingRepository) error {
		own, err := repo.ListByWorkspace(ws.ID)
		if err != nil {
			return err
		}
		tags = repository.WorkspaceTags(ws, own)
		return nil
	}) {
		return
	}
	name := c.Query("name")
	matches := make([]jsonapi.Resource[TagAttributes], 0)
	for _, tag := range tags {
		if strings.Contains(tag.Key, name) {
			matches = append(matches, jsonapi.Resource[TagAttributes]{ID: tag.ID, Type: "tags", Attributes: TagAttributes{Name: tag.Key}})
		}
	}
	number, size := jsonapi.PageParams(c, 20, 100)
	start := min(jsonapi.Offset(number, size), len(matches))
	jsonapi.WriteDocumentMeta(c, http.StatusOK, matches[start:min(start+size, len(matches))], jsonapi.NewPaginationMeta(number, size, int64(len(matches))))
}

// readWorkspaceTags keeps authorization and tag reads in the same snapshot during a project move.
func (h *TagBindingHandlerV2) readWorkspaceTags(c *gin.Context, detail string, read func(*models.Workspace, *repository.TagBindingRepository) error) bool {
	request := c.Request
	// Use a fresh permission memo so lookups made before this transaction stay outside the snapshot.
	ctx, release := rbac.WithLookupMemo(request.Context())
	defer release()
	c.Request = request.WithContext(ctx)
	defer func() { c.Request = request }()

	err := h.workspaceRepo.DB().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		handler := *h
		handler.workspaceRepo = repository.NewWorkspaceRepository(tx)
		handler.rbacService = h.rbacService.On(tx)
		ws, ok := handler.authWorkspace(c, false)
		if !ok {
			return nil
		}
		return read(ws, repository.NewTagBindingRepository(tx))
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if c.Writer.Written() {
		return false
	}
	if err != nil {
		apierror.Internal(c, detail, err)
		return false
	}
	return true
}

// AddWorkspaceTags adds flat tags by name.
func (h *TagBindingHandlerV2) AddWorkspaceTags(c *gin.Context) {
	ws, req, ok := h.workspaceTagsRequest(c)
	if !ok {
		return
	}
	names, ok := req.Names(c, "/data")
	if !ok {
		return
	}
	if err := h.tagRepo.WithContext(c.Request.Context()).AddWorkspaceTags(ws, names); err != nil {
		workspaceTagWriteError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// RemoveWorkspaceTags removes flat tags by name or by the ID returned by ListWorkspaceTags.
func (h *TagBindingHandlerV2) RemoveWorkspaceTags(c *gin.Context) {
	ws, req, ok := h.workspaceTagsRequest(c)
	if !ok {
		return
	}
	var ids, names []string
	for _, tag := range req.Data {
		name := strings.TrimSpace(tag.Attributes.Name)
		switch {
		case tag.ID != "":
			ids = append(ids, tag.ID)
		case name != "":
			names = append(names, name)
		default:
			jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Invalid Tag", jsonapi.PointedDetail{
				Detail: "Each tag must have a name or ID.", Pointer: "/data",
			})
			return
		}
	}
	if err := h.tagRepo.WithContext(c.Request.Context()).RemoveWorkspaceTags(ws, ids, names); err != nil {
		workspaceTagWriteError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *TagBindingHandlerV2) workspaceTagsRequest(c *gin.Context) (*models.Workspace, *terraform.WorkspaceTagsRequest, bool) {
	ws, ok := h.authWorkspace(c, true)
	if !ok {
		return nil, nil, false
	}
	var req terraform.WorkspaceTagsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		tagErr(c, http.StatusBadRequest, "Bad Request", err.Error())
		return nil, nil, false
	}
	if req.Data == nil {
		jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Invalid Tag", jsonapi.PointedDetail{
			Detail: "Supply a list of tags.", Pointer: "/data",
		})
		return nil, nil, false
	}
	return ws, &req, true
}

func workspaceTagWriteError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, repository.ErrWorkspaceProjectChanged):
		jsonapi.WriteCodedError(c, http.StatusConflict, "workspace-project-changed", "Conflict", "The workspace's project changed. Reload the workspace and try again.")
	case errors.Is(err, gorm.ErrRecordNotFound):
		tagErr(c, http.StatusNotFound, "Not Found", "Workspace not found")
	default:
		apierror.Internal(c, "Could not update workspace tags", err)
	}
}
