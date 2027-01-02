// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// RunImageAttributes is a run image on the wire (#933, D6, D15).
type RunImageAttributes struct {
	Name                 string  `json:"name"`
	Kind                 string  `json:"kind"`
	Image                string  `json:"image"`
	Digest               string  `json:"digest"`
	RegistryCredentialID *string `json:"registry-credential-id"`
	Description          string  `json:"description"`
	CreatedAt            string  `json:"created-at"`
	UpdatedAt            string  `json:"updated-at"`
}

// RunImageRelationships names the image's organization.
type RunImageRelationships struct {
	Organization jsonapi.Relationship `json:"organization"`
}

type runImageRequest struct {
	Data runImageData `json:"data"`
}

type runImageData struct {
	Type       string `json:"type"`
	Attributes struct {
		Name                 *string                  `json:"name"`
		Kind                 *string                  `json:"kind"`
		Image                *string                  `json:"image"`
		Digest               *string                  `json:"digest"`
		RegistryCredentialID jsonapi.Nullable[string] `json:"registry-credential-id"`
		Description          *string                  `json:"description"`
	} `json:"attributes"`
}

type updateRunImageRequest struct {
	Data struct {
		runImageData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data"`
}

// RunImageHandler serves an organization's run images.
type RunImageHandler struct {
	db          *gorm.DB
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
	// allowed is images.allowed_registries; empty accepts any registry.
	allowed []string
}

// NewRunImageHandler builds the handler with the deployment's allowlist.
func NewRunImageHandler(db *gorm.DB, orgRepo *repository.OrganizationRepository, authService *auth.Service, rbacService *rbac.Service) *RunImageHandler {
	return &RunImageHandler{db: db, orgRepo: orgRepo, authService: authService, rbacService: rbacService, allowed: settings.AllowedRegistries(os.Getenv)}
}

func runImageResource(r *models.RunImage) jsonapi.Resource[RunImageAttributes] {
	var cred *string
	if r.RegistryCredentialID != nil {
		s := r.RegistryCredentialID.String()
		cred = &s
	}
	return jsonapi.Resource[RunImageAttributes]{
		ID:   r.ID.String(),
		Type: "run-images",
		Attributes: RunImageAttributes{
			Name: r.Name, Kind: r.Kind, Image: r.Image, Digest: r.Digest, RegistryCredentialID: cred,
			Description: r.Description, CreatedAt: jsonapi.FormatTime(r.CreatedAt), UpdatedAt: jsonapi.FormatTime(r.UpdatedAt),
		},
		Relationships: RunImageRelationships{Organization: jsonapi.ToOne(r.OrganizationID.String(), "organizations")},
	}
}

// access checks the caller's right on the organization: managing agent pools for writes, which is
// who configures where jobs run, and membership for reads.
func (h *RunImageHandler) access(c *gin.Context, orgID uuid.UUID, write bool, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	var ok bool
	if write {
		ok, err = h.rbacService.CheckOrgManageAgentPools(c.Request.Context(), user.ID, orgID)
	} else {
		ok, err = h.rbacService.UserInOrg(c.Request.Context(), user.ID, orgID)
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	if !ok {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, "You do not have permission to manage this organization's run images", missing)
		return false
	}
	return true
}

func (h *RunImageHandler) image(c *gin.Context) (*models.RunImage, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Run image not found")
		return nil, false
	}
	var r models.RunImage
	if err := h.db.First(&r, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Run image not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return nil, false
	}
	return &r, true
}

var imageDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// validate checks a run image and answers the request when it is not valid.
func (h *RunImageHandler) validate(c *gin.Context, r *models.RunImage) bool {
	detail := ""
	switch {
	case strings.TrimSpace(r.Name) == "" || len(r.Name) > 100:
		detail = "name must be 1 to 100 characters"
	case r.Kind != models.RunImageKindTofu && r.Kind != models.RunImageKindAnsible:
		detail = "kind must be tofu or ansible"
	case len(r.Image) > 500 || strings.Contains(r.Image, "@") || !settings.ValidImageReference(r.Image):
		detail = "image must be an image reference with an optional tag; pin it with digest"
	case r.Digest != "" && !imageDigest.MatchString(r.Digest):
		detail = "digest must be sha256:<64 lowercase hex characters>"
	case !settings.RegistryAllowed(r.Image, h.allowed):
		detail = "the image's registry is not in images.allowed_registries (" + strings.Join(h.allowed, ", ") + ")"
	}
	if detail == "" && r.RegistryCredentialID != nil {
		var cred models.AnsibleCredential
		err := h.db.Select("id", "organization_id", "type").First(&cred, "id = ?", *r.RegistryCredentialID).Error
		if err != nil || cred.OrganizationID != r.OrganizationID || cred.Type != models.CredentialTypeRegistry {
			detail = "registry-credential-id must name a registry credential of the organization"
		}
	}
	if detail != "" {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", detail)
		return false
	}
	return true
}

func applyRunImageAttributes(r *models.RunImage, data *runImageData) {
	a := data.Attributes
	if a.Name != nil {
		r.Name = strings.TrimSpace(*a.Name)
	}
	if a.Kind != nil {
		r.Kind = *a.Kind
	}
	if a.Image != nil {
		r.Image = strings.TrimSpace(*a.Image)
	}
	if a.Digest != nil {
		r.Digest = strings.TrimSpace(*a.Digest)
	}
	if a.Description != nil {
		r.Description = *a.Description
	}
	if a.RegistryCredentialID.Present {
		if a.RegistryCredentialID.Value == "" {
			r.RegistryCredentialID = nil
		} else if id, err := uuid.Parse(a.RegistryCredentialID.Value); err == nil {
			r.RegistryCredentialID = &id
		} else {
			bad := uuid.Nil
			r.RegistryCredentialID = &bad
		}
	}
}

// Create adds a run image to an organization.
//
// POST /api/v2/organizations/:name/run-images
func (h *RunImageHandler) Create(c *gin.Context) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	if !h.access(c, org.ID, true, "Organization not found") {
		return
	}
	var req runImageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	r := &models.RunImage{ID: uuid.New(), OrganizationID: org.ID}
	applyRunImageAttributes(r, &req.Data)
	if !h.validate(c, r) {
		return
	}
	if !authorizeRegistryCredentialUse(c, h.db, h.authService, h.rbacService, r.OrganizationID, registryCredentialUse{}, runImageCredentialUse(r)) {
		return
	}
	if err := h.db.Create(r).Error; err != nil {
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "the organization already has a run image of that name")
			return
		}
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, runImageResource(r))
}

// List returns an organization's run images, readable by its members.
//
// GET /api/v2/organizations/:name/run-images
func (h *RunImageHandler) List(c *gin.Context) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	if !h.access(c, org.ID, false, "Organization not found") {
		return
	}
	var list []models.RunImage
	q := h.db.Where("organization_id = ?", org.ID)
	if kind := c.Query("filter[kind]"); kind != "" {
		q = q.Where("kind = ?", kind)
	}
	if err := q.Order("name").Find(&list).Error; err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	data := make([]jsonapi.Resource[RunImageAttributes], 0, len(list))
	for i := range list {
		data = append(data, runImageResource(&list[i]))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(1, len(list), int64(len(list))))
}

// Get reads one run image.
//
// GET /api/v2/run-images/:id
func (h *RunImageHandler) Get(c *gin.Context) {
	r, ok := h.image(c)
	if !ok || !h.access(c, r.OrganizationID, false, "Run image not found") {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, runImageResource(r))
}

// Update changes a run image; its kind is fixed once levels may select it.
//
// PATCH /api/v2/run-images/:id
func (h *RunImageHandler) Update(c *gin.Context) {
	r, ok := h.image(c)
	if !ok || !h.access(c, r.OrganizationID, true, "Run image not found") {
		return
	}
	var req updateRunImageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, r.ID) {
		return
	}
	if req.Data.Attributes.Kind != nil && *req.Data.Attributes.Kind != r.Kind {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "a run image's kind cannot change; create another")
		return
	}
	loaded := *r
	applyRunImageAttributes(r, &req.Data.runImageData)
	if !h.validate(c, r) {
		return
	}
	if !authorizeRegistryCredentialUse(c, h.db, h.authService, h.rbacService, r.OrganizationID, runImageCredentialUse(&loaded), runImageCredentialUse(r)) {
		return
	}
	if err := repository.UpdateRunImage(h.db.WithContext(c.Request.Context()), &loaded, r); err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Run image not found")
			return
		}
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "the organization already has a run image of that name")
			return
		}
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, runImageResource(r))
}

var errRequiredPreparationImage = errors.New("run image required by workspace preparation")

type preparationImageUser struct {
	ID              string
	ProjectID       uuid.UUID
	OrganizationID  uuid.UUID
	Name            string
	ProjectName     string
	PreparationTool string
	Deleted         bool
	ProjectDeleted  bool
}

// preparationImageConflict names only the workspaces the caller may see. Deleted resources
// also require the permissions used by Recently deleted.
func (h *RunImageHandler) preparationImageConflict(c *gin.Context, orgID uuid.UUID, blockers []preparationImageUser) (string, error) {
	ctx := c.Request.Context()
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		return "", err
	}
	grants, err := h.rbacService.LoadWorkspaceGrants(ctx, user.ID, orgID)
	if err != nil {
		return "", err
	}
	var live, deleted, inDeletedProjects []string
	hidden := 0
	for _, ws := range blockers {
		if ws.OrganizationID != orgID || !grants.Has(ws.ProjectID, ws.ID, rbac.PermissionWorkspaceRead) {
			hidden++
			continue
		}
		name := ws.ProjectName + "/" + ws.Name
		switch {
		case ws.ProjectDeleted:
			inDeletedProjects = append(inDeletedProjects, name)
		case ws.Deleted:
			deleted = append(deleted, name)
		default:
			live = append(live, name)
		}
	}

	var details []string
	if len(live) > 0 {
		details = append(details, fmt.Sprintf("Choose a replacement preparation image for %s.", strings.Join(live, ", ")))
	}
	if len(deleted) > 0 {
		allowed, err := h.rbacService.CheckOrgManageWorkspaces(ctx, user.ID, orgID)
		if err != nil {
			return "", err
		}
		if allowed {
			details = append(details, fmt.Sprintf("Deleted workspaces include %s. Restore them from Recently deleted and choose replacement preparation images, or ask an organization owner to purge them.", strings.Join(deleted, ", ")))
		} else {
			hidden += len(deleted)
		}
	}
	if len(inDeletedProjects) > 0 {
		allowed, err := h.rbacService.CheckOrgManageProjects(ctx, user.ID, orgID)
		if err != nil {
			return "", err
		}
		if allowed {
			details = append(details, fmt.Sprintf("Workspaces in deleted projects include %s. Restore their projects from Recently deleted, restore any workspaces that are still deleted, and choose replacement preparation images. An organization owner can also purge the projects.", strings.Join(inDeletedProjects, ", ")))
		} else {
			hidden += len(inDeletedProjects)
		}
	}
	if hidden > 0 {
		noun := "workspaces"
		if hidden == 1 {
			noun = "workspace"
		}
		details = append(details, fmt.Sprintf("This image is required by %d %s you cannot view here. Ask an organization owner for help.", hidden, noun))
	}
	return strings.Join(details, " "), nil
}

// Delete removes a run image and clears selections that can fall back to another image.
//
// DELETE /api/v2/run-images/:id
func (h *RunImageHandler) Delete(c *gin.Context) {
	r, ok := h.image(c)
	if !ok || !h.access(c, r.OrganizationID, true, "Run image not found") {
		return
	}
	var blockers []preparationImageUser
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		// Order deletion with workspace preparation edits, including edits that first select this image.
		var org models.Organization
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id").Take(&org, "id = ?", r.OrganizationID).Error; err != nil {
			return fmt.Errorf("locking the run image organization: %w", err)
		}
		// Lock the rows the clears below update in the order a project removal takes them, the projects
		// and then their workspaces, each by id, so a removal and a deletion wait for each other instead
		// of deadlocking.
		selecting := tx.Unscoped().Model(&models.Workspace{}).Where("preparation_run_image_id = ? OR run_image_id = ?", r.ID, r.ID)
		var projectIDs []uuid.UUID
		if err := tx.Unscoped().Model(&models.Project{}).Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("tofu_run_image_id = ? OR ansible_run_image_id = ? OR id IN (?)", r.ID, r.ID, selecting.Session(&gorm.Session{}).Select("project_id")).
			Order("id").Pluck("id", &projectIDs).Error; err != nil {
			return fmt.Errorf("locking the projects that select the run image: %w", err)
		}
		var workspaceIDs []string
		if err := selecting.Session(&gorm.Session{}).Clauses(clause.Locking{Strength: "UPDATE"}).
			Order("id").Pluck("id", &workspaceIDs).Error; err != nil {
			return fmt.Errorf("locking the workspaces that select the run image: %w", err)
		}

		preparations := tx.Unscoped().Model(&models.Workspace{}).Where("preparation_run_image_id = ?", r.ID)
		var users []preparationImageUser
		if err := preparations.Session(&gorm.Session{}).
			Select(`workspaces.id, workspaces.project_id, projects.organization_id, workspaces.preparation_tool,
				CASE WHEN workspaces.deleted_at IS NOT NULL THEN COALESCE(workspaces.deleted_name, workspaces.name) ELSE workspaces.name END AS name,
				CASE WHEN projects.deleted_at IS NOT NULL THEN COALESCE(projects.deleted_name, projects.name) ELSE projects.name END AS project_name,
				workspaces.deleted_at IS NOT NULL AS deleted, projects.deleted_at IS NOT NULL AS project_deleted`).
			Joins("JOIN projects ON projects.id = workspaces.project_id").
			Where("workspaces.preparation_tool <> ''").Order("project_name, name, workspaces.id").
			Find(&users).Error; err != nil {
			return fmt.Errorf("checking workspace preparation tools: %w", err)
		}
		definitions := preparation.DefaultTable()
		for _, ws := range users {
			if definition, ok := definitions.Lookup(ws.PreparationTool); !ok || definition.NeedsOwnSettings() {
				blockers = append(blockers, ws)
			}
		}
		if len(blockers) != 0 {
			return errRequiredPreparationImage
		}
		if err := preparations.Update("preparation_run_image_id", nil).Error; err != nil {
			return fmt.Errorf("clearing workspace preparation image selections: %w", err)
		}
		for _, clear := range []struct {
			model  any
			column string
		}{
			{&models.Workspace{}, "run_image_id"},
			{&models.AnsibleJobTemplate{}, "run_image_id"},
			{&models.AnsibleInventorySource{}, "run_image_id"},
			{&models.Project{}, "tofu_run_image_id"},
			{&models.Project{}, "ansible_run_image_id"},
			{&models.Organization{}, "tofu_run_image_id"},
			{&models.Organization{}, "ansible_run_image_id"},
		} {
			if err := tx.Unscoped().Model(clear.model).Where(clear.column+" = ?", r.ID).Update(clear.column, nil).Error; err != nil {
				return err
			}
		}
		return tx.Delete(&models.RunImage{}, "id = ?", r.ID).Error
	})
	if errors.Is(err, errRequiredPreparationImage) {
		detail, err := h.preparationImageConflict(c, r.OrganizationID, blockers)
		if err != nil {
			apierror.Internal(c, "There was a problem checking access to workspace preparation.", err)
			return
		}
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, detail)
		return
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	c.Status(http.StatusNoContent)
}
