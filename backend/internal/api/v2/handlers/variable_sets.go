// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/pagination"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	varsvc "github.com/michielvha/stackweaver/core/services/variable" // aliased: local `variable` models shadow the package name throughout this file
	"gorm.io/gorm"
)

// maskedValue is the placeholder returned for a sensitive variable value on every read
// path - the real value is never sent to clients (TFE-compatible). It is defined once so
// the write paths (AUD-105) can reliably detect a round-tripped masked value and skip it.
const maskedValue = "••••••••"

type VariableSetHandlerV2 struct {
	variableSetRepo         *repository.VariableSetRepository
	variableSetVariableRepo *repository.VariableSetVariableRepository
	orgRepo                 *repository.OrganizationRepository
	projectRepo             *repository.ProjectRepository
	workspaceRepo           *repository.WorkspaceRepository
	jobTemplateRepo         *repository.AnsibleJobTemplateRepository
	authService             *auth.Service
	rbacService             *rbac.Service
	variableService         *varsvc.Service
}

func NewVariableSetHandlerV2(
	variableSetRepo *repository.VariableSetRepository,
	variableSetVariableRepo *repository.VariableSetVariableRepository,
	orgRepo *repository.OrganizationRepository,
	projectRepo *repository.ProjectRepository,
	workspaceRepo *repository.WorkspaceRepository,
	jobTemplateRepo *repository.AnsibleJobTemplateRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	variableService *varsvc.Service,
) *VariableSetHandlerV2 {
	return &VariableSetHandlerV2{
		variableSetRepo:         variableSetRepo,
		variableSetVariableRepo: variableSetVariableRepo,
		orgRepo:                 orgRepo,
		projectRepo:             projectRepo,
		workspaceRepo:           workspaceRepo,
		jobTemplateRepo:         jobTemplateRepo,
		authService:             authService,
		rbacService:             rbacService,
		variableService:         variableService,
	}
}

// encryptVarsetValue encrypts a sensitive value and sets its Encrypted flag.
func (h *VariableSetHandlerV2) encryptVarsetValue(v *models.VariableSetVariable) error {
	if !v.Sensitive {
		v.Encrypted = false
		return nil
	}
	enc, err := h.variableService.Encrypt(v.Value)
	if err != nil {
		return fmt.Errorf("encrypting the variable value: %w", err)
	}
	v.Value = enc
	v.Encrypted = true
	return nil
}

func writeVarsetEncryptionError(c *gin.Context, err error) {
	if errors.Is(err, varsvc.ErrEncryptionNotConfigured) {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Encrypting the variable value: "+varsvc.ErrEncryptionNotConfigured.Error())
		return
	}
	apierror.Internal(c, "Encrypting the variable value", err)
}

// storedPlaintext returns a variable-set variable's value as the tfvars writers will eventually
// see it, decrypting when it is held encrypted at rest. Mirrors the workspace-variable helper of
// the same name: the ciphertext of an empty string is not itself empty, so a naive emptiness
// check would miss the sensitive-and-HCL case. An undecryptable value is returned as-is, which
// reads as non-empty and so cannot block an otherwise valid edit.
func (h *VariableSetHandlerV2) storedPlaintext(v *models.VariableSetVariable) string {
	if !v.Encrypted || h.variableService == nil {
		return v.Value
	}
	plaintext, err := h.variableService.Decrypt(v.Value)
	if err != nil {
		return v.Value
	}
	return plaintext
}

// authorizeVarset gates the caller (already resolved from the context) against a
// variable set at the given level ("read"/"write") via rbac.CheckVariableSetPermission.
// It writes the JSON:API error and returns false when unauthorized. AUD-101: every
// endpoint here previously fetched the user and then discarded it (`_ = user`) under a
// TODO, so any authenticated JWT identity could read/write variable sets - including
// by-ID routes that carry no org name - in any organization.
//
// A stored set the caller may not read answers as one that does not exist, so authorize it before
// anything else about it is looked up or reported.
func (h *VariableSetHandlerV2) authorizeVarset(c *gin.Context, userID uuid.UUID, variableSet *models.VariableSet, level string) bool {
	allowed, err := h.rbacService.CheckVariableSetPermission(c.Request.Context(), userID, variableSet, level)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if allowed {
		return true
	}
	if variableSet.ID != "" {
		readable := false
		if level != "read" {
			readable, err = h.rbacService.CheckVariableSetPermission(c.Request.Context(), userID, variableSet, "read")
			if err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
				return false
			}
		}
		if !readable {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable set not found")
			return false
		}
	}
	jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to access this variable set")
	return false
}

// readableVarsets keeps the sets the caller may read, judged as authorizeVarset judges one. All sets of
// one owner get the same answer, so each owner is checked once.
func (h *VariableSetHandlerV2) readableVarsets(ctx context.Context, userID uuid.UUID, sets []models.VariableSet) ([]models.VariableSet, error) {
	readable := make([]models.VariableSet, 0, len(sets))
	byOwner := map[uuid.UUID]bool{} // uuid.Nil is the organization
	for i := range sets {
		owner := varsetOwner(&sets[i])
		allowed, checked := byOwner[owner]
		if !checked {
			var err error
			allowed, err = h.rbacService.CheckVariableSetPermission(ctx, userID, &sets[i], "read")
			if err != nil {
				return nil, err
			}
			byOwner[owner] = allowed
		}
		if allowed {
			readable = append(readable, sets[i])
		}
	}
	return readable, nil
}

// varsetForCaller loads the set the route names and authorizes the caller on it at level. On
// /organizations/:name/varsets/:id the org wall authorizes the request by :name, so a set of another
// organization is answered as not found and the handler acts only on what the wall authorized. The
// organization is looked up first, so an unknown one says nothing about the set. It writes the JSON:API
// error and returns false when the caller gets no further.
func (h *VariableSetHandlerV2) varsetForCaller(c *gin.Context, level string) (*models.User, *models.VariableSet, bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, nil, false
	}
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid variable set ID")
		return nil, nil, false
	}
	var orgID uuid.UUID
	if name := c.Param("name"); name != "" {
		org, err := h.orgRepo.GetByName(name)
		if err != nil {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
			return nil, nil, false
		}
		orgID = org.ID
	}
	variableSet, err := h.variableSetRepo.GetByID(id)
	if err != nil || (orgID != uuid.Nil && variableSet.OrganizationID != orgID) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable set not found")
		return nil, nil, false
	}
	if !h.authorizeVarset(c, user.ID, variableSet, level) {
		return nil, nil, false
	}
	return user, variableSet, true
}

// authorizeOwner gates creating a set for the organization or, when projectID is set, one of its projects.
// A project the caller may not read answers as one the organization does not have. It writes the JSON:API
// error and returns false when the caller may not create the set.
func (h *VariableSetHandlerV2) authorizeOwner(c *gin.Context, userID uuid.UUID, org *models.Organization, projectID *uuid.UUID) bool {
	if projectID == nil {
		return h.authorizeVarset(c, userID, &models.VariableSet{OrganizationID: org.ID}, "write")
	}
	ctx := c.Request.Context()
	project, err := h.projectRepo.GetByID(*projectID)
	if err == nil && project.OrganizationID == org.ID {
		allowed, err := h.rbacService.CheckVariableSetPermission(ctx, userID, &models.VariableSet{OrganizationID: org.ID, ProjectID: projectID}, "write")
		if err == nil && allowed {
			return true
		}
		var readable []models.Project
		if err == nil {
			readable, err = h.rbacService.ReadableProjects(ctx, userID, org.ID, []models.Project{*project})
		}
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return false
		}
		if len(readable) > 0 {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create variable sets in this project")
			return false
		}
	}
	jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found: "+projectID.String())
	return false
}

// hideAttachments removes from the sets of one organization the projects and workspaces the caller may not
// read, so neither their IDs nor their number is shown. A caller whose credential may change a set sees all
// of its attachments, because they may attach and detach it: a client that could not read back what it
// attached would attach it again. A project is also shown to a caller who reads one of its workspaces, since
// the workspace names it and its variables depend on it. A set's own project is its parent, which its
// readers see anyway. An attachment to another organization is shown to nobody.
func (h *VariableSetHandlerV2) hideAttachments(c *gin.Context, userID, orgID uuid.UUID, sets []models.VariableSet) error {
	return h.filterAttachments(c, userID, orgID, sets, false)
}

// Scoped listings expose only attachments the caller can read directly.
func (h *VariableSetHandlerV2) filterAttachments(c *gin.Context, userID, orgID uuid.UUID, sets []models.VariableSet, strict bool) error {
	ctx := c.Request.Context()
	var inOrg map[uuid.UUID]bool
	if slices.ContainsFunc(sets, func(vs models.VariableSet) bool { return len(vs.Workspaces) > 0 }) {
		var err error
		if inOrg, err = h.projectRepo.IDsByOrganization(orgID); err != nil {
			return err
		}
	}

	writes := map[uuid.UUID]bool{} // per owner; uuid.Nil is the organization
	projects, workspaces := map[uuid.UUID]models.Project{}, map[string]models.Workspace{}
	for i := range sets {
		vs := &sets[i]
		// Clones, because the caller may still store the set these were read with.
		vs.Projects = slices.DeleteFunc(slices.Clone(vs.Projects), func(p models.Project) bool { return p.OrganizationID != orgID })
		vs.Workspaces = slices.DeleteFunc(slices.Clone(vs.Workspaces), func(w models.Workspace) bool { return !inOrg[w.ProjectID] })
		owner := varsetOwner(vs)
		if _, checked := writes[owner]; !checked && !strict {
			allowed, err := h.rbacService.CheckVariableSetPermission(ctx, userID, vs, "write")
			if err != nil {
				return err
			}
			writes[owner] = allowed && middleware.TokenMayWriteOrg(c, orgID)
		}
		if writes[owner] {
			continue
		}
		for _, p := range vs.Projects {
			projects[p.ID] = p
		}
		for _, w := range vs.Workspaces {
			workspaces[w.ID] = w
		}
	}

	readable, err := h.rbacService.ReadableProjects(ctx, userID, orgID, slices.Collect(maps.Values(projects)))
	if err != nil {
		return err
	}
	shownProjects, shownWorkspaces := map[uuid.UUID]bool{}, map[string]bool{}
	for _, p := range readable {
		shownProjects[p.ID] = true
		delete(projects, p.ID)
	}
	if !strict {
		// Of the projects left, show those with a workspace the caller reads.
		inHidden, err := h.workspaceRepo.ListByProjects(slices.Collect(maps.Keys(projects)))
		if err != nil {
			return err
		}
		for _, w := range inHidden {
			workspaces[w.ID] = w
		}
	}
	readableWorkspaces, err := h.rbacService.ReadableWorkspaces(ctx, userID, orgID, slices.Collect(maps.Values(workspaces)), rbac.PermissionWorkspaceRead)
	if err != nil {
		return err
	}
	for _, w := range readableWorkspaces {
		shownWorkspaces[w.ID] = true
		if !strict {
			shownProjects[w.ProjectID] = true
		}
	}

	for i := range sets {
		vs := &sets[i]
		if writes[varsetOwner(vs)] {
			continue
		}
		vs.Projects = slices.DeleteFunc(vs.Projects, func(p models.Project) bool { return !shownProjects[p.ID] && (strict || p.ID != varsetOwner(vs)) })
		vs.Workspaces = slices.DeleteFunc(vs.Workspaces, func(w models.Workspace) bool { return !shownWorkspaces[w.ID] })
	}
	return nil
}

// varsetOwner is the project that owns the set, or uuid.Nil when its organization does.
func varsetOwner(vs *models.VariableSet) uuid.UUID {
	if vs.ProjectID != nil {
		return *vs.ProjectID
	}
	return uuid.Nil
}

// CreateVariableSetRequestV2 uses JSON:API format (TFE-compatible)
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#create-a-variable-set
type CreateVariableSetRequestV2 struct {
	Data struct {
		Type       string `json:"type" binding:"required"` // Must be "varsets"
		Attributes struct {
			Name        string `json:"name" binding:"required"`
			Description string `json:"description,omitempty"`
			Global      bool   `json:"global,omitempty"`   // TFE: when true, applies to all workspaces
			Priority    bool   `json:"priority,omitempty"` // TFE: when true, overrides other variables
		} `json:"attributes" binding:"required"`
		Relationships struct {
			Workspaces struct {
				Data []jsonapi.ResourceID `json:"data,omitempty"`
			} `json:"workspaces,omitempty"`
			Projects struct {
				Data []jsonapi.ResourceID `json:"data,omitempty"`
			} `json:"projects,omitempty"`
			Vars struct {
				Data []gin.H `json:"data,omitempty"`
			} `json:"vars,omitempty"`
			Parent struct {
				Data gin.H `json:"data,omitempty"`
			} `json:"parent,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data" binding:"required"`
}

// UpdateVariableSetRequestV2 uses JSON:API format (TFE-compatible)
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#update-a-variable-set
type UpdateVariableSetRequestV2 struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"Optional. A nonempty ID must match the variable set ID in the URL or the API returns HTTP 400."`
		Type       string `json:"type" binding:"required"` // Must be "varsets"
		Attributes struct {
			Name        *string `json:"name,omitempty"`
			Description *string `json:"description,omitempty"`
			Global      *bool   `json:"global,omitempty"`   // TFE: when true, applies to all workspaces
			Priority    *bool   `json:"priority,omitempty"` // TFE: when true, overrides other variables
		} `json:"attributes"`
		Meta struct {
			ExpectedWorkspaceIDs jsonapi.NotNull[[]string] `json:"expected-workspace-ids,omitempty" doc:"The workspace IDs seen before editing. When sent, with or without the workspaces relationship, the server returns HTTP 409 if the current IDs differ."`
			ExpectedProjectIDs   jsonapi.NotNull[[]string] `json:"expected-project-ids,omitempty" doc:"The project IDs seen before editing. When sent, with or without the projects relationship, the server returns HTTP 409 if the current IDs differ."`
		} `json:"meta,omitempty"`
		Relationships struct {
			// A list replaces the set's attachments and an empty one removes them all; a relationship
			// that is not sent leaves them as they are, so the two must stay apart.
			Workspaces struct {
				Data jsonapi.NotNull[[]jsonapi.ResourceID] `json:"data,omitempty"`
			} `json:"workspaces,omitempty"`
			Projects struct {
				Data jsonapi.NotNull[[]jsonapi.ResourceID] `json:"data,omitempty"`
			} `json:"projects,omitempty"`
			Vars struct {
				Data []gin.H `json:"data,omitempty"`
			} `json:"vars,omitempty"`
			Parent struct {
				Data jsonapi.NotNull[gin.H] `json:"data,omitempty"`
			} `json:"parent,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data" binding:"required"`
}

// targetRefusal answers for an attachment target the set cannot take. It already holds the request, so
// that the reader of query parameters in the route tests can follow every use of the request.
type targetRefusal func(status int, title, detail string)

// refuseTarget answers with the error as it is, for a request without a stale-list precondition.
func refuseTarget(c *gin.Context) targetRefusal {
	return func(status int, title, detail string) { jsonapi.WriteError(c, status, title, detail) }
}

// workspacesToAttach returns the workspaces refs name. A set attaches to the workspaces its owner has:
// those of its project, or of its organization. It writes the JSON:API error for the first reference it
// refuses and returns false, so a caller stores all of them or none. A workspace named twice counts once.
// A target the set cannot take is answered through refuse.
func (h *VariableSetHandlerV2) workspacesToAttach(c *gin.Context, variableSet *models.VariableSet, refs []jsonapi.ResourceID, refuse targetRefusal) ([]string, bool) {
	if len(refs) == 0 {
		return nil, true
	}
	orgProjects, err := h.projectRepo.IDsByOrganization(variableSet.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load projects")
		return nil, false
	}
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref.Type != "workspaces" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data[].type must be 'workspaces'")
			return nil, false
		}
		if ref.ID == "" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID: ")
			return nil, false
		}
		workspace, err := h.workspaceRepo.GetByID(ref.ID)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load workspace")
			return nil, false
		}
		if variableSet.ProjectID != nil {
			// One answer for every workspace elsewhere, so it does not tell which ones exist.
			if err != nil || workspace.ProjectID != *variableSet.ProjectID {
				refuse(http.StatusUnprocessableEntity, "Unprocessable Entity", "Workspace "+ref.ID+" is not in the project that owns this variable set")
				return nil, false
			}
		} else if err != nil || !orgProjects[workspace.ProjectID] {
			refuse(http.StatusNotFound, "Not Found", "Workspace not found: "+ref.ID)
			return nil, false
		}
		if !slices.Contains(ids, ref.ID) {
			ids = append(ids, ref.ID)
		}
	}
	return ids, true
}

// projectsToAttach returns the projects refs name. A project-owned set attaches to its own project only,
// an organization-owned one to the projects of its organization. It reports as workspacesToAttach does.
func (h *VariableSetHandlerV2) projectsToAttach(c *gin.Context, variableSet *models.VariableSet, refs []jsonapi.ResourceID, refuse targetRefusal) ([]uuid.UUID, bool) {
	if len(refs) == 0 {
		return nil, true
	}
	orgProjects, err := h.projectRepo.IDsByOrganization(variableSet.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load projects")
		return nil, false
	}
	ids := make([]uuid.UUID, 0, len(refs))
	for _, ref := range refs {
		if ref.Type != "projects" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data[].type must be 'projects'")
			return nil, false
		}
		id, err := uuid.Parse(ref.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID: "+ref.ID)
			return nil, false
		}
		if variableSet.ProjectID != nil {
			if id != *variableSet.ProjectID {
				refuse(http.StatusUnprocessableEntity, "Unprocessable Entity", "Project "+ref.ID+" does not own this variable set")
				return nil, false
			}
		} else if !orgProjects[id] {
			refuse(http.StatusNotFound, "Not Found", "Project not found: "+ref.ID)
			return nil, false
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids, true
}

// ListVariableSets handles GET /api/v2/organizations/:name/variable-sets
func (h *VariableSetHandlerV2) ListVariableSets(c *gin.Context) {
	orgName := c.Param("name")

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// Listing an org's variable sets requires org membership (AUD-101), a project-scoped key's owner's
	// included: the filter below then leaves that key the sets of its project.
	if member, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, org.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	} else if !member {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list this organization's variable sets")
		return
	}

	variableSets, err := h.variableSetRepo.ListByOrganization(org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list variable sets")
		return
	}

	// A project's sets are readable with access to the project, not by every member.
	variableSets, err = h.readableVarsets(c.Request.Context(), user.ID, variableSets)
	if err == nil {
		err = h.hideAttachments(c, user.ID, org.ID, variableSets)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	data := make([]jsonapi.Resource[VarsetAttributes], len(variableSets))
	for i, vs := range variableSets {
		// Full variable details ride inline in the vars relationship (already preloaded).
		variablesData := make([]jsonapi.Resource[VarsetVarAttributes], len(vs.Variables))
		for j := range vs.Variables {
			variablesData[j] = varsetVarEmbedded(&vs.Variables[j])
		}

		// Parent is the owning project when project-owned, else the organization.
		parent := jsonapi.ToOne(org.Name, "organizations")
		if vs.ProjectID != nil {
			found := false
			for _, pr := range vs.Projects {
				if pr.ID == *vs.ProjectID {
					parent = jsonapi.ToOne(pr.ID.String(), "projects")
					found = true
					break
				}
			}
			if !found {
				if project, err := h.projectRepo.GetByID(*vs.ProjectID); err == nil && project != nil {
					parent = jsonapi.ToOne(project.ID.String(), "projects")
				}
			}
		}

		orgRel := jsonapi.ToOne(org.Name, "organizations")
		relationships := VarsetRelationships{
			Organization: &orgRel,
			Parent:       &parent,
			Vars:         &VarsetVarsRelationship{Data: variablesData},
		}
		relationships.setAttachments(attachmentIDs(&vs))

		data[i] = jsonapi.Resource[VarsetAttributes]{
			ID:            vs.ID,
			Type:          "varsets", // TFE uses "varsets" not "variable-sets"
			Attributes:    varsetAttributes(&vs, len(vs.Variables), len(vs.Workspaces), len(vs.Projects)),
			Relationships: relationships,
		}
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// ListProjectVariableSets lists the readable sets that apply to a project.
func (h *VariableSetHandlerV2) ListProjectVariableSets(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		middleware.ResourceNotFound(c)
		return
	}
	h.listScopedVariableSets(c, id, "")
}

// ListWorkspaceVariableSets lists the readable sets that apply to a workspace.
func (h *VariableSetHandlerV2) ListWorkspaceVariableSets(c *gin.Context) {
	h.listScopedVariableSets(c, uuid.Nil, c.Param("id"))
}

func (h *VariableSetHandlerV2) listScopedVariableSets(c *gin.Context, projectID uuid.UUID, workspaceID string) {
	ctx := c.Request.Context()
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	var project *models.Project
	var allowed bool
	if workspaceID == "" {
		project, err = h.projectRepo.WithContext(ctx).GetByID(projectID)
		if err == nil {
			allowed, err = h.rbacService.CheckResourcePermission(ctx, user.ID, rbac.ResourceTypeProject, project.ID.String(), rbac.PermissionProjectRead, &project.ID)
		}
	} else {
		var workspace *models.Workspace
		workspace, err = h.workspaceRepo.WithContext(ctx).GetByID(workspaceID)
		if err == nil {
			project = &workspace.Project
			allowed, err = h.rbacService.CheckWorkspacePermission(ctx, user.ID, workspaceID, rbac.PermissionWorkspaceRead, project.ID)
		}
	}
	if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && !allowed) {
		middleware.ResourceNotFound(c)
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking access to variable sets")
		return
	}

	repo := h.variableSetRepo.WithContext(ctx)
	var sets []models.VariableSet
	if workspaceID == "" {
		sets, err = repo.ListByProject(projectID)
	} else {
		sets, err = repo.ListForWorkspaceProject(workspaceID, project.OrganizationID, project.ID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Listing variable sets")
		return
	}
	sets = slices.DeleteFunc(sets, func(set models.VariableSet) bool {
		return set.OrganizationID != project.OrganizationID
	})
	sets, err = h.readableVarsets(ctx, user.ID, sets)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking variable set permissions")
		return
	}
	if query := strings.ToLower(c.Query("q")); query != "" {
		sets = slices.DeleteFunc(sets, func(set models.VariableSet) bool {
			return !strings.Contains(strings.ToLower(set.Name), query)
		})
	}
	slices.SortFunc(sets, func(a, b models.VariableSet) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	page, size := pagination.Parse(c, 20)
	size = min(size, 100)
	total := len(sets)
	offset := min(jsonapi.Offset(page, size), total)
	sets = sets[offset : offset+min(size, total-offset)]

	if err := h.filterAttachments(c, user.ID, project.OrganizationID, sets, true); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking variable set attachment permissions")
		return
	}
	data := make([]jsonapi.Resource[VarsetAttributes], len(sets))
	for i := range sets {
		data[i] = variableSetResource(&sets[i], sets[i].Variables, project.Organization.Name)
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, size, int64(total)))
}

// GetVariableSet handles GET /api/v2/varsets/:id or GET /api/v2/organizations/:name/varsets/:id
// TFE spec: GET /api/v2/varsets/:varset_id
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#show-variable-set
func (h *VariableSetHandlerV2) GetVariableSet(c *gin.Context) {
	variableSetID := c.Param("id")

	user, variableSet, ok := h.varsetForCaller(c, "read")
	if !ok {
		return
	}
	shown := []models.VariableSet{*variableSet}
	if err := h.hideAttachments(c, user.ID, variableSet.OrganizationID, shown); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	variableSet = &shown[0]

	// Get variables for this set
	variables, err := h.variableSetVariableRepo.ListByVariableSet(variableSetID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load variables")
		return
	}

	org, err := h.orgRepo.GetByID(variableSet.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Loading variable set organization")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, variableSetResource(variableSet, variables, org.Name))
}

func variableSetResource(vs *models.VariableSet, variables []models.VariableSetVariable, orgName string) jsonapi.Resource[VarsetAttributes] {
	variablesData := make([]jsonapi.Resource[VarsetVarAttributes], len(variables))
	for i := range variables {
		variablesData[i] = varsetVarEmbedded(&variables[i])
	}

	workspaceIDs, projectIDs := attachmentIDs(vs)
	org := jsonapi.ToOne(orgName, "organizations")
	parent := org
	if vs.ProjectID != nil {
		parent = jsonapi.ToOne(vs.ProjectID.String(), "projects")
	}
	relationships := VarsetRelationships{
		Organization: &org,
		Parent:       &parent,
		Vars:         &VarsetVarsRelationship{Data: variablesData},
	}
	relationships.setAttachments(workspaceIDs, projectIDs)

	return jsonapi.Resource[VarsetAttributes]{
		ID:            vs.ID,
		Type:          "varsets",
		Attributes:    varsetAttributes(vs, len(variables), len(workspaceIDs), len(projectIDs)),
		Relationships: relationships,
		Links:         jsonapi.SelfLink{Self: fmt.Sprintf("/api/v2/varsets/%s", vs.ID)},
	}
}

// inlineVarPrefix names a 1-based inline variable position, with its key when one is present.
func inlineVarPrefix(pos int, key string) string {
	if key == "" {
		return fmt.Sprintf("Variable %d: ", pos)
	}
	return fmt.Sprintf("Variable %d (%s): ", pos, key)
}

// CreateVariableSet handles POST /api/v2/organizations/:name/varsets
// TFE spec: POST /api/v2/organizations/:organization_name/varsets
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#create-a-variable-set
func (h *VariableSetHandlerV2) CreateVariableSet(c *gin.Context) {
	orgName := c.Param("name")

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	var req CreateVariableSetRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "varsets" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'varsets'")
		return
	}

	attrs := req.Data.Attributes

	// The parent names the owner: a project of this organization, or the organization itself, which is
	// also the owner when none is named. An owner that cannot be used is refused, because an
	// organization-owned set in its place would reach further than the caller asked.
	var projectID *uuid.UUID
	parentRel := jsonapi.ToOne(org.Name, "organizations")
	if parent := req.Data.Relationships.Parent.Data; parent != nil {
		parentType, _ := parent["type"].(string)
		parentID, _ := parent["id"].(string)
		switch parentType {
		case "projects":
			id, err := uuid.Parse(parentID)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID: "+parentID)
				return
			}
			projectID = &id
			parentRel = jsonapi.ToOne(id.String(), "projects")
		case "organizations":
			if parentID != org.Name {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Parent organization must match URL organization")
				return
			}
		default:
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Parent must be an organization or a project")
			return
		}
	}

	// Creating a variable set requires write on the target scope (AUD-101):
	// project-owned needs project varset write, org-owned needs manage workspaces/projects.
	if !h.authorizeOwner(c, user.ID, org, projectID) {
		return
	}
	// If parent is project, global must be false (TFE requirement)
	if projectID != nil && attrs.Global {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project-owned variable sets cannot be global")
		return
	}

	// AUD-150: Scope reflects OWNERSHIP (derived from ProjectID); `global` is stored independently.
	// A project-owned set cannot be global (rejected above); an org-owned set may be global or scoped
	// to explicitly-attached workspaces/projects.
	scope := "organization"
	if projectID != nil {
		scope = "project"
	}

	variableSet := &models.VariableSet{
		OrganizationID: org.ID,
		Name:           attrs.Name,
		Description:    attrs.Description,
		Scope:          scope,
		Global:         attrs.Global,
		Priority:       attrs.Priority,
		ProjectID:      projectID, // nil for organization-owned, set for project-owned
		CreatedBy:      user.ID,
	}

	// Collect the variables and workspace/project assignments up front, then create the
	// whole set atomically (AUD-119). Previously each row was created individually with its
	// error ignored (`// Ignore errors for now`), so a mid-loop failure returned 201 with
	// variables/assignments silently dropped and no rollback.
	var variables []*models.VariableSetVariable
	directs := false
	if len(req.Data.Relationships.Vars.Data) > 0 {
		seenKeys := make(map[string]int, len(req.Data.Relationships.Vars.Data))
		for i, varData := range req.Data.Relationships.Vars.Data {
			pos := i + 1
			attrs, _ := varData["attributes"].(map[string]any)
			key := ""
			if attrs != nil {
				key, _ = attrs["key"].(string)
			}
			prefix := inlineVarPrefix(pos, key)

			varType, _ := varData["type"].(string)
			if varType != "vars" {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", prefix+"type must be 'vars'")
				return
			}
			if attrs == nil {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", prefix+"attributes are required.")
				return
			}

			// As for a variable added to the set later: the whole create is refused, never one
			// variable dropped from it. A variable needs a key; its value may be empty text.
			if key == "" {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", prefix+"Every variable of the set needs a key.")
				return
			}
			value := ""
			if raw, given := attrs["value"]; given && raw != nil {
				text, isText := raw.(string)
				if !isText {
					jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", prefix+"A variable's value must be a string.")
					return
				}
				value = text
			}

			category := "terraform"
			if raw, given := attrs["category"]; given && raw != nil {
				cat, ok := raw.(string)
				if !ok || (cat != "" && cat != "terraform" && cat != "env") {
					jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", prefix+"category must be 'terraform' or 'env'")
					return
				}
				if cat != "" {
					category = cat
				}
			}

			hcl := false
			if raw := attrs["hcl"]; raw != nil {
				hclVal, ok := raw.(bool)
				if !ok {
					jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", prefix+"hcl must be a boolean.")
					return
				}
				hcl = hclVal
			}

			sensitive := false
			if raw := attrs["sensitive"]; raw != nil {
				sensVal, ok := raw.(bool)
				if !ok {
					jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", prefix+"sensitive must be a boolean.")
					return
				}
				sensitive = sensVal
			}

			description := ""
			if desc, ok := attrs["description"].(string); ok {
				description = desc
			}

			if varsvc.IncompleteHCLValue(hcl, value) {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
					prefix+"An HCL variable cannot have an empty value - it would render as an incomplete assignment in the generated tfvars. Unset hcl, or supply a value.")
				return
			}
			if err := varsvc.CheckEngineInput(category, key, hcl, value); err != nil {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", prefix+varsvc.EngineInputDetail(err))
				return
			}
			if firstPos, dup := seenKeys[key]; dup {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
					fmt.Sprintf("%sduplicate key, already given at variable %d. Variable keys must be unique within a variable set.", prefix, firstPos))
				return
			}
			seenKeys[key] = pos
			directs = directs || ansible.CheckStoredVariable(category, key, value) != nil

			variable := &models.VariableSetVariable{
				Key:         key,
				Value:       value,
				Description: description,
				Category:    category,
				HCL:         hcl,
				Sensitive:   sensitive,
			}
			// AUD-104: encrypt sensitive values before storage. A failure here must abort
			// the whole create (AUD-119) rather than silently drop the variable or store cleartext.
			if err := h.encryptVarsetValue(variable); err != nil {
				writeVarsetEncryptionError(c, err)
				return
			}
			variables = append(variables, variable)
		}
	}

	workspaceIDs, ok := h.workspacesToAttach(c, variableSet, req.Data.Relationships.Workspaces.Data, refuseTarget(c))
	if !ok {
		return
	}
	projectIDs, ok := h.projectsToAttach(c, variableSet, req.Data.Relationships.Projects.Data, refuseTarget(c))
	if !ok {
		return
	}

	// New variables were checked in plaintext, as when adding one to an existing set.
	if directs {
		guard, ok := h.guardVarset(c, user.ID, variableSet, variableSet.Global, projectIDs)
		if !ok {
			return
		}
		if err := guard.holds(h.variableSetRepo.DB().WithContext(c.Request.Context()), variableSet, variableSet.Global, projectIDs, true); err != nil {
			if errors.Is(err, errVarsetDirects) {
				refuseVarsetDirection(c, "creating a set with a variable Ansible reads itself or evaluates")
			} else {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			}
			return
		}
	}
	if err := h.variableSetRepo.CreateWithRelations(variableSet, variables, workspaceIDs, projectIDs); err != nil {
		if apierror.ProjectNotFound(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create variable set")
		return
	}

	variablesData := make([]jsonapi.Resource[VarsetVarAttributes], len(variables))
	for i, variable := range variables {
		variablesData[i] = varsetVarEmbedded(variable)
	}

	orgRel := jsonapi.ToOne(org.Name, "organizations")
	jsonapi.WriteDocument(c, http.StatusCreated, jsonapi.Resource[VarsetAttributes]{
		ID:   variableSet.ID,
		Type: "varsets", // TFE uses "varsets" not "variable-sets"
		// AUD-129: report real counts from what was just created instead of hardcoded 0.
		Attributes: varsetAttributes(variableSet, len(variables), len(workspaceIDs), len(projectIDs)),
		Relationships: VarsetRelationships{
			Organization: &orgRel,
			Parent:       &parentRel,
			Vars:         &VarsetVarsRelationship{Data: variablesData},
		},
		Links: jsonapi.SelfLink{Self: fmt.Sprintf("/api/v2/varsets/%s", variableSet.ID)},
	})
}

// keepsOwner reports whether an update leaves the set with the owner it has: it names none, or names
// that one. A set's owner is chosen when it is created; as in TFE it cannot change, and moving a set
// means deleting it and creating it there. It writes the JSON:API error and returns false otherwise.
func (h *VariableSetHandlerV2) keepsOwner(c *gin.Context, variableSet *models.VariableSet, parent gin.H) bool {
	if parent == nil {
		return true
	}
	typ, _ := parent["type"].(string)
	id, _ := parent["id"].(string)
	same := false
	if variableSet.ProjectID != nil {
		project, err := uuid.Parse(id)
		same = typ == "projects" && err == nil && project == *variableSet.ProjectID
	} else if typ == "organizations" {
		org, err := h.orgRepo.GetByID(variableSet.OrganizationID)
		if err != nil || org == nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load organization for variable set")
			return false
		}
		same = id == org.Name || id == org.ID.String()
	}
	if !same {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "The organization or project that owns a variable set cannot be changed. Delete the variable set and create it in the other organization or project.")
	}
	return same
}

var (
	errVarsetAssignmentsChanged = errors.New("variable set assignments changed")
	errVarsetTargetRefused      = errors.New("variable set target refused")
)

func writeVarsetAssignmentsChanged(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The variable set assignments changed. Reload the assignments and review them before saving.")
}

// sameAttachmentIDs compares a stored list and the IDs the editor saw, independent of order.
func sameAttachmentIDs(stored, expected []string) bool {
	slices.Sort(stored)
	slices.Sort(expected)
	return slices.Equal(stored, expected)
}

// UpdateVariableSet handles PATCH /api/v2/varsets/:id or PATCH /api/v2/organizations/:name/varsets/:id
// TFE spec: PUT/PATCH /api/v2/varsets/:varset_id
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#update-a-variable-set
func (h *VariableSetHandlerV2) UpdateVariableSet(c *gin.Context) {
	user, variableSet, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}

	var req UpdateVariableSetRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "varsets" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'varsets'")
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, variableSet.ID, "variable") {
		return
	}

	rels := &req.Data.Relationships
	switch {
	case rels.Workspaces.Data.Null:
		jsonapi.WriteNullRefused(c, "data.relationships.workspaces.data", "send an empty list to detach every workspace")
		return
	case rels.Projects.Data.Null:
		jsonapi.WriteNullRefused(c, "data.relationships.projects.data", "send an empty list to detach every project")
		return
	case rels.Parent.Data.Null:
		jsonapi.WriteNullRefused(c, "data.relationships.parent.data", "a variable set always has an owner")
		return
	case req.Data.Meta.ExpectedWorkspaceIDs.Null:
		jsonapi.WriteNullRefused(c, "data.meta.expected-workspace-ids", "send an empty list if there were no workspace attachments")
		return
	case req.Data.Meta.ExpectedProjectIDs.Null:
		jsonapi.WriteNullRefused(c, "data.meta.expected-project-ids", "send an empty list if there were no project attachments")
		return
	}
	if !h.keepsOwner(c, variableSet, rels.Parent.Data.Value) {
		return
	}

	attrs := req.Data.Attributes

	// Only the named columns are written, under the set's row lock, so this edit never puts back a
	// setting another one changed after the read above: `global` most of all, which decides whether
	// the set's variables reach every workspace.
	columns := map[string]any{}
	if attrs.Name != nil {
		columns["name"] = *attrs.Name
	}
	if attrs.Description != nil {
		columns["description"] = *attrs.Description
	}
	if attrs.Global != nil {
		if *attrs.Global && variableSet.ProjectID != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project-owned variable sets cannot be global")
			return
		}
		columns["global"] = *attrs.Global // AUD-150: global is its own field, independent of ownership
	}
	if attrs.Priority != nil {
		columns["priority"] = *attrs.Priority
	}

	// A stored list that differs from the one the editor saw is a conflict, whether or not this
	// request writes that list: a workspace edit of a set that has become project-wide would not do
	// what the editor saw it do.
	expectedWorkspaces := req.Data.Meta.ExpectedWorkspaceIDs.Pointer()
	expectedProjects := req.Data.Meta.ExpectedProjectIDs.Pointer()
	stale := func(locked *models.VariableSet) bool {
		currentWorkspaces, currentProjects := attachmentIDs(locked)
		return expectedWorkspaces != nil && !sameAttachmentIDs(currentWorkspaces, *expectedWorkspaces) ||
			expectedProjects != nil && !sameAttachmentIDs(currentProjects, *expectedProjects)
	}
	// A target can be refused because it was deleted after the editor read the list. That is a
	// conflict, which tells the editor to reload, so the lists are compared before the refusal.
	refuse := func(status int, title, detail string) {
		_, err := h.variableSetRepo.UpdateLocked(c.Request.Context(), variableSet.ID, func(_ *gorm.DB, locked *models.VariableSet) (map[string]any, error) {
			if stale(locked) {
				return nil, errVarsetAssignmentsChanged
			}
			return nil, errVarsetTargetRefused
		})
		switch {
		case errors.Is(err, errVarsetTargetRefused):
			jsonapi.WriteError(c, status, title, detail)
		case errors.Is(err, errVarsetAssignmentsChanged):
			writeVarsetAssignmentsChanged(c)
		default:
			logger.Errorf("Failed to check the assignments of variable set %s: %v", variableSet.ID, err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update variable set")
		}
	}

	workspaceRefs, projectRefs := rels.Workspaces.Data.Pointer(), rels.Projects.Data.Pointer()
	var workspaceIDs []string
	if workspaceRefs != nil {
		if workspaceIDs, ok = h.workspacesToAttach(c, variableSet, *workspaceRefs, refuse); !ok {
			return
		}
	}
	var projectIDs []uuid.UUID
	if projectRefs != nil {
		if projectIDs, ok = h.projectsToAttach(c, variableSet, *projectRefs, refuse); !ok {
			return
		}
	}

	// Where the set applies, its name and whether it overrides decide what its directing variables
	// do: the name orders sets of the same priority that hold the same key.
	var guard *varsetGuard
	if attrs.Global != nil || attrs.Priority != nil || attrs.Name != nil || projectRefs != nil {
		if guard, ok = h.guardVarset(c, user.ID, variableSet, attrs.Global != nil && *attrs.Global, projectIDs); !ok {
			return
		}
	}

	// Everything the answer needs is read before the change is stored, so a failure stores nothing.
	// AUD-129: guard the ignored-error fetch so a missing org row can't nil-deref on org.Name.
	org, err := h.orgRepo.GetByID(variableSet.OrganizationID)
	if err != nil || org == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load organization for variable set")
		return
	}

	shown := []models.VariableSet{*variableSet}
	if err := h.hideAttachments(c, user.ID, org.ID, shown); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	// Parent is the owning project when project-owned, else the organization.
	parent := jsonapi.ToOne(org.Name, "organizations")
	if variableSet.ProjectID != nil {
		parent = jsonapi.ToOne(variableSet.ProjectID.String(), "projects")
	}

	// A list the request names is what the set is attached to afterwards.
	shownWorkspaces, shownProjects := attachmentIDs(&shown[0])
	if workspaceRefs != nil {
		shownWorkspaces = workspaceIDs
	}
	if projectRefs != nil {
		shownProjects = make([]string, len(projectIDs))
		for i, id := range projectIDs {
			shownProjects[i] = id.String()
		}
	}

	variableSetID := variableSet.ID
	variableSet, err = h.variableSetRepo.UpdateLocked(c.Request.Context(), variableSetID, func(tx *gorm.DB, locked *models.VariableSet) (map[string]any, error) {
		if stale(locked) {
			return nil, errVarsetAssignmentsChanged
		}
		projectsChange := false
		if projectRefs != nil {
			var err error
			if projectsChange, err = varsetProjectsChange(tx, locked.ID, nil, nil, &projectIDs); err != nil {
				return nil, err
			}
		}
		if (attrs.Global != nil && *attrs.Global != locked.Global) || (attrs.Priority != nil && *attrs.Priority != locked.Priority) ||
			(attrs.Name != nil && *attrs.Name != locked.Name) || projectsChange {
			directs, err := h.varsetDirects(tx, locked.ID)
			if err != nil {
				return nil, err
			}
			global := locked.Global || attrs.Global != nil && *attrs.Global
			if err := guard.holds(tx, locked, global, projectIDs, directs); err != nil {
				return nil, err
			}
		}
		if workspaceRefs != nil {
			if err := h.variableSetRepo.ReplaceWorkspaces(tx, variableSetID, workspaceIDs); err != nil {
				return nil, err
			}
		}
		if projectRefs != nil {
			if err := h.variableSetRepo.ReplaceProjects(tx, variableSetID, projectIDs); err != nil {
				return nil, err
			}
		}
		return columns, nil
	})
	if errors.Is(err, errVarsetDirects) {
		refuseVarsetDirection(c, "changing where a variable Ansible reads itself or evaluates applies")
		return
	}
	switch {
	case errors.Is(err, errVarsetAssignmentsChanged):
		writeVarsetAssignmentsChanged(c)
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable set not found")
		return
	case err != nil:
		logger.Errorf("Failed to update variable set %s: %v", variableSetID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update variable set")
		return
	}

	orgRel := jsonapi.ToOne(org.Name, "organizations")
	relationships := VarsetRelationships{Organization: &orgRel, Parent: &parent}
	relationships.setAttachments(shownWorkspaces, shownProjects)
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[VarsetAttributes]{
		ID:   variableSet.ID,
		Type: "varsets", // TFE uses "varsets" not "variable-sets"
		// AUD-129: report the real counts from the preloaded set rather than hardcoding 0
		// (GetByID preloads Variables/Workspaces/Projects). Update deliberately carries no
		// vars relationship, unlike list and show - preserved from the map-based response.
		Attributes:    varsetAttributes(variableSet, len(variableSet.Variables), len(shownWorkspaces), len(shownProjects)),
		Relationships: relationships,
		Links:         jsonapi.SelfLink{Self: fmt.Sprintf("/api/v2/varsets/%s", variableSet.ID)},
	})
}

// DeleteVariableSet handles DELETE /api/v2/varsets/:id or DELETE /api/v2/organizations/:name/varsets/:id
// TFE spec: DELETE /api/v2/varsets/:varset_id
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#delete-a-variable-set
func (h *VariableSetHandlerV2) DeleteVariableSet(c *gin.Context) {
	variableSetID := c.Param("id")
	user, variableSet, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}
	guard, ok := h.guardVarset(c, user.ID, variableSet, false, nil)
	if !ok {
		return
	}
	err := h.variableSetRepo.Locked(c.Request.Context(), variableSetID, func(tx *gorm.DB, locked *models.VariableSet) error {
		directs, err := h.varsetDirects(tx, locked.ID)
		if err != nil {
			return err
		}
		if err := guard.holds(tx, locked, locked.Global, nil, directs); err != nil {
			return err
		}
		return repository.NewVariableSetRepository(tx).Delete(variableSetID)
	})
	if errors.Is(err, errVarsetDirects) {
		refuseVarsetDirection(c, "deleting a set with a variable Ansible reads itself or evaluates")
		return
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable set not found")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete variable set")
		return
	}

	c.Status(http.StatusNoContent)
}

// AssignWorkspace handles POST /api/v2/varsets/:id/relationships/workspaces
// TFE spec: POST /api/v2/varsets/:varset_id/relationships/workspaces
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#apply-variable-set-to-workspaces
func (h *VariableSetHandlerV2) AssignWorkspace(c *gin.Context) {
	variableSetID := c.Param("id")

	_, variableSet, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}

	// TFE spec: Request body contains array of workspace references
	var req struct {
		Data []jsonapi.ResourceID `json:"data"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if len(req.Data) == 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data array cannot be empty")
		return
	}

	ids, ok := h.workspacesToAttach(c, variableSet, req.Data, refuseTarget(c))
	if !ok {
		return
	}
	if err := h.variableSetRepo.AddWorkspaces(variableSetID, ids); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to assign variable set to workspace: %v", err))
		return
	}

	c.Status(http.StatusNoContent)
}

// UnassignWorkspace handles DELETE /api/v2/varsets/:id/relationships/workspaces
// TFE spec: DELETE /api/v2/varsets/:varset_id/relationships/workspaces
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#remove-a-variable-set-from-workspaces
func (h *VariableSetHandlerV2) UnassignWorkspace(c *gin.Context) {
	variableSetID := c.Param("id")

	_, _, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}

	// TFE spec: Request body contains array of workspace references
	var req struct {
		Data []jsonapi.ResourceID `json:"data"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if len(req.Data) == 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data array cannot be empty")
		return
	}

	ids := make([]string, len(req.Data))
	for i, ref := range req.Data {
		if ref.Type != "workspaces" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data[].type must be 'workspaces'")
			return
		}
		if ref.ID == "" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID: ")
			return
		}
		ids[i] = ref.ID
	}
	if err := h.variableSetRepo.RemoveWorkspaces(variableSetID, ids); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to unassign variable set from workspace: %v", err))
		return
	}

	c.Status(http.StatusNoContent)
}

// AssignProject handles POST /api/v2/varsets/:id/relationships/projects
// TFE spec: POST /api/v2/varsets/:varset_id/relationships/projects
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#apply-variable-set-to-projects
func (h *VariableSetHandlerV2) AssignProject(c *gin.Context) {
	variableSetID := c.Param("id")

	user, variableSet, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}

	// TFE spec: Request body contains array of project references
	var req struct {
		Data []jsonapi.ResourceID `json:"data"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if len(req.Data) == 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data array cannot be empty")
		return
	}

	ids, ok := h.projectsToAttach(c, variableSet, req.Data, refuseTarget(c))
	if !ok {
		return
	}
	guard, ok := h.guardVarset(c, user.ID, variableSet, false, ids)
	if !ok {
		return
	}
	err := h.variableSetRepo.Locked(c.Request.Context(), variableSetID, func(tx *gorm.DB, locked *models.VariableSet) error {
		// A link that already exists is no change of where the set applies.
		changes, err := varsetProjectsChange(tx, locked.ID, ids, nil, nil)
		if err != nil {
			return err
		}
		if changes {
			directs, err := h.varsetDirects(tx, locked.ID)
			if err != nil {
				return err
			}
			if err := guard.holds(tx, locked, locked.Global, ids, directs); err != nil {
				return err
			}
		}
		return repository.NewVariableSetRepository(tx).AddProjects(variableSetID, ids)
	})
	if errors.Is(err, errVarsetDirects) {
		refuseVarsetDirection(c, "applying a set with a variable Ansible reads itself or evaluates to a project")
		return
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable set not found")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to assign variable set to project: %v", err))
		return
	}

	c.Status(http.StatusNoContent)
}

// UnassignProject handles DELETE /api/v2/varsets/:id/relationships/projects
// TFE spec: DELETE /api/v2/varsets/:varset_id/relationships/projects
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#remove-a-variable-set-from-projects
func (h *VariableSetHandlerV2) UnassignProject(c *gin.Context) {
	variableSetID := c.Param("id")

	user, variableSet, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}

	// TFE spec: Request body contains array of project references
	var req struct {
		Data []jsonapi.ResourceID `json:"data"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if len(req.Data) == 0 {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data array cannot be empty")
		return
	}

	ids := make([]uuid.UUID, len(req.Data))
	for i, ref := range req.Data {
		if ref.Type != "projects" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data[].type must be 'projects'")
			return
		}
		id, err := uuid.Parse(ref.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID: "+ref.ID)
			return
		}
		ids[i] = id
	}
	// The set stops applying there, which changes where those projects' credentials go as well.
	guard, ok := h.guardVarset(c, user.ID, variableSet, false, nil)
	if !ok {
		return
	}
	err := h.variableSetRepo.Locked(c.Request.Context(), variableSetID, func(tx *gorm.DB, locked *models.VariableSet) error {
		// A link that is not there is no change of where the set applies.
		changes, err := varsetProjectsChange(tx, locked.ID, nil, ids, nil)
		if err != nil {
			return err
		}
		if changes {
			directs, err := h.varsetDirects(tx, locked.ID)
			if err != nil {
				return err
			}
			if err := guard.holds(tx, locked, locked.Global, nil, directs); err != nil {
				return err
			}
		}
		return repository.NewVariableSetRepository(tx).RemoveProjects(variableSetID, ids)
	})
	if errors.Is(err, errVarsetDirects) {
		refuseVarsetDirection(c, "removing a set with a variable Ansible reads itself or evaluates from a project")
		return
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable set not found")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to unassign variable set from project: %v", err))
		return
	}

	c.Status(http.StatusNoContent)
}

// ListVariableSetsByJobTemplate handles GET /api/v2/ansible/job-templates/:id/variable-sets
// Returns variable sets that apply to the job template's project (TFE-compatible: automatic inheritance)
func (h *VariableSetHandlerV2) ListVariableSetsByJobTemplate(c *gin.Context) {
	jobTemplateIDStr := c.Param("id")
	jobTemplateID, err := uuid.Parse(jobTemplateIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Verify job template exists and get its project
	template, err := h.jobTemplateRepo.GetByID(jobTemplateID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}

	allowed, err := h.rbacService.CheckAnsibleResourcePermission(c.Request.Context(), user.ID, rbac.ResourceTypeAnsibleJobTemplate, template.ID.String(),
		rbac.PermissionAnsibleJobTemplateRead, &template.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !allowed {
		apierror.RefuseInProject(c, h.rbacService, user.ID, template.ProjectID, "You do not have permission to read this job template", "Job template not found")
		return
	}

	// Reading a job template's variable sets requires varset read in its project (AUD-101).
	if proj, perr := h.projectRepo.GetByID(template.ProjectID); perr != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	} else if !h.authorizeVarset(c, user.ID, &models.VariableSet{OrganizationID: proj.OrganizationID, ProjectID: &template.ProjectID}, "read") {
		return
	}

	// Get variable sets that apply to this job template's project (TFE-compatible: automatic inheritance)
	variableSets, err := h.variableSetRepo.ListByProject(template.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list variable sets")
		return
	}

	// Get project and organization for relationships
	project, err := h.projectRepo.GetByID(template.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load the job template's project")
		return
	}
	org, _ := h.orgRepo.GetByID(project.OrganizationID)
	variableSets, err = h.readableVarsets(c.Request.Context(), user.ID, variableSets)
	if err == nil {
		err = h.hideAttachments(c, user.ID, project.OrganizationID, variableSets)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	// Format response similar to ListVariableSets
	data := make([]jsonapi.Resource[VarsetAttributes], len(variableSets))
	for i, vs := range variableSets {
		// Get variables for this set
		variables, _ := h.variableSetVariableRepo.ListByVariableSet(vs.ID)

		var relationships VarsetRelationships
		if org != nil {
			orgRel := jsonapi.ToOne(org.Name, "organizations")
			relationships.Organization = &orgRel
		}
		if len(vs.Projects) > 0 {
			ids := make([]string, len(vs.Projects))
			for j, pr := range vs.Projects {
				ids[j] = pr.ID.String()
			}
			relationships.Projects = &jsonapi.ManyRelationship{Data: resourceIDs("projects", ids)}
		}

		data[i] = jsonapi.Resource[VarsetAttributes]{
			ID:            vs.ID,
			Type:          "varsets",
			Attributes:    varsetAttributes(&vs, len(variables), 0, len(vs.Projects)),
			Relationships: relationships,
			Links:         jsonapi.SelfLink{Self: fmt.Sprintf("/api/v2/varsets/%s", vs.ID)},
		}
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// CreateVariableSetVariableRequestV2 uses JSON:API format (TFE-compatible)
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#add-variable
type CreateVariableSetVariableRequestV2 struct {
	Data struct {
		Type       string `json:"type" binding:"required"` // Must be "vars"
		Attributes struct {
			Key string `json:"key" doc:"Required. An empty key returns 422."`
			// Value carries no `required` binding (#674) - see CreateVariableRequestV2 for why an
			// empty value is legitimate and where the HCL combination is rejected instead.
			Value       string `json:"value"`
			Description string `json:"description,omitempty"`
			Category    string `json:"category,omitempty"`  // "terraform" or "env", defaults to "terraform"
			HCL         bool   `json:"hcl,omitempty"`       // Defaults to false
			Sensitive   bool   `json:"sensitive,omitempty"` // Defaults to false
		} `json:"attributes" binding:"required"`
	} `json:"data" binding:"required"`
}

// UpdateVariableSetVariableRequestV2 uses JSON:API format (TFE-compatible)
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#update-a-variable-in-a-variable-set
type UpdateVariableSetVariableRequestV2 struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"Optional. A nonempty ID must match the variable ID in the URL or the API returns HTTP 400."`
		Type       string `json:"type" binding:"required"` // Must be "vars"
		Attributes struct {
			Key         *string `json:"key,omitempty"`
			Value       *string `json:"value,omitempty"`
			Description *string `json:"description,omitempty"`
			Category    *string `json:"category,omitempty"`
			HCL         *bool   `json:"hcl,omitempty"`
			Sensitive   *bool   `json:"sensitive,omitempty"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// ListVariableSetVariables handles GET /api/v2/varsets/:id/relationships/vars
// TFE spec: GET /api/v2/varsets/:varset_id/relationships/vars
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#list-variables-in-a-variable-set
func (h *VariableSetHandlerV2) ListVariableSetVariables(c *gin.Context) {
	variableSetID := c.Param("id")

	_, variableSet, ok := h.varsetForCaller(c, "read")
	if !ok {
		return
	}

	variables, err := h.variableSetVariableRepo.ListByVariableSet(variableSetID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list variables")
		return
	}

	data := make([]jsonapi.Resource[VarsetVarAttributes], len(variables))
	for i := range variables {
		data[i] = varsetVarResource(&variables[i], variableSet.ID, true)
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// GetVariableSetVariable handles GET /api/v2/varsets/:id/relationships/vars/:variable_id
// TFE-compatible: Show variable in set. Provider uses this for Read/refresh; missing → 404 → drift.
func (h *VariableSetHandlerV2) GetVariableSetVariable(c *gin.Context) {
	variableSetID := c.Param("id")
	variableID := c.Param("variable_id")

	if variableID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid variable ID")
		return
	}
	_, variableSet, ok := h.varsetForCaller(c, "read")
	if !ok {
		return
	}

	variable, err := h.variableSetVariableRepo.GetByID(variableID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable not found")
		return
	}
	if variable.VariableSetID != variableSetID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable not found")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, varsetVarResource(variable, variableSet.ID, true))
}

// CreateVariableSetVariable handles POST /api/v2/varsets/:id/relationships/vars
// TFE spec: POST /api/v2/varsets/:varset_id/relationships/vars
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#add-variable
func (h *VariableSetHandlerV2) CreateVariableSetVariable(c *gin.Context) {
	variableSetID := c.Param("id")

	user, variableSet, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}

	var req CreateVariableSetVariableRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "vars" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'vars'")
		return
	}

	attrs := req.Data.Attributes

	// Set defaults
	category := attrs.Category
	if category == "" {
		category = "terraform" // TFE default
	}
	if category != "terraform" && category != "env" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "category must be 'terraform' or 'env'")
		return
	}

	// #674: empty values are allowed, except alongside the HCL flag - see
	// varsvc.IncompleteHCLValue for what that combination writes into the generated tfvars.
	if varsvc.IncompleteHCLValue(attrs.HCL, attrs.Value) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			"An HCL variable cannot have an empty value - it would render as an incomplete assignment in the generated tfvars. Unset hcl, or supply a value.")
		return
	}

	// The key and an HCL value are written as they are into the run's variable file or environment.
	if err := varsvc.CheckEngineInput(category, attrs.Key, attrs.HCL, attrs.Value); err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", varsvc.EngineInputDetail(err))
		return
	}

	// A variable that directs nothing needs no permission read: the lock below still orders it
	// against a write that changes where the set applies.
	directs := ansible.CheckStoredVariable(category, attrs.Key, attrs.Value)
	var guard *varsetGuard
	if directs != nil {
		if guard, ok = h.guardVarset(c, user.ID, variableSet, false, nil); !ok {
			return
		}
	}

	variable := &models.VariableSetVariable{
		VariableSetID: variableSetID,
		Key:           attrs.Key,
		Value:         attrs.Value,
		Description:   attrs.Description,
		Category:      category,
		HCL:           attrs.HCL,
		Sensitive:     attrs.Sensitive,
	}
	// AUD-104: encrypt the value at rest when the variable is sensitive.
	if err := h.encryptVarsetValue(variable); err != nil {
		writeVarsetEncryptionError(c, err)
		return
	}

	err := h.variableSetRepo.Locked(c.Request.Context(), variableSetID, func(tx *gorm.DB, locked *models.VariableSet) error {
		if err := guard.holds(tx, locked, locked.Global, nil, directs != nil); err != nil {
			return err
		}
		return repository.NewVariableSetVariableRepository(tx).Create(variable)
	})
	if errors.Is(err, errVarsetDirects) {
		refuseVarsetDirection(c, directs.Error())
		return
	}
	// The set was deleted after it was read for this request.
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable set not found")
		return
	}
	if err != nil {
		logger.Infof("Failed to create variable set variable: %v", err)

		// Check for duplicate key error
		errStr := strings.ToLower(err.Error())
		if strings.Contains(errStr, "duplicate key") ||
			strings.Contains(errStr, "unique constraint") ||
			strings.Contains(errStr, "idx_variable_set_key") ||
			err == gorm.ErrDuplicatedKey {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("A variable with the key '%s' already exists in this variable set. Variable keys must be unique within a variable set.", req.Data.Attributes.Key))
			return
		}

		// Check for foreign key constraint (variable set doesn't exist)
		if strings.Contains(errStr, "foreign key") ||
			strings.Contains(errStr, "violates foreign key constraint") {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable set not found")
			return
		}

		// Generic error
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to create variable: %v", err))
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, varsetVarResource(variable, variableSet.ID, false))
}

// UpdateVariableSetVariable handles PATCH /api/v2/varsets/:id/relationships/vars/:variable_id
// TFE spec: PATCH /api/v2/varsets/:varset_id/relationships/vars/:var_id
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#update-a-variable-in-a-variable-set
func (h *VariableSetHandlerV2) UpdateVariableSetVariable(c *gin.Context) {
	variableSetID := c.Param("id")
	variableID := c.Param("variable_id")

	if variableID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid variable ID")
		return
	}
	user, variableSet, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}

	variable, err := h.variableSetVariableRepo.GetByID(variableID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable not found")
		return
	}

	if variable.VariableSetID != variableSetID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable not found")
		return
	}

	var req UpdateVariableSetVariableRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	if req.Data.Type != "vars" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'vars'")
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, variableID, "variable") {
		return
	}

	attrs := req.Data.Attributes

	if attrs.Category != nil && *attrs.Category != "terraform" && *attrs.Category != "env" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "category must be 'terraform' or 'env'")
		return
	}
	// AUD-105: a nil value means "unchanged"; a value equal to the masked placeholder means
	// the client round-tripped a masked read (the SPA and the TFE provider resubmit the whole
	// resource when editing an unrelated field) - writing it would silently overwrite the real
	// secret with bullets and break every consuming run.
	newValue := attrs.Value
	if newValue != nil && *newValue == maskedValue {
		newValue = nil
	}

	// A new key, value or category may make the variable one that directs credentials, or stop it
	// being one. The locked row says which, so whether the caller may do that is settled first.
	var guard *varsetGuard
	if attrs.Key != nil || newValue != nil || attrs.Category != nil {
		if guard, ok = h.guardVarset(c, user.ID, variableSet, false, nil); !ok {
			return
		}
	}

	// The variable is written under its row lock with only the named columns, and the value's
	// encryption follows the locked row, so an edit never puts back a value another edit rotated or
	// made sensitive after this request read the variable.
	var updated *models.VariableSetVariable
	err = h.variableSetRepo.Locked(c.Request.Context(), variableSetID, func(setTx *gorm.DB, lockedSet *models.VariableSet) (err error) {
		updated, err = repository.NewVariableSetVariableRepository(setTx).UpdateLocked(c.Request.Context(), variableID, func(_ *gorm.DB, locked *models.VariableSetVariable) (map[string]any, error) {
			columns := map[string]any{}
			if h.varsetVariableChanges(locked, attrs.Key, newValue, attrs.Category) {
				if err := guard.holds(setTx, lockedSet, lockedSet.Global, nil, true); err != nil {
					return nil, err
				}
			}
			if attrs.Key != nil {
				columns["key"] = *attrs.Key
			}
			if attrs.Description != nil {
				columns["description"] = *attrs.Description
			}
			if attrs.Category != nil {
				columns["category"] = *attrs.Category
			}
			// A sensitive value is write-only: it leaves with the flag, never through it.
			if locked.Sensitive && attrs.Sensitive != nil && !*attrs.Sensitive && newValue == nil {
				return nil, errSensitiveNeedsValue
			}
			hcl := locked.HCL
			if attrs.HCL != nil {
				hcl = *attrs.HCL
				columns["hcl"] = hcl
			}
			edit := varsvc.EngineEdit{
				Key: locked.Key, Category: locked.Category, HCL: locked.HCL, Sensitive: locked.Sensitive,
				NewKey: attrs.Key, NewCategory: attrs.Category, NewHCL: attrs.HCL, NewValue: newValue,
			}
			if edit.NeedsNewValue() {
				return nil, errStoredValueUnchecked
			}
			// The checks below read the value this edit leaves: the incoming one when one was supplied,
			// the stored one otherwise. A stored sensitive value is not read for them, so no answer
			// depends on it.
			storedValue := ""
			if !locked.Sensitive {
				storedValue = h.storedPlaintext(locked)
			}
			resultingValue := storedValue
			if newValue != nil {
				resultingValue = *newValue
			}
			// #674: the create path refuses an empty value on an HCL variable, and the same state is
			// reachable here two ways - clearing the value of an HCL variable, or flipping hcl on a
			// variable that is already empty.
			if (newValue != nil || (hcl && !locked.HCL && !locked.Sensitive)) && varsvc.IncompleteHCLValue(hcl, resultingValue) {
				return nil, errIncompleteHCLValue
			}
			if err := edit.Check(storedValue); err != nil {
				return nil, err
			}
			sensitive := locked.Sensitive
			if attrs.Sensitive != nil {
				sensitive = *attrs.Sensitive
				columns["sensitive"] = sensitive
			}
			// Seal retained sensitive plaintext even if the request edits only metadata.
			value, encrypted, changed, err := h.variableService.EditedValue(locked.Value, locked.Encrypted, newValue, sensitive, sensitive && !locked.Sensitive)
			if err != nil {
				return nil, fmt.Errorf("storing the variable value: %w", err)
			}
			if changed {
				columns["value"], columns["encrypted"] = value, encrypted
			}
			return columns, nil
		})
		return err
	})
	switch {
	case errors.Is(err, errVarsetDirects):
		refuseVarsetDirection(c, "changing a variable Ansible reads itself or evaluates")
		return
	case errors.Is(err, errSensitiveNeedsValue):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", varsvc.SensitiveNeedsNewValue)
		return
	case errors.Is(err, errStoredValueUnchecked):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", varsvc.SensitiveNeedsNewValueForHCL)
		return
	case errors.Is(err, errIncompleteHCLValue):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			"An HCL variable cannot have an empty value - it would render as an incomplete assignment in the generated tfvars. Supply a value in the same request, or leave hcl unset.")
		return
	case varsvc.EngineInputRefused(err):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", varsvc.EngineInputDetail(err))
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable not found")
		return
	case repository.IsUniqueViolation(err):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "A variable with this key already exists in this variable set. Variable keys must be unique within a variable set.")
		return
	case errors.Is(err, varsvc.ErrEncryptionNotConfigured):
		writeVarsetEncryptionError(c, err)
		return
	case err != nil:
		logger.Errorf("Failed to update variable set variable %s: %v", variableID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update variable")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, varsetVarResource(updated, variableSet.ID, false))
}

// errSensitiveNeedsValue refuses an edit that clears the sensitive flag and keeps the value.
var errSensitiveNeedsValue = errors.New("a sensitive variable needs a new value to become non-sensitive")

// errIncompleteHCLValue refuses an edit that would leave an HCL variable without a value.
var errIncompleteHCLValue = errors.New("an HCL variable cannot have an empty value")

// errStoredValueUnchecked aborts an update that would make a sensitive variable an HCL expression
// and keep its stored value.
var errStoredValueUnchecked = errors.New("a sensitive variable needs a new value to become an HCL expression")

// DeleteVariableSetVariable handles DELETE /api/v2/varsets/:id/relationships/vars/:variable_id
// TFE spec: DELETE /api/v2/varsets/:varset_id/relationships/vars/:var_id
// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets#delete-a-variable-in-a-variable-set
func (h *VariableSetHandlerV2) DeleteVariableSetVariable(c *gin.Context) {
	variableSetID := c.Param("id")
	variableID := c.Param("variable_id")

	if variableID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid variable ID")
		return
	}
	user, variableSet, ok := h.varsetForCaller(c, "write")
	if !ok {
		return
	}

	variable, err := h.variableSetVariableRepo.GetByID(variableID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable not found")
		return
	}

	if variable.VariableSetID != variableSetID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable not found")
		return
	}

	// Removing a variable Ansible connects by sends credentials somewhere else too. The row is
	// judged as it is under the set's lock.
	guard, ok := h.guardVarset(c, user.ID, variableSet, false, nil)
	if !ok {
		return
	}
	err = h.variableSetRepo.Locked(c.Request.Context(), variableSetID, func(tx *gorm.DB, locked *models.VariableSet) error {
		var stored models.VariableSetVariable
		if err := tx.First(&stored, "id = ? AND variable_set_id = ?", variableID, variableSetID).Error; err != nil {
			return err
		}
		if err := guard.holds(tx, locked, locked.Global, nil, h.varsetVariableDirects(&stored)); err != nil {
			return err
		}
		return repository.NewVariableSetVariableRepository(tx).Delete(variableID)
	})
	switch {
	case errors.Is(err, errVarsetDirects):
		refuseVarsetDirection(c, "deleting a variable Ansible reads itself or evaluates")
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Variable not found")
		return
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete variable")
		return
	}

	c.Status(http.StatusNoContent)
}
