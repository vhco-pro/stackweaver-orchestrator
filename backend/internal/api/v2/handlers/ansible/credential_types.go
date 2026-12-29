// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

const (
	credentialTypeResource = "ansible-credential-types"  //nolint:gosec // G101: a resource type, not a credential
	credentialTypeMissing  = "Credential type not found" //nolint:gosec // G101: a message, not a credential
	maxCredentialTypeName  = 255
)

// CredentialTypeHandler serves the credential types an organization defines (#991).
type CredentialTypeHandler struct {
	types       *repository.AnsibleCredentialTypeRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
}

// NewCredentialTypeHandler returns the handler of the credential type routes.
func NewCredentialTypeHandler(types *repository.AnsibleCredentialTypeRepository, orgRepo *repository.OrganizationRepository,
	authService *auth.Service, rbacService *rbac.Service,
) *CredentialTypeHandler {
	return &CredentialTypeHandler{types: types, orgRepo: orgRepo, authService: authService, rbacService: rbacService}
}

// CredentialTypeAttributes are a credential type's attributes. The members of the two documents are AWX's.
type CredentialTypeAttributes struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Inputs      json.RawMessage `json:"inputs" doc:"The fields a credential of the type holds, as AWX's inputs: fields and required."`
	Injectors   json.RawMessage `json:"injectors" doc:"How the values reach a job, as AWX's injectors: env, extra_vars and file."`
	// InputsVersion changes with the inputs only.
	InputsVersion string `json:"inputs-version" doc:"Names this version of inputs. Send it back as the inputs-version of a credential whose values were entered for it."`
	// CredentialCount is how many credentials use the type. Its inputs can change, and it can be deleted,
	// only at 0.
	CredentialCount int64  `json:"credential-count" doc:"How many credentials use the type. While any does, its inputs cannot change and it cannot be deleted."`
	CreatedAt       string `json:"created-at"`
	UpdatedAt       string `json:"updated-at"`
}

// CredentialTypeRelationships name the organization that defines the type.
type CredentialTypeRelationships struct {
	Organization jsonapi.Relationship `json:"organization"`
}

// credentialTypeWrite holds the attributes of a create or a change. An absent one is nil.
type credentialTypeWrite struct {
	Name        *string         `json:"name"`
	Description *string         `json:"description"`
	Inputs      json.RawMessage `json:"inputs" doc:"AWX's inputs document: fields and required."`
	Injectors   json.RawMessage `json:"injectors" doc:"AWX's injectors document: env, extra_vars and file."`
}

// CredentialTypeRequest is the document that creates or changes a credential type.
type CredentialTypeRequest struct {
	Data *credentialTypeData `json:"data" binding:"required"`
}

type credentialTypeData struct {
	Type       string              `json:"type"`
	Attributes credentialTypeWrite `json:"attributes"`
}

type updateCredentialTypeRequest struct {
	Data *struct {
		credentialTypeData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data" binding:"required"`
}

// PrimaryType implements jsonapi.TypedDocument.
func (r *CredentialTypeRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

func (r *updateCredentialTypeRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

func formatCredentialType(credentialType *models.AnsibleCredentialType, credentials int64) jsonapi.Resource[CredentialTypeAttributes] {
	return jsonapi.Resource[CredentialTypeAttributes]{
		ID:   credentialType.ID.String(),
		Type: credentialTypeResource,
		Attributes: CredentialTypeAttributes{
			Name:            credentialType.Name,
			Description:     credentialType.Description,
			Inputs:          json.RawMessage(credentialType.Inputs),
			Injectors:       json.RawMessage(credentialType.Injectors),
			InputsVersion:   ansible.CredentialTypeInputsVersion(credentialType.Inputs),
			CredentialCount: credentials,
			CreatedAt:       jsonapi.FormatTime(credentialType.CreatedAt),
			UpdatedAt:       jsonapi.FormatTime(credentialType.UpdatedAt),
		},
		Relationships: CredentialTypeRelationships{Organization: jsonapi.ToOne(credentialType.OrganizationID.String(), "organizations")},
	}
}

// typePermission is a check of an organization-level permission.
type typePermission func(ctx context.Context, userID, organizationID uuid.UUID) (bool, error)

// allowed reports whether the caller holds the permission in the organization, and answers when not:
// 403 with detail to a member, and 404 with missing to anyone else.
func (h *CredentialTypeHandler) allowed(c *gin.Context, orgID uuid.UUID, check typePermission, detail, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, jsonapi.TitleUnauthorized, "Authentication required")
		return false
	}
	ok, err := check(c.Request.Context(), user.ID, orgID)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return false
	}
	if !ok {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, detail, missing)
	}
	return ok
}

// organization returns the organization the route names once the caller holds the permission in it.
func (h *CredentialTypeHandler) organization(c *gin.Context, check typePermission, detail string) (*models.Organization, bool) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Organization not found")
		return nil, false
	}
	if err != nil {
		apierror.Internal(c, "Failed to read the organization", err)
		return nil, false
	}
	return org, h.allowed(c, org.ID, check, detail, "Organization not found")
}

// credentialType returns the type the route names once the caller holds the permission in its
// organization.
func (h *CredentialTypeHandler) credentialType(c *gin.Context, check typePermission, detail string) (*models.AnsibleCredentialType, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid credential type ID")
		return nil, false
	}
	credentialType, err := h.types.GetByID(id)
	if err != nil {
		h.writeError(c, err)
		return nil, false
	}
	return credentialType, h.allowed(c, credentialType.OrganizationID, check, detail, credentialTypeMissing)
}

// write answers with a stored type.
func (h *CredentialTypeHandler) write(c *gin.Context, credentialType *models.AnsibleCredentialType) {
	counts, err := h.types.CountCredentials(credentialType.ID)
	if err != nil {
		apierror.Internal(c, "Failed to read the credential type", err)
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatCredentialType(credentialType, counts[credentialType.ID]))
}

// writeError answers a failed read or write of a type.
func (h *CredentialTypeHandler) writeError(c *gin.Context, err error) {
	var refusal *ansible.CredentialAttributeError
	switch {
	case errors.As(err, &refusal):
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refusal.Attribute, refusal.Detail)
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, credentialTypeMissing)
	case errors.Is(err, repository.ErrCredentialTypeInUse):
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "Credentials use this credential type. Its inputs cannot change and it cannot be deleted until they are deleted.")
	case repository.IsUniqueViolation(err):
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "The organization already has a credential type with this name")
	default:
		apierror.Internal(c, "Failed to save or read the credential type", err)
	}
}

// bind reads the document of a write and checks its name and description. It answers and returns false
// on a refusal.
func bindCredentialType(c *gin.Context, req jsonapi.TypedDocument) bool {
	unknown, ok := jsonapi.ReadUnknownMembers(c, "name", "description", "inputs", "injectors")
	return ok && jsonapi.BindDocument(c, req, credentialTypeResource) && !unknown.Refuse(c)
}

func (w credentialTypeWrite) validate(c *gin.Context) bool {
	refuse := func(attribute, detail string) bool {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", attribute, detail)
		return false
	}
	if name := w.Name; name != nil {
		switch {
		case strings.TrimSpace(*name) == "":
			return refuse("name", "name must not be empty")
		case utf8.RuneCountInString(*name) > maxCredentialTypeName:
			return refuse("name", "name must be at most 255 characters")
		case strings.ContainsRune(*name, 0):
			return refuse("name", "name must not contain a NUL character")
		}
	}
	if description := w.Description; description != nil && strings.ContainsRune(*description, 0) {
		return refuse("description", "description must not contain a NUL character")
	}
	return true
}

// List lists an organization's credential types by name.
// GET /api/v2/organizations/:name/ansible/credential-types
func (h *CredentialTypeHandler) List(c *gin.Context) {
	org, ok := h.organization(c, h.rbacService.CheckOrgReadAnsible, "You do not have permission to list credential types in this organization")
	if !ok {
		return
	}
	page, perPage := jsonapi.PageParams(c, 20, 100)
	types, total, err := h.types.ListByOrganization(org.ID, perPage, jsonapi.Offset(page, perPage))
	if err != nil {
		apierror.Internal(c, "Failed to list credential types", err)
		return
	}
	ids := make([]uuid.UUID, len(types))
	for i := range types {
		ids[i] = types[i].ID
	}
	counts, err := h.types.CountCredentials(ids...)
	if err != nil {
		apierror.Internal(c, "Failed to list credential types", err)
		return
	}
	resources := make([]jsonapi.Resource[CredentialTypeAttributes], len(types))
	for i := range types {
		resources[i] = formatCredentialType(&types[i], counts[types[i].ID])
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, resources, jsonapi.NewPaginationMeta(page, perPage, total))
}

// Create creates a credential type.
// POST /api/v2/organizations/:name/ansible/credential-types
func (h *CredentialTypeHandler) Create(c *gin.Context) {
	org, ok := h.organization(c, h.rbacService.CheckOrgManageAnsible, "You do not have permission to create credential types in this organization")
	if !ok {
		return
	}
	var req CredentialTypeRequest
	if !bindCredentialType(c, &req) || !req.Data.Attributes.validate(c) {
		return
	}
	attributes := req.Data.Attributes
	if attributes.Name == nil {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name is required")
		return
	}
	credentialType := &models.AnsibleCredentialType{OrganizationID: org.ID}
	if err := attributes.apply(credentialType); err != nil {
		h.writeError(c, err)
		return
	}
	if err := h.types.Create(credentialType); err != nil {
		h.writeError(c, err)
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, formatCredentialType(credentialType, 0))
}

// apply sets on the type what the write names. The two documents are checked together, whichever of them
// the write names, because their size is limited together.
func (w *credentialTypeWrite) apply(credentialType *models.AnsibleCredentialType) (err error) {
	if w.Name != nil {
		credentialType.Name = *w.Name
	}
	if w.Description != nil {
		credentialType.Description = *w.Description
	}
	inputs, injectors := json.RawMessage(credentialType.Inputs), json.RawMessage(credentialType.Injectors)
	if w.Inputs != nil {
		inputs = w.Inputs
	}
	if w.Injectors != nil {
		injectors = w.Injectors
	}
	if w.Inputs != nil || w.Injectors != nil || credentialType.Inputs == nil {
		credentialType.Inputs, credentialType.Injectors, err = ansible.CheckCredentialType(inputs, injectors)
	}
	return err
}

// Get reads a credential type.
// GET /api/v2/ansible/credential-types/:id
func (h *CredentialTypeHandler) Get(c *gin.Context) {
	credentialType, ok := h.credentialType(c, h.rbacService.CheckOrgReadAnsible, "You do not have permission to view this credential type")
	if !ok {
		return
	}
	h.write(c, credentialType)
}

// Update changes the attributes the document names.
// PATCH /api/v2/ansible/credential-types/:id
func (h *CredentialTypeHandler) Update(c *gin.Context) {
	credentialType, ok := h.credentialType(c, h.rbacService.CheckOrgManageAnsible, "You do not have permission to change this credential type")
	if !ok {
		return
	}
	var req updateCredentialTypeRequest
	if !bindCredentialType(c, &req) || !req.Data.Attributes.validate(c) {
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, credentialType.ID) {
		return
	}
	updated, err := h.types.UpdateLocked(credentialType.ID, func(stored *models.AnsibleCredentialType) error {
		return req.Data.Attributes.apply(stored)
	})
	if err != nil {
		h.writeError(c, err)
		return
	}
	h.write(c, updated)
}

// Delete deletes a credential type.
// DELETE /api/v2/ansible/credential-types/:id
func (h *CredentialTypeHandler) Delete(c *gin.Context) {
	credentialType, ok := h.credentialType(c, h.rbacService.CheckOrgManageAnsible, "You do not have permission to delete this credential type")
	if !ok {
		return
	}
	if err := h.types.DeleteLocked(credentialType.ID); err != nil {
		h.writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
