// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"fmt"
	"net/http"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

type JobTemplateVariableHandlerV2 struct {
	templateVariableRepo *repository.AnsibleJobTemplateVariableRepository
	templateRepo         *repository.AnsibleJobTemplateRepository
	orgRepo              *repository.OrganizationRepository
	projectRepo          *repository.ProjectRepository
	authService          *auth.Service
	rbacService          *rbac.Service
	variableService      *variable.Service
}

func NewJobTemplateVariableHandlerV2(
	templateVariableRepo *repository.AnsibleJobTemplateVariableRepository,
	templateRepo *repository.AnsibleJobTemplateRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	variableService *variable.Service,
) *JobTemplateVariableHandlerV2 {
	return &JobTemplateVariableHandlerV2{
		templateVariableRepo: templateVariableRepo,
		templateRepo:         templateRepo,
		authService:          authService,
		rbacService:          rbacService,
		variableService:      variableService,
	}
}

// SetRepositories allows setting org and project repos for building TFE-compatible links
func (h *JobTemplateVariableHandlerV2) SetRepositories(orgRepo *repository.OrganizationRepository, projectRepo *repository.ProjectRepository) {
	h.orgRepo = orgRepo
	h.projectRepo = projectRepo
}

// authorizeTemplate loads the job template named by the :id path param and gates the
// caller against it via the template's project-scoped RBAC. AUD-100: every method
// here previously "checked RBAC" with only `c.Get("user_id")` (any authenticated
// user, any org), because the handler was constructed with a nil rbacService - so
// any JWT identity could read/mutate/delete extra-vars on any tenant's job template
// by UUID. write=true requires job-template-write, else read. Returns the template
// and true when authorized; writes the JSON:API error and returns false otherwise.
func (h *JobTemplateVariableHandlerV2) authorizeTemplate(c *gin.Context, templateID uuid.UUID, write bool) (*models.AnsibleJobTemplate, bool) {
	template, err := h.templateRepo.GetByID(templateID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return nil, false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	perm := rbac.PermissionAnsibleJobTemplateRead
	if write {
		perm = rbac.PermissionAnsibleJobTemplateWrite
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(), user.ID, rbac.ResourceTypeAnsibleJobTemplate, template.ID.String(), perm, &template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, false
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, template.ProjectID, "You do not have permission to manage this job template's variables", "Job template not found")
		return nil, false
	}
	return template, true
}

// errVariableAnswered marks a variable write whose refusal writeVariable has already answered.
var errVariableAnswered = errors.New("job template variable write answered")

// writeVariable makes one change of the template's variables through write. A template's variables
// of category env are passed to its jobs beside its extra variables, so they are part of what the
// template's credentials are used with (templateCredentialUse): a caller who may not use credentials
// changes none of them while the template holds a credential. That is decided under the template's
// row lock, the lock that attaching a credential takes, and write then runs in the same transaction.
//
// For the same reason a change of what the jobs get takes what naming the template's inventory takes
// (namedInventoryAccepted): write asks runs before it makes one, and returns its error.
//
// A refusal is answered here and returned as errVariableAnswered; any other error is write's.
func (h *JobTemplateVariableHandlerV2) writeVariable(c *gin.Context, template *models.AnsibleJobTemplate, write func(repo *repository.AnsibleJobTemplateVariableRepository, runs func() error) error) error {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return errVariableAnswered
	}
	mayUse, ok := mayUseCredentials(c, h.rbacService, user.ID, &template.ProjectID)
	if !ok {
		return errVariableAnswered
	}
	_, err = h.templateRepo.UpdateLocked(c.Request.Context(), template.ID, func(tx *gorm.DB, locked *models.AnsibleJobTemplate) (map[string]any, error) {
		if !mayUse && len(locked.Credentials) > 0 {
			refuseCredentialUse(c)
			return nil, errVariableAnswered
		}
		return nil, write(repository.NewAnsibleJobTemplateVariableRepository(tx), func() error {
			if !namedInventoryAccepted(c, tx, h.rbacService.On(tx), user.ID, locked.Project.OrganizationID, locked.ProjectID, locked.InventoryID, "") {
				return errVariableAnswered
			}
			return nil
		})
	})
	return err
}

// formatVariableResponse formats a template variable in TFE-compatible JSON:API format
func (h *JobTemplateVariableHandlerV2) formatVariableResponse(variable *models.AnsibleJobTemplateVariable, templateID uuid.UUID) jsonapi.Resource[TemplateVariableAttributes] {
	// TFE-compatible response format
	// Sensitive variable values must be masked in API responses
	value := variable.Value
	if variable.Sensitive {
		value = maskedVariableValue
	}

	return jsonapi.Resource[TemplateVariableAttributes]{
		ID:   variable.ID,
		Type: "vars", // TFE uses "vars" not "variables"
		Attributes: TemplateVariableAttributes{
			Key:         variable.Key,
			Value:       value, // Masked if sensitive
			Description: variable.Description,
			Sensitive:   variable.Sensitive,
			Category:    variable.Category,
			HCL:         variable.HCL,
		},
		Relationships: ConfigurableRelationship{ // TFE uses "configurable"
			Configurable: jsonapi.ToOne(templateID.String(), "job-templates"),
		},
		Links: jsonapi.SelfLink{
			Self: fmt.Sprintf("/api/v2/ansible/job-templates/%s/vars/%s", templateID.String(), variable.ID),
		},
	}
}

// CreateVariableRequestV2 uses JSON:API format (TFE-compatible)
type CreateVariableRequestV2 struct {
	Data struct {
		Type       string `json:"type"` // Must be "vars"
		Attributes struct {
			Key         string `json:"key" binding:"required"`
			Value       string `json:"value" binding:"required"`
			Description string `json:"description,omitempty"`
			Category    string `json:"category,omitempty"`  // "terraform" or "env", defaults to "env" for Ansible
			HCL         bool   `json:"hcl,omitempty"`       // Defaults to false
			Sensitive   bool   `json:"sensitive,omitempty"` // Defaults to false
		} `json:"attributes"`
	} `json:"data"`
}

// UpdateVariableRequestV2 uses JSON:API format (TFE-compatible)
type UpdateVariableRequestV2 struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"Optional. A nonempty ID must match the variable ID in the URL or the API returns HTTP 400."`
		Type       string `json:"type"` // Must be "vars"
		Attributes struct {
			Key         string `json:"key,omitempty"`
			Value       string `json:"value,omitempty"`
			Description string `json:"description,omitempty"`
			Category    string `json:"category,omitempty"`
			HCL         *bool  `json:"hcl,omitempty"`
			Sensitive   *bool  `json:"sensitive,omitempty"`
		} `json:"attributes"`
	} `json:"data"`
}

// ListByJobTemplate lists variables for a job template
// GET /api/v2/ansible/job-templates/:id/vars
func (h *JobTemplateVariableHandlerV2) ListByJobTemplate(c *gin.Context) {
	templateIDStr := c.Param("id")
	templateID, err := uuid.Parse(templateIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid job template ID")
		return
	}

	// AUD-100: gate on the template's project-scoped read permission.
	if _, ok := h.authorizeTemplate(c, templateID, false); !ok {
		return
	}

	// List variables
	variables, err := h.templateVariableRepo.ListByJobTemplate(templateID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to list variables")
		return
	}

	// Format response (TFE-compatible JSON:API format)
	data := make([]jsonapi.Resource[TemplateVariableAttributes], 0, len(variables))
	for _, v := range variables {
		data = append(data, h.formatVariableResponse(&v, templateID))
	}

	jsonapi.WriteDoc(c, http.StatusOK, jsonapi.Document{Data: data, Meta: jsonapi.NewFullPageMeta(len(data)), Links: jsonapi.SelfLink{
		Self: fmt.Sprintf("/api/v2/ansible/job-templates/%s/vars", templateIDStr),
	}})
}

// Create creates a variable for a job template
// POST /api/v2/ansible/job-templates/:id/vars
func (h *JobTemplateVariableHandlerV2) Create(c *gin.Context) {
	templateIDStr := c.Param("id")
	templateID, err := uuid.Parse(templateIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid job template ID")
		return
	}

	// AUD-100: gate on the template's project-scoped write permission.
	template, ok := h.authorizeTemplate(c, templateID, true)
	if !ok {
		return
	}

	// Parse request
	var req CreateVariableRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return
	}

	if req.Data.Type != "vars" {
		jsonapi.WriteWrongType(c, "vars", req.Data.Type)
		return
	}

	if utf8.RuneCountInString(req.Data.Attributes.Key) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "key", "key must be at most 255 characters")
		return
	}

	// Set default category to "env" for Ansible if not specified
	category := req.Data.Attributes.Category
	if category == "" {
		category = "env"
	}

	// Encrypt value if sensitive
	var finalValue string
	var encrypted bool
	if req.Data.Attributes.Sensitive {
		encryptedValue, err := h.variableService.Encrypt(req.Data.Attributes.Value)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to encrypt variable")
			return
		}
		finalValue = encryptedValue
		encrypted = true
	} else {
		finalValue = req.Data.Attributes.Value
		encrypted = false
	}

	// Create variable
	variable := &models.AnsibleJobTemplateVariable{
		JobTemplateID: templateID,
		Key:           req.Data.Attributes.Key,
		Value:         finalValue,
		Description:   req.Data.Attributes.Description,
		Category:      category,
		HCL:           req.Data.Attributes.HCL,
		Encrypted:     encrypted,
		Sensitive:     req.Data.Attributes.Sensitive,
	}

	if err := h.writeVariable(c, template, func(repo *repository.AnsibleJobTemplateVariableRepository, runs func() error) error {
		if err := runs(); err != nil {
			return err
		}
		return repo.Create(variable)
	}); err != nil {
		if errors.Is(err, errVariableAnswered) {
			return
		}
		// This used to compare the error for exact equality against a lib/pq-style message naming
		// idx_job_template_key. The driver here is pgx (gorm.io/driver/postgres), whose text has a
		// different prefix and a trailing sqlstate, so the comparison never matched: the branch was
		// dead and a duplicate key answered 500. One shared detector now, which is the point of
		// #800's consolidation.
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "Variable with this key already exists")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to create variable")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, h.formatVariableResponse(variable, templateID))
}

// templateVariable loads a variable of the given job template. A variable that does not exist
// and one that belongs to another template get the same 404, so the answer says nothing about
// which variable ids exist. It writes the answer itself and reports false when there is none.
func (h *JobTemplateVariableHandlerV2) templateVariable(c *gin.Context, templateID uuid.UUID, variableID string) (*models.AnsibleJobTemplateVariable, bool) {
	variable, err := h.templateVariableRepo.GetByID(variableID)
	if err != nil || variable.JobTemplateID != templateID {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Variable not found")
		return nil, false
	}
	return variable, true
}

// Update updates a variable for a job template
// PATCH /api/v2/ansible/job-templates/:id/vars/:variable_id
func (h *JobTemplateVariableHandlerV2) Update(c *gin.Context) {
	templateIDStr := c.Param("id")
	templateID, err := uuid.Parse(templateIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid job template ID")
		return
	}

	variableID := c.Param("variable_id")
	if variableID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Variable ID is required")
		return
	}

	// AUD-100: gate on the template's project-scoped write permission.
	template, ok := h.authorizeTemplate(c, templateID, true)
	if !ok {
		return
	}

	// The variable's template never changes, so this read only checks it belongs to the template.
	if _, ok := h.templateVariable(c, templateID, variableID); !ok {
		return
	}

	// Parse request
	var req UpdateVariableRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return
	}

	if req.Data.Type != "vars" {
		jsonapi.WriteWrongType(c, "vars", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, variableID, "variable") {
		return
	}
	attrs := req.Data.Attributes
	if utf8.RuneCountInString(attrs.Key) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "key", "key must be at most 255 characters")
		return
	}
	// A client that sends a masked read back is not setting a value: the mask never replaces the
	// stored one.
	if attrs.Value == maskedVariableValue {
		attrs.Value = ""
	}

	// The variable is written under its row lock with only the named columns, and the value's
	// encryption follows the locked row's sensitivity and the requested one, so a value written
	// while another request makes the variable sensitive is never stored in plain text (#1330).
	var updated *models.AnsibleJobTemplateVariable
	err = h.writeVariable(c, template, func(repo *repository.AnsibleJobTemplateVariableRepository, runs func() error) (err error) {
		updated, err = repo.UpdateLocked(c.Request.Context(), variableID, func(_ *gorm.DB, variable *models.AnsibleJobTemplateVariable) (map[string]any, error) {
			changes := (attrs.Key != "" && attrs.Key != variable.Key) || (attrs.Category != "" && attrs.Category != variable.Category) ||
				(attrs.HCL != nil && *attrs.HCL != variable.HCL)
			if attrs.Value != "" {
				// A value that is not shown is never compared: the answer would say whether a guess matched.
				changes = changes || variable.Sensitive || variable.Encrypted || attrs.Value != variable.Value
			}
			if changes {
				if err := runs(); err != nil {
					return nil, err
				}
			}
			columns := map[string]any{}
			if attrs.Key != "" {
				columns["key"] = attrs.Key
			}
			sensitive := variable.Sensitive
			if attrs.Sensitive != nil {
				sensitive = *attrs.Sensitive
			}
			switch {
			case attrs.Value != "":
				// A new value is stored as the final sensitivity says.
				if sensitive {
					encrypted, err := h.variableService.Encrypt(attrs.Value)
					if err != nil {
						return nil, errVariableEncrypt
					}
					columns["value"], columns["encrypted"] = encrypted, true
				} else {
					columns["value"], columns["encrypted"] = attrs.Value, false
				}
			case sensitive && !variable.Sensitive:
				// Turned sensitive: the stored value is encrypted.
				plain, err := h.variableService.GetDecryptedTemplateVariableValue(variable)
				if err != nil {
					return nil, errVariableDecrypt
				}
				encrypted, err := h.variableService.Encrypt(plain)
				if err != nil {
					return nil, errVariableEncrypt
				}
				columns["value"], columns["encrypted"] = encrypted, true
			case !sensitive && variable.Sensitive:
				// Turned not sensitive without a new value: the stored one would become readable.
				return nil, errVariableNeedsValue
			}
			if sensitive != variable.Sensitive {
				columns["sensitive"] = sensitive
			}
			if attrs.Description != "" {
				columns["description"] = attrs.Description
			}
			if attrs.Category != "" {
				columns["category"] = attrs.Category
			}
			if attrs.HCL != nil {
				columns["hcl"] = *attrs.HCL
			}
			return columns, nil
		})
		return err
	})
	switch {
	case errors.Is(err, errVariableAnswered):
		return
	case errors.Is(err, errVariableNeedsValue):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", variable.SensitiveNeedsNewValue)
		return
	case errors.Is(err, errVariableEncrypt):
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to encrypt variable")
		return
	case errors.Is(err, errVariableDecrypt):
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to decrypt variable")
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Variable not found")
		return
	case repository.IsUniqueViolation(err):
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "Variable with this key already exists")
		return
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to update variable")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, h.formatVariableResponse(updated, templateID))
}

// maskedVariableValue stands in for a sensitive value in every response.
const maskedVariableValue = "••••••••"

var (
	errVariableEncrypt = errors.New("encrypting the variable value")
	errVariableDecrypt = errors.New("decrypting the variable value")
	// errVariableNeedsValue refuses turning a sensitive variable non-sensitive without a new value.
	errVariableNeedsValue = errors.New("a sensitive variable needs a new value to become non-sensitive")
)

// Delete deletes a variable for a job template
// DELETE /api/v2/ansible/job-templates/:id/vars/:variable_id
func (h *JobTemplateVariableHandlerV2) Delete(c *gin.Context) {
	templateIDStr := c.Param("id")
	templateID, err := uuid.Parse(templateIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Invalid job template ID")
		return
	}

	variableID := c.Param("variable_id")
	if variableID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Variable ID is required")
		return
	}

	// AUD-100: gate on the template's project-scoped write permission.
	template, ok := h.authorizeTemplate(c, templateID, true)
	if !ok {
		return
	}

	if _, ok := h.templateVariable(c, templateID, variableID); !ok {
		return
	}

	// Delete variable
	if err := h.writeVariable(c, template, func(repo *repository.AnsibleJobTemplateVariableRepository, runs func() error) error {
		if err := runs(); err != nil {
			return err
		}
		return repo.Delete(variableID)
	}); err != nil {
		if errors.Is(err, errVariableAnswered) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Failed to delete variable")
		return
	}

	c.Status(http.StatusNoContent)
}
