// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// CredentialHandler handles Ansible credential API endpoints
type CredentialHandler struct {
	credentialService *ansible.CredentialService
	orgRepo           *repository.OrganizationRepository
	projectRepo       *repository.ProjectRepository
	authService       *auth.Service
	rbacService       *rbac.Service
}

// NewCredentialHandler creates a new credential handler
func NewCredentialHandler(
	credentialService *ansible.CredentialService,
	orgRepo *repository.OrganizationRepository,
	projectRepo *repository.ProjectRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *CredentialHandler {
	return &CredentialHandler{
		credentialService: credentialService,
		orgRepo:           orgRepo,
		projectRepo:       projectRepo,
		authService:       authService,
		rbacService:       rbacService,
	}
}

// CreateCredentialRequest represents the request to create a credential
type CreateCredentialRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name                string `json:"name" binding:"required"`
			Description         string `json:"description"`
			Type                string `json:"credential-type" binding:"required"`
			Username            string `json:"username"`
			SSHPrivateKey       string `json:"ssh-private-key"` //nolint:gosec // G117: credential field
			SSHPassphrase       string `json:"ssh-passphrase"`
			Password            string `json:"password"`              //nolint:gosec // G117: credential field
			VaultPassword       string `json:"vault-password"`        //nolint:gosec // G117: credential field
			BecomePassword      string `json:"become-password"`       //nolint:gosec // G117: credential field
			AWSAccessKeyID      string `json:"aws-access-key-id"`     //nolint:gosec // G117: credential field
			AWSSecretAccessKey  string `json:"aws-secret-access-key"` //nolint:gosec // G117: credential field
			AzureTenantID       string `json:"azure-tenant-id"`
			AzureClientID       string `json:"azure-client-id"`
			AzureClientSecret   string `json:"azure-client-secret"` //nolint:gosec // G117: credential field
			AzureSubscriptionID string `json:"azure-subscription-id"`
			GCPServiceAccount   string `json:"gcp-service-account"`
			SSHPort             int    `json:"ssh-port"`
			SSHBecomeUser       string `json:"ssh-become-user"`
		} `json:"attributes"`
		Relationships struct {
			Project struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project"`
		} `json:"relationships"`
	} `json:"data"`
}

// UpdateCredentialRequest represents the request to update a credential
type UpdateCredentialRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name                *string `json:"name"`
			Description         *string `json:"description"`
			Username            *string `json:"username"`
			SSHPrivateKey       *string `json:"ssh-private-key"` //nolint:gosec // G117: credential field
			SSHPassphrase       *string `json:"ssh-passphrase"`
			Password            *string `json:"password"`              //nolint:gosec // G117: credential field
			VaultPassword       *string `json:"vault-password"`        //nolint:gosec // G117: credential field
			BecomePassword      *string `json:"become-password"`       //nolint:gosec // G117: credential field
			AWSAccessKeyID      *string `json:"aws-access-key-id"`     //nolint:gosec // G117: credential field
			AWSSecretAccessKey  *string `json:"aws-secret-access-key"` //nolint:gosec // G117: credential field
			AzureTenantID       *string `json:"azure-tenant-id"`
			AzureClientID       *string `json:"azure-client-id"`
			AzureClientSecret   *string `json:"azure-client-secret"` //nolint:gosec // G117: credential field
			AzureSubscriptionID *string `json:"azure-subscription-id"`
			GCPServiceAccount   *string `json:"gcp-service-account"`
			SSHPort             *int    `json:"ssh-port"`
			SSHBecomeUser       *string `json:"ssh-become-user"`
		} `json:"attributes"`
		Relationships struct {
			Project struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project"`
		} `json:"relationships"`
	} `json:"data"`
}

// List lists all credentials for an organization
// GET /api/v2/organizations/:name/ansible/credentials
func (h *CredentialHandler) List(c *gin.Context) {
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

	hasPermission, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list credentials in this organization")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	// Optional type filter
	credTypeFilter := c.Query("filter[type]")

	var credentials []models.AnsibleCredential
	var total int64

	if credTypeFilter != "" {
		credType := models.CredentialType(credTypeFilter)
		credentials, total, err = h.credentialService.ListCredentialsByType(org.ID, credType, perPage, offset)
	} else {
		credentials, total, err = h.credentialService.ListCredentials(org.ID, perPage, offset)
	}

	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list credentials")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formatCredentialsResponse(credentials), jsonapi.NewPaginationMeta(page, perPage, total))
}

// validSubscriptionID reports whether a credential of the type may store the Azure subscription ID,
// and answers 400 when not. Any type may leave it empty. Only an Azure credential may set it, to a
// UUID as Azure shows it: Azure would refuse any other value with an error that names no field.
func validSubscriptionID(c *gin.Context, credType models.CredentialType, id string) bool {
	if id == "" {
		return true
	}
	if credType != models.CredentialTypeAzure {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "azure-subscription-id applies only to a credential of type azure")
		return false
	}
	if len(id) == 36 && uuid.Validate(id) == nil {
		return true
	}
	jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "azure-subscription-id must be a UUID such as 00000000-0000-0000-0000-000000000000, without spaces")
	return false
}

// Create creates a new credential
// POST /api/v2/organizations/:name/ansible/credentials
func (h *CredentialHandler) Create(c *gin.Context) {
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

	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create credentials in this organization")
		return
	}

	var req CreateCredentialRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate credential type
	credType := models.CredentialType(req.Data.Attributes.Type)
	switch credType {
	case models.CredentialTypeSSH, models.CredentialTypeVault,
		models.CredentialTypeMachineSSH, models.CredentialTypeAWSAccessKey,
		models.CredentialTypeAzure, models.CredentialTypeGCP, models.CredentialTypeVMware,
		models.CredentialTypeRegistry:
		// Valid
	default:
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential type")
		return
	}
	if !validSubscriptionID(c, credType, req.Data.Attributes.AzureSubscriptionID) {
		return
	}

	// Parse project ID if provided, otherwise use default project
	var projectID *uuid.UUID
	if req.Data.Relationships.Project.Data != nil {
		pid, err := uuid.Parse(req.Data.Relationships.Project.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
			return
		}
		// Verify project belongs to organization
		project, err := h.projectRepo.GetByID(pid)
		if err != nil || project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found or does not belong to organization")
			return
		}
		projectID = &pid
	} else {
		// Use default project
		defaultProject, err := h.projectRepo.GetByOrganizationAndName(org.ID, "default")
		if err == nil && defaultProject != nil {
			projectID = &defaultProject.ID
		} else {
			// Create default project if it doesn't exist
			defaultProject = &models.Project{
				OrganizationID: org.ID,
				Name:           "default",
				Description:    "Default project for your organization",
			}
			if err := h.projectRepo.Create(defaultProject); err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get default project")
				return
			}
			projectID = &defaultProject.ID
		}
	}

	input := ansible.CreateCredentialInput{
		OrganizationID:      org.ID,
		ProjectID:           projectID,
		Name:                req.Data.Attributes.Name,
		Description:         req.Data.Attributes.Description,
		Type:                credType,
		Username:            req.Data.Attributes.Username,
		SSHPrivateKey:       req.Data.Attributes.SSHPrivateKey,
		SSHPassphrase:       req.Data.Attributes.SSHPassphrase,
		Password:            req.Data.Attributes.Password,
		VaultPassword:       req.Data.Attributes.VaultPassword,
		BecomePassword:      req.Data.Attributes.BecomePassword,
		AWSAccessKeyID:      req.Data.Attributes.AWSAccessKeyID,
		AWSSecretAccessKey:  req.Data.Attributes.AWSSecretAccessKey,
		AzureTenantID:       req.Data.Attributes.AzureTenantID,
		AzureClientID:       req.Data.Attributes.AzureClientID,
		AzureClientSecret:   req.Data.Attributes.AzureClientSecret,
		AzureSubscriptionID: req.Data.Attributes.AzureSubscriptionID,
		GCPServiceAccount:   req.Data.Attributes.GCPServiceAccount,
		SSHPort:             req.Data.Attributes.SSHPort,
		SSHBecomeUser:       req.Data.Attributes.SSHBecomeUser,
	}

	credential, err := h.credentialService.CreateCredential(input)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatCredentialResponse(credential))
}

// Get retrieves a credential by ID
// GET /api/v2/ansible/credentials/:id
func (h *CredentialHandler) Get(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	credential, err := h.credentialService.GetCredential(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Credential not found")
		return
	}

	// RBAC: if credential is project-scoped, check project-level permission; otherwise check org-level
	var hasPermission bool
	if credential.ProjectID != nil {
		hasPermission, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			user.ID,
			rbac.ResourceTypeAnsibleCredential,
			credential.ID.String(),
			rbac.PermissionAnsibleCredentialRead,
			credential.ProjectID,
		)
	} else {
		hasPermission, err = h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, credential.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to view this credential")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatCredentialResponse(credential))
}

// errCredentialMoved ends an update whose credential is in another project than the one the caller's
// permission was checked in.
var errCredentialMoved = errors.New("the credential moved to another project")

// credentialEditAttempts bounds how often an update follows a credential that keeps moving.
const credentialEditAttempts = 3

// mayEdit checks that the caller may edit the credential where it is. It writes the response and
// returns false on a refusal.
func (h *CredentialHandler) mayEdit(c *gin.Context, userID uuid.UUID, credential *models.AnsibleCredential) bool {
	var allowed bool
	var err error
	if credential.ProjectID != nil {
		allowed, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			userID,
			rbac.ResourceTypeAnsibleCredential,
			credential.ID.String(),
			rbac.PermissionAnsibleCredentialWrite,
			credential.ProjectID,
		)
	} else {
		allowed, err = h.rbacService.CheckOrgManageAnsible(c.Request.Context(), userID, credential.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !allowed {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to update this credential")
		return false
	}
	return true
}

// mayMove checks that the caller may write credentials in the project an update moves the credential
// to; an update that leaves it where it is needs nothing more. A grant on the credential itself does
// not count there. It writes the response and returns false on a refusal.
func (h *CredentialHandler) mayMove(c *gin.Context, userID uuid.UUID, credential *models.AnsibleCredential, destination *uuid.UUID) bool {
	if destination == nil || (credential.ProjectID != nil && *credential.ProjectID == *destination) {
		return true
	}
	allowed, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		userID,
		rbac.ResourceTypeAnsibleCredential,
		uuid.Nil.String(),
		rbac.PermissionAnsibleCredentialWrite,
		destination,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !allowed {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to move this credential to that project")
		return false
	}
	return true
}

// Update updates a credential
// PATCH /api/v2/ansible/credentials/:id
func (h *CredentialHandler) Update(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Fetch existing credential for RBAC check and project validation
	existingCredential, err := h.credentialService.GetCredential(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Credential not found")
		return
	}

	if !h.mayEdit(c, user.ID, existingCredential) {
		return
	}

	var req UpdateCredentialRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if sub := req.Data.Attributes.AzureSubscriptionID; sub != nil && !validSubscriptionID(c, existingCredential.Type, *sub) {
		return
	}

	// Parse project ID if provided
	var projectID *uuid.UUID
	if req.Data.Relationships.Project.Data != nil {
		pid, err := uuid.Parse(req.Data.Relationships.Project.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
			return
		}
		// Verify project belongs to same organization
		project, err := h.projectRepo.GetByID(pid)
		if err != nil || project.OrganizationID != existingCredential.OrganizationID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found or does not belong to organization")
			return
		}
		projectID = &pid
	}
	if !h.mayMove(c, user.ID, existingCredential, projectID) {
		return
	}

	input := ansible.UpdateCredentialInput{
		ProjectID:           projectID,
		Name:                req.Data.Attributes.Name,
		Description:         req.Data.Attributes.Description,
		Username:            req.Data.Attributes.Username,
		SSHPrivateKey:       req.Data.Attributes.SSHPrivateKey,
		SSHPassphrase:       req.Data.Attributes.SSHPassphrase,
		Password:            req.Data.Attributes.Password,
		VaultPassword:       req.Data.Attributes.VaultPassword,
		BecomePassword:      req.Data.Attributes.BecomePassword,
		AWSAccessKeyID:      req.Data.Attributes.AWSAccessKeyID,
		AWSSecretAccessKey:  req.Data.Attributes.AWSSecretAccessKey,
		AzureTenantID:       req.Data.Attributes.AzureTenantID,
		AzureClientID:       req.Data.Attributes.AzureClientID,
		AzureClientSecret:   req.Data.Attributes.AzureClientSecret,
		AzureSubscriptionID: req.Data.Attributes.AzureSubscriptionID,
		GCPServiceAccount:   req.Data.Attributes.GCPServiceAccount,
		SSHPort:             req.Data.Attributes.SSHPort,
		SSHBecomeUser:       req.Data.Attributes.SSHBecomeUser,
	}

	var credential *models.AnsibleCredential
	for attempt := 1; ; attempt++ {
		checked := existingCredential.ProjectID
		input.Authorize = func(locked *models.AnsibleCredential) error {
			if (checked == nil) != (locked.ProjectID == nil) || (checked != nil && *checked != *locked.ProjectID) {
				return errCredentialMoved
			}
			return nil
		}
		credential, err = h.credentialService.UpdateCredential(id, input)
		if !errors.Is(err, errCredentialMoved) {
			break
		}
		if attempt == credentialEditAttempts {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The credential is being moved between projects. Try again.")
			return
		}
		if existingCredential, err = h.credentialService.GetCredential(id); err != nil {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Credential not found")
			return
		}
		if !h.mayEdit(c, user.ID, existingCredential) || !h.mayMove(c, user.ID, existingCredential, projectID) {
			return
		}
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatCredentialResponse(credential))
}

// Delete deletes a credential
// DELETE /api/v2/ansible/credentials/:id
func (h *CredentialHandler) Delete(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Fetch credential for RBAC check
	credential, err := h.credentialService.GetCredential(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Credential not found")
		return
	}

	// RBAC: if credential is project-scoped, check project-level permission; otherwise check org-level
	var hasPermission bool
	if credential.ProjectID != nil {
		hasPermission, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			user.ID,
			rbac.ResourceTypeAnsibleCredential,
			credential.ID.String(),
			rbac.PermissionAnsibleCredentialWrite,
			credential.ProjectID,
		)
	} else {
		hasPermission, err = h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, credential.OrganizationID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to delete this credential")
		return
	}

	if err := h.credentialService.DeleteCredential(id); err != nil {
		if detail, ok := deleteConflictDetail(err, jobLinkConflicts); ok {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	c.Status(http.StatusNoContent)
}

// formatCredentialResponse formats a credential for JSON:API response
// Note: Sensitive fields are never included in responses
func formatCredentialResponse(cred *models.AnsibleCredential) jsonapi.Resource[CredentialAttributes] {
	return jsonapi.Resource[CredentialAttributes]{
		ID:   cred.ID.String(),
		Type: "ansible-credentials",
		Attributes: CredentialAttributes{
			Name:                cred.Name,
			Description:         cred.Description,
			CredentialType:      cred.Type,
			Username:            cred.Username,
			AzureTenantID:       cred.AzureTenantID,
			AzureClientID:       cred.AzureClientID,
			AzureSubscriptionID: cred.AzureSubscriptionID,
			SSHPort:             cred.SSHPort,
			SSHBecomeUser:       cred.SSHBecomeUser,
			HasSSHPrivateKey:    cred.HasSSHPrivateKey,
			HasPassword:         cred.HasPassword,
			HasVaultPassword:    cred.HasVaultPassword,
			HasBecomePassword:   cred.HasBecomePassword,
			CreatedAt:           jsonapi.FormatTime(cred.CreatedAt),
			UpdatedAt:           jsonapi.FormatTime(cred.UpdatedAt),
		},
		Relationships: CredentialRelationships{
			Organization: jsonapi.ToOne(cred.OrganizationID.String(), "organizations"),
		},
	}
}

// formatCredentialsResponse formats multiple credentials for JSON:API response
func formatCredentialsResponse(credentials []models.AnsibleCredential) []jsonapi.Resource[CredentialAttributes] {
	result := make([]jsonapi.Resource[CredentialAttributes], len(credentials))
	for i, cred := range credentials {
		result[i] = formatCredentialResponse(&cred)
	}
	return result
}
