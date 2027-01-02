// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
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

// credentialProject is the project a write names: null makes the credential organization-wide, and an
// absent one leaves the choice to the operation.
type credentialProject struct {
	Data jsonapi.Nullable[struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}] `json:"data"`
}

// credentialProjectID reads the project a write names and checks that it is the organization's. It is
// nil for an absent or null one. It writes the response and returns false on a refusal.
func (h *CredentialHandler) credentialProjectID(c *gin.Context, orgID uuid.UUID, named credentialProject) (*uuid.UUID, bool) {
	if !named.Data.Present || named.Data.Null {
		return nil, true
	}
	id, err := uuid.Parse(named.Data.Value.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
		return nil, false
	}
	project, err := h.projectRepo.GetByID(id)
	if err != nil || project.OrganizationID != orgID {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found or does not belong to organization")
		return nil, false
	}
	return &id, true
}

// vaultIDMember is the vault-id attribute of a write. A value that is neither a string nor null does not
// end the decode, so that the refusal can name the attribute.
type vaultIDMember struct {
	jsonapi.Nullable[string]
	notString bool
}

func (m *vaultIDMember) UnmarshalJSON(data []byte) error {
	m.notString = m.Nullable.UnmarshalJSON(data) != nil
	return nil
}

// accepted writes a 422 and returns false when the value is neither a string nor null.
func (m *vaultIDMember) accepted(c *gin.Context) bool {
	if m.notString {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "vault-id", "vault-id must be a string or null")
	}
	return !m.notString
}

// CreateCredentialRequest represents the request to create a credential
type CreateCredentialRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Name                string  `json:"name" binding:"required"`
			Description         string  `json:"description"`
			Type                string  `json:"credential-type" binding:"required"`
			Username            *string `json:"username" doc:"For an SSH or Machine SSH credential, the user a job logs in as. Absent, null or empty means the credential names nobody: the job then uses the user that its ansible.cfg or its ANSIBLE_REMOTE_USER variable names, and otherwise root, on every connection that takes a login user. A user that a play, a task, a host or a group names wins over all of them. The stored value stays empty."`
			SSHPrivateKey       string  `json:"ssh-private-key"` //nolint:gosec // G117: credential field
			SSHPassphrase       string  `json:"ssh-passphrase"`
			Password            string  `json:"password"`              //nolint:gosec // G117: credential field
			VaultPassword       string  `json:"vault-password"`        //nolint:gosec // G117: credential field
			BecomePassword      string  `json:"become-password"`       //nolint:gosec // G117: credential field
			AWSAccessKeyID      string  `json:"aws-access-key-id"`     //nolint:gosec // G117: credential field
			AWSSecretAccessKey  string  `json:"aws-secret-access-key"` //nolint:gosec // G117: credential field
			AzureTenantID       string  `json:"azure-tenant-id"`
			AzureClientID       string  `json:"azure-client-id"`
			AzureClientSecret   string  `json:"azure-client-secret"` //nolint:gosec // G117: credential field
			AzureSubscriptionID string  `json:"azure-subscription-id"`
			GCPServiceAccount   string  `json:"gcp-service-account"`
			// Empty, null and 0 mean none, as an absent attribute does.
			SSHPort       int    `json:"ssh-port"`
			SSHBecomeUser string `json:"ssh-become-user"`
			BecomeMethod  string `json:"become-method"`
			// Empty and null mean no label. Only a vault credential may have one.
			VaultID               vaultIDMember `json:"vault-id"`
			Inputs                customInputs  `json:"inputs" doc:"The value of each field of a custom credential, by the field's ID: a string, or true or false."`
			InputsVersion         string        `json:"inputs-version" doc:"The inputs-version of the credential type that the values in inputs were given for. When the type has other inputs by now, the answer is 409 and nothing is stored."`
			SSHCertificate        string        `json:"ssh-certificate" doc:"The signed OpenSSH user certificate of the private key, the line of its -cert.pub file. Only a credential of type ssh or machine-ssh may have one. One that was signed for another key is refused."`
			AzureCloudEnvironment string        `json:"azure-cloud-environment" doc:"The Azure cloud the service principal belongs to: AzureCloud, AzureUSGovernment or AzureChinaCloud. Only a credential of type azure may name one. Empty leaves AZURE_CLOUD_ENVIRONMENT unset."`
			//nolint:gosec // G117: credential field
			AWSSessionToken string `json:"aws-session-token" doc:"The session token of a temporary AWS key. Only a credential of type aws may have one, together with the key it was issued with. It is never returned."`
		} `json:"attributes"`
		Relationships struct {
			Project        credentialProject     `json:"project"`
			CredentialType *jsonapi.Relationship `json:"credential-type"`
		} `json:"relationships"`
	} `json:"data"`
}

// customInputs is the inputs attribute of a write. A value that is no object does not end the decode, so
// that the refusal can name the attribute.
type customInputs struct {
	values    map[string]any
	notObject bool
}

func (i *customInputs) UnmarshalJSON(data []byte) error {
	i.notObject = json.Unmarshal(data, &i.values) != nil
	return nil
}

// accepted writes a 422 and returns false when the value is neither an object nor null.
func (i *customInputs) accepted(c *gin.Context) bool {
	if i.notObject {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "inputs", "inputs must be an object with a value for each field")
	}
	return !i.notObject
}

// NullableElem states the attribute's shape to the API reference.
func (customInputs) NullableElem() reflect.Type { return reflect.TypeFor[map[string]any]() }

// UpdateCredentialRequest represents the request to update a credential
type UpdateCredentialRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name                *string `json:"name"`
			Description         *string `json:"description"`
			Username            *string `json:"username" doc:"For an SSH or Machine SSH credential, the user a job logs in as. Empty means the credential names nobody: the job then uses the user that its ansible.cfg or its ANSIBLE_REMOTE_USER variable names, and otherwise root, on every connection that takes a login user. A user that a play, a task, a host or a group names wins over all of them. The stored value stays empty. Absent or null leaves the stored value."`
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
			// Null and 0 clear the port, and an empty string clears the become user or method.
			SSHPort       jsonapi.Nullable[int] `json:"ssh-port"`
			SSHBecomeUser *string               `json:"ssh-become-user"`
			BecomeMethod  *string               `json:"become-method"`
			// Fixed at creation: only null and the stored value are accepted.
			VaultID               vaultIDMember `json:"vault-id"`
			Inputs                customInputs  `json:"inputs" doc:"The fields of a custom credential to change. A field left out keeps its value, and null clears one."`
			InputsVersion         string        `json:"inputs-version" doc:"The inputs-version of the credential type that the values in inputs were given for. When the type has other inputs by now, the answer is 409 and nothing is stored."`
			SSHCertificate        *string       `json:"ssh-certificate" doc:"The signed OpenSSH user certificate of the private key, the line of its -cert.pub file. Absent or null keeps the stored one, and an empty string removes it. One that was signed for another key is refused."`
			AzureCloudEnvironment *string       `json:"azure-cloud-environment" doc:"The Azure cloud the service principal belongs to: AzureCloud, AzureUSGovernment or AzureChinaCloud. Absent or null keeps the stored one, and an empty string clears it."`
			//nolint:gosec // G117: credential field
			AWSSessionToken *string `json:"aws-session-token" doc:"The session token of a temporary AWS key. Absent or null keeps the stored one, and an empty string removes it. A credential that holds one refuses another access key without this attribute."`
		} `json:"attributes"`
		Relationships struct {
			Project credentialProject `json:"project"`
			// Fixed at creation too. Null is what a built-in credential has.
			CredentialType jsonapi.RelationshipUpdate `json:"credential-type"`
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

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formatCredentialsResponse(credentials), CredentialListMeta{
		PaginationMeta: jsonapi.NewPaginationMeta(page, perPage, total),
		Capabilities:   []string{capabilityConnectionSettings, capabilityAWSSessionToken, capabilityAzureCloud, capabilitySSHCertificate},
	})
}

// capabilityConnectionSettings tells a client of the credentials list that credentials hold a become
// method, that an empty become user and port mean none, and that a key can be replaced (#1626).
const capabilityConnectionSettings = "connection-settings"

// capabilityAWSSessionToken tells a client of the credentials list that an AWS credential holds a session token.
const capabilityAWSSessionToken = "aws-session-token" //nolint:gosec // G101: the name of a capability, not a credential

// capabilityAzureCloud tells a client of the credentials list that an Azure credential can name its cloud.
const capabilityAzureCloud = "azure-cloud-environment"

// capabilitySSHCertificate tells a client of the credentials list that a machine credential holds its key's
// signed certificate.
const capabilitySSHCertificate = "ssh-certificate"

// CodeCredentialTypeChanged is the JSON:API error code of the 409 for a credential whose inputs-version is not
// the one its type has. A client reads the type again and asks for the values anew.
const CodeCredentialTypeChanged = "credential-type-changed" //nolint:gosec // G101: an error code, not a credential

// writeCredentialError reports missing records, conflicts and invalid attributes. It logs
// unexpected errors and sends a generic 500 response.
func writeCredentialError(c *gin.Context, err error) {
	if apierror.ProjectNotFound(c, err) {
		return
	}
	if errors.Is(err, repository.ErrCredentialTypeNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", credentialTypeMissing)
		return
	}
	if errors.Is(err, ansible.ErrCredentialTypeChanged) {
		jsonapi.WriteCodedError(c, http.StatusConflict, CodeCredentialTypeChanged, jsonapi.TitleConflict, err.Error())
		return
	}
	if repository.IsUniqueViolation(err) {
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "A credential with this name already exists in this organization")
		return
	}
	var refusal *ansible.CredentialAttributeError
	if errors.As(err, &refusal) {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refusal.Attribute, refusal.Detail)
		return
	}
	var conflict *repository.CredentialSetConflictError
	if errors.As(err, &conflict) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", conflict.Error())
		return
	}
	logger.Errorf("Saving an Ansible credential: %v", err)
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to save the credential")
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
	if req.Data.Type != "ansible-credentials" {
		jsonapi.WriteWrongType(c, "ansible-credentials", req.Data.Type)
		return
	}

	if !req.Data.Attributes.VaultID.accepted(c) || !req.Data.Attributes.Inputs.accepted(c) {
		return
	}

	// Validate credential type
	credType := models.CredentialType(req.Data.Attributes.Type)
	switch credType {
	case models.CredentialTypeSSH, models.CredentialTypeVault,
		models.CredentialTypeMachineSSH, models.CredentialTypeAWSAccessKey,
		models.CredentialTypeAzure, models.CredentialTypeGCP, models.CredentialTypeVMware,
		models.CredentialTypeRegistry, models.CredentialTypeCustom:
		// Valid
	default:
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential type")
		return
	}
	if !validSubscriptionID(c, credType, req.Data.Attributes.AzureSubscriptionID) {
		return
	}

	// A null project is an organization-wide credential, which the permission checked above covers. An
	// absent one is the default project.
	projectID, ok := h.credentialProjectID(c, org.ID, req.Data.Relationships.Project)
	if !ok {
		return
	}
	customType, ok := jsonapi.RelationshipID(c, req.Data.Relationships.CredentialType, "credential-type", credentialTypeResource)
	if !ok {
		return
	}
	var credentialTypeID *uuid.UUID
	if customType != "" {
		id, err := uuid.Parse(customType)
		if err != nil {
			writeCredentialError(c, repository.ErrCredentialTypeNotFound)
			return
		}
		credentialTypeID = &id
	}
	input := ansible.CreateCredentialInput{
		OrganizationID:        org.ID,
		ProjectID:             projectID,
		Name:                  req.Data.Attributes.Name,
		Description:           req.Data.Attributes.Description,
		Type:                  credType,
		Username:              deref(req.Data.Attributes.Username),
		SSHPrivateKey:         req.Data.Attributes.SSHPrivateKey,
		SSHPassphrase:         req.Data.Attributes.SSHPassphrase,
		Password:              req.Data.Attributes.Password,
		VaultPassword:         req.Data.Attributes.VaultPassword,
		BecomePassword:        req.Data.Attributes.BecomePassword,
		AWSAccessKeyID:        req.Data.Attributes.AWSAccessKeyID,
		AWSSecretAccessKey:    req.Data.Attributes.AWSSecretAccessKey,
		AWSSessionToken:       req.Data.Attributes.AWSSessionToken,
		AzureTenantID:         req.Data.Attributes.AzureTenantID,
		AzureClientID:         req.Data.Attributes.AzureClientID,
		AzureClientSecret:     req.Data.Attributes.AzureClientSecret,
		AzureSubscriptionID:   req.Data.Attributes.AzureSubscriptionID,
		AzureCloudEnvironment: req.Data.Attributes.AzureCloudEnvironment,
		SSHCertificate:        req.Data.Attributes.SSHCertificate,
		GCPServiceAccount:     req.Data.Attributes.GCPServiceAccount,
		SSHPort:               req.Data.Attributes.SSHPort,
		SSHBecomeUser:         req.Data.Attributes.SSHBecomeUser,
		BecomeMethod:          req.Data.Attributes.BecomeMethod,
		VaultID:               req.Data.Attributes.VaultID.Value,
		CredentialTypeID:      credentialTypeID,
		Inputs:                req.Data.Attributes.Inputs.values,
		InputsVersion:         req.Data.Attributes.InputsVersion,
	}
	// Validate the input before looking up the implicit project.
	if err := ansible.CheckCreate(input); err != nil {
		writeCredentialError(c, err)
		return
	}
	if !req.Data.Relationships.Project.Data.Present {
		if org.DefaultProjectID == nil {
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "Create a project before creating a credential without a project relationship.")
			return
		}
		input.ProjectID = org.DefaultProjectID
	}

	credential, err := h.credentialService.CreateCredential(input)
	if err != nil {
		writeCredentialError(c, err)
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
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, credential.OrganizationID, "You do not have permission to view this credential", "Credential not found")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatCredentialResponse(credential))
}

// errCredentialMoved ends an update or a delete whose credential is in another project than the one the caller's
// permission was checked in.
var errCredentialMoved = errors.New("the credential moved to another project")

// credentialEditAttempts bounds how often an update or a delete follows a credential that keeps moving.
const credentialEditAttempts = 3

// writeWhereChecked runs write on a credential whose permission allowed has checked, holding the locked
// row to the project that was checked. When the credential moved meanwhile, it checks again where the
// credential is now. It writes the response and returns false when the caller may not write there, or
// the credential is gone or keeps moving; any other error of write is returned.
func (h *CredentialHandler) writeWhereChecked(
	c *gin.Context, credential *models.AnsibleCredential,
	allowed func(*models.AnsibleCredential) bool,
	write func(authorize func(*models.AnsibleCredential) error) error,
) (bool, error) {
	for attempt := 1; ; attempt++ {
		checked := credential.ProjectID
		err := write(func(locked *models.AnsibleCredential) error {
			if (checked == nil) != (locked.ProjectID == nil) || (checked != nil && *checked != *locked.ProjectID) {
				return errCredentialMoved
			}
			return nil
		})
		if apierror.ProjectNotFound(c, err) {
			return false, nil
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Credential not found")
			return false, nil
		}
		if !errors.Is(err, errCredentialMoved) {
			return true, err
		}
		if attempt == credentialEditAttempts {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The credential is being moved between projects. Try again.")
			return false, nil
		}
		if credential, err = h.credentialService.GetCredential(credential.ID); err != nil {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Credential not found")
			return false, nil
		}
		if !allowed(credential) {
			return false, nil
		}
	}
}

// mayWrite checks that the caller may update or delete (action) the credential where it is. It writes
// the response and returns false on a refusal.
func (h *CredentialHandler) mayWrite(c *gin.Context, userID uuid.UUID, credential *models.AnsibleCredential, action string) bool {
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
		apierror.RefuseInOrganization(c, h.rbacService, userID, credential.OrganizationID, "You do not have permission to "+action+" this credential", "Credential not found")
		return false
	}
	return true
}

// mayMove checks that the caller may write credentials where an update moves the credential to: in the
// destination project or, for an organization-wide one, in the organization. An update that leaves it
// where it is needs nothing more. A grant on the credential itself does not count there. It writes the
// response and returns false on a refusal.
func (h *CredentialHandler) mayMove(
	c *gin.Context, userID uuid.UUID, credential *models.AnsibleCredential, destination *uuid.UUID, organizationWide bool,
) bool {
	var allowed bool
	var err error
	refusal := "You do not have permission to move this credential to that project"
	switch {
	case organizationWide:
		if credential.ProjectID == nil {
			return true
		}
		allowed, err = h.rbacService.CheckOrgManageAnsible(c.Request.Context(), userID, credential.OrganizationID)
		refusal = "Making a credential organization-wide needs permission to manage Ansible in the organization"
	case destination == nil || (credential.ProjectID != nil && *credential.ProjectID == *destination):
		return true
	default:
		allowed, err = h.rbacService.CheckAnsibleResourcePermission(
			c.Request.Context(),
			userID,
			rbac.ResourceTypeAnsibleCredential,
			uuid.Nil.String(),
			rbac.PermissionAnsibleCredentialWrite,
			destination,
		)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !allowed {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", refusal)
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

	if !h.mayWrite(c, user.ID, existingCredential, "update") {
		return
	}

	var req UpdateCredentialRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != "ansible-credentials" {
		jsonapi.WriteWrongType(c, "ansible-credentials", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, existingCredential.ID) {
		return
	}

	if !req.Data.Attributes.VaultID.accepted(c) || !req.Data.Attributes.Inputs.accepted(c) {
		return
	}
	if sub := req.Data.Attributes.AzureSubscriptionID; sub != nil && !validSubscriptionID(c, existingCredential.Type, *sub) {
		return
	}

	customType, stored := req.Data.Relationships.CredentialType, existingCredential.CredentialTypeID
	if customType.Clears() && stored != nil {
		jsonapi.WriteNullRefused(c, "data.relationships.credential-type.data", "the type of a credential cannot be changed")
		return
	}
	if customType.Names() {
		if got := customType.Data.Value.Type; got != credentialTypeResource {
			jsonapi.WriteWrongTypeAt(c, "data.relationships.credential-type.data", credentialTypeResource, got)
			return
		}
		if stored == nil || customType.Data.Value.ID != stored.String() {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "credential-type", "The type of a credential cannot be changed. Create a new credential of the type you need.")
			return
		}
	}
	projectID, ok := h.credentialProjectID(c, existingCredential.OrganizationID, req.Data.Relationships.Project)
	if !ok {
		return
	}
	organizationWide := req.Data.Relationships.Project.Data.Null
	if !h.mayMove(c, user.ID, existingCredential, projectID, organizationWide) {
		return
	}

	input := ansible.UpdateCredentialInput{
		ProjectID:             projectID,
		OrganizationWide:      organizationWide,
		Name:                  req.Data.Attributes.Name,
		Description:           req.Data.Attributes.Description,
		Username:              req.Data.Attributes.Username,
		SSHPrivateKey:         req.Data.Attributes.SSHPrivateKey,
		SSHPassphrase:         req.Data.Attributes.SSHPassphrase,
		Password:              req.Data.Attributes.Password,
		VaultPassword:         req.Data.Attributes.VaultPassword,
		BecomePassword:        req.Data.Attributes.BecomePassword,
		AWSAccessKeyID:        req.Data.Attributes.AWSAccessKeyID,
		AWSSecretAccessKey:    req.Data.Attributes.AWSSecretAccessKey,
		AWSSessionToken:       req.Data.Attributes.AWSSessionToken,
		AzureTenantID:         req.Data.Attributes.AzureTenantID,
		AzureClientID:         req.Data.Attributes.AzureClientID,
		AzureClientSecret:     req.Data.Attributes.AzureClientSecret,
		AzureSubscriptionID:   req.Data.Attributes.AzureSubscriptionID,
		AzureCloudEnvironment: req.Data.Attributes.AzureCloudEnvironment,
		SSHCertificate:        req.Data.Attributes.SSHCertificate,
		GCPServiceAccount:     req.Data.Attributes.GCPServiceAccount,
		SSHBecomeUser:         req.Data.Attributes.SSHBecomeUser,
		BecomeMethod:          req.Data.Attributes.BecomeMethod,
		Inputs:                req.Data.Attributes.Inputs.values,
		InputsVersion:         req.Data.Attributes.InputsVersion,
	}
	if port := req.Data.Attributes.SSHPort; port.Present {
		input.SSHPort = &port.Value // 0 for null
	}
	if vaultID := req.Data.Attributes.VaultID; !vaultID.Null {
		input.VaultID = vaultID.Pointer()
	}

	var credential *models.AnsibleCredential
	ok, err = h.writeWhereChecked(c, existingCredential, func(moved *models.AnsibleCredential) bool {
		return h.mayWrite(c, user.ID, moved, "update") && h.mayMove(c, user.ID, moved, projectID, organizationWide)
	}, func(authorize func(*models.AnsibleCredential) error) (err error) {
		input.Authorize = authorize
		credential, err = h.credentialService.UpdateCredential(id, input)
		return err
	})
	if !ok {
		return
	}
	if err != nil {
		writeCredentialError(c, err)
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

	mayDelete := func(credential *models.AnsibleCredential) bool {
		return h.mayWrite(c, user.ID, credential, "delete")
	}
	if !mayDelete(credential) {
		return
	}
	ok, err := h.writeWhereChecked(c, credential, mayDelete, func(authorize func(*models.AnsibleCredential) error) error {
		return h.credentialService.DeleteCredential(id, authorize)
	})
	if !ok {
		return
	}
	if err != nil {
		if detail, ok := deleteConflictDetail(err, jobLinkConflicts); ok {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	c.Status(http.StatusNoContent)
}

// customTypeName is the name of a custom credential's type, and empty for a built-in kind and for a type
// that is not one of the credential's organization.
func customTypeName(cred *models.AnsibleCredential) string {
	if !hasOwnType(cred) {
		return ""
	}
	return cred.CustomType.Name
}

// hasOwnType reports whether the credential came with its type, one of its own organization.
func hasOwnType(cred *models.AnsibleCredential) bool {
	return cred.CustomType != nil && cred.CustomType.OrganizationID == cred.OrganizationID
}

// formatCredentialResponse formats a credential for JSON:API response
// Note: Sensitive fields are never included in responses
func formatCredentialResponse(cred *models.AnsibleCredential) jsonapi.Resource[CredentialAttributes] {
	relationships := CredentialRelationships{
		Organization: jsonapi.ToOne(cred.OrganizationID.String(), "organizations"),
	}
	if cred.ProjectID != nil {
		relationships.Project = jsonapi.ToOne(cred.ProjectID.String(), "projects")
	}
	if hasOwnType(cred) {
		relationships.CredentialType = jsonapi.ToOne(cred.CustomType.ID.String(), credentialTypeResource)
	}
	// Only a machine credential has connection settings. A row of another type may still hold some, from
	// before they were refused, which a client could not send back.
	var settings ansible.ConnectionSettings
	var port *int
	if cred.IsMachine() {
		settings = ansible.ConnectionSettings{BecomeUser: cred.SSHBecomeUser, BecomeMethod: cred.BecomeMethod}
		if cred.SSHPort != 0 {
			port = &cred.SSHPort
		}
	}
	return jsonapi.Resource[CredentialAttributes]{
		ID:   cred.ID.String(),
		Type: "ansible-credentials",
		Attributes: CredentialAttributes{
			Name:                      cred.Name,
			Description:               cred.Description,
			CredentialType:            cred.Type,
			Username:                  cred.Username,
			VaultID:                   cred.VaultID,
			AzureTenantID:             cred.AzureTenantID,
			AzureClientID:             cred.AzureClientID,
			AzureSubscriptionID:       cred.AzureSubscriptionID,
			AzureCloudEnvironment:     cred.AzureCloudEnvironment,
			SSHCertificate:            cred.SSHCertificate,
			SSHPort:                   port,
			SSHBecomeUser:             settings.BecomeUser,
			BecomeMethod:              settings.BecomeMethod,
			HasSSHPrivateKey:          cred.HasSSHPrivateKey,
			HasSSHPassphrase:          cred.HasSSHPassphrase,
			HasPassword:               cred.HasPassword,
			HasVaultPassword:          cred.HasVaultPassword,
			HasBecomePassword:         cred.HasBecomePassword,
			HasAWSSessionToken:        cred.HasAWSSessionToken,
			AppliesConnectionSettings: cred.AppliesConnectionSettings(),
			CredentialTypeName:        customTypeName(cred),
			Inputs:                    json.RawMessage(cred.Inputs),
			SecretInputsSet:           slices.AppendSeq([]string{}, slices.Values(slices.Sorted(maps.Keys(cred.SecretInputs)))),
			CreatedAt:                 jsonapi.FormatTime(cred.CreatedAt),
			UpdatedAt:                 jsonapi.FormatTime(cred.UpdatedAt),
		},
		Relationships: relationships,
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
