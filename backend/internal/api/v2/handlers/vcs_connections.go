// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	"github.com/michielvha/stackweaver/backend/internal/api/pagination"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/ansiblefiles"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

type VCSConnectionHandlerV2 struct {
	vcsConnectionRepo *repository.VCSConnectionRepository
	orgRepo           *repository.OrganizationRepository
	authService       *auth.Service
	vcsRegistry       *vcs.ProviderRegistry
	rbacService       *rbac.Service
	// providers resolves a connection's VCS provider for the listings. It is the registry in
	// production; a test serves fixed listings through it.
	providers vcsProviderSource
	// removals queues the removals of a connection by its ID (SetRemovalQueue).
	removals *keyqueue.Queue

	git            *gitConnectionAPI
	health         *repository.VCSConnectionHealthRepository
	polls          *repository.VCSPollRepository
	pollingEnabled bool
}

// SetRemovalQueue makes the removals of one connection wait for each other in q, so that they hold one
// pooled connection between them. The queue's timeout bounds the wait, not the removal.
func (h *VCSConnectionHandlerV2) SetRemovalQueue(q *keyqueue.Queue) { h.removals = q }

// vcsProviderSource is the one method of vcs.ProviderRegistry the listings call, declared where
// it is used so a test can stand in for the provider.
type vcsProviderSource interface {
	GetProvider(conn *models.VCSConnection) (vcs.ProviderService, error)
}

func NewVCSConnectionHandlerV2(
	vcsConnectionRepo *repository.VCSConnectionRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	vcsRegistry *vcs.ProviderRegistry,
	rbacService *rbac.Service,
) *VCSConnectionHandlerV2 {
	h := &VCSConnectionHandlerV2{
		vcsConnectionRepo: vcsConnectionRepo,
		orgRepo:           orgRepo,
		authService:       authService,
		vcsRegistry:       vcsRegistry,
		rbacService:       rbacService,
	}
	if vcsRegistry != nil {
		h.providers = vcsRegistry
	}
	return h
}

// CreateVCSConnectionRequestV2 creates a connection from credentials the caller supplies. It names
// no GitHub App installation: an installation is connected only through the installation flow
// (CreateConnectionFromInstallation), which confirms the person can access it at GitHub.
//
// It is a vcs-connections document (#858, D6) whose attributes keep the snake_case spelling the
// vcs-connections resource answers with (D3).
type CreateVCSConnectionRequestV2 struct {
	Data *struct {
		Type       string                        `json:"type"`
		Attributes CreateVCSConnectionAttributes `json:"attributes"`
	} `json:"data" binding:"required"`
}

// CreateVCSConnectionAttributes are the credentials a connection is created from.
type CreateVCSConnectionAttributes struct {
	Provider       string `json:"provider" binding:"required"`                         // "github", "azure_devops" or "git"
	AccessToken    string `json:"access_token" binding:"required_unless=Provider git"` //nolint:gosec // G117: token field, encrypted before storage
	RefreshToken   string `json:"refresh_token,omitempty"`                             //nolint:gosec // G117: token field
	TokenExpiresAt string `json:"token_expires_at,omitempty"`                          // ISO 8601 format
	AccountName    string `json:"account_name" binding:"required"`
	AccountType    string `json:"account_type" binding:"required_unless=Provider git"` // "organization" or "user"
	GitConnectionCreateAttributes
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *CreateVCSConnectionRequestV2) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// vcsConnectionsType is the resource type of the two connection request documents.
const vcsConnectionsType = "vcs-connections"

// installationIDRefusal answers a create request that names a GitHub App installation.
const installationIDRefusal = "installation_id is not accepted here: a GitHub App installation is connected through the GitHub App installation flow (Connect GitHub in the organization's VCS settings)."

// namesInstallation reports whether a create document carries a non-empty installation_id among
// its data.attributes. A body that is not such a document is left to the binding that follows,
// which refuses it.
func namesInstallation(raw []byte) bool {
	value := vcsCreateAttribute(raw, "installation_id")
	switch strings.TrimSpace(string(value)) {
	case "", "null", `""`:
		return false
	default:
		return true
	}
}

func vcsCreateAttribute(raw []byte, name string) json.RawMessage {
	var doc struct {
		Data struct {
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	return doc.Data.Attributes[name]
}

// List lists all VCS connections for an organization
// GET /api/v2/organizations/:name/vcs-connections
func (h *VCSConnectionHandlerV2) List(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	audience, ok := h.vcsAudience(c, org.ID, "Organization not found")
	if !ok {
		return
	}
	projects, orgOnly, valid := h.vcsProjectFilter(c, org.ID, audience.projects)
	if !valid {
		jsonapi.WriteDocumentMeta(c, http.StatusOK, []jsonapi.Resource[VCSConnectionAttributes]{}, jsonapi.NewFullPageMeta(0))
		return
	}

	connections, err := h.vcsConnectionRepo.ListWithHealth(c.Request.Context(), org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list VCS connections")
		return
	}

	var counts map[uuid.UUID]int64
	if c.Query("include-resource-count") == "true" && len(connections) > 0 {
		user, err := h.authService.GetUserFromContext(c)
		if err == nil {
			allowed, err := h.rbacService.CheckOrgManageVCSSettings(c.Request.Context(), user.ID, org.ID)
			if err == nil && allowed {
				counts, err = h.vcsConnectionRepo.ResourceCounts(c.Request.Context(), org.ID)
				if err != nil {
					jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not count resources on VCS connections.")
					return
				}
			}
		}
	}

	responseData := make([]jsonapi.Resource[VCSConnectionAttributes], 0, len(connections))
	for i := range connections {
		conn := &connections[i]
		if audience.sees(conn) && (conn.IsOrganizationScoped() || !orgOnly && availableToProjects(conn, projects)) {
			resource, ok := h.readVCSConnectionResource(c, conn, audience)
			if !ok {
				return
			}
			if counts != nil {
				resource.Attributes.ResourceCount = new(counts[conn.ID])
			}
			responseData = append(responseData, resource)
		}
	}

	providers := []models.VCSProvider{models.VCSProviderGitHub, models.VCSProviderAzureDevOps}
	if h.git != nil && h.git.repo.CanStoreCredentials() {
		providers = append(providers, models.VCSProviderGit)
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, responseData, struct {
		jsonapi.PaginationMeta
		SupportedProviders []models.VCSProvider `json:"supported-providers"`
	}{jsonapi.NewFullPageMeta(len(responseData)), providers})
}

// Create creates a new VCS connection
// POST /api/v2/organizations/:name/vcs-connections
func (h *VCSConnectionHandlerV2) Create(c *gin.Context) {
	orgName := c.Param("name")

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// An installation is connected only through the GitHub App installation flow, which confirms
	// the person can access it. A request that names one is refused rather than answered with a
	// connection that is not the one it asked for.
	raw, err := c.GetRawData()
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to read the request body")
		return
	}
	var providerName string
	_ = json.Unmarshal(vcsCreateAttribute(raw, "provider"), &providerName)
	genericGit := providerName == string(models.VCSProviderGit)
	if genericGit && !h.authorizeGitAdminKey(c, org.ID) {
		return
	}
	if !authorizeManageVCSSettings(c, h.authService, h.rbacService, org.ID, "Organization not found") {
		return
	}
	if namesInstallation(raw) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", installationIDRefusal)
		return
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(raw))

	var body CreateVCSConnectionRequestV2
	if genericGit {
		if !bindGitSecretDocument(c, &body) {
			return
		}
		if vcsCreateAttribute(raw, "organization_scoped") != nil || vcsCreateAttribute(raw, "allowed_projects") != nil {
			gitValidationError(c, "Create the connection before setting its project scope.")
			return
		}
		h.createGenericGit(c, org.ID, body.Data.Attributes)
		return
	}
	if !jsonapi.BindDocument(c, &body, vcsConnectionsType) {
		return
	}
	req := body.Data.Attributes

	// Only implemented providers are accepted. GitLab and Bitbucket are placeholders whose every
	// listing answers "not implemented", so a connection to them would fail on first use; each is
	// accepted again in the change that implements it (#114).
	provider := models.VCSProvider(req.Provider)
	if provider != models.VCSProviderGitHub && provider != models.VCSProviderAzureDevOps {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid provider. Must be 'github' or 'azure_devops'")
		return
	}

	// One token connection per account of a provider (#938), compared without case. Only "not
	// found" means there is none: any other error leaves the question unanswered, and answering
	// it either way would be a guess. The identity index refuses a concurrent duplicate below.
	_, err = h.vcsConnectionRepo.GetByOrganizationProviderAndAccount(org.ID, provider, req.AccountName)
	if err == nil {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "A VCS connection for this account already exists")
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check for an existing VCS connection")
		return
	}

	var tokenExpiresAt *time.Time
	if req.TokenExpiresAt != "" {
		parsed, err := time.Parse(time.RFC3339, req.TokenExpiresAt)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid token_expires_at format. Use ISO 8601 format (RFC3339)")
			return
		}
		tokenExpiresAt = &parsed
	}

	connection := &models.VCSConnection{
		OrganizationID: org.ID,
		Provider:       provider,
		AccessToken:    req.AccessToken,
		RefreshToken:   req.RefreshToken,
		TokenExpiresAt: tokenExpiresAt,
		AccountName:    req.AccountName,
		AccountType:    req.AccountType,
	}

	// An Azure DevOps connection receives the deliveries of the Azure DevOps organization it
	// names, so the token must prove access to that organization before it is stored, as the
	// OAuth flow does. Otherwise anyone could claim another tenant's Azure DevOps organization.
	if provider == models.VCSProviderAzureDevOps {
		if err := h.validateADOAccount(c.Request.Context(), connection); err != nil {
			if errors.Is(err, vcs.ErrAzureDevOpsUnavailable) {
				jsonapi.WriteError(c, http.StatusBadGateway, "Bad Gateway", azureDevOpsUnavailableDetail)
				return
			}
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Azure DevOps Access Error",
				"The access token could not be verified against the Azure DevOps organization named in account_name")
			return
		}
		verifiedAt := time.Now()
		connection.AccountVerifiedAt = &verifiedAt
	}

	// Encrypt tokens at rest (#95) before persisting. No-op when encryption is disabled.
	if h.vcsRegistry != nil {
		if err := h.vcsRegistry.EncryptTokens(connection); err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to encrypt VCS tokens")
			return
		}
	}

	if err := h.vcsConnectionRepo.Create(connection); err != nil {
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "A VCS connection for this account already exists")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create VCS connection")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, vcsConnectionResource(connection, vcsConnectionAudience{manages: true}))
}

// validateADOAccount proves a new Azure DevOps connection's plaintext access token against the
// Azure DevOps organization in its account name. It fails closed.
func (h *VCSConnectionHandlerV2) validateADOAccount(ctx context.Context, conn *models.VCSConnection) error {
	if conn.AccountName == "" {
		return errors.New("no Azure DevOps organization named")
	}
	if h.vcsRegistry == nil {
		return errors.New("no VCS provider registry")
	}
	c := *conn
	provider, err := h.vcsRegistry.GetProvider(&c)
	if err != nil {
		return fmt.Errorf("getting the provider: %w", err)
	}
	validator, ok := provider.(interface {
		ValidateTokenAndOrg(ctx context.Context, token, org string) error
	})
	if !ok {
		return errors.New("provider cannot validate an Azure DevOps account")
	}
	return validator.ValidateTokenAndOrg(ctx, c.AccessToken, c.AccountName)
}

// Get returns a VCS connection by ID
// GET /api/v2/vcs-connections/:id
func (h *VCSConnectionHandlerV2) Get(c *gin.Context) {
	conn, audience := h.readableConnection(c)
	if conn != nil {
		if resource, ok := h.readVCSConnectionResource(c, conn, audience); ok {
			jsonapi.WriteDocument(c, http.StatusOK, resource)
		}
	}
}

// errNoLongerAllowed ends a delete whose caller lost the permission for it while it waited.
var errNoLongerAllowed = errors.New("the caller lost the permission while the request waited")

// Delete deletes a VCS connection
// DELETE /api/v2/vcs-connections/:id
func (h *VCSConnectionHandlerV2) Delete(c *gin.Context) {
	connection := h.manageableConnection(c)
	if connection == nil {
		return
	}
	if connection.Provider == models.VCSProviderGit && !h.authorizeGitAdminKey(c, connection.OrganizationID) {
		return
	}
	id := connection.ID

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	ctx := coreaudit.ContextWithMeta(c.Request.Context(), audit.RequestMeta(c))
	// The caller may lose the permission while the removal waits.
	stillAllowed := func(tx *gorm.DB) error {
		allowed, err := h.rbacService.On(tx).CheckOrgManageVCSSettings(ctx, user.ID, connection.OrganizationID)
		if err == nil && !allowed {
			err = errNoLongerAllowed
		}
		return err
	}
	var removeErr error
	if err := h.removals.DoInTime(ctx, id.String(), func() {
		removeErr = h.vcsConnectionRepo.WithContext(ctx).Delete(id, stillAllowed)
	}); err != nil {
		apierror.QueueRefused(c, http.StatusServiceUnavailable, "earlier removals of this VCS connection are still running")
		return
	}
	if removeErr != nil {
		if ctx.Err() != nil { // the client has gone, and the removal ended with it
			c.Abort()
			return
		}
		if errors.Is(removeErr, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "VCS connection not found")
			return
		}
		if errors.Is(removeErr, errNoLongerAllowed) {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, connection.OrganizationID, manageVCSSettingsRefusal, "VCS connection not found")
			return
		}
		// A github-app Git credential mints its tokens from this connection (#1384): refuse rather than
		// leave it pointing at nothing.
		if inUse, ok := errors.AsType[*repository.ConnectionInUseError](removeErr); ok {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, inUse.Error()+". Delete them or point them at another connection first.")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete VCS connection")
		return
	}

	c.Status(http.StatusNoContent)
}

// authorizeManageVCSSettings gates an action on the caller holding the organization-level
// manage-vcs-settings permission in orgID. It writes the JSON:API error and returns false when
// the caller may not proceed: 401 without an identity, 403 without the permission.
//
// Every handler that creates, re-points or removes an organization's VCS connection calls it,
// and so does every handler that starts a flow ending in one: the GitHub App installation, and
// the Azure DevOps authorization whose signed state the callback later accepts in place of a
// caller. One function, so that those handlers hold the same rule and cannot drift apart. Call
// it once the organization is known and before anything is fetched from the provider or
// written.
//
// It answers what the caller's USER may do. What an API token may do is the org wall's
// question, and the wall asks it before any of these handlers runs (wallRegistry in
// middleware/org_wall_registry.go). A token the wall refused never reaches this, so the check
// only ever narrows what a token may do and is never a second way in for one.
func authorizeManageVCSSettings(c *gin.Context, authService *auth.Service, rbacService *rbac.Service, orgID uuid.UUID, missing string) bool {
	user, err := authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	// A handler wired without the service cannot answer the question, and must not answer yes.
	if rbacService == nil {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", manageVCSSettingsRefusal)
		return false
	}
	hasPermission, err := rbacService.CheckOrgManageVCSSettings(c.Request.Context(), user.ID, orgID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, rbacService, user.ID, orgID, manageVCSSettingsRefusal, missing)
		return false
	}
	return true
}

// manageVCSSettingsRefusal is the one answer a caller without the permission gets, whichever
// handler refused them.
const manageVCSSettingsRefusal = "You do not have permission to manage VCS connections. This requires organization-level manage-vcs-settings permission via team membership."

// requireOrgMembership gates an action on the caller being a member of orgID.
// Writes the JSON:API error and returns false when unauthorized - 401 (no auth),
// 403 (not a member). JWT/browser identities bypass the org-resolution wall, so
// this per-handler check is the only defense for them.
func (h *VCSConnectionHandlerV2) requireOrgMembership(c *gin.Context, orgID uuid.UUID, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, orgID)
	if err != nil || !inOrg {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, "You must be a member of this organization (via team membership)", missing)
		return false
	}
	return true
}

type vcsConnectionAudience struct {
	manages  bool
	projects repository.ReadScope
}

func (a vcsConnectionAudience) sees(conn *models.VCSConnection) bool {
	return a.manages || conn.IsOrganizationScoped() || slices.ContainsFunc(conn.AllowedProjects, func(p models.Project) bool {
		return p.OrganizationID == conn.OrganizationID && a.projects.HasProject(p.ID)
	})
}

func (h *VCSConnectionHandlerV2) vcsAudience(c *gin.Context, orgID uuid.UUID, missing string) (vcsConnectionAudience, bool) {
	if !h.requireOrgMembership(c, orgID, missing) {
		return vcsConnectionAudience{}, false
	}
	user, _ := h.authService.GetUserFromContext(c)
	ctx := c.Request.Context()
	manages, err := h.rbacService.CheckOrgManageVCSSettings(ctx, user.ID, orgID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking VCS permissions")
		return vcsConnectionAudience{}, false
	}
	projects, err := h.rbacService.ProjectReadScope(ctx, user.ID, orgID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Checking project permissions")
		return vcsConnectionAudience{}, false
	}
	return vcsConnectionAudience{manages: manages, projects: projects}, true
}

// readableConnection resolves a connection only when the caller can see it.
func (h *VCSConnectionHandlerV2) readableConnection(c *gin.Context) (*models.VCSConnection, vcsConnectionAudience) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
		return nil, vcsConnectionAudience{}
	}
	const missing = "VCS connection not found"
	orgID, err := h.vcsConnectionRepo.OrganizationID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", missing)
		return nil, vcsConnectionAudience{}
	}
	audience, ok := h.vcsAudience(c, orgID, missing)
	if !ok {
		return nil, vcsConnectionAudience{}
	}
	conn, err := h.vcsConnectionRepo.GetInOrganizationWithHealth(c.Request.Context(), id, orgID)
	if err != nil || !audience.sees(conn) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", missing)
		return nil, vcsConnectionAudience{}
	}
	return conn, audience
}

func (h *VCSConnectionHandlerV2) vcsProjectFilter(c *gin.Context, orgID uuid.UUID, readable repository.ReadScope) (projects []uuid.UUID, orgOnly, valid bool) {
	values, present := c.GetQueryArray("filter[project]")
	if !present {
		return nil, false, true
	}
	if len(values) == 1 && values[0] == "none" {
		return nil, true, true
	}
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(c.Request.Context())
	for _, value := range values {
		for _, raw := range strings.Split(value, ",") {
			id, err := uuid.Parse(strings.TrimSpace(raw))
			if err != nil || !readable.HasProject(id) {
				return nil, false, false
			}
			if inOrg, err := scope.ProjectInOrganization(id, orgID); err != nil || !inOrg {
				return nil, false, false
			}
			projects = append(projects, id)
		}
	}
	return projects, false, true
}

func availableToProjects(conn *models.VCSConnection, projects []uuid.UUID) bool {
	for _, id := range projects {
		if !slices.ContainsFunc(conn.AllowedProjects, func(project models.Project) bool { return project.ID == id }) {
			return false
		}
	}
	return true
}

// getProvider resolves the provider for a connection already authorized by readableConnection.
func (h *VCSConnectionHandlerV2) getProvider(c *gin.Context, connection *models.VCSConnection) vcs.ProviderService {
	if h.providers == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "VCS providers are not configured")
		return nil
	}
	provider, err := h.providers.GetProvider(connection)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to resolve VCS provider: %v", err))
		return nil
	}
	return provider
}

// isNotImplemented reports whether an error from a provider indicates "not implemented".
func isNotImplemented(err error) bool {
	return strings.Contains(err.Error(), "not implemented")
}

// isIdentityNotMaterialized reports whether an Azure DevOps error is the "identity not materialized" error.
func isIdentityNotMaterialized(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "azure_devops_identity_not_materialized") ||
		strings.Contains(msg, "AadUserStateException") ||
		strings.Contains(msg, "not been materialized")
}

// ListRepositories lists repositories for a VCS connection
// GET /api/v2/vcs-connections/:id/repositories
func (h *VCSConnectionHandlerV2) ListRepositories(c *gin.Context) {
	connection, _ := h.readableConnection(c)
	if connection == nil {
		return
	}

	page, perPage := pagination.Parse(c, 30)
	if perPage > 100 {
		perPage = 100
	}

	provider := h.getProvider(c, connection)
	if provider == nil {
		return
	}

	project := c.Query("project")
	var repos []vcs.Repository
	var err error
	if scoped, ok := provider.(vcs.ProjectScopedRepoLister); ok && project != "" {
		repos, err = scoped.ListRepositoriesByProject(c.Request.Context(), connection, project, page, perPage)
	} else {
		repos, err = provider.ListRepositories(c.Request.Context(), connection, page, perPage)
	}
	if err != nil {
		if apierror.WriteVCSRefusal(c, err) {
			return
		}
		switch {
		case isNotImplemented(err):
			jsonapi.WriteError(c, http.StatusNotImplemented, "Not Implemented", fmt.Sprintf("Repository listing is not yet supported for %s", connection.Provider))
		case isIdentityNotMaterialized(err):
			jsonapi.WriteError(c, http.StatusForbidden, "Identity Not Materialized", "Your Azure DevOps identity has not been activated in this organization. "+
				"Open https://dev.azure.com/ in a browser, sign in with the same Microsoft account you used to authorize Stackweaver, "+
				"then delete this VCS connection and reconnect.")
		default:
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("listing repositories: %v", err))
		}
		return
	}

	data := make([]jsonapi.Resource[VCSRepositoryAttributes], 0, len(repos))
	for _, r := range repos {
		repoID := r.ID
		if repoID == "" {
			repoID = "0"
		}
		data = append(data, jsonapi.Resource[VCSRepositoryAttributes]{
			ID:   repoID,
			Type: "vcs-repositories",
			Attributes: VCSRepositoryAttributes{
				RepositoryID: r.ID, Name: r.Name, FullName: r.FullName, Description: r.Description, Private: r.Private,
				DefaultBranch: r.DefaultBranch, URL: r.URL, CloneURL: r.CloneURL, SSHURL: r.SSHURL,
			},
		})
	}
	// The provider reports no total: the block states the page asked for and whether it was full.
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewProviderPageMeta(page, perPage, len(repos)))
}

// ListProjects lists projects for a VCS connection.
// Only providers with a project layer (Azure DevOps) support this; others return 501.
// GET /api/v2/vcs-connections/:id/projects
func (h *VCSConnectionHandlerV2) ListProjects(c *gin.Context) {
	connection, _ := h.readableConnection(c)
	if connection == nil {
		return
	}

	page, perPage := pagination.Parse(c, 100)
	if perPage > 100 {
		perPage = 100
	}

	provider := h.getProvider(c, connection)
	if provider == nil {
		return
	}

	lister, ok := provider.(vcs.ProjectLister)
	if !ok {
		jsonapi.WriteError(c, http.StatusNotImplemented, "Not Implemented", fmt.Sprintf("Project listing is not supported for %s", connection.Provider))
		return
	}

	projects, err := lister.ListProjects(c.Request.Context(), connection, page, perPage)
	if err != nil {
		switch {
		case isIdentityNotMaterialized(err):
			jsonapi.WriteError(c, http.StatusForbidden, "Identity Not Materialized", "Your Azure DevOps identity has not been activated in this organization. "+
				"Open https://dev.azure.com/ in a browser, sign in with the same Microsoft account you used to authorize Stackweaver, "+
				"then delete this VCS connection and reconnect.")
		default:
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to list projects: %v", err))
		}
		return
	}

	data := make([]jsonapi.Resource[VCSProjectAttributes], 0, len(projects))
	for _, p := range projects {
		data = append(data, jsonapi.Resource[VCSProjectAttributes]{ID: p.ID, Type: "vcs-projects", Attributes: VCSProjectAttributes{Name: p.Name}})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewProviderPageMeta(page, perPage, len(projects)))
}

// checkedRepositoryPath resolves a browse request that carries a repository ID. Requests made
// before a repository is selected can still browse by name.
func checkedRepositoryPath(c *gin.Context, provider vcs.ProviderService, conn *models.VCSConnection, owner, repo string) (string, string, bool) {
	id := c.Query("repository-id")
	if id == "" {
		return owner, repo, true
	}
	name, err := vcs.ResolveRepositoryIdentity(c.Request.Context(), provider, conn, id, owner+"/"+repo)
	switch {
	case errors.Is(err, vcs.ErrRepositoryIdentityNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", err.Error())
	case errors.Is(err, vcs.ErrNoRepositoryLookup):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
	case err != nil:
		if !apierror.WriteVCSRefusal(c, err) {
			jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "The repository identity could not be confirmed.")
		}
	default:
		return vcs.RepositoryParts(conn.Provider, name)
	}
	return "", "", false
}

// ListBranches lists branches for a repository
// GET /api/v2/vcs-connections/:id/repositories/:owner/:repo/branches
func (h *VCSConnectionHandlerV2) ListBranches(c *gin.Context) {
	connection, _ := h.readableConnection(c)
	if connection == nil {
		return
	}

	owner := c.Param("owner")
	repo := c.Param("repo")
	if connection.Provider == models.VCSProviderGit {
		jsonapi.WriteError(c, http.StatusNotImplemented, "Not Implemented", "Use the branch route with a repository query for Generic Git.")
		return
	}

	page, perPage := pagination.Parse(c, 30)
	if perPage > 100 {
		perPage = 100
	}

	provider := h.getProvider(c, connection)
	if provider == nil {
		return
	}

	owner, repo, ok := checkedRepositoryPath(c, provider, connection, owner, repo)
	if !ok {
		return
	}

	branches, err := provider.ListBranches(c.Request.Context(), connection, owner, repo, page, perPage)
	if err != nil {
		if apierror.WriteVCSRefusal(c, err) {
			return
		}
		if isNotImplemented(err) {
			jsonapi.WriteError(c, http.StatusNotImplemented, "Not Implemented", fmt.Sprintf("Branch listing is not yet supported for %s", connection.Provider))
		} else {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("listing branches: %v", err))
		}
		return
	}

	writeVCSBranches(c, page, perPage, branches)
}

func writeVCSBranches(c *gin.Context, page, perPage int, branches []vcs.Branch) {
	data := make([]jsonapi.Resource[VCSBranchAttributes], 0, len(branches))
	for _, b := range branches {
		data = append(data, jsonapi.Resource[VCSBranchAttributes]{
			ID:         b.Name,
			Type:       "vcs-branches",
			Attributes: VCSBranchAttributes{Protected: b.Protected, CommitSHA: b.Commit.SHA, CommitURL: b.Commit.URL},
		})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewProviderPageMeta(page, perPage, len(branches)))
}

// GetFileContent retrieves file content from a repository
// GET /api/v2/vcs-connections/:id/repositories/:owner/:repo/contents/*path
func (h *VCSConnectionHandlerV2) GetFileContent(c *gin.Context) {
	connection, _ := h.readableConnection(c)
	if connection == nil || !apierror.AllowVCSFileBrowsing(c, connection) {
		return
	}

	owner := c.Param("owner")
	repo := c.Param("repo")
	path := c.Param("path")
	if len(path) > 0 && path[0] == '/' {
		path = path[1:]
	}
	ref := c.Query("ref")

	provider := h.getProvider(c, connection)
	if provider == nil {
		return
	}

	owner, repo, ok := checkedRepositoryPath(c, provider, connection, owner, repo)
	if !ok {
		return
	}

	content, err := provider.GetFileContent(c.Request.Context(), connection, owner, repo, path, ref)
	if err != nil {
		if !apierror.WriteVCSRefusal(c, err) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", fmt.Sprintf("getting file content: %v", err))
		}
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[VCSFileAttributes]{
		ID:         path,
		Type:       "vcs-files",
		Attributes: VCSFileAttributes{Content: &content, Ref: &ref},
	})
}

// ListYamlFiles lists all .yaml and .yml files in a repository
// GET /api/v2/vcs-connections/:id/repositories/:owner/:repo/yaml-files
func (h *VCSConnectionHandlerV2) ListYamlFiles(c *gin.Context) {
	connection, _ := h.readableConnection(c)
	if connection == nil || !apierror.AllowVCSFileBrowsing(c, connection) {
		return
	}

	owner := c.Param("owner")
	repo := c.Param("repo")
	ref := c.Query("ref")

	provider := h.getProvider(c, connection)
	if provider == nil {
		return
	}

	owner, repo, ok := checkedRepositoryPath(c, provider, connection, owner, repo)
	if !ok {
		return
	}

	files, err := provider.ListFiles(c.Request.Context(), connection, owner, repo, ref, []string{".yaml", ".yml"})
	if err != nil {
		if !apierror.WriteVCSRefusal(c, err) {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("listing YAML files: %v", err))
		}
		return
	}

	writeVCSFiles(c, files)
}

// ListInventoryFiles lists the inventory candidate files in a repository: the
// .ini, .yaml, .yml and .json files outside conventional non-inventory
// locations (playbooks, roles, group_vars/host_vars, CI and tooling files), see
// ansiblefiles.Inventories. The optional path query parameter scopes the
// listing to a repository directory.
// GET /api/v2/vcs-connections/:id/repositories/:owner/:repo/inventory-files?ref=&path=
func (h *VCSConnectionHandlerV2) ListInventoryFiles(c *gin.Context) {
	connection, _ := h.readableConnection(c)
	if connection == nil || !apierror.AllowVCSFileBrowsing(c, connection) {
		return
	}

	owner := c.Param("owner")
	repo := c.Param("repo")
	ref := c.Query("ref")

	provider := h.getProvider(c, connection)
	if provider == nil {
		return
	}

	owner, repo, ok := checkedRepositoryPath(c, provider, connection, owner, repo)
	if !ok {
		return
	}

	files, err := listInventoryCandidates(c.Request.Context(), provider, connection, owner, repo, ref, c.Query("path"))
	if err != nil {
		if !apierror.WriteVCSRefusal(c, err) {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("listing inventory files: %v", err))
		}
		return
	}

	writeVCSFiles(c, files)
}

// inventoryExtensions are the file types ansible-inventory parses through its
// ini and yaml plugins (the yaml plugin also reads .json).
var inventoryExtensions = []string{".ini", ".yaml", ".yml", ".json"}

// fileLister is the part of a VCS provider the inventory listing needs.
type fileLister interface {
	ListFiles(ctx context.Context, conn *models.VCSConnection, owner, repo, ref string, extensions []string) ([]string, error)
}

// listInventoryCandidates lists a repository's inventory-extension files and
// narrows them to inventory candidates under scopePath.
func listInventoryCandidates(ctx context.Context, lister fileLister, conn *models.VCSConnection, owner, repo, ref, scopePath string) ([]string, error) {
	files, err := lister.ListFiles(ctx, conn, owner, repo, ref, inventoryExtensions)
	if err != nil {
		return nil, err
	}
	candidates := ansiblefiles.Inventories(files, scopePath)
	if candidates == nil {
		// Encode an empty listing as [] rather than null.
		candidates = []string{}
	}
	return candidates, nil
}

// writeVCSFiles answers a file listing: a vcs-files resource per path, with the block for a
// provider listing that does not page (the provider returns the tree whole, or truncates it
// without saying by how much).
func writeVCSFiles(c *gin.Context, files []string) {
	data := make([]jsonapi.Resource[VCSFileAttributes], 0, len(files))
	for _, f := range files {
		data = append(data, jsonapi.Resource[VCSFileAttributes]{ID: f, Type: "vcs-files"})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewProviderListMeta(len(files)))
}
