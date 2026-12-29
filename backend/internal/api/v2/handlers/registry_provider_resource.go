// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// RegistryProviderResourceHandler implements the tfe_registry_provider resource, TFE-compatible
// with terraform-provider-tfe / go-tfe RegistryProviders. It manages the provider *shell*
// (name + namespace + registry_name); versions and platforms are published separately (see
// RegistryProviderPublishingHandler). The wire surface mirrors go-tfe: JSON:API type
// "registry-providers", kebab-case attributes, addressed by the composite
// {organization}/{registry_name}/{namespace}/{name}.
type RegistryProviderResourceHandler struct {
	providerRepo *repository.ProviderRepository
	versionRepo  *repository.ProviderVersionRepository
	orgRepo      *repository.OrganizationRepository
	authService  *auth.Service
	rbacService  *rbac.Service
}

func NewRegistryProviderResourceHandler(
	providerRepo *repository.ProviderRepository,
	versionRepo *repository.ProviderVersionRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
) *RegistryProviderResourceHandler {
	return &RegistryProviderResourceHandler{
		providerRepo: providerRepo,
		versionRepo:  versionRepo,
		orgRepo:      orgRepo,
		authService:  authService,
		rbacService:  rbacService,
	}
}

// requireManageProviders authorizes the caller to manage the org's provider
// registry (create/delete providers, publish binaries). AUD-103. Returns false and
// writes the error when unauthorized.
func (h *RegistryProviderResourceHandler) requireManageProviders(c *gin.Context, orgID uuid.UUID, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		regProvErr(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	ok, err := h.rbacService.CheckOrgManageProviders(c.Request.Context(), user.ID, orgID)
	if err != nil || !ok {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, "You do not have permission to manage this organization's registry", missing)
		return false
	}
	return true
}

// requireMember authorizes the caller as a member of the org (provider reads). AUD-103.
func (h *RegistryProviderResourceHandler) requireMember(c *gin.Context, orgID uuid.UUID, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		regProvErr(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, orgID)
	if err != nil || !inOrg {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, "You are not a member of this organization", missing)
		return false
	}
	return true
}

const registryProviderType = "registry-providers"

const maxRegistryProviderPart = 64

var registryProviderPartRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

var privateProviderNamespaceRE = regexp.MustCompile(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$`)

func regProvErr(c *gin.Context, status int, title, detail string) {
	jsonapi.WriteError(c, status, title, detail)
}

// formatRegistryProviderResponse renders a provider as a go-tfe-compatible JSON:API resource.
func formatRegistryProviderResponse(p *models.Provider) jsonapi.Resource[RegistryProviderAttributes] {
	return jsonapi.Resource[RegistryProviderAttributes]{
		ID:   p.ID.String(),
		Type: registryProviderType,
		Attributes: RegistryProviderAttributes{
			Name:         p.Name,
			Namespace:    p.Namespace,
			RegistryName: p.RegistryName,
			CreatedAt:    jsonapi.FormatTime(p.CreatedAt),
			UpdatedAt:    jsonapi.FormatTime(p.UpdatedAt),
			Permissions:  RegistryProviderPermissions{CanDelete: true},
		},
		Relationships: WorkspaceOnlyRelationshipsNamed{
			Organization: jsonapi.ToOne(p.Organization.Name, "organizations"),
		},
	}
}

// CreateProvider handles POST /api/v2/organizations/:name/registry-providers.
// Body: { data: { type: "registry-providers", attributes: { name, namespace, registry-name } } }.
func (h *RegistryProviderResourceHandler) CreateProvider(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		regProvErr(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		regProvErr(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	if !h.requireManageProviders(c, org.ID, "Organization not found") {
		return
	}

	var req struct {
		Data struct {
			Type       string `json:"type"`
			Attributes struct {
				Name         string `json:"name"`
				Namespace    string `json:"namespace"`
				RegistryName string `json:"registry-name"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		regProvErr(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	name := req.Data.Attributes.Name
	if name == "" {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "name is required")
		return
	}
	if strings.HasPrefix(name, "terraform-") {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must not start with terraform-")
		return
	}
	if len(name) > maxRegistryProviderPart || !registryProviderPartRE.MatchString(name) {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			fmt.Sprintf("name must be 1 to %d lowercase letters, digits and single dashes, and may not start or end with a dash", maxRegistryProviderPart))
		return
	}

	registryName := req.Data.Attributes.RegistryName
	if registryName == "" {
		registryName = "private"
	}
	if registryName != "private" && registryName != "public" {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "registry-name must be 'private' or 'public'")
		return
	}

	// Namespace rules mirror the provider: private providers are namespaced by their org (the
	// client omits namespace); public providers require an explicit upstream namespace.
	requestedNamespace := req.Data.Attributes.Namespace
	namespace := requestedNamespace
	namespacePattern := registryProviderPartRE
	namespaceLetters := "lowercase letters"
	switch registryName {
	case "private":
		namespace = org.Name
		namespacePattern = privateProviderNamespaceRE
		namespaceLetters = "letters"
	case "public":
		if namespace == "" {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "namespace", "namespace is required for public registry providers")
			return
		}
	}
	if len(namespace) > maxRegistryProviderPart || !namespacePattern.MatchString(namespace) {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "namespace",
			fmt.Sprintf("namespace must be 1 to %d %s, digits and single dashes, and may not start or end with a dash", maxRegistryProviderPart, namespaceLetters))
		return
	}
	if registryName == "private" && requestedNamespace != "" &&
		(!privateProviderNamespaceRE.MatchString(requestedNamespace) || !strings.EqualFold(requestedNamespace, namespace)) {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "namespace",
			"omit the private namespace or use the organization name in either case")
		return
	}

	provider := &models.Provider{
		OrganizationID: org.ID,
		Name:           name,
		RegistryName:   registryName,
		Namespace:      namespace,
		PublishedBy:    user.ID,
	}
	if err := h.providerRepo.WithContext(c.Request.Context()).Create(provider); err != nil {
		if repository.IsUniqueViolation(err) {
			detail := fmt.Sprintf("provider %s/%s/%s already exists", registryName, namespace, name)
			if registryName == "private" {
				detail = fmt.Sprintf("a private provider named %s already exists in this organization", name)
			}
			regProvErr(c, http.StatusConflict, jsonapi.TitleConflict, detail)
			return
		}
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	provider.Organization = *org

	jsonapi.WriteDocument(c, http.StatusCreated, formatRegistryProviderResponse(provider))
}

// ListProviders handles GET /api/v2/organizations/:name/registry-providers?filter[registry_name]=private.
func (h *RegistryProviderResourceHandler) ListProviders(c *gin.Context) {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		regProvErr(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	if !h.requireMember(c, org.ID, "Organization not found") {
		return
	}

	registryName := c.Query("filter[registry_name]")
	// This one caps rows, so it cannot use NewFullPageMeta - stating a total equal to the rows
	// returned would claim an organization has exactly 100 providers when it has more. The
	// repository already counts the full set and this call was discarding it.
	//
	// Honouring page[number] is not optional once the true total is reported. A cap plus an
	// honest total means total-pages can exceed 1, and a client that then asks for page 2 must
	// get page 2: serving page 1 again is how the inventory-sources listing ended up returning
	// every row twice (#761). Either both, or neither.
	page, perPage := jsonapi.PageParams(c, 100, 100)
	providers, total, err := h.providerRepo.ListByOrganization(org.ID, registryName, perPage, jsonapi.Offset(page, perPage))
	if err != nil {
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	data := make([]jsonapi.Resource[RegistryProviderAttributes], 0, len(providers))
	for i := range providers {
		data = append(data, formatRegistryProviderResponse(&providers[i]))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetProvider handles GET /api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name.
func (h *RegistryProviderResourceHandler) GetProvider(c *gin.Context) {
	provider, ok := h.resolveComposite(c)
	if !ok {
		return
	}
	if !h.requireMember(c, provider.OrganizationID, "Registry provider not found") {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatRegistryProviderResponse(provider))
}

// DeleteProvider handles DELETE /api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name.
func (h *RegistryProviderResourceHandler) DeleteProvider(c *gin.Context) {
	provider, ok := h.resolveComposite(c)
	if !ok {
		return
	}
	if !h.requireManageProviders(c, provider.OrganizationID, "Registry provider not found") {
		return
	}
	if err := h.providerRepo.WithContext(c.Request.Context()).Delete(provider.ID); err != nil {
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	c.Status(http.StatusNoContent)
}

// GetProviderByID handles GET /api/v2/registry-providers/:id (go-tfe read-by-id form).
func (h *RegistryProviderResourceHandler) GetProviderByID(c *gin.Context) {
	provider, ok := h.resolveByID(c)
	if !ok {
		return
	}
	if !h.requireMember(c, provider.OrganizationID, "Registry provider not found") {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, formatRegistryProviderResponse(provider))
}

// DeleteProviderByID handles DELETE /api/v2/registry-providers/:id.
func (h *RegistryProviderResourceHandler) DeleteProviderByID(c *gin.Context) {
	provider, ok := h.resolveByID(c)
	if !ok {
		return
	}
	if !h.requireManageProviders(c, provider.OrganizationID, "Registry provider not found") {
		return
	}
	if err := h.providerRepo.WithContext(c.Request.Context()).Delete(provider.ID); err != nil {
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	c.Status(http.StatusNoContent)
}

// resolveComposite authenticates, resolves the org from :name, and loads the provider by the
// composite :registry_name/:namespace/:provider_name. Writes the error response on failure.
func (h *RegistryProviderResourceHandler) resolveComposite(c *gin.Context) (*models.Provider, bool) {
	if _, err := h.authService.GetUserFromContext(c); err != nil {
		regProvErr(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		regProvErr(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil, false
	}
	provider, err := h.providerRepo.WithContext(c.Request.Context()).GetSummaryByComposite(org.ID, c.Param("registry_name"), c.Param("namespace"), c.Param("provider_name"))
	if err != nil {
		regProvErr(c, http.StatusNotFound, "Not Found", "Registry provider not found")
		return nil, false
	}
	return provider, true
}

// resolveByID authenticates and loads the provider by its UUID (:id).
func (h *RegistryProviderResourceHandler) resolveByID(c *gin.Context) (*models.Provider, bool) {
	if _, err := h.authService.GetUserFromContext(c); err != nil {
		regProvErr(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		regProvErr(c, http.StatusNotFound, "Not Found", "Registry provider not found")
		return nil, false
	}
	provider, err := h.providerRepo.GetByID(id)
	if err != nil {
		regProvErr(c, http.StatusNotFound, "Not Found", "Registry provider not found")
		return nil, false
	}
	return provider, true
}
