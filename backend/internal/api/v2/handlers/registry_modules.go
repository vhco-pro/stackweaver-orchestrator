// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/download"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type RegistryModuleHandler struct {
	moduleService *registry.ModuleService
	authService   *auth.Service
	orgRepo       *repository.OrganizationRepository
	orgResolver   middleware.OrgResolver
}

func NewRegistryModuleHandler(moduleService *registry.ModuleService, authService *auth.Service, orgRepo *repository.OrganizationRepository, orgResolver middleware.OrgResolver) *RegistryModuleHandler {
	return &RegistryModuleHandler{
		moduleService: moduleService,
		authService:   authService,
		orgRepo:       orgRepo,
		orgResolver:   orgResolver,
	}
}

// ListModules handles GET /v1/modules
// Query params: offset, limit, provider, verified, namespace (optional in path)
func (h *RegistryModuleHandler) ListModules(c *gin.Context) {
	namespace := c.Param("namespace") // Optional path parameter
	provider := c.Query("provider")
	verifiedStr := c.Query("verified")

	var verified *bool
	if verifiedStr != "" {
		v := verifiedStr == "true"
		verified = &v
	}

	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	offset = min(max(offset, 0), math.MaxInt32)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "15"))
	if limit > 100 {
		limit = 100 // Max limit
	}
	if limit < 1 {
		limit = 15 // Default limit
	}

	modules, total, err := h.listVisible(c, namespace, provider, "", verified, limit, offset)
	if err != nil {
		jsonapi.WriteRegistryLookupError(c, err, "module not found", "failed to list modules")
		return
	}

	// Format response according to Terraform Registry API spec
	response := RegistryModuleListResponse{
		Meta:    RegistryListMeta{Limit: limit, CurrentOffset: offset},
		Modules: formatModules(modules),
	}
	if int64(offset+limit) < total {
		response.Meta.NextOffset = offset + limit
		response.Meta.NextURL = buildNextURL(c, offset+limit, limit, provider, verified)
	}

	c.JSON(http.StatusOK, response)
}

// SearchModules handles GET /v1/modules/search
func (h *RegistryModuleHandler) SearchModules(c *gin.Context) {
	query := c.Query("q")
	if query == "" {
		jsonapi.WriteRegistryError(c, http.StatusBadRequest, "query parameter 'q' is required")
		return
	}

	namespace := c.Query("namespace")
	provider := c.Query("provider")
	verifiedStr := c.Query("verified")

	var verified *bool
	if verifiedStr != "" {
		v := verifiedStr == "true"
		verified = &v
	}

	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	offset = min(max(offset, 0), math.MaxInt32)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "15"))
	if limit > 100 {
		limit = 100
	}
	if limit < 1 {
		limit = 15
	}

	modules, total, err := h.listVisible(c, namespace, provider, query, verified, limit, offset)
	if err != nil {
		jsonapi.WriteRegistryLookupError(c, err, "module not found", "failed to list modules")
		return
	}

	response := RegistryModuleListResponse{
		Meta:    RegistryListMeta{Limit: limit, CurrentOffset: offset},
		Modules: formatModules(modules),
	}
	if int64(offset+limit) < total {
		response.Meta.NextOffset = offset + limit
		response.Meta.NextURL = buildSearchNextURL(query, offset+limit, limit, namespace, provider, verified)
	}

	c.JSON(http.StatusOK, response)
}

// GetModuleVersions handles GET /v1/modules/:namespace/:name/:provider/versions
func (h *RegistryModuleHandler) GetModuleVersions(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")
	provider := c.Param("provider")

	module, err := h.moduleService.GetModule(namespace, name, provider)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !authorizeRegistryRead(c, h.authService, h.orgRepo, h.orgResolver, module.OrganizationID, false) {
		return
	}

	versions, err := h.moduleService.GetModuleVersions(namespace, name, provider)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Module not found")
		return
	}

	// Format according to Terraform Registry API spec
	versionList := make([]ModuleVersionEntry, 0, len(versions))
	for _, v := range versions {
		submodules := []ModuleVersionSubmodule{}
		stored, _ := v.Submodules["submodules"].([]any)
		for _, sm := range stored {
			if submodule, ok := sm.(map[string]any); ok {
				if path, ok := submodule["path"].(string); ok {
					submodules = append(submodules, ModuleVersionSubmodule{Path: path, Providers: []struct{}{}, Dependencies: []struct{}{}})
				}
			}
		}

		versionList = append(versionList, ModuleVersionEntry{
			Version:    v.Version,
			Submodules: submodules,
		})
	}

	c.JSON(http.StatusOK, ModuleVersionsResponse{
		Modules: []ModuleVersionsEntry{{
			Source:   "", // Will be populated from module source
			Versions: versionList,
		}},
	})
}

// GetModule handles GET /v1/modules/:namespace/:name/:provider (latest version)
func (h *RegistryModuleHandler) GetModule(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")
	provider := c.Param("provider")

	module, err := h.moduleService.GetModule(namespace, name, provider)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	// AUD-123: every module belongs to an org's private registry - gate on membership.
	if !authorizeRegistryRead(c, h.authService, h.orgRepo, h.orgResolver, module.OrganizationID, false) {
		return
	}

	latestVersion, err := h.moduleService.GetLatestVersion(namespace, name, provider)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "No versions found for this module")
		return
	}

	response := formatModuleDetail(module, latestVersion)
	c.JSON(http.StatusOK, response)
}

// GetModuleVersion handles GET /v1/modules/:namespace/:name/:provider/:version
func (h *RegistryModuleHandler) GetModuleVersion(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")
	provider := c.Param("provider")
	version := c.Param("version")

	module, err := h.moduleService.GetModule(namespace, name, provider)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !authorizeRegistryRead(c, h.authService, h.orgRepo, h.orgResolver, module.OrganizationID, false) {
		return
	}

	moduleVersion, err := h.moduleService.GetModuleVersion(namespace, name, provider, version)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Module version not found")
		return
	}

	response := formatModuleDetail(module, moduleVersion)
	c.JSON(http.StatusOK, response)
}

// DownloadModule handles GET /v1/modules/:namespace/:name/:provider/:version/download
// and GET /v1/modules/:namespace/:name/:provider/download (latest version)
func (h *RegistryModuleHandler) DownloadModule(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")
	provider := c.Param("provider")
	version := c.Param("version")

	module, err := h.moduleService.GetModule(namespace, name, provider)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !authorizeRegistryRead(c, h.authService, h.orgRepo, h.orgResolver, module.OrganizationID, false) {
		return
	}

	// If version is empty, get latest version
	if version == "" {
		latestVersion, err := h.moduleService.GetLatestVersion(namespace, name, provider)
		if err != nil {
			jsonapi.WriteRegistryError(c, http.StatusNotFound, "Module or version not found")
			return
		}
		version = latestVersion.Version
	}

	published, err := h.moduleService.GetModuleVersion(namespace, name, provider, version)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Module version not available for download")
		return
	}

	// Track download asynchronously. AUD-062: capture request-derived values before the goroutine -
	// gin pools and reuses *gin.Context after the handler returns, so reading c inside the goroutine
	// is a data race.
	ipAddress := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")
	go func() {
		moduleVersion, err := h.moduleService.GetModuleVersion(namespace, name, provider, version)
		if err == nil {
			_ = h.moduleService.TrackDownload(moduleVersion.ID, ipAddress, userAgent)
		}
	}()

	// The registry protocol answers 204 with the package location in X-Terraform-Get. The location
	// is this host's archive endpoint, not object storage: a job reaches the registry host, and the
	// storage endpoint is often private to the platform. It is a path on the host, which the client
	// resolves against the URL it reached the registry on, so no proxy header has to name the
	// scheme or host. OpenTofu and Terraform fetch the location without registry credentials, so
	// it carries a short-lived capability token for this one publication of the version, minted
	// only for a caller who passed the read check above.
	location := fmt.Sprintf("/v1/modules/%s/%s/%s/%s/archive.tar.gz", namespace, name, provider, version)
	if tok := mintArtifactToken(moduleArchiveScope(namespace, name, provider, version, published.ID)); tok != "" {
		location += "?token=" + tok
	}
	c.Header("X-Terraform-Get", location)
	c.Status(http.StatusNoContent)
}

// moduleArchiveScope is the capability scope of the archive of one publication of a module
// version. The publication is the version's stored row: a version that is deleted and published
// again at the same address is another publication, which a token issued for the first does not
// open. Its prefix keeps a provider version's token from ever opening a module.
func moduleArchiveScope(namespace, name, provider, version string, publication uuid.UUID) string {
	return fmt.Sprintf("module/%s/%s/%s/%s/%s", namespace, name, provider, version, publication)
}

// DownloadModuleArchive streams a module version's tarball:
// GET /v1/modules/:namespace/:name/:provider/:version/archive.tar.gz. A capability token minted by
// DownloadModule opens it, as does the read access DownloadModule checks.
func (h *RegistryModuleHandler) DownloadModuleArchive(c *gin.Context) {
	namespace, name, provider, version := c.Param("namespace"), c.Param("name"), c.Param("provider"), c.Param("version")
	module, err := h.moduleService.GetModule(namespace, name, provider)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	// The row that authorizes the fetch is the row whose archive is then opened: a token opens the
	// publication it was issued for, and nothing once that publication is gone.
	published, err := h.moduleService.GetModuleVersion(namespace, name, provider, version)
	if err != nil {
		published = nil
	}
	if (published == nil || !verifyArtifactToken(c.Query("token"), moduleArchiveScope(namespace, name, provider, version, published.ID))) &&
		!authorizeRegistryRead(c, h.authService, h.orgRepo, h.orgResolver, module.OrganizationID, false) {
		return
	}
	if published == nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Module version not available for download")
		return
	}
	archive, err := h.moduleService.OpenArchiveOf(c.Request.Context(), published)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Module version not available for download")
		return
	}
	defer func() {
		if cerr := archive.Close(); cerr != nil {
			logger.Warnf("Failed to close the archive of %s/%s/%s %s: %v", namespace, name, provider, version, cerr)
		}
	}()
	c.Header("Content-Type", "application/gzip")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name+"-"+version+".tar.gz"))
	c.Status(http.StatusOK)
	download.Stream(c, fmt.Sprintf("the archive of %s/%s/%s %s", namespace, name, provider, version), archive)
}

// GetModuleDownloadsSummary handles GET /v2/modules/:namespace/:name/:provider/downloads/summary
func (h *RegistryModuleHandler) GetModuleDownloadsSummary(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")
	provider := c.Param("provider")

	module, err := h.moduleService.GetModule(namespace, name, provider)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !authorizeRegistryRead(c, h.authService, h.orgRepo, h.orgResolver, module.OrganizationID, false) {
		return
	}

	latestVersion, err := h.moduleService.GetLatestVersion(namespace, name, provider)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "No versions found for this module")
		return
	}

	stats, err := h.moduleService.GetDownloadStats(latestVersion.ID)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusInternalServerError, "Failed to get download statistics")
		return
	}

	// Format according to Terraform Registry v2 API spec
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[ModuleDownloadsSummaryAttributes]{
		ID:   latestVersion.ID.String(),
		Type: "module-downloads-summary",
		Attributes: ModuleDownloadsSummaryAttributes{
			Week:  stats["week"],
			Month: stats["month"],
			Year:  stats["year"],
			Total: stats["total"],
		},
	})
}

// listVisible lists the modules of a namespace (or of all) that the caller may see: those of the
// organizations registryAccessibleOrgs grants, since every module is private to its organization
// (AUD-123). The count and the page come from that same set, and a namespace that does not exist
// answers as one the caller cannot see: with nothing.
func (h *RegistryModuleHandler) listVisible(c *gin.Context, namespace, provider, query string, verified *bool, limit, offset int) ([]models.Module, int64, error) {
	// Before the namespace, so that a failed lookup answers the same whether or not it exists.
	accessible, err := registryAccessibleOrgs(c, h.authService, h.orgRepo, h.orgResolver)
	if err != nil {
		return nil, 0, err
	}
	f, err := h.moduleService.ModuleFilter(namespace, provider, query, verified)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	return h.moduleService.ListVisibleModules(f, accessible, limit, offset)
}

// Helper functions

func formatModules(modules []models.Module) []RegistryModuleSummary {
	result := make([]RegistryModuleSummary, 0, len(modules))
	for _, m := range modules {
		// Get latest version for each module
		var latestVersion string
		var publishedAt time.Time
		var downloads int

		if len(m.Versions) > 0 {
			latestVersion = m.Versions[0].Version
			publishedAt = m.Versions[0].PublishedAt
			downloads = m.Versions[0].Downloads
		}

		moduleID := m.Organization.Name + "/" + m.Name + "/" + m.Provider
		if latestVersion != "" {
			moduleID += "/" + latestVersion
		}

		result = append(result, RegistryModuleSummary{
			ID:          moduleID,
			Namespace:   m.Organization.Name,
			Name:        m.Name,
			Version:     latestVersion,
			Provider:    m.Provider,
			Description: m.Description,
			Source:      m.Source,
			PublishedAt: jsonapi.FormatTime(publishedAt),
			Downloads:   downloads,
			Verified:    m.Verified,
		})
	}
	return result
}

func formatModuleDetail(module *models.Module, version *models.ModuleVersion) RegistryModuleDetail {
	// Get all versions for this module
	allVersions := make([]string, 0, len(module.Versions))
	for _, v := range module.Versions {
		allVersions = append(allVersions, v.Version)
	}

	// The parsed-config projections below shape the stored parse blobs, whose inner values are
	// arbitrary JSON from the module's own configuration - hence the any-typed members.
	inputs := []RegistryModuleInput{}
	if version.Inputs != nil {
		if inputsList, ok := version.Inputs["inputs"].([]interface{}); ok {
			for _, input := range inputsList {
				if inputMap, ok := input.(map[string]interface{}); ok {
					inputs = append(inputs, RegistryModuleInput{
						Name:        inputMap["name"],
						Description: inputMap["description"],
						Default:     inputMap["default"],
						Type:        inputMap["type"],
					})
				}
			}
		}
	}

	outputs := []RegistryModuleOutput{}
	if version.Outputs != nil {
		if outputsList, ok := version.Outputs["outputs"].([]interface{}); ok {
			for _, output := range outputsList {
				if outputMap, ok := output.(map[string]interface{}); ok {
					outputs = append(outputs, RegistryModuleOutput{
						Name:        outputMap["name"],
						Description: outputMap["description"],
					})
				}
			}
		}
	}

	resources := []RegistryModuleResource{}
	if version.Resources != nil {
		if resourcesList, ok := version.Resources["resources"].([]interface{}); ok {
			for _, resource := range resourcesList {
				if resourceMap, ok := resource.(map[string]interface{}); ok {
					resources = append(resources, RegistryModuleResource{
						Name: resourceMap["name"],
						Type: resourceMap["type"],
					})
				}
			}
		}
	}

	submodules := []RegistryModuleSubmodule{}
	if version.Submodules != nil {
		if submodsList, ok := version.Submodules["submodules"].([]interface{}); ok {
			for _, submod := range submodsList {
				if submodMap, ok := submod.(map[string]interface{}); ok {
					submodReadme := ""
					if readmeVal, ok := submodMap["readme"].(string); ok {
						submodReadme = readmeVal // raw markdown for frontend Shiki rendering
					}
					submodules = append(submodules, RegistryModuleSubmodule{
						Path:    submodMap["path"],
						Readme:  submodReadme,
						Empty:   submodMap["empty"],
						Inputs:  submodMap["inputs"],
						Outputs: submodMap["outputs"],
					})
				}
			}
		}
	}

	return RegistryModuleDetail{
		RegistryModuleSummary: RegistryModuleSummary{
			ID:          formatModuleIDWithVersion(module, version),
			Namespace:   module.Organization.Name,
			Name:        module.Name,
			Version:     version.Version,
			Provider:    module.Provider,
			Description: module.Description,
			Source:      module.Source,
			PublishedAt: jsonapi.FormatTime(version.PublishedAt),
			Downloads:   version.Downloads,
			Verified:    module.Verified,
		},
		Root: RegistryModuleRoot{
			Readme:       version.Readme, // raw markdown for frontend Shiki rendering
			Inputs:       inputs,
			Outputs:      outputs,
			Dependencies: []struct{}{}, // TODO: parse from version.Dependencies
			Resources:    resources,
		},
		Submodules: submodules,
		Providers:  []string{module.Provider}, // TODO: extract from dependencies
		Versions:   allVersions,
	}
}

// func formatModuleID(module models.Module) string {
// 	latestVersion := ""
// 	if len(module.Versions) > 0 {
// 		latestVersion = module.Versions[0].Version
// 	}
// 	if latestVersion == "" {
// 		return module.Organization.Name + "/" + module.Name + "/" + module.Provider
// 	}
// 	return formatModuleIDWithVersion(&module, &module.Versions[0])
// }

func formatModuleIDWithVersion(module *models.Module, version *models.ModuleVersion) string {
	return module.Organization.Name + "/" + module.Name + "/" + module.Provider + "/" + version.Version
}

func buildNextURL(c *gin.Context, offset, limit int, provider string, verified *bool) string {
	path := "/v1/modules"
	if namespace := c.Param("namespace"); namespace != "" {
		path += "/" + url.PathEscape(namespace)
	}
	return path + "?" + pageQuery(offset, limit, provider, verified).Encode()
}

func buildSearchNextURL(query string, offset, limit int, namespace, provider string, verified *bool) string {
	q := pageQuery(offset, limit, provider, verified)
	q.Set("q", query)
	if namespace != "" {
		q.Set("namespace", namespace)
	}
	return "/v1/modules/search?" + q.Encode()
}

// pageQuery is the part of a next-page link a list and a search share.
func pageQuery(offset, limit int, provider string, verified *bool) url.Values {
	q := url.Values{"offset": {strconv.Itoa(offset)}, "limit": {strconv.Itoa(limit)}}
	if provider != "" {
		q.Set("provider", provider)
	}
	if verified != nil {
		q.Set("verified", strconv.FormatBool(*verified))
	}
	return q
}

// markdownToHTML converts markdown text to HTML with proper formatting
// func markdownToHTML(markdownText string) string {
// 	if markdownText == "" {
// 		return ""
// 	}

// 	// Configure parser with comprehensive extensions
// 	// CommonExtensions includes: tables, fenced code, autolinks, strikethrough, etc.
// 	extensions := parser.CommonExtensions | parser.AutoHeadingIDs | parser.NoEmptyLineBeforeBlock
// 	p := parser.NewWithExtensions(extensions)

// 	// Parse markdown
// 	doc := p.Parse([]byte(markdownText))

// 	// Configure HTML renderer with comprehensive flags
// 	// CommonFlags includes: UseXHTML, Smartypants, SmartypantsFractions, etc.
// 	htmlFlags := html.CommonFlags | html.HrefTargetBlank
// 	opts := html.RendererOptions{
// 		Flags: htmlFlags,
// 	}
// 	renderer := html.NewRenderer(opts)

// 	// Render to HTML
// 	htmlBytes := markdown.Render(doc, renderer)
// 	htmlStr := string(htmlBytes)

// 	// Wrap in a container div with proper classes for styling
// 	// This ensures proper spacing and formatting even without Tailwind Typography
// 	return "<div class=\"markdown-content\">" + htmlStr + "</div>"
// }
