// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/urlredact"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/tofu"
	"gorm.io/gorm"
)

// AdminTofuVersionsHandler handles the /admin/terraform-versions endpoints.
//
// The route and payload keep TFE's "terraform" naming because that is the contract
// terraform-provider-tfe speaks; the versions served are OpenTofu releases. The catalogue is
// install-wide, so every route is reserved to a platform administrator (platformadmin.Service,
// #132) and answers 404 to everyone else, as TFE answers a caller who is not a site administrator.
// TFE API docs: https://developer.hashicorp.com/terraform/enterprise/api-docs/admin/terraform-versions
type AdminTofuVersionsHandler struct {
	db     *gorm.DB
	admins *platformadmin.Service
}

// NewAdminTofuVersionsHandler creates a new handler. A nil admins refuses every admin route.
func NewAdminTofuVersionsHandler(db *gorm.DB, admins *platformadmin.Service) *AdminTofuVersionsHandler {
	return &AdminTofuVersionsHandler{db: db, admins: admins}
}

// requirePlatformAdmin gates an admin route on the platform administrator check.
func (h *AdminTofuVersionsHandler) requirePlatformAdmin(c *gin.Context) bool {
	if h.admins == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Not Found")
		return false
	}
	_, ok := h.admins.Require(c)
	return ok
}

// List all terraform versions.
// GET /api/v2/admin/terraform-versions
func (h *AdminTofuVersionsHandler) List(c *gin.Context) {
	if !h.requirePlatformAdmin(c) {
		return
	}

	var versions []models.TofuVersion

	// Order by semantic version: split into major.minor.patch numeric parts for proper sorting
	// e.g. 1.13.0 > 1.9.8 > 1.5.0 (not lexicographic where 1.9 > 1.13)
	query := h.db.WithContext(c.Request.Context()).Model(&models.TofuVersion{}).Order(`
		CAST(split_part(regexp_replace(version, '-.*$', ''), '.', 1) AS INTEGER) DESC,
		CAST(split_part(regexp_replace(version, '-.*$', ''), '.', 2) AS INTEGER) DESC,
		CAST(split_part(regexp_replace(version, '-.*$', ''), '.', 3) AS INTEGER) DESC,
		version DESC
	`)

	// filter[version] - exact match (takes precedence)
	if filter := c.Query("filter[version]"); filter != "" {
		query = query.Where("version = ?", filter)
	} else if search := c.Query("search[version]"); search != "" {
		// search[version] - partial match
		query = query.Where("version LIKE ?", "%"+search+"%")
	}

	// Only show enabled versions unless admin explicitly asks
	// (TFE shows all but we default to enabled for usability)

	// Pagination
	page := 1
	pageSize := 20
	if p := c.Query("page[number]"); p != "" {
		if _, err := fmt.Sscanf(p, "%d", &page); err != nil || page < 1 {
			page = 1
		}
	}
	if ps := c.Query("page[size]"); ps != "" {
		if _, err := fmt.Sscanf(ps, "%d", &pageSize); err != nil || pageSize < 1 {
			pageSize = 20
		}
		if pageSize > 100 {
			pageSize = 100
		}
	}

	var totalCount int64
	if err := query.Count(&totalCount).Error; err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, jsonapi.TitleInternal)
		return
	}

	offset := (page - 1) * pageSize
	if err := query.Offset(offset).Limit(pageSize).Find(&versions).Error; err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, jsonapi.TitleInternal)
		return
	}

	// Compute live workspace usage counts for the fetched page.
	type usageRow struct {
		TofuVersion string
		Count       int
	}
	versionStrings := make([]string, 0, len(versions))
	for _, v := range versions {
		versionStrings = append(versionStrings, v.Version)
	}
	usageCounts := make(map[string]int)
	if len(versionStrings) > 0 {
		var rows []usageRow
		h.db.Model(&models.Workspace{}).
			Select("tofu_version, COUNT(*) AS count").
			Where("tofu_version IN ?", versionStrings).
			Group("tofu_version").
			Scan(&rows)
		for _, r := range rows {
			usageCounts[r.TofuVersion] = r.Count
		}
	}

	// Format as JSON:API
	data := make([]jsonapi.Resource[TofuVersionAttributes], 0, len(versions))
	for _, v := range versions {
		v.Usage = usageCounts[v.Version]
		data = append(data, formatTerraformVersion(&v))
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, h.listMeta(jsonapi.NewPaginationMeta(page, pageSize, totalCount)))
}

// Read a single terraform version by ID.
// GET /api/v2/admin/terraform-versions/:id
func (h *AdminTofuVersionsHandler) Read(c *gin.Context) {
	if !h.requirePlatformAdmin(c) {
		return
	}

	id := c.Param("id")

	var version models.TofuVersion
	if err := h.db.First(&version, "id = ?", id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Terraform version not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatTerraformVersion(&version))
}

type createTerraformVersionRequest struct {
	Data struct {
		Type       string `json:"type"`
		Attributes struct {
			Version          string                 `json:"version"`
			URL              string                 `json:"url,omitempty"`
			Sha              string                 `json:"sha,omitempty"`
			Deprecated       *bool                  `json:"deprecated,omitempty"`
			DeprecatedReason *string                `json:"deprecated-reason,omitempty"`
			Official         *bool                  `json:"official,omitempty"`
			Enabled          *bool                  `json:"enabled,omitempty"`
			Beta             *bool                  `json:"beta,omitempty"`
			Archs            []terraformVersionArch `json:"archs,omitempty"`
		} `json:"attributes"`
	} `json:"data"`
}

type terraformVersionArch struct {
	URL  string `json:"url"`
	Sha  string `json:"sha"`
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

// Create a terraform version.
// POST /api/v2/admin/terraform-versions
func (h *AdminTofuVersionsHandler) Create(c *gin.Context) {
	if !h.requirePlatformAdmin(c) {
		return
	}

	var req createTerraformVersionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid request", err.Error())
		return
	}

	if req.Data.Attributes.Version == "" {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnprocessableEntity, "version is required")
		return
	}

	// Determine URL and SHA from archs or top-level fields
	url, sha := req.Data.Attributes.URL, req.Data.Attributes.Sha
	validArchs := filterValidArchs(req.Data.Attributes.Archs)
	if len(validArchs) > 0 {
		// Use first matching arch for linux/amd64
		for _, arch := range validArchs {
			if arch.OS == "linux" && arch.Arch == runtime.GOARCH {
				url = arch.URL
				sha = arch.Sha
				break
			}
		}
		// Fallback to first arch if no matching one
		if url == "" && len(validArchs) > 0 {
			url = validArchs[0].URL
			sha = validArchs[0].Sha
		}
	}

	// Auto-generate URL if not provided
	if url == "" {
		url = tofu.DownloadURL(req.Data.Attributes.Version, "linux", "amd64")
	}

	version := &models.TofuVersion{
		Version:   req.Data.Attributes.Version,
		URL:       url,
		Sha:       sha,
		Official:  derefBool(req.Data.Attributes.Official, false),
		Enabled:   derefBool(req.Data.Attributes.Enabled, true),
		Beta:      derefBool(req.Data.Attributes.Beta, false),
		ArchsJSON: marshalArchs(validArchs),
	}

	if req.Data.Attributes.Deprecated != nil {
		version.Deprecated = *req.Data.Attributes.Deprecated
	}
	// Only store non-empty deprecated reasons (provider sends "" even when user doesn't set it)
	if req.Data.Attributes.DeprecatedReason != nil && *req.Data.Attributes.DeprecatedReason != "" {
		version.DeprecatedReason = req.Data.Attributes.DeprecatedReason
	}

	if err := h.db.WithContext(c.Request.Context()).Create(version).Error; err != nil {
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "The Terraform version is already registered")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Failed to create terraform version", err.Error())
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatTerraformVersion(version))
}

type updateTerraformVersionRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Version          *string                `json:"version,omitempty"`
			URL              *string                `json:"url,omitempty"`
			Sha              *string                `json:"sha,omitempty"`
			Deprecated       *bool                  `json:"deprecated,omitempty"`
			DeprecatedReason *string                `json:"deprecated-reason,omitempty"`
			Official         *bool                  `json:"official,omitempty"`
			Enabled          *bool                  `json:"enabled,omitempty"`
			Beta             *bool                  `json:"beta,omitempty"`
			Archs            []terraformVersionArch `json:"archs,omitempty"`
		} `json:"attributes"`
	} `json:"data"`
}

// Update a terraform version.
// PATCH /api/v2/admin/terraform-versions/:id
func (h *AdminTofuVersionsHandler) Update(c *gin.Context) {
	if !h.requirePlatformAdmin(c) {
		return
	}

	id := c.Param("id")

	var version models.TofuVersion
	if err := h.db.First(&version, "id = ?", id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Terraform version not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	var req updateTerraformVersionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid request", err.Error())
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, id, "resource") {
		return
	}

	if enabled := req.Data.Attributes.Enabled; enabled != nil && !*enabled {
		if detail, refused := h.installationDefaultGuard(&version); refused {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
			return
		}
	}

	loaded := version
	if req.Data.Attributes.Version != nil {
		version.Version = *req.Data.Attributes.Version
	}
	if req.Data.Attributes.URL != nil {
		version.URL = *req.Data.Attributes.URL
	}
	if req.Data.Attributes.Sha != nil {
		version.Sha = *req.Data.Attributes.Sha
	}
	if req.Data.Attributes.Official != nil {
		version.Official = *req.Data.Attributes.Official
	}
	if req.Data.Attributes.Enabled != nil {
		version.Enabled = *req.Data.Attributes.Enabled
	}
	if req.Data.Attributes.Beta != nil {
		version.Beta = *req.Data.Attributes.Beta
	}
	if req.Data.Attributes.Deprecated != nil {
		version.Deprecated = *req.Data.Attributes.Deprecated
	}
	// Only store non-empty deprecated reasons; clear to nil if empty string sent
	if req.Data.Attributes.DeprecatedReason != nil {
		if *req.Data.Attributes.DeprecatedReason != "" {
			version.DeprecatedReason = req.Data.Attributes.DeprecatedReason
		} else {
			version.DeprecatedReason = nil
		}
	}

	// Handle archs update - only process archs with non-empty URLs.
	// The provider's plan modifier can send archs with url="" when the user
	// didn't specify archs in config; we must not let those overwrite real data.
	validArchs := filterValidArchs(req.Data.Attributes.Archs)
	if len(validArchs) > 0 {
		for _, arch := range validArchs {
			if arch.OS == "linux" && arch.Arch == runtime.GOARCH {
				version.URL = arch.URL
				version.Sha = arch.Sha
				break
			}
		}
		version.ArchsJSON = marshalArchs(validArchs)
	}

	if err := repository.UpdateTofuVersion(h.db.WithContext(c.Request.Context()), &loaded, &version); err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Terraform version not found")
			return
		}
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "The Terraform version is already registered")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Failed to update terraform version", err.Error())
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatTerraformVersion(&version))
}

// Delete a terraform version.
// DELETE /api/v2/admin/terraform-versions/:id
func (h *AdminTofuVersionsHandler) Delete(c *gin.Context) {
	if !h.requirePlatformAdmin(c) {
		return
	}

	id := c.Param("id")

	var version models.TofuVersion
	if err := h.db.First(&version, "id = ?", id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Terraform version not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	if detail, refused := h.installationDefaultGuard(&version); refused {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
		return
	}

	// Don't allow deleting official versions (like TFE)
	if version.Official {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnprocessableEntity, "Cannot delete official OpenTofu version")
		return
	}

	// Check if any workspaces use this version
	var count int64
	h.db.Model(&models.Workspace{}).Where("tofu_version = ?", version.Version).Count(&count)
	if count > 0 {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Cannot delete", fmt.Sprintf("Version %s is in use by %d workspace(s)", version.Version, count))
		return
	}

	if err := h.db.Delete(&version).Error; err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to delete terraform version")
		return
	}

	c.Status(http.StatusNoContent)
}

// SeedOfficialVersions seeds the database with official OpenTofu versions.
// First attempts the live version index (see core/tofu.VersionIndexURL, overridable via
// TOFU_VERSION_INDEX_URL for air-gapped mirrors), falling back to the built-in list when that is
// unreachable. Then it makes sure the catalogue holds the installation default enabled (#1069,
// D3): the bundled or exact TOFU_DEFAULT_VERSION read through getenv is inserted when missing and
// enabled when disabled; under latest the default is whatever is newest after seeding, so nothing
// is inserted. Called during platform startup.
func SeedOfficialVersions(db *gorm.DB, getenv func(string) string) {
	indexURL := urlredact.WithoutCredentials(tofu.VersionIndexURL())
	versions, err := tofu.FetchStableVersions(context.Background())
	if err != nil || len(versions) == 0 {
		logger.Warnf("Could not fetch the OpenTofu version index at %s (%v), seeding the catalogue from the fallback list (%d versions)", indexURL, err, len(models.OfficialTofuVersions))
		versions = models.OfficialTofuVersions
	} else {
		logger.Infof("Seeding the OpenTofu catalogue from the version index at %s (%d stable versions)", indexURL, len(versions))
	}
	defer ensureInstallationDefault(db, getenv)

	seedCount := 0
	for _, ver := range versions {
		var existing models.TofuVersion
		if err := db.Where("version = ?", ver).First(&existing).Error; err == nil {
			continue // Already exists
		}

		version := &models.TofuVersion{
			Version:  ver,
			URL:      tofu.DownloadURL(ver, "linux", "amd64"),
			Official: true,
			Enabled:  true,
			Beta:     false, // index fetch and fallback list both exclude pre-release
		}
		if err := db.Create(version).Error; err != nil {
			if !strings.Contains(err.Error(), "duplicate") {
				logger.Warnf("Failed to seed opentofu version %s: %v", ver, err)
			}
		} else {
			seedCount++
		}
	}
	if seedCount > 0 {
		logger.Infof("Seeded %d new OpenTofu versions", seedCount)
	}
}

// installationDefaultGuard says why v may not be disabled or deleted, and whether that applies:
// it is the bundled or exact installation default, or, under TOFU_DEFAULT_VERSION=latest, the last
// enabled, non-beta, non-deprecated version, so latest always resolves (#1069, D3). Deprecating
// is never refused: a deprecated version still runs.
func (h *AdminTofuVersionsHandler) installationDefaultGuard(v *models.TofuVersion) (string, bool) {
	if strings.TrimSpace(os.Getenv(settings.EnvTofuDefaultVersion)) == settings.TofuDefaultLatest {
		if !v.Enabled || v.Beta || v.Deprecated {
			return "", false
		}
		var others int64
		if err := h.db.Model(&models.TofuVersion{}).Where("id <> ? AND enabled = ? AND beta = ? AND deprecated = ?", v.ID, true, false, false).
			Count(&others).Error; err != nil || others > 0 {
			return "", false
		}
		return fmt.Sprintf("Version %s is the last enabled, non-beta, non-deprecated version, which TOFU_DEFAULT_VERSION=latest resolves to. Enable another version first.", v.Version), true
	}
	if v.Version != settings.InstallationTofuVersion(os.Getenv, func() string { return "" }) {
		return "", false
	}
	return fmt.Sprintf("Version %s is the installation default (TOFU_DEFAULT_VERSION). Set TOFU_DEFAULT_VERSION to another version before disabling or deleting it.", v.Version), true
}

// ensureInstallationDefault inserts the bundled or exact installation default into the catalogue,
// enabled, or enables its row; under latest it does nothing.
func ensureInstallationDefault(db *gorm.DB, getenv func(string) string) {
	if strings.TrimSpace(getenv(settings.EnvTofuDefaultVersion)) == settings.TofuDefaultLatest {
		return
	}
	version := settings.InstallationTofuVersion(getenv, func() string { return "" })
	var existing models.TofuVersion
	switch err := db.Where("version = ?", version).First(&existing).Error; {
	case err == nil:
		if !existing.Enabled {
			if err := db.Model(&existing).Update("enabled", true).Error; err != nil {
				logger.Warnf("Failed to enable the installation default OpenTofu version %s: %v", version, err)
				return
			}
			logger.Infof("Enabled the installation default OpenTofu version %s", version)
		}
	case errors.Is(err, gorm.ErrRecordNotFound):
		row := &models.TofuVersion{Version: version, URL: tofu.DownloadURL(version, "linux", "amd64"), Official: true, Enabled: true}
		if err := db.Create(row).Error; err != nil {
			logger.Warnf("Failed to add the installation default OpenTofu version %s: %v", version, err)
			return
		}
		logger.Infof("Added the installation default OpenTofu version %s to the catalogue", version)
	default:
		logger.Warnf("Reading the installation default OpenTofu version %s: %v", version, err)
	}
}

// tofuVersionsMeta is the meta of both catalogue listings: TFE's pagination and the installation
// default OpenTofu version (#1069, D4), which TFE's terraform-versions resource has no attribute for.
type tofuVersionsMeta struct {
	jsonapi.PaginationMeta
	InstallationDefaultVersion  string `json:"installation-default-version"`
	WorkspaceVersionConstraints bool   `json:"workspace-version-constraints,omitempty"`
}

func (h *AdminTofuVersionsHandler) listMeta(page jsonapi.PaginationMeta) tofuVersionsMeta {
	return tofuVersionsMeta{PaginationMeta: page, InstallationDefaultVersion: repository.InstallationTofuVersion(h.db)}
}

// ListEnabled returns all enabled, non-deprecated terraform versions.
// This endpoint does NOT require admin access - any authenticated user can call it.
// Used by workspace create/edit dialogs to show available versions.
// GET /api/v2/terraform-versions
func (h *AdminTofuVersionsHandler) ListEnabled(c *gin.Context) {
	var versions []models.TofuVersion
	h.db.Model(&models.TofuVersion{}).
		Where("enabled = ? AND deprecated = ?", true, false).
		Order(`
			CAST(split_part(regexp_replace(version, '-.*$', ''), '.', 1) AS INTEGER) DESC,
			CAST(split_part(regexp_replace(version, '-.*$', ''), '.', 2) AS INTEGER) DESC,
			CAST(split_part(regexp_replace(version, '-.*$', ''), '.', 3) AS INTEGER) DESC,
			version DESC
		`).
		Find(&versions)

	data := make([]jsonapi.Resource[TofuVersionAttributes], 0, len(versions))
	for _, v := range versions {
		resource := formatTerraformVersion(&v)
		resource.Attributes.URL = urlredact.WithoutCredentials(resource.Attributes.URL)
		for i := range resource.Attributes.Archs {
			arch := &resource.Attributes.Archs[i]
			arch.URL = urlredact.WithoutCredentials(arch.URL)
		}
		data = append(data, resource)
	}

	meta := h.listMeta(jsonapi.NewFullPageMeta(len(data)))
	meta.WorkspaceVersionConstraints = true
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, meta)
}

// filterValidArchs returns only archs with non-empty URLs.
// The provider's PreserveAMD64ArchsOnChange plan modifier can produce archs
// where url is null (serialized as "") when the user didn't declare archs in
// their config. We filter those out to avoid corrupting stored data.
func filterValidArchs(archs []terraformVersionArch) []terraformVersionArch {
	var valid []terraformVersionArch
	for _, a := range archs {
		if a.URL != "" {
			valid = append(valid, a)
		}
	}
	return valid
}

// marshalArchs serializes archs to JSON for storage. Returns nil if empty.
func marshalArchs(archs []terraformVersionArch) *string {
	if len(archs) == 0 {
		return nil
	}
	b, err := json.Marshal(archs)
	if err != nil {
		return nil
	}
	s := string(b)
	return &s
}

// formatTerraformVersion formats a TerraformVersion as a JSON:API resource.
func formatTerraformVersion(v *models.TofuVersion) jsonapi.Resource[TofuVersionAttributes] {
	// Return stored archs if they exist (user explicitly provided them).
	// Otherwise return empty array - this prevents the provider's
	// PreserveAMD64ArchsOnChange plan modifier from corrupting archs by
	// setting url=null when url isn't in the user's config.
	// The stored archs already have the wire member names, so they are forwarded as-is
	// rather than re-spelled.
	var archs []terraformVersionArch
	if v.ArchsJSON != nil && *v.ArchsJSON != "" {
		var stored []terraformVersionArch
		if err := json.Unmarshal([]byte(*v.ArchsJSON), &stored); err == nil {
			archs = append(archs, stored...)
		}
	}
	if archs == nil {
		archs = []terraformVersionArch{}
	}

	attrs := TofuVersionAttributes{
		Version:    v.Version,
		URL:        v.URL,
		Sha:        v.Sha,
		Deprecated: v.Deprecated,
		Official:   v.Official,
		Enabled:    v.Enabled,
		Beta:       v.Beta,
		Usage:      v.Usage,
		CreatedAt:  jsonapi.FormatTime(v.CreatedAt),
		Archs:      archs,
	}
	// Only include deprecated-reason when non-nil AND non-empty.
	// The tfe provider always sends deprecated-reason="" even when user doesn't set it,
	// but on read it maps nil → types.StringNull(). Including "" would cause:
	// "was null, but now cty.StringVal("")" inconsistency.
	if v.DeprecatedReason != nil && *v.DeprecatedReason != "" {
		attrs.DeprecatedReason = *v.DeprecatedReason
	}

	return jsonapi.Resource[TofuVersionAttributes]{
		ID:         v.ID,
		Type:       "terraform-versions",
		Attributes: attrs,
	}
}

func derefBool(ptr *bool, defaultVal bool) bool {
	if ptr != nil {
		return *ptr
	}
	return defaultVal
}
