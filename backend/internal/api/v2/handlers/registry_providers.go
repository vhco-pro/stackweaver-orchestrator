// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

type RegistryProviderHandler struct {
	providerService *registry.ProviderService
	gpgKeyRepo      *repository.GPGKeyRepository
	authService     *auth.Service
	orgRepo         *repository.OrganizationRepository
	orgResolver     middleware.OrgResolver
	storage         storage.Client
	publicOrigin    string // see SetPublicURL
}

func NewRegistryProviderHandler(
	providerService *registry.ProviderService,
	gpgKeyRepo *repository.GPGKeyRepository,
	authService *auth.Service,
	orgRepo *repository.OrganizationRepository,
	storageClient storage.Client,
	orgResolver middleware.OrgResolver,
) *RegistryProviderHandler {
	return &RegistryProviderHandler{
		providerService: providerService,
		gpgKeyRepo:      gpgKeyRepo,
		authService:     authService,
		orgRepo:         orgRepo,
		orgResolver:     orgResolver,
		storage:         storageClient,
	}
}

// SetPublicURL sets the API's configured public address (STACKWEAVER_PUBLIC_URL), on whose origin the
// download links are handed out: the registry is served at the root, also when the address carries the
// frontend's path prefix. The links carry capability tokens, so what a request says about its address is
// used only when none is configured, as for the sign-in discovery document.
func (h *RegistryProviderHandler) SetPublicURL(address string) {
	h.publicOrigin = middleware.OriginOf(address)
}

// listVisible lists the providers of a namespace (or of all) that the caller may see: every public
// provider, and the private providers of the organizations registryAccessibleOrgs grants (AUD-123).
// The count and the page come from that same set, so paging never reveals a private provider the
// caller cannot see.
func (h *RegistryProviderHandler) listVisible(c *gin.Context, namespace, query string, verified *bool, limit, offset int) ([]models.Provider, int64, error) {
	// Before the namespace, so that a failed lookup answers the same whether or not it exists.
	accessible, err := registryAccessibleOrgs(c, h.authService, h.orgRepo, h.orgResolver)
	if err != nil {
		return nil, 0, err
	}
	f, err := h.providerService.ProviderFilter(namespace, query, verified)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, 0, nil // an unknown namespace answers as one whose providers the caller cannot see
	}
	if err != nil {
		return nil, 0, err
	}
	return h.providerService.ListVisibleProviders(f, accessible, limit, offset)
}

func (h *RegistryProviderHandler) authorizeProviderRead(c *gin.Context, provider *models.Provider) bool {
	return authorizeRegistryRead(c, h.authService, h.orgRepo, h.orgResolver, provider.OrganizationID, provider.RegistryName == "public")
}

// authorizeArtifact gates a byte-stream fetch (binary / SHA256SUMS / .sig). A valid capability token
// for this exact publication of the version (minted by the authenticated metadata endpoint) is
// accepted as an alternative to org membership, because Terraform fetches these URLs without
// registry credentials (see registry_artifact_token.go / AUD-147). Otherwise it falls back to the
// AUD-123 membership gate, so direct access and public providers behave exactly as before.
// published is the version's row as it is now, or nil when the address holds none: a token never
// opens an address without a publication, or another publication than the one it was issued for.
func (h *RegistryProviderHandler) authorizeArtifact(c *gin.Context, provider *models.Provider, namespace, name, version string, published *models.ProviderVersion) bool {
	if published != nil && verifyArtifactToken(c.Query("token"), artifactScope(namespace, name, version, published.ID)) {
		return true
	}
	return h.authorizeProviderRead(c, provider)
}

// publishedVersion is the provider version's row as it is now, or nil when there is none. The row
// that authorizes a fetch is the row whose files the fetch then streams.
func (h *RegistryProviderHandler) publishedVersion(ctx context.Context, providerID uuid.UUID, version string) *models.ProviderVersion {
	pv, err := h.providerService.GetProviderVersion(ctx, providerID, version)
	if err != nil {
		return nil
	}
	return pv
}

// ListProviders handles GET /v1/providers
// Query params: offset, limit, verified, namespace (optional in path)
func (h *RegistryProviderHandler) ListProviders(c *gin.Context) {
	namespace := c.Param("namespace") // Optional path parameter
	verifiedStr := c.Query("verified")

	var verified *bool
	switch verifiedStr {
	case "true":
		v := true
		verified = &v
	case "false":
		v := false
		verified = &v
	}

	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "15"))
	if limit > 100 {
		limit = 100
	}
	if limit < 1 {
		limit = 15
	}

	providers, total, err := h.listVisible(c, namespace, "", verified, limit, offset)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusInternalServerError, "Failed to list providers")
		return
	}

	// Format response according to Terraform Registry API spec
	response := RegistryProviderListResponse{
		Meta:      RegistryListMeta{Limit: limit, CurrentOffset: offset},
		Providers: formatProviders(providers),
	}

	if offset+limit < int(total) {
		response.Meta.NextOffset = offset + limit
		response.Meta.NextURL = c.Request.URL.Path + "?" + pageQuery(offset+limit, limit, "", verified).Encode()
	}

	c.JSON(http.StatusOK, response)
}

// SearchProviders handles GET /v1/providers/search
func (h *RegistryProviderHandler) SearchProviders(c *gin.Context) {
	query := c.Query("q")
	if query == "" {
		jsonapi.WriteRegistryError(c, http.StatusBadRequest, "Query parameter 'q' is required")
		return
	}

	namespace := c.Query("namespace")
	verifiedStr := c.Query("verified")

	var verified *bool
	switch verifiedStr {
	case "true":
		v := true
		verified = &v
	case "false":
		v := false
		verified = &v
	}

	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "15"))
	if limit > 100 {
		limit = 100
	}
	if limit < 1 {
		limit = 15
	}

	providers, total, err := h.listVisible(c, namespace, query, verified, limit, offset)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusInternalServerError, "Failed to search providers")
		return
	}

	response := RegistryProviderListResponse{
		Meta:      RegistryListMeta{Limit: limit, CurrentOffset: offset},
		Providers: formatProviders(providers),
	}

	if offset+limit < int(total) {
		response.Meta.NextOffset = offset + limit
		next := pageQuery(offset+limit, limit, "", verified)
		next.Set("q", query)
		if namespace != "" {
			next.Set("namespace", namespace)
		}
		response.Meta.NextURL = c.Request.URL.Path + "?" + next.Encode()
	}

	c.JSON(http.StatusOK, response)
}

// GetProviderVersions handles GET /v1/providers/:namespace/:name/versions
func (h *RegistryProviderHandler) GetProviderVersions(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")

	provider, err := h.providerService.GetProvider(c.Request.Context(), namespace, name)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !h.authorizeProviderRead(c, provider) {
		return
	}

	versions, err := h.providerService.GetProviderVersions(c.Request.Context(), provider.ID)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Provider not found")
		return
	}

	// Format response according to Terraform Registry API spec
	versionList := make([]ProviderVersionEntry, len(versions))
	for i, v := range versions {
		platforms := make([]ProviderPlatform, len(v.Platforms))
		for j, p := range v.Platforms {
			platforms[j] = ProviderPlatform{OS: p.OS, Arch: p.Arch}
		}

		versionList[i] = ProviderVersionEntry{
			Version:   v.Version,
			Protocols: protocolList(v.Protocols),
			Platforms: platforms,
		}
	}

	c.JSON(http.StatusOK, ProviderVersionsResponse{Versions: versionList})
}

// GetProvider handles GET /v1/providers/:namespace/:name (latest version)
func (h *RegistryProviderHandler) GetProvider(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")

	provider, err := h.providerService.GetProvider(c.Request.Context(), namespace, name)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !h.authorizeProviderRead(c, provider) {
		return
	}

	latestVersion, err := h.providerService.GetLatestVersion(c.Request.Context(), provider.ID)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "No versions found for this provider")
		return
	}

	response := formatProviderDetail(provider, latestVersion)
	c.JSON(http.StatusOK, response)
}

// GetProviderVersion handles GET /v1/providers/:namespace/:name/:version
func (h *RegistryProviderHandler) GetProviderVersion(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")
	version := c.Param("version")

	provider, err := h.providerService.GetProvider(c.Request.Context(), namespace, name)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !h.authorizeProviderRead(c, provider) {
		return
	}

	providerVersion, err := h.providerService.GetProviderVersion(c.Request.Context(), provider.ID, version)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Provider version not found")
		return
	}

	response := formatProviderDetail(provider, providerVersion)
	c.JSON(http.StatusOK, response)
}

// DownloadProvider handles GET /v1/providers/:namespace/:name/:version/download/:os/:arch
// and GET /v1/providers/:namespace/:name/download/:os/:arch (latest version).
//
// This implements the Terraform provider-install "find a package" step: it returns the package
// metadata JSON (protocols, download_url, shasums_url, shasums_signature_url, shasum, signing_keys)
// so Terraform can download the zip, verify its checksum against SHA256SUMS, and verify the
// SHA256SUMS signature against the advertised GPG public key. The URLs point back at this API so
// everything is reachable over the same host Terraform used for discovery.
func (h *RegistryProviderHandler) DownloadProvider(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")
	version := c.Param("version")
	osParam := c.Param("os")
	arch := c.Param("arch")

	provider, err := h.providerService.GetProvider(c.Request.Context(), namespace, name)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !h.authorizeProviderRead(c, provider) {
		return
	}
	if version == "" {
		latestVersion, err := h.providerService.GetLatestVersion(c.Request.Context(), provider.ID)
		if err != nil {
			jsonapi.WriteRegistryError(c, http.StatusNotFound, "Provider or version not found")
			return
		}
		version = latestVersion.Version
	}
	// A publish can replace the checksum pair as soon as we read it. Start the URL
	// lifetime before the read so even a delayed metadata response cannot extend it.
	issuedAt := time.Now()
	providerVersion, err := h.providerService.GetProviderVersion(c.Request.Context(), provider.ID, version)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Provider version not found")
		return
	}

	var platform *models.ProviderPlatform
	for i := range providerVersion.Platforms {
		if providerVersion.Platforms[i].OS == osParam && providerVersion.Platforms[i].Arch == arch {
			platform = &providerVersion.Platforms[i]
			break
		}
	}
	if platform == nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Provider binary not available for this platform")
		return
	}

	// Resolve the signing key advertised to Terraform (the public half uploaded via
	// tfe_registry_gpg_key that the publisher signed SHA256SUMS with).
	gpgKeys := make([]GPGPublicKey, 0, 1)
	if providerVersion.KeyID != "" {
		if key, kerr := h.gpgKeyRepo.GetByKeyID(provider.OrganizationID, providerVersion.KeyID); kerr == nil && key != nil {
			gpgKeys = append(gpgKeys, GPGPublicKey{
				KeyID:      key.KeyID,
				ASCIIArmor: key.ASCIIArmor,
				// TrustSignature and Source stay empty; SourceURL stays nil so the protocol
				// sends JSON null, which Terraform distinguishes from an empty string.
			})
		}
	}

	base := fmt.Sprintf("%s/v1/providers/%s/%s/%s", h.publicBaseURL(c), namespace, name, version)

	// AUD-123 gates the artifact byte-streams on membership, but Terraform fetches these URLs
	// without registry credentials. Embed a short-TTL capability token (this request already
	// passed the membership check above) so the stream endpoints authorize the install.
	artifactQuery := ""
	scope := artifactScope(namespace, name, version, providerVersion.ID)
	if tok := mintArtifactToken(scope); tok != "" {
		artifactQuery = "?token=" + tok
	}

	// Track the download without blocking the response. AUD-062: capture request-derived values
	// before the goroutine - gin reuses *gin.Context after the handler returns (data race otherwise).
	platformID := platform.ID
	ip := c.ClientIP()
	ua := c.GetHeader("User-Agent")
	go func() {
		_ = h.providerService.TrackDownload(platformID, ip, ua)
	}()

	c.JSON(http.StatusOK, ProviderDownloadResponse{
		Protocols:           protocolList(providerVersion.Protocols),
		OS:                  platform.OS,
		Arch:                platform.Arch,
		Filename:            platform.Filename,
		DownloadURL:         fmt.Sprintf("%s/binary/%s/%s%s", base, osParam, arch, artifactQuery),
		ShasumsURL:          providerChecksumURL(base, scope, "sha256sums", providerVersion.ShasumsPath, issuedAt),
		ShasumsSignatureURL: providerChecksumURL(base, scope, "sha256sums.sig", providerVersion.ShasumsSigPath, issuedAt),
		Shasum:              platform.Shasum,
		SigningKeys:         SigningKeys{GPGPublicKeys: gpgKeys},
	})
}

func providerChecksumURL(base, scope, artifact, object string, issuedAt time.Time) string {
	target := base + "/" + artifact
	if token := mintArtifactTokenAt(scope+"/"+artifact+"/"+object, issuedAt); object != "" && token != "" {
		target += "?" + url.Values{"object": {object}, "token": {token}}.Encode()
	}
	return target
}

// DownloadBinary streams a provider zip: GET /v1/providers/:namespace/:name/:version/binary/:os/:arch.
func (h *RegistryProviderHandler) DownloadBinary(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")
	version := c.Param("version")
	osParam := c.Param("os")
	arch := c.Param("arch")

	provider, err := h.providerService.GetProvider(c.Request.Context(), namespace, name)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	providerVersion := h.publishedVersion(c.Request.Context(), provider.ID, version)
	if !h.authorizeArtifact(c, provider, namespace, name, version, providerVersion) {
		return
	}
	if providerVersion == nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Provider version not found")
		return
	}
	for i := range providerVersion.Platforms {
		p := &providerVersion.Platforms[i]
		if p.OS == osParam && p.Arch == arch {
			h.streamObject(c, p.BinaryPath, "application/zip", p.Filename)
			return
		}
	}
	jsonapi.WriteRegistryError(c, http.StatusNotFound, "Provider binary not available for this platform")
}

// DownloadShasums streams the SHA256SUMS file: GET /v1/providers/:namespace/:name/:version/sha256sums.
func (h *RegistryProviderHandler) DownloadShasums(c *gin.Context) {
	key, ok := h.checksumObject(c, "sha256sums")
	if !ok {
		return
	}
	h.streamObject(c, key, "text/plain", "SHA256SUMS")
}

// DownloadShasumsSig streams the detached signature: GET /v1/providers/:namespace/:name/:version/sha256sums.sig.
func (h *RegistryProviderHandler) DownloadShasumsSig(c *gin.Context) {
	key, ok := h.checksumObject(c, "sha256sums.sig")
	if !ok {
		return
	}
	if h.storage == nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Object not available")
		return
	}
	signature, err := h.storage.Get(c.Request.Context(), key)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Object not available")
		return
	}
	binary, err := registry.BinaryDetachedSignature(signature)
	if err != nil {
		logger.Warnf("reading stored provider checksum signature: %v", err)
		jsonapi.WriteRegistryError(c, http.StatusInternalServerError, "Reading the checksum signature failed")
		return
	}
	c.Header("Content-Disposition", `attachment; filename="SHA256SUMS.sig"`)
	c.Data(http.StatusOK, "application/octet-stream", binary)
}

func (h *RegistryProviderHandler) checksumObject(c *gin.Context, artifact string) (string, bool) {
	namespace, name, version := c.Param("namespace"), c.Param("name"), c.Param("version")
	provider, err := h.providerService.GetProvider(c.Request.Context(), namespace, name)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return "", false
	}
	pv := h.publishedVersion(c.Request.Context(), provider.ID, version)
	if object, named := c.GetQuery("object"); named {
		if pv != nil && object != "" &&
			verifyArtifactToken(c.Query("token"), artifactScope(namespace, name, version, pv.ID)+"/"+artifact+"/"+object) {
			return object, true
		}
		// The refusal of a private provider's object is the one for a provider that does not exist.
		if !h.authorizeProviderRead(c, provider) {
			return "", false
		}
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Object not available")
		return "", false
	}

	if !h.authorizeArtifact(c, provider, namespace, name, version, pv) {
		return "", false
	}
	if pv == nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Provider version not found")
		return "", false
	}
	if pv.ShasumsPath == "" {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "SHA256SUMS not available for this version")
		return "", false
	}
	key := pv.ShasumsPath
	if artifact == "sha256sums.sig" {
		key = pv.ShasumsSigPath
	}
	if key == "" {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Object not available")
		return "", false
	}
	return key, true
}

// streamObject pipes an object-storage key to the response with the given content type and
// download filename.
func (h *RegistryProviderHandler) streamObject(c *gin.Context, key, contentType, filename string) {
	if key == "" || h.storage == nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Object not available")
		return
	}
	obj, err := h.storage.GetStream(c.Request.Context(), key)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "Object not available")
		return
	}
	defer func() {
		if cerr := obj.Close(); cerr != nil {
			logger.Warnf("Failed to close storage stream %s: %v", key, cerr)
		}
	}()
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	c.Header("Content-Type", contentType)
	download.Stream(c, "object "+key, obj)
}

// protocolList splits a stored comma-separated protocols string into the JSON array Terraform
// expects, e.g. "5.0,6.0" -> ["5.0","6.0"]. Empty input defaults to ["5.0"].
func protocolList(protocols string) []string {
	if strings.TrimSpace(protocols) == "" {
		return []string{"5.0"}
	}
	parts := strings.Split(protocols, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return []string{"5.0"}
	}
	return out
}

// publicBaseURL is the configured public origin, else the scheme and host the client used to reach this
// API as the request and its forwarded headers report them.
func (h *RegistryProviderHandler) publicBaseURL(c *gin.Context) string {
	if h.publicOrigin != "" {
		return h.publicOrigin
	}
	scheme := forwardedScheme(c)
	if scheme == "" {
		scheme = "http"
		if c.Request.TLS != nil {
			scheme = "https"
		}
	}
	host := c.Request.Host
	if fwd := c.GetHeader("X-Forwarded-Host"); fwd != "" {
		host = fwd
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

// GetProviderDownloadsSummary handles GET /v2/providers/:namespace/:name/downloads/summary
func (h *RegistryProviderHandler) GetProviderDownloadsSummary(c *gin.Context) {
	namespace := c.Param("namespace")
	name := c.Param("name")

	provider, err := h.providerService.GetProvider(c.Request.Context(), namespace, name)
	if err != nil {
		writeRegistryMissing(c, h.authService)
		return
	}
	if !h.authorizeProviderRead(c, provider) {
		return
	}

	latestVersion, err := h.providerService.GetLatestVersion(c.Request.Context(), provider.ID)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "No versions found for this provider")
		return
	}

	// Get stats for the first platform (or aggregate all platforms)
	if len(latestVersion.Platforms) == 0 {
		jsonapi.WriteRegistryError(c, http.StatusNotFound, "No platforms found for this provider version")
		return
	}

	// For now, use the first platform's stats
	stats, err := h.providerService.GetDownloadStats(latestVersion.Platforms[0].ID)
	if err != nil {
		jsonapi.WriteRegistryError(c, http.StatusInternalServerError, "Failed to get download statistics")
		return
	}

	// Format according to Terraform Registry v2 API spec
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[ProviderDownloadsSummaryAttributes]{
		ID:   latestVersion.ID.String(),
		Type: "provider-downloads-summary",
		Attributes: ProviderDownloadsSummaryAttributes{
			Week:  stats["week"],
			Month: stats["month"],
			Year:  stats["year"],
			Total: stats["total"],
		},
	})
}

// Helper functions

func formatProviders(providers []models.Provider) []RegistryProviderSummary {
	result := make([]RegistryProviderSummary, 0, len(providers))
	for _, p := range providers {
		// Get latest version for each provider
		var latestVersion *models.ProviderVersion
		if len(p.Versions) > 0 {
			latestVersion = &p.Versions[0]
		}

		if latestVersion != nil {
			result = append(result, RegistryProviderSummary{
				ID:          p.Organization.Name + "/" + p.Name + "/" + latestVersion.Version,
				Namespace:   p.Organization.Name,
				Name:        p.Name,
				Version:     latestVersion.Version,
				PublishedAt: jsonapi.FormatTime(latestVersion.PublishedAt),
				Downloads:   latestVersion.Downloads,
				Verified:    p.Verified,
			})
		}
	}
	return result
}

func formatProviderDetail(provider *models.Provider, version *models.ProviderVersion) RegistryProviderDetail {
	platforms := make([]RegistryProviderPlatformEntry, len(version.Platforms))
	for i, p := range version.Platforms {
		platforms[i] = RegistryProviderPlatformEntry{
			OS:       p.OS,
			Arch:     p.Arch,
			Shasum:   p.Shasum,
			Filename: p.Filename,
		}
	}

	// Get all versions for the provider
	allVersions := make([]string, len(provider.Versions))
	for i, v := range provider.Versions {
		allVersions[i] = v.Version
	}

	return RegistryProviderDetail{
		RegistryProviderSummary: RegistryProviderSummary{
			ID:          provider.Organization.Name + "/" + provider.Name + "/" + version.Version,
			Namespace:   provider.Organization.Name,
			Name:        provider.Name,
			Version:     version.Version,
			PublishedAt: jsonapi.FormatTime(version.PublishedAt),
			Downloads:   version.Downloads,
			Verified:    provider.Verified,
		},
		Platforms: platforms,
		Versions:  allVersions,
	}
}
