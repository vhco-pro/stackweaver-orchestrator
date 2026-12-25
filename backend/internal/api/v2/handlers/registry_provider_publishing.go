// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// Keep the platform and filename validation used by the provider install protocol.
var (
	platformSegmentRE  = regexp.MustCompile(`^[a-z0-9_]+$`)      // os / arch
	providerFilenameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`) // upload filename
)

// safeStorageFilename accepts only a safe single filename segment. AUD-107.
func safeStorageFilename(name string) (string, bool) {
	base := filepath.Base(name)
	if base != name || base == "." || base == ".." || strings.Contains(base, "..") || !providerFilenameRE.MatchString(base) {
		return "", false
	}
	return base, true
}

// RegistryProviderPublishingHandler publishes provider versions and platforms into an org's
// private registry. Provider *shell* CRUD lives in RegistryProviderResourceHandler; this handler
// only uploads binaries and their publisher-provided SHA256SUMS + detached signature.
//
// Signing model (matches HashiCorp's): the PUBLISHER signs the SHA256SUMS file offline with the
// private half of a GPG key whose public half was uploaded via tfe_registry_gpg_key, then uploads
// the binary, SHA256SUMS and SHA256SUMS.sig. The server never holds a private key - it stores and
// serves these artifacts and advertises the public key to Terraform at install time.
type RegistryProviderPublishingHandler struct {
	providerRepo        *repository.ProviderRepository
	providerVersionRepo *repository.ProviderVersionRepository
	orgRepo             *repository.OrganizationRepository
	gpgKeyRepo          *repository.GPGKeyRepository
	authService         *auth.Service
	rbacService         *rbac.Service
	gpgService          *registry.GPGService
	storage             storage.Client
}

func NewRegistryProviderPublishingHandler(
	providerRepo *repository.ProviderRepository,
	providerVersionRepo *repository.ProviderVersionRepository,
	orgRepo *repository.OrganizationRepository,
	gpgKeyRepo *repository.GPGKeyRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	storageClient storage.Client,
) *RegistryProviderPublishingHandler {
	return &RegistryProviderPublishingHandler{
		providerRepo:        providerRepo,
		providerVersionRepo: providerVersionRepo,
		orgRepo:             orgRepo,
		gpgKeyRepo:          gpgKeyRepo,
		authService:         authService,
		rbacService:         rbacService,
		gpgService:          registry.NewGPGService(),
		storage:             storageClient,
	}
}

var errProviderPlatformExists = errors.New("provider platform already exists")

// PublishProviderPlatform handles
// POST /api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms
//
// Multipart form fields:
//   - file        (required) the provider zip
//   - os, arch    (required) the target platform
//   - shasums     (required) the SHA256SUMS file listing the zip's checksum
//   - shasums_sig (required) the detached GPG signature of SHA256SUMS
//   - key_id      (required) the uploaded GPG key id that signed SHA256SUMS
//   - protocols   (optional) comma-separated plugin protocols, default "5.0"
func (h *RegistryProviderPublishingHandler) PublishProviderPlatform(c *gin.Context) {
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

	// AUD-103: publishing a binary into the org's registry requires manage-providers.
	// Previously this only checked authentication, so any authenticated user could
	// publish arbitrary binaries under any org's trusted namespace.
	if allowed, err := h.rbacService.CheckOrgManageProviders(c.Request.Context(), user.ID, org.ID); err != nil || !allowed {
		regProvErr(c, http.StatusForbidden, "Forbidden", "You do not have permission to publish to this organization's registry")
		return
	}

	provider, err := h.providerRepo.GetByComposite(org.ID, c.Param("registry_name"), c.Param("namespace"), c.Param("provider_name"))
	if err != nil {
		regProvErr(c, http.StatusNotFound, "Not Found", "Registry provider not found")
		return
	}

	version := registry.NormalizeVersion(c.Param("version"))
	if err := registry.ValidateSemanticVersion(version); err != nil {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		return
	}

	if !parseRegistryUpload(c) {
		return
	}
	os := c.PostForm("os")
	arch := c.PostForm("arch")
	if os == "" || arch == "" {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "os and arch are required")
		return
	}
	// OS and architecture are path segments in the public download URL.
	if !platformSegmentRE.MatchString(os) || !platformSegmentRE.MatchString(arch) {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "os and arch must match [a-z0-9_]+")
		return
	}

	keyID := c.PostForm("key_id")
	if keyID == "" {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "key_id is required (the GPG key that signed SHA256SUMS)")
		return
	}
	gpgKey, err := h.gpgKeyRepo.GetByKeyID(org.ID, keyID)
	if err != nil {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", fmt.Sprintf("GPG key %s not found in this organization", keyID))
		return
	}

	protocols := c.PostForm("protocols")
	if protocols == "" {
		protocols = "5.0"
	}

	// --- gather the three uploads --------------------------------------------
	file, err := c.FormFile("file")
	if err != nil {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "file is required")
		return
	}
	// The filename is advertised to clients and appears in the signed checksum file.
	filename, ok := safeStorageFilename(file.Filename)
	if !ok {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "invalid provider filename")
		return
	}
	shasumsFile, err := c.FormFile("shasums")
	if err != nil {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "shasums (the SHA256SUMS file) is required")
		return
	}
	sigFile, err := c.FormFile("shasums_sig")
	if err != nil {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "shasums_sig (the detached SHA256SUMS signature) is required")
		return
	}
	if max(shasumsFile.Size, sigFile.Size) > maxChecksumFileBytes {
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge),
			fmt.Sprintf("shasums and shasums_sig may hold at most %d bytes each", int64(maxChecksumFileBytes)))
		return
	}

	// --- AUD-106: verify the publisher's signature BEFORE storing anything ----
	// The publisher signs SHA256SUMS offline with the private half of the registered
	// GPG key. The server must confirm (a) the detached signature is valid for THIS
	// org's key and (b) the binary just received is actually the one that signed
	// SHA256SUMS lists - otherwise the registry would serve, and vouch for, artifacts
	// it never checked. Verifying first also avoids leaving objects behind on rejection.
	shasum, err := hashUpload(file)
	if err != nil {
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "failed to hash provider binary")
		return
	}
	shasumsBytes, err := readUpload(shasumsFile)
	if err != nil {
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "failed to read SHA256SUMS")
		return
	}
	sigBytes, err := readUpload(sigFile)
	if err != nil {
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "failed to read SHA256SUMS signature")
		return
	}
	if err := h.gpgService.VerifyDetachedSignature(gpgKey.ASCIIArmor, shasumsBytes, sigBytes); err != nil {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			fmt.Sprintf("SHA256SUMS signature does not verify against GPG key %s: %v", keyID, err))
		return
	}
	if !shasumsListsBinary(shasumsBytes, shasum, filename) {
		regProvErr(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			fmt.Sprintf("the uploaded binary's checksum (%s  %s) is not listed in the signed SHA256SUMS", shasum, filename))
		return
	}

	platform := &models.ProviderPlatform{
		OS:         os,
		Arch:       arch,
		Filename:   filename,
		Shasum:     shasum,
		BinarySize: file.Size,
		GPGKeyID:   keyID,
	}
	ctx := c.Request.Context()
	err = h.providerVersionRepo.WithPublishLockContext(ctx, provider.ID, version, func(tx *gorm.DB) error {
		versions := repository.NewProviderVersionRepository(tx)
		platforms := repository.NewProviderPlatformRepository(tx)
		providerVersion, err := versions.GetByProviderAndVersion(provider.ID, version)
		newVersion := errors.Is(err, gorm.ErrRecordNotFound)
		switch {
		case newVersion:
			providerVersion = &models.ProviderVersion{ProviderID: provider.ID, Version: version}
		case err != nil:
			return err
		default:
			_, err := platforms.GetByVersionAndPlatform(providerVersion.ID, os, arch)
			if err == nil {
				return errProviderPlatformExists
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		}

		// Each attempt writes new keys. A failed write or uncertain commit cannot overwrite
		// referenced artifacts. Keys of an attempt that stored no row, and the SHA256SUMS pair a
		// later platform upload replaces, stay until the organization is deleted.
		prefix := fmt.Sprintf("providers/%s/%s/%s", org.Name, provider.Name, uuid.NewString())
		platform.BinaryPath = prefix + "/binary.zip"
		providerVersion.ShasumsPath = prefix + "/SHA256SUMS"
		providerVersion.ShasumsSigPath = prefix + "/SHA256SUMS.sig"
		for _, upload := range []struct {
			file *multipart.FileHeader
			key  string
		}{
			{file, platform.BinaryPath},
			{shasumsFile, providerVersion.ShasumsPath},
			{sigFile, providerVersion.ShasumsSigPath},
		} {
			if err := h.storeUpload(ctx, upload.file, upload.key); err != nil {
				return err
			}
		}

		providerVersion.Protocols = protocols
		providerVersion.KeyID = keyID
		if newVersion {
			err = versions.Create(providerVersion)
		} else {
			err = versions.Update(providerVersion)
		}
		if err != nil {
			return err
		}
		platform.ProviderVersionID = providerVersion.ID
		return platforms.Create(platform)
	})
	if errors.Is(err, errProviderPlatformExists) {
		regProvErr(c, http.StatusConflict, jsonapi.TitleConflict, fmt.Sprintf("platform %s/%s already exists for this version", os, arch))
		return
	}
	if err != nil {
		logger.Warnf("publishing provider %s version %s platform %s/%s: %v", provider.ID, version, os, arch, err)
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "failed to publish provider platform")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, jsonapi.Resource[ProviderPlatformAckAttributes]{
		ID:   platform.ID.String(),
		Type: "registry-provider-platforms",
		Attributes: ProviderPlatformAckAttributes{
			OS:                     platform.OS,
			Arch:                   platform.Arch,
			Filename:               platform.Filename,
			Shasum:                 platform.Shasum,
			ProviderBinaryUploaded: true,
		},
	})
}

// readUpload reads a small uploaded file (SHA256SUMS or its detached signature) fully
// into memory for signature verification.
func readUpload(fh *multipart.FileHeader) ([]byte, error) {
	f, err := fh.Open()
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			logger.Warnf("failed to close upload: %v", cerr)
		}
	}()
	return io.ReadAll(f)
}

// hashUpload streams an uploaded file through SHA-256 without buffering it, returning the
// lowercase hex digest - used to confirm the provider binary is the one SHA256SUMS covers.
func hashUpload(fh *multipart.FileHeader) (string, error) {
	f, err := fh.Open()
	if err != nil {
		return "", err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			logger.Warnf("failed to close upload: %v", cerr)
		}
	}()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// shasumsListsBinary reports whether the signed SHA256SUMS contains a line pairing the
// binary's hex digest with its filename. It tolerates both the `<sha>  <name>` (coreutils
// text) and `<sha> *<name>` (binary-mode) layouts that gpg's sha256sum emits.
func shasumsListsBinary(shasums []byte, sha, filename string) bool {
	for _, line := range strings.Split(string(shasums), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		if strings.EqualFold(fields[0], sha) && name == filename {
			return true
		}
	}
	return false
}

func (h *RegistryProviderPublishingHandler) storeUpload(ctx context.Context, fh *multipart.FileHeader, key string) error {
	src, err := fh.Open()
	if err != nil {
		return fmt.Errorf("opening upload %s: %w", key, err)
	}
	defer func() {
		if err := src.Close(); err != nil {
			logger.Warnf("closing upload %s: %v", key, err)
		}
	}()

	if err := h.storage.PutStream(ctx, key, src, fh.Size); err != nil {
		return fmt.Errorf("storing upload %s: %w", key, err)
	}
	return nil
}
