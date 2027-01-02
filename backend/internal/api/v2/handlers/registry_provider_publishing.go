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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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
	publishLimiter      *RegistryPublishLimiter
}

// SetRegistryPublishLimiter shares the API process's limit with the other registry publish paths.
func (h *RegistryProviderPublishingHandler) SetRegistryPublishLimiter(limiter *RegistryPublishLimiter) {
	h.publishLimiter = limiter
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

var (
	errProviderPlatformExists      = errors.New("provider platform already exists")
	errIncompleteProviderChecksums = errors.New("SHA256SUMS must list each published archive once, with its exact filename and recorded checksum")
	errProviderSigningKeyDeleted   = errors.New("the signing key was deleted while publishing")
)

// publishFieldMeta names the input of a publish request that an error is about.
type publishFieldMeta struct {
	Field string `json:"field"`
}

// Multipart and path inputs have no JSON document pointer. The field name lives in metadata.
func providerPublishFieldError(c *gin.Context, status int, field, detail string) {
	jsonapi.WriteErrorMeta(c, status, http.StatusText(status), detail, publishFieldMeta{Field: field})
}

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
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "version", err.Error())
		return
	}

	finish, ok := h.publishLimiter.admit(c, org.ID)
	if !ok {
		return
	}
	defer finish()

	if !parseRegistryUpload(c) {
		return
	}
	platformOS := c.PostForm("os")
	arch := c.PostForm("arch")
	// OS and architecture are path segments in the public download URL.
	for _, input := range []struct{ field, value string }{{"os", platformOS}, {"arch", arch}} {
		if len(input.value) > 50 {
			providerPublishFieldError(c, http.StatusUnprocessableEntity, input.field, input.field+" must be at most 50 characters")
			return
		}
		if !platformSegmentRE.MatchString(input.value) {
			providerPublishFieldError(c, http.StatusUnprocessableEntity, input.field, input.field+" is required and must match [a-z0-9_]+")
			return
		}
	}

	keyID := c.PostForm("key_id")
	if keyID == "" {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "key_id", "key_id is required (the GPG key that signed SHA256SUMS)")
		return
	}
	gpgKey, err := h.gpgKeyRepo.GetByKeyID(org.ID, keyID)
	if err != nil {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "key_id", fmt.Sprintf("GPG key %s not found in this organization", keyID))
		return
	}

	protocols := c.PostForm("protocols")
	if protocols == "" {
		protocols = "5.0"
	}

	// --- gather the three uploads --------------------------------------------
	file, err := c.FormFile("file")
	if err != nil {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "file", "file is required")
		return
	}
	// The filename is advertised to clients and appears in the signed checksum file.
	filename, ok := safeStorageFilename(file.Filename)
	if !ok {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "file", "invalid provider filename")
		return
	}
	shasumsFile, err := c.FormFile("shasums")
	if err != nil {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "shasums", "shasums (the SHA256SUMS file) is required")
		return
	}
	sigFile, err := c.FormFile("shasums_sig")
	if err != nil {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "shasums_sig", "shasums_sig (the detached SHA256SUMS signature) is required")
		return
	}
	for _, upload := range []struct {
		field string
		file  *multipart.FileHeader
	}{{"shasums", shasumsFile}, {"shasums_sig", sigFile}} {
		if upload.file.Size > maxChecksumFileBytes {
			providerPublishFieldError(c, http.StatusRequestEntityTooLarge, upload.field,
				fmt.Sprintf("%s may hold at most %d bytes", upload.field, maxChecksumFileBytes))
			return
		}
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
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "shasums_sig",
			fmt.Sprintf("SHA256SUMS signature does not verify against GPG key %s: %v", keyID, err))
		return
	}
	if !shasumsListsBinary(shasumsBytes, shasum, filename) {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "file",
			fmt.Sprintf("SHA256SUMS must list the uploaded archive once with its exact filename and checksum (%s  %s)", shasum, filename))
		return
	}

	platform := &models.ProviderPlatform{
		OS:         platformOS,
		Arch:       arch,
		Filename:   filename,
		Shasum:     shasum,
		BinarySize: file.Size,
		GPGKeyID:   keyID,
	}
	ctx := c.Request.Context()
	platformConflict := func() {
		regProvErr(c, http.StatusConflict, jsonapi.TitleConflict, fmt.Sprintf("platform %s/%s already exists for this version", platformOS, arch))
	}
	if _, err := unpublishedProviderPlatform(h.providerVersionRepo.WithContext(ctx), provider.ID, version, platformOS, arch); err != nil {
		if errors.Is(err, errProviderPlatformExists) {
			platformConflict()
		} else {
			logger.Warnf("checking provider %s version %s: %v", provider.ID, version, err)
			regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "Checking the provider version failed")
		}
		return
	}

	// Each attempt writes fresh keys, including when a platform replaces the checksum pair.
	prefix := fmt.Sprintf("providers/%s/%s/%s", org.Name, provider.Name, uuid.NewString())
	platform.BinaryPath = prefix + "/binary.zip"
	shasumsPath := prefix + "/SHA256SUMS"
	sigPath := repository.RegistryChecksumSignatureKey(prefix, sigFile.Size)
	quota := h.orgRepo.RegistryStorage()
	reservation, err := quota.Reserve(ctx, org.ID, settings.DeploymentRegistryStorageLimit(os.Getenv), []repository.RegistryStorageFile{
		{Key: platform.BinaryPath, SizeBytes: file.Size},
		{Key: shasumsPath, SizeBytes: shasumsFile.Size},
		{Key: sigPath, SizeBytes: sigFile.Size},
	})
	if writeRegistryPublishLimit(c, err) {
		return
	}
	if err != nil {
		logger.Warnf("reserving registry storage for provider %s: %v", provider.ID, err)
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "Reserving registry storage failed")
		return
	}
	writeStarted, committed := false, false
	defer func() {
		if !committed {
			if err := quota.CancelPublish(ctx, reservation, writeStarted); err != nil {
				logger.Warnf("canceling the registry reservation for provider %s: %v", provider.ID, err)
			}
		}
	}()
	err = h.providerVersionRepo.WithPublishLockContext(ctx, provider.ID, version, func(tx *gorm.DB) error {
		var publishingOrg models.Organization
		if err := tx.Clauses(clause.Locking{Strength: "KEY SHARE"}).Select("id").
			Take(&publishingOrg, "id = ?", org.ID).Error; err != nil {
			return fmt.Errorf("locking the publishing organization: %w", err)
		}
		var parent models.Provider
		if err := tx.Clauses(clause.Locking{Strength: "KEY SHARE"}).Select("id").
			Take(&parent, "id = ? AND organization_id = ?", provider.ID, org.ID).Error; err != nil {
			return fmt.Errorf("locking the publishing provider: %w", err)
		}
		// The key used for verification must still be registered when the version is saved.
		var signingKey models.GPGKey
		if err := tx.Clauses(clause.Locking{Strength: "KEY SHARE"}).Select("id").
			Take(&signingKey, "id = ? AND organization_id = ?", gpgKey.ID, org.ID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return errProviderSigningKeyDeleted
			}
			return fmt.Errorf("locking the provider signing key: %w", err)
		}
		versions := repository.NewProviderVersionRepository(tx)
		platforms := repository.NewProviderPlatformRepository(tx)
		providerVersion, err := unpublishedProviderPlatform(versions, provider.ID, version, platformOS, arch)
		if err != nil {
			return err
		}
		for _, existing := range providerVersion.Platforms {
			if !shasumsListsBinary(shasumsBytes, existing.Shasum, existing.Filename) {
				return fmt.Errorf("%w: %s", errIncompleteProviderChecksums, existing.Filename)
			}
		}

		newVersion := providerVersion.ID == uuid.Nil
		txQuota := repository.NewRegistryStorageRepository(tx)
		var replaced []repository.RegistryStorageFile
		if !newVersion {
			replaced, err = repository.RegistryChecksumFiles(*providerVersion)
			if err != nil {
				return err
			}
		}
		for _, upload := range []struct {
			file *multipart.FileHeader
			key  string
		}{
			{file, platform.BinaryPath},
			{shasumsFile, shasumsPath},
			{sigFile, sigPath},
		} {
			if err := h.storeUpload(ctx, upload.file, upload.key, &writeStarted); err != nil {
				return err
			}
		}

		providerVersion.Protocols = protocols
		providerVersion.KeyID = keyID
		providerVersion.ShasumsPath = shasumsPath
		providerVersion.ShasumsSigPath = sigPath
		providerVersion.ChecksumsSize = shasumsFile.Size + sigFile.Size
		if newVersion {
			err = versions.Create(providerVersion)
		} else {
			err = versions.Update(providerVersion)
		}
		if err != nil {
			return err
		}
		platform.ProviderVersionID = providerVersion.ID
		if err := platforms.Create(platform); err != nil {
			return err
		}
		released, err := txQuota.Release(ctx, reservation)
		if err != nil {
			return err
		}
		if !released {
			return repository.ErrRegistryReservationLost
		}
		// In-flight installs can still fetch the previous checksum pair with their URLs.
		return txQuota.EnqueueAfter(ctx, org.ID, replaced, artifactTokenTTL+time.Second)
	})
	if errors.Is(err, errProviderPlatformExists) {
		platformConflict()
		return
	}
	if errors.Is(err, errProviderSigningKeyDeleted) {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "key_id", err.Error())
		return
	}
	if errors.Is(err, errIncompleteProviderChecksums) {
		providerPublishFieldError(c, http.StatusUnprocessableEntity, "shasums", err.Error())
		return
	}
	if err != nil {
		logger.Warnf("publishing provider %s version %s platform %s/%s: %v", provider.ID, version, platformOS, arch, err)
		regProvErr(c, http.StatusInternalServerError, "Internal Server Error", "Publishing the provider platform failed")
		return
	}

	committed = true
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

// unpublishedProviderPlatform checks for a duplicate and returns the version to create or update.
func unpublishedProviderPlatform(versions *repository.ProviderVersionRepository, providerID uuid.UUID, version, os, arch string) (*models.ProviderVersion, error) {
	current, err := versions.GetByProviderAndVersion(providerID, version)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return &models.ProviderVersion{ProviderID: providerID, Version: version}, nil
	}
	if err != nil {
		return nil, err
	}
	for _, existing := range current.Platforms {
		if existing.OS == os && existing.Arch == arch {
			return nil, errProviderPlatformExists
		}
	}
	return current, nil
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

// shasumsListsBinary requires exactly one row with the matching digest and filename.
// The provider installer reads the filename from the second field, including any leading '*'.
func shasumsListsBinary(shasums []byte, sha, filename string) bool {
	found := false
	for line := range strings.Lines(string(shasums)) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[1] == "*"+filename {
			return false
		}
		if fields[1] == filename {
			if found || !strings.EqualFold(fields[0], sha) {
				return false
			}
			found = true
		}
	}
	return found
}

func (h *RegistryProviderPublishingHandler) storeUpload(ctx context.Context, fh *multipart.FileHeader, key string, writeStarted *bool) error {
	src, err := fh.Open()
	if err != nil {
		return fmt.Errorf("opening upload %s: %w", key, err)
	}
	defer func() {
		if err := src.Close(); err != nil {
			logger.Warnf("closing upload %s: %v", key, err)
		}
	}()

	*writeStarted = true
	if err := h.storage.PutStream(ctx, key, src, fh.Size); err != nil {
		return fmt.Errorf("storing upload %s: %w", key, err)
	}
	return nil
}
