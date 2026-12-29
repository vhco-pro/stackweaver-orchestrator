// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package registry

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/archive"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ModulePublisher handles module publishing operations
type ModulePublisher struct {
	moduleRepo        *repository.ModuleRepository
	moduleVersionRepo *repository.ModuleVersionRepository
	orgRepo           *repository.OrganizationRepository
	vcsConnectionRepo *repository.VCSConnectionRepository
	parser            *ModuleParser
	storage           storage.Client
	limits            archiveLimits
	reading           chan struct{} // holds one value while readModule parses, for the memory it takes
}

// ErrArchiveTooLarge is returned for a module archive that unpacks past the limits.
var ErrArchiveTooLarge = errors.New("the module archive is too large")

// archiveLimits bound what one module archive unpacks to on the API's disk.
type archiveLimits struct {
	entries    int   // of every kind, with the directories that only an entry's path names
	fileBytes  int64 // of one file
	totalBytes int64 // of the whole uncompressed archive, and of the files it writes
	// sourceBytes bounds the files the parser reads together, and sourceFileBytes each .tf file of
	// them. The parser holds one file at a time, which takes up to about 400 times its size in memory.
	sourceBytes     int64
	sourceFileBytes int64
	// metadataBytes bounds the JSON a version lists its variables, outputs, providers, resources and
	// submodules in, which every reader of the version loads.
	metadataBytes int
}

var defaultArchiveLimits = archiveLimits{entries: 50_000, fileBytes: 100 << 20, totalBytes: 512 << 20, sourceBytes: 2 << 20, sourceFileBytes: 256 << 10, metadataBytes: 1 << 20}

// NewModulePublisher creates a new module publisher
func NewModulePublisher(
	moduleRepo *repository.ModuleRepository,
	moduleVersionRepo *repository.ModuleVersionRepository,
	orgRepo *repository.OrganizationRepository,
	vcsConnectionRepo *repository.VCSConnectionRepository,
	storageClient storage.Client,
) *ModulePublisher {
	return &ModulePublisher{
		moduleRepo:        moduleRepo,
		moduleVersionRepo: moduleVersionRepo,
		orgRepo:           orgRepo,
		vcsConnectionRepo: vcsConnectionRepo,
		parser:            NewModuleParser(),
		storage:           storageClient,
		limits:            defaultArchiveLimits,
		reading:           make(chan struct{}, 1),
	}
}

// InitialGitTags holds the listing made before creating a Generic Git publishing module.
type InitialGitTags struct {
	Names models.TagNames
	Queue func(*gorm.DB, *models.Module) error
}

// ErrModuleExists is returned when the organization already has a module with the same name and provider.
var ErrModuleExists = errors.New("module already exists")

// CreateModule creates a new module (VCS-connected or standalone).
func (p *ModulePublisher) CreateModule(
	ctx context.Context,
	organizationID uuid.UUID,
	name, provider, description string,
	vcsConnectionID *uuid.UUID,
	binding vcs.RepositoryBinding,
	autoPublishTags bool,
	publishedBy uuid.UUID,
	initial *InitialGitTags,
) (*models.Module, error) {
	vcsRepository := binding.ConfiguredName
	// Validate module name and provider
	if name == "" || provider == "" {
		return nil, fmt.Errorf("module name and provider are required")
	}

	// Check if module already exists
	existing, err := p.moduleRepo.GetByOrganizationAndName(organizationID, name, provider)
	if err == nil && existing != nil {
		return nil, ErrModuleExists
	}

	module := &models.Module{
		OrganizationID:       organizationID,
		Name:                 name,
		Provider:             provider,
		Description:          description,
		VCSConnectionID:      vcsConnectionID,
		VCSRepository:        vcsRepository,
		VCSRepositoryID:      binding.ID,
		VCSRepositoryCurrent: binding.CurrentName,
		AutoPublishTags:      autoPublishTags,
		PublishedBy:          publishedBy,
	}

	create := func(repo *repository.ModuleRepository) error {
		if initial != nil {
			return repo.CreateWithInitialTags(ctx, module, initial.Names, func(tx *gorm.DB) error {
				return initial.Queue(tx, module)
			})
		}
		return repo.Create(module)
	}
	if vcsConnectionID == nil {
		err = create(p.moduleRepo)
	} else {
		err = p.vcsConnectionRepo.WithReferenceLock(ctx, *vcsConnectionID, func(tx *gorm.DB) error {
			conn, err := repository.NewOrganizationScope(tx).VCSConnection(*vcsConnectionID, organizationID)
			if err != nil {
				return err
			}
			if conn.Provider != models.VCSProviderGit {
				module.Source = fmt.Sprintf("https://github.com/%s", vcsRepository) // TODO: Support GitLab
			}
			if err := create(repository.NewModuleRepository(tx)); err != nil {
				return err
			}
			module.VCSConnection = conn
			return nil
		})
	}
	if err != nil {
		if repository.IsUniqueViolationOn(err, "idx_module_org_name_provider") {
			return nil, ErrModuleExists
		}
		return nil, fmt.Errorf("creating the module: %w", err)
	}

	return module, nil
}

// ErrVersionExists is returned when the module already has the version being published.
var ErrVersionExists = errors.New("version already exists for this module")

// PublishVersionFromTarball publishes a module version from an uploaded tarball
func (p *ModulePublisher) PublishVersionFromTarball(
	ctx context.Context,
	moduleID uuid.UUID,
	version string,
	tarballReader io.Reader,
	_ int64,
) (*models.ModuleVersion, error) {
	return p.publish(ctx, moduleID, version, "", tarballReader, nil)
}

// PublishCapturedVersion publishes a module version from the snapshot a module_tag_snapshot work
// item captured at tag and commit (#938). The version records them as its source. authorize runs
// first in the publication's transaction, before storage is written: it holds and checks the work
// item and records the capture's proof there, so the version is published if and only if the
// capture still had the authority to publish it and its proof is recorded.
func (p *ModulePublisher) PublishCapturedVersion(ctx context.Context, moduleID uuid.UUID, tag, commit string, snapshot io.Reader, authorize func(tx *gorm.DB) error) (*models.ModuleVersion, error) {
	return p.publish(ctx, moduleID, ExtractVersionFromTag(tag), models.ModuleTagSource(tag, commit), snapshot, authorize)
}

func checkModuleCaptureConnection(tx *gorm.DB, module *models.Module) error {
	if module.VCSConnectionID == nil {
		return repository.ErrVCSConnectionUnavailable
	}
	id := *module.VCSConnectionID
	err := repository.LockVCSConnectionForReference(tx, id)
	if err == nil {
		_, err = repository.NewOrganizationScope(tx).VCSConnection(id, module.OrganizationID)
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return repository.ErrVCSConnectionUnavailable
	}
	return err
}

// publish rebuilds the archive, reserves its size, then writes a new key and
// exchanges the reservation for the version in the publish transaction.
func (p *ModulePublisher) publish(ctx context.Context, moduleID uuid.UUID, version, source string, tarballReader io.Reader, authorize func(tx *gorm.DB) error) (*models.ModuleVersion, error) {
	if err := ValidateSemanticVersion(version); err != nil {
		return nil, err
	}
	version = NormalizeVersion(version)

	tempDir, err := os.MkdirTemp("", "module-*")
	if err != nil {
		return nil, fmt.Errorf("creating a temporary directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			logger.Warnf("Failed to remove temp directory %s: %v", tempDir, err)
		}
	}()
	// The module is extracted into its own directory and the archive written beside it, so the
	// walk that builds the archive never reads the archive while it is being written.
	moduleDir := filepath.Join(tempDir, "module")
	if err := os.Mkdir(moduleDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the module directory: %w", err)
	}
	if err := p.extractTarball(tarballReader, moduleDir); err != nil {
		return nil, fmt.Errorf("extracting the tarball: %w", err)
	}
	moduleVersion, err := p.readModule(ctx, moduleDir)
	if err != nil {
		return nil, err
	}
	// Rebuilt from the extracted directory to ensure a clean format.
	tarballPath := filepath.Join(tempDir, "module.tar.gz")
	if err := p.createTarball(moduleDir, tarballPath); err != nil {
		return nil, fmt.Errorf("creating the tarball: %w", err)
	}
	module, err := p.moduleRepo.WithContext(ctx).GetByID(moduleID)
	if err != nil {
		return nil, fmt.Errorf("reading the module: %w", err)
	}
	if module.Organization.ID == uuid.Nil {
		return nil, fmt.Errorf("reading the publishing organization: %w", gorm.ErrRecordNotFound)
	}
	exists, err := p.moduleVersionRepo.WithContext(ctx).VersionExists(moduleID, version)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, fmt.Errorf("publishing module version %s: %w", version, ErrVersionExists)
	}

	tarballFile, err := os.Open(tarballPath) //nolint:gosec // tarballPath is in the request's temporary directory
	if err != nil {
		return nil, fmt.Errorf("opening the tarball: %w", err)
	}
	defer func() { _ = tarballFile.Close() }()
	fileInfo, err := tarballFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("reading the tarball size: %w", err)
	}
	moduleVersion.ModuleID, moduleVersion.Version, moduleVersion.Source = moduleID, version, source
	moduleVersion.PublishedAt = time.Now()
	moduleVersion.TarballPath = fmt.Sprintf("modules/%s/%s/%s/%s-%s.tar.gz",
		module.Organization.Name, module.Name, module.Provider, version, uuid.NewString())
	moduleVersion.TarballSize = fileInfo.Size()
	quota := p.orgRepo.RegistryStorage()
	reservation, err := quota.Reserve(ctx, module.OrganizationID, settings.DeploymentRegistryStorageLimit(os.Getenv),
		[]repository.RegistryStorageFile{{Key: moduleVersion.TarballPath, SizeBytes: moduleVersion.TarballSize}})
	if err != nil {
		return nil, err
	}
	writeStarted, committed := false, false
	defer func() {
		if !committed {
			if err := quota.CancelPublish(ctx, reservation, writeStarted); err != nil {
				logger.Warnf("canceling the registry reservation for module %s: %v", moduleID, err)
			}
		}
	}()
	err = p.moduleVersionRepo.WithPublishLockContext(ctx, moduleID, version, func(tx *gorm.DB, versions *repository.ModuleVersionRepository) error {
		// Hold the live organization through the upload and catalogue write
		// so its purge cannot sweep the namespace ahead of this PUT.
		var org models.Organization
		if err := tx.Clauses(clause.Locking{Strength: "KEY SHARE"}).Select("id").
			Take(&org, "id = ?", module.OrganizationID).Error; err != nil {
			return fmt.Errorf("locking the publishing organization: %w", err)
		}
		var parent models.Module
		if err := tx.Clauses(clause.Locking{Strength: "KEY SHARE"}).Select("id", "organization_id", "vcs_connection_id").
			Take(&parent, "id = ? AND organization_id = ?", moduleID, module.OrganizationID).Error; err != nil {
			return fmt.Errorf("locking the publishing module: %w", err)
		}
		if authorize != nil {
			if err := authorize(tx); err != nil {
				return err
			}
		}
		if source != "" {
			if err := checkModuleCaptureConnection(tx, &parent); err != nil {
				return err
			}
		}
		exists, err := versions.VersionExists(moduleID, version)
		if err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("publishing module version %s: %w", version, ErrVersionExists)
		}
		writeStarted = true
		if err := p.storage.PutStream(ctx, moduleVersion.TarballPath, tarballFile, moduleVersion.TarballSize); err != nil {
			return fmt.Errorf("uploading to storage: %w", err)
		}
		if err := versions.Create(moduleVersion); err != nil {
			return fmt.Errorf("creating the module version: %w", err)
		}
		released, err := repository.NewRegistryStorageRepository(tx).Release(ctx, reservation)
		if err != nil {
			return err
		}
		if !released {
			return repository.ErrRegistryReservationLost
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	committed = true
	return moduleVersion, nil
}

// readModule reads what a version says about its module. One module is read at a time, and what is
// kept of it is its JSON; the parsed form takes far more memory. It stops waiting when ctx ends.
func (p *ModulePublisher) readModule(ctx context.Context, dir string) (*models.ModuleVersion, error) {
	if err := p.checkSource(dir); err != nil {
		return nil, err
	}
	select {
	case p.reading <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-p.reading }()
	if err := ctx.Err(); err != nil { // both were ready
		return nil, err
	}
	metadata, err := p.parser.ParseModule(dir)
	if err != nil {
		return nil, fmt.Errorf("parsing the module: %w", err)
	}
	version := &models.ModuleVersion{Readme: metadata.Readme}
	values, left := metadata.ConvertToJSONB(), p.limits.metadataBytes
	for name, column := range map[string]*models.JSONB{
		"inputs": &version.Inputs, "outputs": &version.Outputs, "dependencies": &version.Dependencies,
		"resources": &version.Resources, "submodules": &version.Submodules,
	} {
		encoded, err := encodeList(values[name], left)
		if errors.Is(err, ErrArchiveTooLarge) {
			return nil, fmt.Errorf("%w: its variables, outputs, providers, resources and submodules take over %d bytes to list", err, p.limits.metadataBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("encoding the module's %s: %w", name, err)
		}
		left -= len(encoded)
		*column = models.JSONB{name: encoded}
	}
	return version, nil
}

// encodeList returns the JSON of a list, or ErrArchiveTooLarge at the entry that makes it longer
// than limit.
func encodeList(list []map[string]any, limit int) (json.RawMessage, error) {
	encoded := []byte{'['}
	for i, entry := range list {
		if i > 0 {
			encoded = append(encoded, ',')
		}
		value, err := json.Marshal(entry)
		if err != nil {
			return nil, err
		}
		if len(encoded)+len(value)+1 > limit {
			return nil, ErrArchiveTooLarge
		}
		encoded = append(encoded, value...)
	}
	if encoded = append(encoded, ']'); len(encoded) > limit {
		return nil, ErrArchiveTooLarge
	}
	return encoded, nil
}

// createTarball creates a gzipped tarball from a directory
func (p *ModulePublisher) createTarball(sourceDir, outputPath string) (err error) {
	file, err := os.Create(outputPath) //nolint:gosec // outputPath is validated (in temp directory)
	if err != nil {
		return err
	}
	gzipWriter := gzip.NewWriter(file)
	tarWriter := tar.NewWriter(gzipWriter)
	// Closing writes the end of the archive, so an archive is complete only when it succeeds.
	defer func() { err = errors.Join(err, tarWriter.Close(), gzipWriter.Close(), file.Close()) }()

	return filepath.Walk(sourceDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if unpublishedModulePath(info.Name(), info.IsDir()) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// Get relative path
		relPath, err := filepath.Rel(sourceDir, path)
		if err != nil {
			return err
		}

		// Create tar header
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = relPath

		// Write header
		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}

		// Write file content if not a directory
		if !info.IsDir() {
			data, err := os.Open(path) //nolint:gosec // path is from filepath.Walk (sourceDir), validated
			if err != nil {
				return err
			}
			defer func() {
				if err := data.Close(); err != nil {
					logger.Warnf("Failed to close data file: %v", err)
				}
			}()

			if _, err := io.Copy(tarWriter, data); err != nil {
				return err
			}
		}

		return nil
	})
}

// checkSource refuses a module whose root .tf files and README, the files ParseModule reads, exceed
// the publisher's limit together.
func (p *ModulePublisher) checkSource(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("reading the module directory: %w", err)
	}
	var total int64
	for _, entry := range entries {
		source := strings.HasSuffix(entry.Name(), ".tf") && !strings.HasPrefix(entry.Name(), ".")
		if entry.IsDir() || (entry.Name() != "README.md" && !source) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("reading the size of %s: %w", entry.Name(), err)
		}
		if source && info.Size() > p.limits.sourceFileBytes {
			return fmt.Errorf("%w: %s is over %d bytes", ErrArchiveTooLarge, entry.Name(), p.limits.sourceFileBytes)
		}
		total += info.Size()
	}
	if total > p.limits.sourceBytes {
		return fmt.Errorf("%w: its root .tf files and README.md are over %d bytes together", ErrArchiveTooLarge, p.limits.sourceBytes)
	}
	return nil
}

// boundedReader reads up to left bytes and then answers ErrArchiveTooLarge, where io.LimitReader
// would end the stream as if it were complete.
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		// The stream may end exactly here.
		if n, err := b.r.Read(make([]byte, 1)); n == 0 {
			return 0, err
		}
		return 0, ErrArchiveTooLarge
	}
	n, err := b.r.Read(p[:min(int64(len(p)), b.left)])
	b.left -= int64(n)
	return n, err
}

// extractTarball extracts a gzipped tarball to a directory. An archive past the publisher's limits
// is refused with ErrArchiveTooLarge.
func (p *ModulePublisher) extractTarball(reader io.Reader, destDir string) error {
	gzipReader, err := gzip.NewReader(reader)
	if err != nil {
		return err
	}
	defer func() {
		if err := gzipReader.Close(); err != nil {
			logger.Warnf("Failed to close gzip reader: %v", err)
		}
	}()

	content := &boundedReader{r: gzipReader, left: p.limits.totalBytes}
	tarReader := tar.NewReader(content)

	entries, written := 0, int64(0)
	var linkErr error
	count := func() error {
		if entries++; entries > p.limits.entries {
			return fmt.Errorf("%w: it holds more than %d entries", ErrArchiveTooLarge, p.limits.entries)
		}
		return nil
	}
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		if err := count(); err != nil {
			return err
		}
		if header.Size > p.limits.fileBytes {
			return fmt.Errorf("%w: %s is over %d bytes", ErrArchiveTooLarge, header.Name, p.limits.fileBytes)
		}

		// Validate the entry name BEFORE constructing any filesystem path.
		// archive.SafeEntryName uses filepath.IsLocal which CodeQL's
		// go/zipslip query recognises as a sanitiser (Wave 8 / D3).
		safeName, err := archive.SafeEntryName(header.Name)
		if err != nil {
			return fmt.Errorf("invalid file path in archive: %w", err)
		}
		targetPath := filepath.Join(destDir, safeName) //nolint:gosec // safeName validated by archive.SafeEntryName

		// Defence-in-depth: also verify the joined path stays under destDir.
		cleanTargetPath := filepath.Clean(targetPath)
		cleanDestDir := filepath.Clean(destDir)
		if !strings.HasPrefix(cleanTargetPath, cleanDestDir+string(filepath.Separator)) && cleanTargetPath != cleanDestDir {
			return fmt.Errorf("invalid file path in archive (directory traversal attempt): %s", header.Name)
		}

		switch header.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			// Unpublished paths can be skipped. Keep checking archive limits
			// even after finding a link that prevents publication.
			if linkErr == nil && !unpublishedModulePath(filepath.Clean(safeName), false) {
				kind := "symbolic link"
				if header.Typeflag == tar.TypeLink {
					kind = "hard link"
				}
				linkErr = fmt.Errorf("archive entry %q is a %s: module uploads require files and directories", header.Name, kind)
			}
		case tar.TypeDir:
			if err := makeParents(targetPath, count); err != nil {
				return err
			}
			// The publisher reads and removes what it extracts, so it keeps its own access.
			mode := os.FileMode(header.Mode&0o777) | 0o700 //nolint:gosec // only the permission bits
			if err := os.Mkdir(targetPath, mode); err != nil {
				if info, statErr := os.Lstat(targetPath); statErr != nil || !info.IsDir() {
					return err
				}
			}
		case tar.TypeReg:
			// A sparse file is larger than what the archive holds of it, so the size is counted here too.
			if written += header.Size; written > p.limits.totalBytes {
				return fmt.Errorf("%w: its files are over %d bytes together", ErrArchiveTooLarge, p.limits.totalBytes)
			}
			if err := makeParents(targetPath, count); err != nil {
				return err
			}
			mode := os.FileMode(header.Mode&0o777) | 0o600                                 //nolint:gosec // only the permission bits
			file, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode) //nolint:gosec // safeName is validated above
			if err != nil {
				return err
			}
			// The entry's size is checked above, and the tar reader yields no more than that.
			if _, err := io.Copy(file, tarReader); err != nil { //nolint:gosec // G110: bounded by archiveLimits
				if closeErr := file.Close(); closeErr != nil {
					logger.Warnf("Failed to close file after copy error: %v", closeErr)
				}
				return err
			}
			if err := file.Close(); err != nil {
				return err
			}
		}
	}

	// The archive can end before the upload does, and the checksum is at the very end.
	_, err = io.Copy(io.Discard, content)
	if err != nil {
		return err
	}
	return linkErr
}

func unpublishedModulePath(name string, isDir bool) bool {
	for part := range strings.SplitSeq(name, string(filepath.Separator)) {
		if strings.HasPrefix(part, ".") {
			return true
		}
	}
	return !isDir && (strings.HasSuffix(name, ".tfstate") || strings.HasSuffix(name, ".terraform.lock.hcl"))
}

// makeParents makes the directories above path that do not exist, calling count before each.
func makeParents(path string, count func() error) error {
	parent := filepath.Dir(path)
	if _, err := os.Lstat(parent); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := makeParents(parent, count); err != nil {
		return err
	}
	if err := count(); err != nil {
		return err
	}
	return os.Mkdir(parent, 0o750)
}
