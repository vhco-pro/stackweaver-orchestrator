// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package registry

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
)

type ModuleService struct {
	moduleRepo         *repository.ModuleRepository
	moduleVersionRepo  *repository.ModuleVersionRepository
	moduleDownloadRepo *repository.ModuleDownloadRepository
	orgRepo            *repository.OrganizationRepository
	storage            storage.Client
}

func NewModuleService(
	moduleRepo *repository.ModuleRepository,
	moduleVersionRepo *repository.ModuleVersionRepository,
	moduleDownloadRepo *repository.ModuleDownloadRepository,
	orgRepo *repository.OrganizationRepository,
	storageClient storage.Client,
) *ModuleService {
	return &ModuleService{
		moduleRepo:         moduleRepo,
		moduleVersionRepo:  moduleVersionRepo,
		moduleDownloadRepo: moduleDownloadRepo,
		orgRepo:            orgRepo,
		storage:            storageClient,
	}
}

// ModuleFilter resolves a registry list or search request to its repository filter: the namespace,
// when given, names the one organization to list.
func (s *ModuleService) ModuleFilter(namespace, provider, query string, verified *bool) (repository.ModuleListFilter, error) {
	f := repository.ModuleListFilter{Provider: provider, Verified: verified, Query: query}
	if namespace != "" {
		org, err := s.orgRepo.GetByName(namespace)
		if err != nil {
			return f, err
		}
		f.OrganizationID = &org.ID
	}
	return f, nil
}

// ListVisibleModules lists the modules matching f that belong to orgs, with the total of that set.
func (s *ModuleService) ListVisibleModules(f repository.ModuleListFilter, orgs []uuid.UUID, limit, offset int) ([]models.Module, int64, error) {
	return s.moduleRepo.ListVisible(f, orgs, limit, offset)
}

// GetModule gets a module by organization name, module name, and provider
func (s *ModuleService) GetModule(namespace, name, provider string) (*models.Module, error) {
	org, err := s.orgRepo.GetByName(namespace)
	if err != nil {
		return nil, err
	}

	return s.moduleRepo.GetByOrganizationAndName(org.ID, name, provider)
}

// GetModuleVersions gets all versions for a module, with their submodules but without their README and
// the rest of their metadata
func (s *ModuleService) GetModuleVersions(namespace, name, provider string) ([]models.ModuleVersion, error) {
	module, err := s.GetModule(namespace, name, provider)
	if err != nil {
		return nil, err
	}

	return s.moduleVersionRepo.ListSubmodulesByModule(module.ID)
}

// GetLatestVersion gets the latest version for a module
func (s *ModuleService) GetLatestVersion(namespace, name, provider string) (*models.ModuleVersion, error) {
	module, err := s.GetModule(namespace, name, provider)
	if err != nil {
		return nil, err
	}

	return s.moduleVersionRepo.GetLatest(module.ID)
}

// GetModuleVersion gets a specific version of a module
func (s *ModuleService) GetModuleVersion(namespace, name, provider, version string) (*models.ModuleVersion, error) {
	module, err := s.GetModule(namespace, name, provider)
	if err != nil {
		return nil, err
	}

	return s.moduleVersionRepo.GetByModuleAndVersion(module.ID, version)
}

// OpenArchiveOf opens the tarball of the publication moduleVersion is the row of, for streaming.
// The caller closes it. The archive is the one that row names, whatever is published at the
// version's address by the time it is read.
func (s *ModuleService) OpenArchiveOf(ctx context.Context, moduleVersion *models.ModuleVersion) (io.ReadCloser, error) {
	if moduleVersion.TarballPath == "" || s.storage == nil {
		return nil, ErrModuleVersionNotAvailable
	}
	archive, err := s.storage.GetStream(ctx, moduleVersion.TarballPath)
	if err != nil {
		return nil, fmt.Errorf("opening the archive of module version %s: %w", moduleVersion.ID, err)
	}
	return archive, nil
}

// OpenArchive opens a module version's tarball for streaming. The caller closes it.
func (s *ModuleService) OpenArchive(ctx context.Context, namespace, name, provider, version string) (io.ReadCloser, error) {
	moduleVersion, err := s.GetModuleVersion(namespace, name, provider, version)
	if err != nil {
		return nil, err
	}
	return s.OpenArchiveOf(ctx, moduleVersion)
}

// TrackDownload records a download event
func (s *ModuleService) TrackDownload(moduleVersionID uuid.UUID, ipAddress, userAgent string) error {
	download := &models.ModuleDownload{
		ModuleVersionID: moduleVersionID,
		IPAddress:       ipAddress,
		UserAgent:       userAgent,
		DownloadedAt:    time.Now(),
	}

	if err := s.moduleDownloadRepo.Create(download); err != nil {
		return err
	}

	// Increment download counter
	return s.moduleVersionRepo.IncrementDownloads(moduleVersionID)
}

// GetDownloadStats gets download statistics for a module version
func (s *ModuleService) GetDownloadStats(moduleVersionID uuid.UUID) (map[string]interface{}, error) {
	return s.moduleDownloadRepo.GetDownloadStats(moduleVersionID)
}

var (
	ErrModuleVersionNotAvailable = &ModuleError{Message: "Module version not available for download"}
	ErrModuleNotFound            = &ModuleError{Message: "Module not found"}
)

type ModuleError struct {
	Message string
}

func (e *ModuleError) Error() string {
	return e.Message
}
