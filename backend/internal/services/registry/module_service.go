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

// ModuleFilter resolves a namespace to its organization and returns the filter for a list or search.
func (s *ModuleService) ModuleFilter(namespace, query, provider string, verified *bool) (repository.ModuleListFilter, error) {
	f := repository.ModuleListFilter{Query: query, Provider: provider, Verified: verified}
	if namespace != "" {
		org, err := s.orgRepo.GetByName(namespace)
		if err != nil {
			return f, err
		}
		f.OrganizationID = &org.ID
	}
	return f, nil
}

// ModuleOwners returns the organizations owning a module that matches f.
func (s *ModuleService) ModuleOwners(f repository.ModuleListFilter) ([]uuid.UUID, error) {
	return s.moduleRepo.Owners(f)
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

// GetModuleVersions gets all versions for a module
func (s *ModuleService) GetModuleVersions(namespace, name, provider string) ([]models.ModuleVersion, error) {
	module, err := s.GetModule(namespace, name, provider)
	if err != nil {
		return nil, err
	}

	return s.moduleVersionRepo.ListByModule(module.ID)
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

// OpenArchive opens a module version's tarball for streaming. The caller closes it.
func (s *ModuleService) OpenArchive(ctx context.Context, namespace, name, provider, version string) (io.ReadCloser, error) {
	moduleVersion, err := s.GetModuleVersion(namespace, name, provider, version)
	if err != nil {
		return nil, err
	}
	if moduleVersion.TarballPath == "" {
		return nil, ErrModuleVersionNotAvailable
	}
	archive, err := s.storage.GetStream(ctx, moduleVersion.TarballPath)
	if err != nil {
		return nil, fmt.Errorf("opening the archive of %s/%s/%s %s: %w", namespace, name, provider, version, err)
	}
	return archive, nil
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
