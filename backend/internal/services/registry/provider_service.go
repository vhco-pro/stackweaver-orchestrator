// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package registry

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
)

type ProviderService struct {
	providerRepo         *repository.ProviderRepository
	providerVersionRepo  *repository.ProviderVersionRepository
	providerPlatformRepo *repository.ProviderPlatformRepository
	providerDownloadRepo *repository.ProviderDownloadRepository
	orgRepo              *repository.OrganizationRepository
	storage              storage.Client
}

func NewProviderService(
	providerRepo *repository.ProviderRepository,
	providerVersionRepo *repository.ProviderVersionRepository,
	providerPlatformRepo *repository.ProviderPlatformRepository,
	providerDownloadRepo *repository.ProviderDownloadRepository,
	orgRepo *repository.OrganizationRepository,
	storageClient storage.Client,
) *ProviderService {
	return &ProviderService{
		providerRepo:         providerRepo,
		providerVersionRepo:  providerVersionRepo,
		providerPlatformRepo: providerPlatformRepo,
		providerDownloadRepo: providerDownloadRepo,
		orgRepo:              orgRepo,
		storage:              storageClient,
	}
}

// ProviderFilter resolves a registry list or search request to its repository filter: the namespace,
// when given, names the one organization to list.
func (s *ProviderService) ProviderFilter(namespace, query string, verified *bool) (repository.ProviderListFilter, error) {
	f := repository.ProviderListFilter{Verified: verified, Query: query}
	if namespace != "" {
		org, err := s.orgRepo.GetByNameCaseInsensitive(namespace)
		if err != nil {
			return f, err
		}
		f.OrganizationID = &org.ID
	}
	return f, nil
}

// ListVisibleProviders lists the providers matching f that are public or belong to privateOrgs, with
// the total of that set.
func (s *ProviderService) ListVisibleProviders(f repository.ProviderListFilter, privateOrgs []uuid.UUID, limit, offset int) ([]models.Provider, int64, error) {
	return s.providerRepo.ListVisible(f, privateOrgs, limit, offset)
}

// GetProvider gets a provider by namespace and name
func (s *ProviderService) GetProvider(ctx context.Context, namespace, name string) (*models.Provider, error) {
	org, err := s.orgRepo.WithContext(ctx).GetByNameCaseInsensitive(namespace)
	if err != nil {
		return nil, err
	}

	return s.providerRepo.WithContext(ctx).GetByOrganizationAndName(org.ID, name)
}

// GetProviderVersions lists all versions for a provider
func (s *ProviderService) GetProviderVersions(ctx context.Context, providerID uuid.UUID) ([]models.ProviderVersion, error) {
	return s.providerVersionRepo.WithContext(ctx).ListByProvider(providerID)
}

// GetLatestVersion gets the latest version of a provider
func (s *ProviderService) GetLatestVersion(ctx context.Context, providerID uuid.UUID) (*models.ProviderVersion, error) {
	return s.providerVersionRepo.WithContext(ctx).GetLatest(providerID)
}

// GetProviderVersion gets a specific version of a provider
func (s *ProviderService) GetProviderVersion(ctx context.Context, providerID uuid.UUID, version string) (*models.ProviderVersion, error) {
	return s.providerVersionRepo.WithContext(ctx).GetPublication(providerID, version)
}

// TrackDownload records a download event
func (s *ProviderService) TrackDownload(providerPlatformID uuid.UUID, ipAddress, userAgent string) error {
	download := &models.ProviderDownload{
		ProviderPlatformID: providerPlatformID,
		IPAddress:          ipAddress,
		UserAgent:          userAgent,
		DownloadedAt:       time.Now(),
	}

	if err := s.providerDownloadRepo.Create(download); err != nil {
		return err
	}

	// Get platform to increment version downloads
	platform, err := s.providerPlatformRepo.GetByID(providerPlatformID)
	if err == nil {
		_ = s.providerVersionRepo.IncrementDownloads(platform.ProviderVersionID)
	}

	return nil
}

// GetDownloadStats gets download statistics for a provider platform
func (s *ProviderService) GetDownloadStats(providerPlatformID uuid.UUID) (map[string]interface{}, error) {
	return s.providerDownloadRepo.GetDownloadStats(providerPlatformID)
}
