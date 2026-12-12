// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package activity reads the activity feed. Audit events are written only through the recorder
// (backend/internal/services/audit).
package activity

import (
	"context"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/repository"
)

type Service struct {
	auditRepo *repository.AuditLogRepository
}

func NewService(auditRepo *repository.AuditLogRepository) *Service {
	return &Service{
		auditRepo: auditRepo,
	}
}

// GetRecentActivities gets recent activities with optional filters, and how many match them.
//
// The repository has always counted the full filtered set; this discarded it with `_`, which is
// why /api/v2/activities/recent could not report a total and had to be exempted from the
// pagination contract (#773).
func (s *Service) GetRecentActivities(ctx context.Context, userID *uuid.UUID, organizationID *uuid.UUID, limit int) ([]repository.ActivityRow, int64, error) {
	filters := repository.AuditLogFilters{
		UserID:         userID,
		OrganizationID: organizationID,
	}

	return s.auditRepo.ListActivity(ctx, filters, limit, 0)
}

// GetActivities gets activities with filters
func (s *Service) GetActivities(ctx context.Context, filters repository.AuditLogFilters, limit, offset int) ([]repository.ActivityRow, int64, error) {
	return s.auditRepo.ListActivity(ctx, filters, limit, offset)
}
