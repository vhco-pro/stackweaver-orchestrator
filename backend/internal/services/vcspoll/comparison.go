// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"context"

	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func (p *Poller) admitComparison(ctx context.Context, r *repo, cp *models.VCSRefCheckpoint, head string) error {
	return p.polls.Comparisons().Admit(ctx, r.target, cp, head, func(tx *gorm.DB) (repository.ComparisonCandidates, error) {
		return vcsdispatch.ComparisonCandidates(ctx, tx, r.conn, r.target.Repository, cp.Branch)
	}, func(tx *gorm.DB, comparison *models.VCSComparison) (string, error) {
		return p.dispatcher.WorkItems.RequestRepositoryComparison(ctx, tx, comparison)
	})
}
