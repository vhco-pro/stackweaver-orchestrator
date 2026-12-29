// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsidentity"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

var errIdentityConnectionChanged = errors.New("the VCS connection changed during the repository identity check")

const identityDue = "(identity_check_after IS NULL OR identity_check_after <= ?)"

const repositoryIdentityInterval = time.Minute

func runRepositoryIdentityFill(ctx context.Context, db *gorm.DB, providers *vcs.ProviderRegistry, reporter *progress.Reporter) {
	ticker := time.NewTicker(repositoryIdentityInterval)
	defer ticker.Stop()
	ctx = progress.WithReporter(ctx, func() { reporter.Report(time.Now()) })
	for {
		reporter.Start(time.Now())
		var ids []uuid.UUID
		err := db.WithContext(ctx).Model(&models.VCSConnection{}).Scopes(repository.LiveScope("vcs_connections")).
			Where("provider IN ?", []models.VCSProvider{models.VCSProviderGitHub, models.VCSProviderAzureDevOps}).
			Where(identityDue, time.Now()).
			Order("identity_check_after NULLS FIRST, created_at, id").Limit(25).Pluck("id", &ids).Error
		if err != nil && ctx.Err() == nil {
			logger.Warnf("Finding connections due for repository identity checks: %v", err)
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			progress.Report(ctx)
			passCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			err := fillRepositoryIdentity(passCtx, db, providers, id)
			cancel()
			if err != nil && ctx.Err() == nil {
				logger.Warnf("Checking repository identities for VCS connection %s: %v", id, err)
			}
		}
		reporter.Finish(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// fillRepositoryIdentity coordinates replicas without locking the connection row during provider
// calls. Azure DevOps may refresh the token through a separate transaction during the pass.
func fillRepositoryIdentity(ctx context.Context, db *gorm.DB, providers *vcs.ProviderRegistry, id uuid.UUID) error {
	var providerErr error
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var claimed bool
		if err := tx.Raw("SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0))", "stackweaver.repository-identity:"+id.String()).Scan(&claimed).Error; err != nil {
			return fmt.Errorf("claiming the repository identity pass: %w", err)
		}
		if !claimed {
			return nil
		}
		progress.Report(ctx)
		stored, err := repository.NewVCSConnectionRepository(tx).GetForRepositoryIdentityCheck(ctx, id, time.Now())
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return fmt.Errorf("loading the VCS connection: %w", err)
		}
		var decisions vcsidentity.Decisions
		var accountID string
		conn := *stored
		progress.Report(ctx)
		if conn.ReattachPendingAt != nil {
			_, err = vcsidentity.FinishReattach(ctx, tx, providers, conn)
			if err == nil {
				// Commit the reattachment locks before the next pass calls the provider.
				return nil
			}
		} else {
			decisions, accountID, err = vcsidentity.Check(ctx, tx, providers, conn)
		}
		providerErr = err
		next := time.Now().Add(24 * time.Hour)
		if err != nil {
			next = time.Now().Add(15 * time.Minute)
		}
		columns := map[string]any{"identity_check_after": next}
		if accountID != "" && err == nil {
			columns["account_id"] = accountID
		}
		if err == nil {
			if err := decisions.Save(tx, conn); err != nil {
				return err
			}
		}
		progress.Report(ctx)
		// Save after resource updates to match the connection removal lock order.
		// Replacing the connection or its credential invalidates every observation.
		result := tx.Model(&models.VCSConnection{}).Scopes(repository.LiveScope("vcs_connections")).Where("id = ? AND updated_at = ?", id, conn.UpdatedAt).
			UpdateColumns(columns)
		if result.Error != nil {
			return fmt.Errorf("saving the next repository identity check: %w", result.Error)
		}
		if result.RowsAffected == 0 {
			return errIdentityConnectionChanged
		}
		progress.Report(ctx)
		return nil
	})
	if errors.Is(err, errIdentityConnectionChanged) {
		return nil
	}
	return errors.Join(err, providerErr)
}
