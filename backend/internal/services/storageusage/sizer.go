// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package storageusage

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

const (
	sizePageLimit   = 500
	sizeFinalAge    = 24 * time.Hour
	listingInterval = time.Second / 20
)

// Sizer records the stored lengths of final runs and configuration versions.
type Sizer struct {
	db            *gorm.DB
	store         storage.Client
	now           func() time.Time
	wait          func(context.Context, time.Duration) error
	listingFailed func(uuid.UUID)
}

func NewSizer(db *gorm.DB, store storage.Client) *Sizer {
	return &Sizer{db: db, store: store, now: time.Now, wait: waitForListing}
}

type unsizedResource struct {
	ID             string
	Ended          time.Time
	IsRun          bool
	OrganizationID uuid.UUID
}

func unsizedResources(db *gorm.DB, cutoff time.Time) *gorm.DB {
	return db.Table(`(
		SELECT id, workspace_id, COALESCE(completed_at, updated_at) AS ended, true AS is_run
		FROM runs
		WHERE status IN ? AND COALESCE(completed_at, updated_at) <= ? AND (log_bytes IS NULL OR artifact_bytes IS NULL)
		UNION ALL
		SELECT id, workspace_id, updated_at AS ended, false AS is_run
		FROM configuration_versions
		WHERE status IN ? AND updated_at <= ? AND size_bytes IS NULL
	) AS resources`, models.FinalRunStatuses(), cutoff, []models.ConfigurationVersionStatus{
		models.ConfigurationVersionStatusUploaded, models.ConfigurationVersionStatusErrored,
	}, cutoff).
		Joins("JOIN workspaces w ON w.id = resources.workspace_id").
		Joins("JOIN projects p ON p.id = w.project_id")
}

// Run visits the current backlog newest first. A failed listing stays eligible for a later pass.
func (s *Sizer) Run(ctx context.Context) error {
	return s.run(ctx, ctx)
}

// Keep the sizing budget on listings and loop progress. A statement that outlasts
// that budget can finish on the pass connection before snapshot publication.
func (s *Sizer) run(ctx, sizingCtx context.Context) error {
	db := s.db.WithContext(ctx)
	var started time.Time
	if err := db.Raw("SELECT statement_timestamp()").Row().Scan(&started); err != nil {
		return fmt.Errorf("reading the sizing pass timestamp: %w", err)
	}
	cutoff := started.Add(-sizeFinalAge)
	var cursor unsizedResource
	var nextListing time.Time
	var page []unsizedResource
	for {
		if err := sizingCtx.Err(); err != nil {
			return err
		}
		query := unsizedResources(db, cutoff).Select("resources.id, resources.ended, resources.is_run, p.organization_id")
		if cursor.ID != "" {
			query = query.Where("(resources.ended, resources.id, resources.is_run) < (?, ?, ?)", cursor.Ended, cursor.ID, cursor.IsRun)
		}
		if err := query.Order("resources.ended DESC, resources.id DESC, resources.is_run DESC").
			Limit(sizePageLimit).Find(&page).Error; err != nil {
			return fmt.Errorf("finding unsized storage resources: %w", err)
		}
		for _, row := range page {
			if err := sizingCtx.Err(); err != nil {
				return err
			}
			if delay := nextListing.Sub(s.now()); delay > 0 {
				if err := s.wait(sizingCtx, delay); err != nil {
					return err
				}
			}
			nextListing = s.now().Add(listingInterval)
			if err := s.size(sizingCtx, db, row); err != nil {
				return err
			}
		}
		if len(page) < sizePageLimit {
			return sizingCtx.Err()
		}
		cursor = page[len(page)-1]
	}
}

func (s *Sizer) size(ctx context.Context, db *gorm.DB, row unsizedResource) error {
	prefix := models.ConfigurationVersionStoragePrefix(row.ID)
	if row.IsRun {
		prefix = models.RunStoragePrefix(row.ID)
	}
	objects, err := s.store.List(ctx, prefix)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		if s.listingFailed != nil {
			s.listingFailed(row.OrganizationID)
		}
		slog.WarnContext(ctx, "listing stored artifacts for sizing", "organization_id", row.OrganizationID, "prefix", prefix, "error", err)
		return nil
	}

	var logs, other int64
	for _, obj := range objects {
		if row.IsRun && strings.HasPrefix(obj.Key, prefix+"logs/") {
			logs += obj.Size
		} else {
			other += obj.Size
		}
	}
	// The row can be deleted or leave its final state during the listing. Publish the sizes only
	// if it still represents the final resource observed by the query.
	if row.IsRun {
		err = db.Exec(`UPDATE runs SET log_bytes = COALESCE(log_bytes, ?), artifact_bytes = COALESCE(artifact_bytes, ?)
			WHERE id = ? AND COALESCE(completed_at, updated_at) = ? AND status IN ? AND (log_bytes IS NULL OR artifact_bytes IS NULL)`,
			logs, other, row.ID, row.Ended, models.FinalRunStatuses()).Error
	} else {
		err = db.Exec(`UPDATE configuration_versions SET size_bytes = ?
			WHERE id = ? AND updated_at = ? AND status IN ? AND size_bytes IS NULL`,
			other, row.ID, row.Ended, []models.ConfigurationVersionStatus{
				models.ConfigurationVersionStatusUploaded, models.ConfigurationVersionStatusErrored,
			}).Error
	}
	if err != nil {
		return fmt.Errorf("recording stored bytes for %s: %w", row.ID, err)
	}
	return nil
}

func waitForListing(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}
