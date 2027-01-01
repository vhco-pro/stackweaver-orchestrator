// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package cachejanitor bounds the per-organization caches (#933, D7, AC36): each organization's
// entries, of all its pools together, are kept under its resolved cache_size_limit, least recently
// used first out, the entries of an organization that is gone are removed, and settled promotions are
// removed once past their retention. Entries without a live pool and objects that no entry names are
// removed too (#1462).
package cachejanitor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// abandonedAfter is how long an object no entry names is kept: an upload writes its object before the
// entry, so a younger one may still be in progress.
const abandonedAfter = 24 * time.Hour

// batch bounds how many entries or objects one query handles.
const batch = 200

// Janitor sweeps the caches.
type Janitor struct {
	DB    *gorm.DB
	Store storage.Client
	// OpenCursorDB opens a pool owned by the sweep. The API uses it to keep the
	// cursor out of the shared pool that eviction and the scheduler use.
	OpenCursorDB func() (*gorm.DB, error)
	// DefaultLimit is the deployment's per-organization bound (CACHE_SIZE_LIMIT).
	DefaultLimit int64
	// DeploymentQuota is the validated deployment storage quota (STORAGE_QUOTA).
	DeploymentQuota int64
	// PromotionRetention is how long a promotion is kept once created.
	PromotionRetention time.Duration
}

// Sweep runs one pass over every organization holding cache entries. A step that fails is reported
// and tried again by the next sweep; the others still run.
func (j *Janitor) Sweep(ctx context.Context) error {
	var errs []error
	if err := j.sweepEntries(ctx); err != nil {
		errs = append(errs, err)
	}
	if j.PromotionRetention > 0 {
		if err := j.DB.WithContext(ctx).Where("created_at < ?", time.Now().Add(-j.PromotionRetention)).Delete(&models.CachePromotion{}).Error; err != nil {
			errs = append(errs, fmt.Errorf("removing old promotions: %w", err))
		}
	}
	if err := j.removeAbandoned(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// LockObject makes tx the only one that records, or deletes, the cache object at key until it ends. An
// upload writes its object before its entry, so without it a cleanup could delete the object between
// the two and leave an entry that names nothing.
func LockObject(tx *gorm.DB, key string) error {
	if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "cache-object:"+key).Error; err != nil {
		return fmt.Errorf("locking the cache object %s: %w", key, err)
	}
	return nil
}

// withObject runs fn in a transaction that holds the lock of the object at key. It reads committed
// rows, so fn sees the entry of an upload it waited for.
func (j *Janitor) withObject(ctx context.Context, key string, fn func(tx *gorm.DB) error) error {
	return j.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := LockObject(tx, key); err != nil {
			return err
		}
		return fn(tx)
	}, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

// The cursor sees the entries and limits at sweep start, even if an upload that
// began before the sweep commits while eviction is running.
const selectEvictions = `
	WITH pooled_totals AS (
		SELECT c.organization_id, SUM(c.size_bytes) AS bytes
		FROM cache_entries c JOIN agent_pools p ON p.id = c.agent_pool_id
		GROUP BY c.organization_id
	), limits AS (
		SELECT totals.organization_id, totals.bytes,
			CASE
				WHEN o.id IS NULL THEN 0
				WHEN s.measured_at IS NOT NULL AND COALESCE(o.storage_quota, ?) > 0
					AND s.total_bytes >= COALESCE(o.storage_quota, ?) THEN 0
				WHEN o.cache_size_limit > 0 THEN o.cache_size_limit
				ELSE ?
			END AS byte_limit
		FROM pooled_totals totals
		LEFT JOIN organizations o ON o.id = totals.organization_id AND o.deleted_at IS NULL
		LEFT JOIN organization_storage_snapshots s ON s.organization_id = o.id
	), ranked AS (
		SELECT c.*, true AS has_pool, limits.byte_limit,
			limits.bytes - COALESCE(SUM(c.size_bytes) OVER (
				PARTITION BY c.organization_id ORDER BY c.last_used_at, c.id
				ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
			), 0) AS bytes_before_eviction
		FROM limits
		JOIN cache_entries c ON c.organization_id = limits.organization_id
		JOIN agent_pools p ON p.id = c.agent_pool_id
		WHERE limits.byte_limit = 0 OR limits.bytes > limits.byte_limit
	)
	SELECT * FROM ranked WHERE byte_limit = 0 OR bytes_before_eviction > byte_limit
	UNION ALL
	SELECT c.*, false, 0, 0 FROM cache_entries c
	WHERE NOT EXISTS (SELECT 1 FROM agent_pools p WHERE p.id = c.agent_pool_id)
	ORDER BY has_pool, organization_id, last_used_at, id`

func (j *Janitor) sweepEntries(ctx context.Context) error {
	type candidate struct {
		models.CacheEntry
		HasPool bool
	}
	cursorDB := j.DB
	if j.OpenCursorDB != nil {
		var err error
		cursorDB, err = j.OpenCursorDB()
		if err != nil {
			return fmt.Errorf("opening the cache eviction cursor database: %w", err)
		}
		pool, err := cursorDB.DB()
		if err != nil {
			return fmt.Errorf("getting the cache eviction cursor pool: %w", err)
		}
		defer func() { _ = pool.Close() }()
		pool.SetMaxOpenConns(1)
	}
	return cursorDB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("DECLARE cache_evictions NO SCROLL CURSOR FOR "+selectEvictions,
			j.DeploymentQuota, j.DeploymentQuota, j.DefaultLimit).Error; err != nil {
			return fmt.Errorf("selecting cache entries for eviction: %w", err)
		}
		var errs []error
		failed := make(map[uuid.UUID]bool)
		var entries []candidate
		for {
			if err := tx.Raw(fmt.Sprintf("FETCH FORWARD %d FROM cache_evictions", batch)).Scan(&entries).Error; err != nil {
				return errors.Join(append(errs, fmt.Errorf("reading cache eviction candidates: %w", err))...)
			}
			for _, entry := range entries {
				group := entry.OrganizationID
				if !entry.HasPool {
					group = uuid.Nil
				}
				if failed[group] {
					continue
				}
				if err := j.remove(ctx, &entry.CacheEntry); err != nil {
					errs = append(errs, err)
					failed[group] = true
				}
			}
			if len(entries) < batch {
				return errors.Join(errs...)
			}
		}
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
}

// removeAbandoned deletes the objects of the cache that no entry names and that were last written
// more than abandonedAfter ago: what an interrupted upload left, and objects at the keys used before
// the cache was divided by pool.
func (j *Janitor) removeAbandoned(ctx context.Context) error {
	objects, err := j.Store.List(ctx, models.CacheStorageRoot)
	if err != nil {
		return fmt.Errorf("listing the cache objects: %w", err)
	}
	before := time.Now().Add(-abandonedAfter)
	var old []string
	for _, o := range objects {
		// An object of unknown age is kept.
		if !o.LastModified.IsZero() && o.LastModified.Before(before) {
			old = append(old, o.Key)
		}
	}
	for keys := range slices.Chunk(old, batch) {
		named, err := namedObjects(j.DB.WithContext(ctx), keys)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if named[key] {
				continue
			}
			if err := j.removeUnnamed(ctx, key); err != nil {
				return err
			}
		}
	}
	return nil
}

// namedObjects returns which of keys an entry names.
func namedObjects(db *gorm.DB, keys []string) (map[string]bool, error) {
	digests := make([]string, len(keys))
	for i, key := range keys {
		digests[i] = path.Base(key)
	}
	var entries []models.CacheEntry
	if err := db.Where("sha256 IN ?", digests).Find(&entries).Error; err != nil {
		return nil, fmt.Errorf("reading the entries of the cache objects: %w", err)
	}
	named := make(map[string]bool, len(entries))
	for i := range entries {
		named[entries[i].ObjectKey()] = true
	}
	return named, nil
}

// removeUnnamed deletes the object at key unless an upload recorded an entry for it since it was
// listed. An upload that records its entry later finds the object gone and is repeated.
func (j *Janitor) removeUnnamed(ctx context.Context, key string) error {
	return j.withObject(ctx, key, func(tx *gorm.DB) error {
		named, err := namedObjects(tx, []string{key})
		if err != nil || named[key] {
			return err
		}
		if err := j.Store.Delete(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return fmt.Errorf("deleting the abandoned cache object %s: %w", key, err)
		}
		logger.Infof("Cache janitor: removed the abandoned object %s", key)
		return nil
	})
}

// remove deletes the object before committing the entry deletion.
func (j *Janitor) remove(ctx context.Context, e *models.CacheEntry) error {
	var removed bool
	err := j.withObject(ctx, e.ObjectKey(), func(tx *gorm.DB) error {
		result := tx.Delete(&models.CacheEntry{}, "id = ?", e.ID)
		if result.Error != nil {
			return fmt.Errorf("deleting the cache entry %s: %w", e.ID, result.Error)
		}
		if result.RowsAffected == 0 {
			// A sweep already removed it. A refill can now own the same object key.
			return nil
		}
		if err := j.Store.Delete(ctx, e.ObjectKey()); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return fmt.Errorf("deleting the cache object %s: %w", e.SHA256, err)
		}
		removed = true
		return nil
	})
	if err != nil {
		return err
	}
	if removed {
		logger.Infof("Cache janitor: removed %s %s %s of organization %s (%d bytes)", e.Kind, e.Name, e.Version, e.OrganizationID, e.SizeBytes)
	}
	return nil
}

// Start sweeps every interval until ctx ends, the first sweep a minute after start.
func (j *Janitor) Start(ctx context.Context, interval time.Duration) {
	go func() {
		timer := time.NewTimer(time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			if err := j.Sweep(ctx); err != nil && ctx.Err() == nil {
				logger.Warnf("Cache janitor: %v", err)
			}
			timer.Reset(interval)
		}
	}()
}
