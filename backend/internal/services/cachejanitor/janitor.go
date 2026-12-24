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
	"github.com/michielvha/stackweaver/core/settings"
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
	// DefaultLimit is the deployment's per-organization bound (CACHE_SIZE_LIMIT).
	DefaultLimit int64
	// PromotionRetention is how long a promotion is kept once created.
	PromotionRetention time.Duration
}

// Sweep runs one pass over every organization holding cache entries. A step that fails is reported
// and tried again by the next sweep; the others still run.
func (j *Janitor) Sweep(ctx context.Context) error {
	var errs []error
	// First what no pool holds, so that it does not count toward an organization's limit.
	if err := j.removeWithoutPool(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := j.applyLimits(ctx); err != nil {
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

// removeWithoutPool removes the entries stored before the cache was divided by pool and those of
// pools that no longer exist. Neither is ever offered or served.
func (j *Janitor) removeWithoutPool(ctx context.Context) error {
	for {
		var entries []models.CacheEntry
		if err := j.DB.WithContext(ctx).
			Where("agent_pool_id IS NULL OR NOT EXISTS (SELECT 1 FROM agent_pools WHERE agent_pools.id = cache_entries.agent_pool_id)").
			Order("id").Limit(batch).Find(&entries).Error; err != nil {
			return fmt.Errorf("listing the cache entries without a pool: %w", err)
		}
		for i := range entries {
			if err := j.remove(ctx, &entries[i]); err != nil {
				return err
			}
		}
		if len(entries) < batch {
			return nil
		}
	}
}

// applyLimits keeps each organization's entries under its limit.
func (j *Janitor) applyLimits(ctx context.Context) error {
	var totals []struct {
		OrganizationID uuid.UUID
		Total          int64
	}
	if err := j.DB.WithContext(ctx).Model(&models.CacheEntry{}).
		Select("organization_id, SUM(size_bytes) AS total").Group("organization_id").Scan(&totals).Error; err != nil {
		return fmt.Errorf("summing the caches: %w", err)
	}
	var errs []error
	for _, t := range totals {
		var org models.Organization
		limit := int64(0) // an organization that is gone keeps nothing
		switch err := j.DB.WithContext(ctx).Select("id", "cache_size_limit").First(&org, "id = ?", t.OrganizationID).Error; {
		case err == nil:
			limit = settings.EffectiveCacheSizeLimit(&org, j.DefaultLimit).Value
		case !errors.Is(err, gorm.ErrRecordNotFound):
			errs = append(errs, err)
			continue
		}
		if t.Total <= limit {
			continue
		}
		if err := j.evict(ctx, t.OrganizationID, t.Total, limit); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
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

// remove deletes an entry, object first.
func (j *Janitor) remove(ctx context.Context, e *models.CacheEntry) error {
	err := j.withObject(ctx, e.ObjectKey(), func(tx *gorm.DB) error {
		if err := j.Store.Delete(ctx, e.ObjectKey()); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return fmt.Errorf("deleting the cache object %s: %w", e.SHA256, err)
		}
		if err := tx.Delete(&models.CacheEntry{}, "id = ?", e.ID).Error; err != nil {
			return fmt.Errorf("deleting the cache entry %s: %w", e.ID, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	logger.Infof("Cache janitor: removed %s %s %s of organization %s (%d bytes)", e.Kind, e.Name, e.Version, e.OrganizationID, e.SizeBytes)
	return nil
}

// evict removes an organization's least recently used entries, object first, until it is under
// limit.
func (j *Janitor) evict(ctx context.Context, org uuid.UUID, total, limit int64) error {
	for total > limit {
		var entries []models.CacheEntry
		if err := j.DB.WithContext(ctx).Where("organization_id = ?", org).Order("last_used_at").Limit(batch).Find(&entries).Error; err != nil {
			return fmt.Errorf("listing the cache of %s: %w", org, err)
		}
		if len(entries) == 0 {
			return nil
		}
		for _, e := range entries {
			if total <= limit {
				return nil
			}
			if err := j.remove(ctx, &e); err != nil {
				return err
			}
			total -= e.SizeBytes
		}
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
