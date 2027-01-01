// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package cachejanitor

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type refillOnDelete struct {
	storage.Client
	refill func()
}

func (s *refillOnDelete) Delete(ctx context.Context, key string) error {
	if err := s.Client.Delete(ctx, key); err != nil {
		return err
	}
	s.refill()
	return nil
}

func TestJanitor_LeavesRefillsForNextSweep(t *testing.T) {
	db := testDB(t)
	store := storagetest.NewMemory()
	org := seedOrg(t, db, 1000)
	pool := seedPool(t, db, org)
	now := time.Now()
	require.NoError(t, db.Model(&models.Organization{}).Where("id = ?", org).UpdateColumn("storage_quota", 1).Error)
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: org, TotalBytes: 1, MeasuredAt: &now}
	require.NoError(t, db.Create(&snapshot).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&snapshot).Error) })
	original := seedEntry(t, db, store, org, pool, "original", 0, now.Add(-time.Second))
	// The sweep has to fetch another batch after the refill and backdated entry commit.
	for i := range batch {
		seedEntry(t, db, store, org, pool, fmt.Sprintf("start-%d", i), 0, now)
	}
	tx := db.Begin()
	require.NoError(t, tx.Error)
	defer tx.Rollback()
	backdated := seedEntry(t, tx, store, org, pool, "backdated", 0, now.Add(time.Second))
	require.NoError(t, tx.Model(backdated).UpdateColumn("created_at", now.Add(-time.Hour)).Error)
	var refill *models.CacheEntry
	refilling := &refillOnDelete{Client: store, refill: func() {
		if refill == nil {
			refill = seedEntry(t, db, store, org, pool, "refill", 0, now.Add(time.Second))
			require.NoError(t, tx.Commit().Error)
		}
	}}
	janitor := &Janitor{DB: db, Store: refilling}
	require.NoError(t, janitor.Sweep(t.Context()))
	require.NotNil(t, refill)
	require.False(t, stored(t, store, original.ObjectKey()))
	require.Equal(t, map[string]bool{"refill": true, "backdated": true}, remaining(t, db, org))
	require.True(t, stored(t, store, refill.ObjectKey()))
	require.True(t, stored(t, store, backdated.ObjectKey()))
	require.NoError(t, janitor.Sweep(t.Context()))
	require.Empty(t, remaining(t, db, org))
	require.False(t, stored(t, store, refill.ObjectKey()))
	require.False(t, stored(t, store, backdated.ObjectKey()))
}

func TestJanitor_KeepsReplacementForRemovedEntry(t *testing.T) {
	db := testDB(t)
	store := storagetest.NewMemory()
	org := seedOrg(t, db, 1000)
	pool := seedPool(t, db, org)
	now := time.Now()
	original := seedEntry(t, db, store, org, pool, "original", 1, now)
	janitor := &Janitor{DB: db, Store: store}
	require.NoError(t, janitor.remove(t.Context(), original))
	replacement := seedDigest(t, db, store, org, pool, "replacement", original.SHA256, 1, now)

	// Another sweep selected the original before it was removed.
	require.NoError(t, janitor.remove(t.Context(), original))
	require.True(t, stored(t, store, replacement.ObjectKey()))
	require.Equal(t, map[string]bool{"replacement": true}, remaining(t, db, org))
}

type sweepRows struct {
	logger.Interface
	maxRows int64
	onFetch func()
}

func (l *sweepRows) Trace(_ context.Context, _ time.Time, result func() (string, int64), _ error) {
	query, rows := result()
	query = strings.ToLower(query)
	if strings.Contains(query, "cache_entries") || strings.HasPrefix(query, "fetch ") {
		l.maxRows = max(l.maxRows, rows)
	}
	if strings.HasPrefix(query, "fetch ") && l.onFetch != nil {
		l.onFetch()
	}
}

func TestJanitor_AllowsSchedulerTickWithTwoConnections(t *testing.T) {
	db := testDB(t)
	shared, err := db.DB()
	require.NoError(t, err)
	shared.SetMaxOpenConns(2)
	store := storagetest.NewMemory()
	org := seedOrg(t, db, 1)
	entry := seedEntry(t, db, store, org, seedPool(t, db, org), "over-limit", 2, time.Now())
	var tickRan bool
	var tickErr error
	log := &sweepRows{Interface: logger.Default, onFetch: func() {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		tickRan, tickErr = repository.NewAnsibleScheduleRepository(db).RunWithTickLock(ctx, func(*gorm.DB) error {
			return db.WithContext(ctx).Exec("SELECT 1").Error
		})
	}}
	janitor := &Janitor{DB: db, Store: store, OpenCursorDB: func() (*gorm.DB, error) {
		cursorDB, err := dbtest.Open(t, packageDSN, nil)
		if err != nil {
			return nil, err
		}
		return cursorDB.Session(&gorm.Session{Logger: log}), nil
	}}

	require.NoError(t, janitor.Sweep(t.Context()))
	require.True(t, tickRan, "scheduler tick must start while the cursor is open")
	require.NoError(t, tickErr, "scheduler tick needs a second shared connection")
	require.Empty(t, remaining(t, db, org))
	require.False(t, stored(t, store, entry.ObjectKey()))
}

func TestJanitor_BoundsCandidateReads(t *testing.T) {
	db := testDB(t)
	store := storagetest.NewMemory()
	healthy := seedOrg(t, db, int64(batch)+2)
	healthyPool := seedPool(t, db, healthy)
	over := seedOrg(t, db, 1)
	overPool := seedPool(t, db, over)
	now := time.Now()
	healthyEntries := make([]models.CacheEntry, 0, batch+1)
	for range batch + 1 {
		healthyEntries = append(healthyEntries, models.CacheEntry{
			OrganizationID: healthy, AgentPoolID: healthyPool, Kind: "provider", SHA256: newDigest(), SizeBytes: 1,
		})
	}
	require.NoError(t, db.Create(&healthyEntries).Error)
	log := &sweepRows{Interface: logger.Default}
	janitor := &Janitor{DB: db.Session(&gorm.Session{Logger: log}), Store: store}
	require.NoError(t, janitor.sweepEntries(t.Context()))
	require.Zero(t, log.maxRows, "candidate rows read while every cache was healthy")

	for i := range batch + 2 {
		seedEntry(t, db, store, over, overPool, fmt.Sprintf("entry-%d", i), 1, now.Add(time.Duration(i)*time.Second))
	}
	orphan := seedEntry(t, db, store, healthy, nil, "orphan", 1, now)
	log.maxRows = 0
	require.NoError(t, janitor.sweepEntries(t.Context()))
	require.LessOrEqual(t, log.maxRows, int64(batch))
	require.Equal(t, map[string]bool{fmt.Sprintf("entry-%d", batch+1): true}, remaining(t, db, over))
	require.False(t, stored(t, store, orphan.ObjectKey()))
	var retained int64
	require.NoError(t, db.Model(&models.CacheEntry{}).Where("organization_id = ?", healthy).Count(&retained).Error)
	require.EqualValues(t, batch+1, retained)
}

func TestJanitor_EmptiesTheCacheOverQuota(t *testing.T) {
	db := testDB(t)
	key, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	store := storage.NewSealed(storagetest.NewMemory(), key, storage.ArtifactSealRules()...)
	org := seedOrg(t, db, 1000)
	pool := seedPool(t, db, org)
	other := seedOrg(t, db, 1000)
	now := time.Now()
	otherEntry := seedEntry(t, db, store, other, seedPool(t, db, other), "other", 100, now)
	require.NoError(t, db.Model(&models.Organization{}).Where("id = ?", org).UpdateColumn("storage_quota", 1024).Error)
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: org, TotalBytes: 1200, MeasuredAt: &now}
	require.NoError(t, db.Create(&snapshot).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&snapshot).Error) })

	janitor := &Janitor{DB: db, Store: store, DefaultLimit: 1000}
	writeEntries := func(n int) []*models.CacheEntry {
		entries := make([]*models.CacheEntry, 0, n)
		for i := range n {
			entries = append(entries, seedEntry(t, db, store, org, pool, fmt.Sprintf("entry-%d", i), 100, now))
		}
		return entries
	}
	checkSweep := func(entries []*models.CacheEntry, want int) {
		t.Helper()
		require.NoError(t, janitor.Sweep(t.Context()))
		require.Len(t, remaining(t, db, org), want)
		for _, entry := range entries {
			require.Equal(t, want > 0, stored(t, store, entry.ObjectKey()), entry.Name)
		}
		require.Equal(t, map[string]bool{"other": true}, remaining(t, db, other))
		require.True(t, stored(t, store, otherEntry.ObjectKey()))
	}

	checkSweep(writeEntries(6), 0)
	checkSweep(writeEntries(1), 0)
	empty := seedEntry(t, db, store, org, pool, "empty", 0, now)
	checkSweep([]*models.CacheEntry{empty}, 0)

	require.NoError(t, db.Model(&snapshot).UpdateColumn("total_bytes", 1000).Error)
	entries := writeEntries(10)
	checkSweep(entries, 10)
	checkSweep(entries, 10)
}
