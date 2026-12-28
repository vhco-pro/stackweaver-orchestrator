// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the cache janitor (#933, D7, AC36): an organization's cache stays under its
// resolved cache_size_limit (the organization's own, else the deployment's), losing its least
// recently used entries first, object and row, whichever of its pools holds them; an organization
// under its limit keeps everything; entries without a live pool and objects no entry names are
// removed (#1462); settled promotions past their retention are removed.
//
//	go test -tags integration ./internal/services/cachejanitor/

//go:build integration

package cachejanitor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the pgx database/sql driver
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

// packageDSN is a database this test process creates for itself, or empty without $TEST_DATABASE_URL.
// A sweep acts on every organization of its database, so on a shared one it would remove entries that
// no test here created.
var packageDSN string

func TestMain(m *testing.M) {
	os.Exit(runWithOwnDatabase(m))
}

// runWithOwnDatabase creates `cachejanitor_pkg_<random>` beside $TEST_DATABASE_URL, runs the tests
// against it, and drops exactly that name afterwards.
func runWithOwnDatabase(m *testing.M) int {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		return m.Run()
	}
	u, err := url.Parse(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse TEST_DATABASE_URL: %v\n", err)
		return 1
	}
	name := "cachejanitor_pkg_" + uuid.NewString()[:8]
	adminURL := *u
	adminURL.Path = "/postgres"
	admin, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect admin db: %v\n", err)
		return 1
	}
	defer func() { _ = admin.Close() }()
	if _, err := admin.Exec(fmt.Sprintf("CREATE DATABASE %q", name)); err != nil {
		fmt.Fprintf(os.Stderr, "create %s: %v\n", name, err)
		return 1
	}
	defer func() {
		_, _ = admin.Exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1", name)
		if _, err := admin.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS %q", name)); err != nil {
			fmt.Fprintf(os.Stderr, "drop %s: %v\n", name, err)
		}
	}()
	own := *u
	own.Path = "/" + name
	db, err := sql.Open("pgx", own.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect %s: %v\n", name, err)
		return 1
	}
	// The models default their primary keys to uuid_generate_v4(), which a new database lacks.
	_, err = db.Exec(`CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`)
	_ = db.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "create uuid-ossp in %s: %v\n", name, err)
		return 1
	}
	packageDSN = own.String()
	return m.Run()
}

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	if packageDSN == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, packageDSN, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	return db
}

func seedOrg(t *testing.T, db *gorm.DB, limit int64) uuid.UUID {
	t.Helper()
	org := &models.Organization{ID: uuid.New(), Name: "cachejanitor-" + uuid.NewString()[:8], CacheSizeLimit: limit}
	if err := db.Create(org).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.CacheEntry{})
		db.Where("organization_id = ?", org.ID).Delete(&models.CachePromotion{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})
	return org.ID
}

func seedPool(t *testing.T, db *gorm.DB, org uuid.UUID) *uuid.UUID {
	t.Helper()
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org, Name: "cachejanitor-" + uuid.NewString()[:8]}
	if err := db.Create(pool).Error; err != nil {
		t.Fatal(err)
	}
	return &pool.ID
}

func newDigest() string { return (uuid.NewString() + uuid.NewString())[:64] }

func seedEntry(t *testing.T, db *gorm.DB, store storage.Client, org uuid.UUID, pool *uuid.UUID, name string, size int64, used time.Time) *models.CacheEntry {
	t.Helper()
	return seedDigest(t, db, store, org, pool, name, newDigest(), size, used)
}

func seedDigest(t *testing.T, db *gorm.DB, store storage.Client, org uuid.UUID, pool *uuid.UUID, name, sha string, size int64, used time.Time) *models.CacheEntry {
	t.Helper()
	e := &models.CacheEntry{OrganizationID: org, AgentPoolID: pool, Kind: "collection", SHA256: sha, Name: name, SizeBytes: size, LastUsedAt: used}
	if err := db.Create(e).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Put(t.Context(), e.ObjectKey(), make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	return e
}

func remaining(t *testing.T, db *gorm.DB, org uuid.UUID) map[string]bool {
	t.Helper()
	var rows []models.CacheEntry
	db.Where("organization_id = ?", org).Find(&rows)
	out := map[string]bool{}
	for _, r := range rows {
		out[r.Name] = true
	}
	return out
}

// stored reports whether the store holds an object at key.
func stored(t *testing.T, store storage.Client, key string) bool {
	t.Helper()
	_, err := store.Get(t.Context(), key)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func TestSweep_KeepsEachOrganizationUnderItsLimit(t *testing.T) {
	db := testDB(t)
	store := storagetest.NewMemory()
	now := time.Now()

	// Its own limit of 250 bytes: four 100-byte entries lose the two least recently used.
	small := seedOrg(t, db, 250)
	smallPool := seedPool(t, db, small)
	oldest := seedEntry(t, db, store, small, smallPool, "oldest", 100, now.Add(-4*time.Hour))
	seedEntry(t, db, store, small, smallPool, "older", 100, now.Add(-3*time.Hour))
	seedEntry(t, db, store, small, smallPool, "recent", 100, now.Add(-2*time.Hour))
	seedEntry(t, db, store, small, smallPool, "newest", 100, now.Add(-time.Hour))
	// No limit of its own: the deployment's 1000 bytes leave its 300 bytes alone.
	roomy := seedOrg(t, db, 0)
	kept := seedEntry(t, db, store, roomy, seedPool(t, db, roomy), "kept", 300, now.Add(-100*time.Hour))

	j := &Janitor{DB: db, Store: store, DefaultLimit: 1000, PromotionRetention: 7 * 24 * time.Hour}
	if err := j.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, db, small); len(got) != 2 || !got["recent"] || !got["newest"] {
		t.Errorf("the small organization keeps %v, want the two most recently used", got)
	}
	if _, err := store.Get(t.Context(), oldest.ObjectKey()); err == nil {
		t.Error("an evicted entry's object is still stored")
	}
	if got := remaining(t, db, roomy); !got["kept"] {
		t.Errorf("an organization under its limit lost entries: %v", got)
	}
	if _, err := store.Get(t.Context(), kept.ObjectKey()); err != nil {
		t.Errorf("the kept entry's object is gone: %v", err)
	}
}

func TestSweep_RemovesOldPromotions(t *testing.T) {
	db := testDB(t)
	org := seedOrg(t, db, 0)
	old := &models.CachePromotion{OrganizationID: org, RunnerID: uuid.New(), JobKind: "tofu_run", JobID: "run-old", Entry: models.JSONB{"kind": "tofu"}, Status: models.CachePromotionPromoted}
	fresh := &models.CachePromotion{OrganizationID: org, RunnerID: uuid.New(), JobKind: "tofu_run", JobID: "run-fresh", Entry: models.JSONB{"kind": "tofu"}, Status: models.CachePromotionPending}
	for _, p := range []*models.CachePromotion{old, fresh} {
		if err := db.Create(p).Error; err != nil {
			t.Fatal(err)
		}
	}
	db.Model(&models.CachePromotion{}).Where("id = ?", old.ID).Update("created_at", time.Now().Add(-8*24*time.Hour))
	j := &Janitor{DB: db, Store: storagetest.NewMemory(), DefaultLimit: 1 << 30, PromotionRetention: 7 * 24 * time.Hour}
	if err := j.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	var n int64
	db.Model(&models.CachePromotion{}).Where("id = ?", old.ID).Count(&n)
	if n != 0 {
		t.Error("a promotion past its retention was kept")
	}
	db.Model(&models.CachePromotion{}).Where("id = ?", fresh.ID).Count(&n)
	if n != 1 {
		t.Error("a fresh promotion was removed")
	}
}

// The sweep removes cache entries and objects for both removed and tombstoned organizations.
func TestSweep_RemovesTheCacheOfADeletedOrganization(t *testing.T) {
	for _, tc := range []struct {
		name      string
		tombstone bool
	}{
		{name: "removed"},
		{name: "tombstoned", tombstone: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			store := storagetest.NewMemory()
			org := seedOrg(t, db, 0)
			orphan := seedEntry(t, db, store, org, seedPool(t, db, org), "orphan", 100, time.Now())
			if tc.tombstone {
				t.Cleanup(func() {
					if err := db.Delete(&models.ReservedOrganizationName{}, "organization_id = ?", org).Error; err != nil {
						t.Errorf("removing the organization name reservation: %v", err)
					}
				})
				removed, err := repository.NewOrganizationRepository(db).Tombstone(org, uuid.New())
				if err != nil || !removed {
					t.Fatalf("tombstoning the organization returned (%t, %v), want (true, nil)", removed, err)
				}
			} else if err := db.Delete(&models.Organization{}, "id = ?", org).Error; err != nil {
				t.Fatalf("deleting the organization: %v", err)
			}

			j := &Janitor{DB: db, Store: store, DefaultLimit: 1 << 30}
			if err := j.Sweep(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := remaining(t, db, org); len(got) != 0 {
				t.Errorf("a deleted organization keeps cache entries %v", got)
			}
			if stored(t, store, orphan.ObjectKey()) {
				t.Error("the deleted organization's cache object is still stored")
			}
		})
	}
}

func TestSweep_RemovesEntriesWithoutAPool(t *testing.T) {
	db := testDB(t)
	store := storagetest.NewMemory()
	org := seedOrg(t, db, 0)
	pool, gone := seedPool(t, db, org), seedPool(t, db, org)
	now := time.Now()
	kept := seedEntry(t, db, store, org, pool, "kept", 100, now)
	poolless := seedEntry(t, db, store, org, nil, "poolless", 100, now)
	orphan := seedEntry(t, db, store, org, gone, "deleted pool", 100, now)
	if err := db.Delete(&models.AgentPool{}, "id = ?", gone).Error; err != nil {
		t.Fatal(err)
	}

	j := &Janitor{DB: db, Store: store, DefaultLimit: 1 << 30}
	if err := j.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, db, org); len(got) != 1 || !got["kept"] {
		t.Errorf("the organization keeps %v, want the entry of its pool alone", got)
	}
	for _, e := range []*models.CacheEntry{poolless, orphan} {
		if stored(t, store, e.ObjectKey()) {
			t.Errorf("the object of the entry %q is still stored", e.Name)
		}
	}
	if !stored(t, store, kept.ObjectKey()) {
		t.Error("the kept entry's object is gone")
	}
}

// Two pools hold the same artifact; evicting it from one leaves the other's copy.
func TestSweep_EvictsOnePoolsCopy(t *testing.T) {
	db := testDB(t)
	store := storagetest.NewMemory()
	org := seedOrg(t, db, 100)
	first, second := seedPool(t, db, org), seedPool(t, db, org)
	sha, now := newDigest(), time.Now()
	evicted := seedDigest(t, db, store, org, first, "first", sha, 100, now.Add(-time.Hour))
	kept := seedDigest(t, db, store, org, second, "second", sha, 100, now)

	j := &Janitor{DB: db, Store: store, DefaultLimit: 1 << 30}
	if err := j.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, db, org); len(got) != 1 || !got["second"] {
		t.Errorf("the organization keeps %v, want the second pool's copy", got)
	}
	if stored(t, store, evicted.ObjectKey()) || !stored(t, store, kept.ObjectKey()) {
		t.Error("want the first pool's object removed and the second's kept")
	}
}

func TestSweep_LimitCoversAllPools(t *testing.T) {
	db := testDB(t)
	store := storagetest.NewMemory()
	org := seedOrg(t, db, 250)
	first, second := seedPool(t, db, org), seedPool(t, db, org)
	now := time.Now()
	// Each pool holds 200 bytes, under the limit; together they are over it. What no pool holds goes
	// first and does not count.
	seedEntry(t, db, store, org, first, "oldest", 100, now.Add(-4*time.Hour))
	seedEntry(t, db, store, org, second, "older", 100, now.Add(-3*time.Hour))
	seedEntry(t, db, store, org, first, "recent", 100, now.Add(-2*time.Hour))
	seedEntry(t, db, store, org, second, "newest", 100, now.Add(-time.Hour))
	seedEntry(t, db, store, org, nil, "poolless", 1000, now)

	j := &Janitor{DB: db, Store: store, DefaultLimit: 1 << 30}
	if err := j.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, db, org); len(got) != 2 || !got["recent"] || !got["newest"] {
		t.Errorf("the organization keeps %v, want the two most recently used of its pools", got)
	}
}

// agedStore is a store whose objects were last written at the times it is given, else now.
type agedStore struct {
	*storagetest.Memory
	written map[string]time.Time
	listErr error
}

func (s *agedStore) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	objects, err := s.Memory.List(ctx, prefix)
	for i := range objects {
		objects[i].LastModified = time.Now()
		if at, ok := s.written[objects[i].Key]; ok {
			objects[i].LastModified = at
		}
	}
	return objects, err
}

func TestSweep_RemovesAbandonedObjects(t *testing.T) {
	db := testDB(t)
	store := &agedStore{Memory: storagetest.NewMemory(), written: map[string]time.Time{}}
	org := seedOrg(t, db, 0)
	pool := seedPool(t, db, org)
	entry := seedEntry(t, db, store, org, pool, "stored", 100, time.Now())
	put := func(key string, age time.Duration) string {
		if err := store.Put(t.Context(), key, []byte("bytes")); err != nil {
			t.Fatal(err)
		}
		store.written[key] = time.Now().Add(-age)
		return key
	}
	store.written[entry.ObjectKey()] = time.Now().Add(-48 * time.Hour)
	abandoned := put(models.CacheObjectKey(org, *pool, "tofu", newDigest()), 25*time.Hour)
	// The key used before the cache was divided by pool, for a digest that a pool still holds.
	oldLayout := put(models.CacheStoragePrefix(org)+"collection/"+entry.SHA256, 25*time.Hour)
	recent := put(models.CacheObjectKey(org, *pool, "tofu", newDigest()), 23*time.Hour)
	elsewhere := put("states/"+uuid.NewString(), 48*time.Hour)

	j := &Janitor{DB: db, Store: store, DefaultLimit: 1 << 30}
	store.listErr = errors.New("the store is unavailable")
	if err := j.Sweep(t.Context()); err == nil {
		t.Error("a failed listing is not reported")
	}
	if !stored(t, store, abandoned) {
		t.Error("an object was removed without a listing")
	}
	store.listErr = nil
	if err := j.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{abandoned, oldLayout} {
		if stored(t, store, key) {
			t.Errorf("the abandoned object %s is still stored", key)
		}
	}
	for what, key := range map[string]string{"a stored entry's object": entry.ObjectKey(), "a recent upload": recent, "an object outside the cache": elsewhere} {
		if !stored(t, store, key) {
			t.Errorf("%s was removed", what)
		}
	}
}

// An upload that records its entry after the cleanup listed its object keeps both (AC-12).
func TestSweep_KeepsAnObjectRecordedAfterTheListing(t *testing.T) {
	db := testDB(t)
	store := &agedStore{Memory: storagetest.NewMemory(), written: map[string]time.Time{}}
	org := seedOrg(t, db, 0)
	entry := &models.CacheEntry{OrganizationID: org, AgentPoolID: seedPool(t, db, org), Kind: "tofu", SHA256: newDigest(), Name: "late", SizeBytes: 5, LastUsedAt: time.Now()}
	key := entry.ObjectKey()
	if err := store.Put(t.Context(), key, []byte("bytes")); err != nil {
		t.Fatal(err)
	}
	store.written[key] = time.Now().Add(-25 * time.Hour)

	// The upload holds the object's lock, as the API does while it records an entry.
	upload := db.Begin()
	t.Cleanup(func() { upload.Rollback() })
	if err := LockObject(upload, key); err != nil {
		t.Fatal(err)
	}
	if err := upload.Create(entry).Error; err != nil {
		t.Fatal(err)
	}
	j := &Janitor{DB: db, Store: store, DefaultLimit: 1 << 30}
	swept := make(chan error, 1)
	go func() { swept <- j.Sweep(t.Context()) }()
	deadline := time.Now().Add(10 * time.Second)
	for waiting := 0; waiting == 0; time.Sleep(10 * time.Millisecond) {
		select {
		case err := <-swept:
			t.Fatalf("the cleanup did not wait for the upload that holds the object (%v)", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the cleanup never reached the object")
		}
		if err := db.Raw(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&waiting).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := upload.Commit().Error; err != nil {
		t.Fatal(err)
	}
	if err := <-swept; err != nil {
		t.Fatal(err)
	}
	if !stored(t, store, key) || !remaining(t, db, org)["late"] {
		t.Error("the cleanup removed the object or the entry of an upload that finished after its listing")
	}
}
