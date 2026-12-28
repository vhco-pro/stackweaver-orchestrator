// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type registryPublishTestStore struct {
	*storagetest.Memory
	writes      int
	beforeWrite func(int, context.Context) error
	afterWrite  func(int)
	deleteErr   error
}

func (s *registryPublishTestStore) PutStream(ctx context.Context, key string, reader io.Reader, size int64) error {
	s.writes++
	if s.beforeWrite != nil {
		if err := s.beforeWrite(s.writes, ctx); err != nil {
			return err
		}
	}
	if err := s.Memory.PutStream(ctx, key, reader, size); err != nil {
		return err
	}
	if s.afterWrite != nil {
		s.afterWrite(s.writes)
	}
	return nil
}

func (s *registryPublishTestStore) Delete(ctx context.Context, key string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.Memory.Delete(ctx, key)
}

func registryCommitConnection(t *testing.T) (*gorm.DB, *dropConnector) {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	conn := &dropConnector{inner: stdlib.GetConnector(*cfg)}
	pool := sql.OpenDB(conn)
	t.Cleanup(func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	})
	db, err := dbtest.OpenDialector(t, postgres.New(postgres.Config{Conn: pool}), nil)
	if err != nil {
		t.Fatal(err)
	}
	return db, conn
}

// Advance only this organization's rows, then run the worker's normal single-row claim and removal.
func sweepRegistryFiles(t *testing.T, db *gorm.DB, orgID uuid.UUID, store storage.Client, advance time.Duration) []error {
	t.Helper()
	var rows []models.ObjectDisposal
	if err := db.Where("organization_id = ?", orgID).Order("id").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	var failures []error
	for _, row := range rows {
		if advance != 0 {
			if err := db.Model(&row).UpdateColumn("next_attempt_at", row.NextAttemptAt.Add(-advance)).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := repository.DisposeObject(t.Context(), db, store, row.ID); err != nil {
			failures = append(failures, err)
		}
	}
	return failures
}

func TestRegistryPublish_FailedAttemptIsRemoved(t *testing.T) {
	for _, failure := range []string{"second write", "request cancellation", "commit rollback"} {
		t.Run(failure, func(t *testing.T) {
			f := setupRegistryStoragePublish(t, setupTestDB(t))
			store := &registryPublishTestStore{Memory: storagetest.NewMemory()}
			provider := f.provider(t, "cleanup")
			req, _ := f.providerRequest(t, provider, "amd64", []byte("binary"), false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			hdb := f.db
			switch failure {
			case "second write":
				store.beforeWrite = func(n int, _ context.Context) error {
					if n == 2 {
						return errors.New("storage refused the second write")
					}
					return nil
				}
			case "request cancellation":
				store.afterWrite = func(n int) {
					if n == 1 {
						cancel()
					}
				}
				store.beforeWrite = func(_ int, ctx context.Context) error { return ctx.Err() }
			case "commit rollback":
				var conn *dropConnector
				hdb, conn = registryCommitConnection(t)
				store.afterWrite = func(n int) {
					if n == 3 {
						conn.arm(commitFailBefore, 0)
					}
				}
			}
			rec := serveRegistryPublish(f.router(hdb, store), req.WithContext(ctx))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("interrupted publish returned %d %s, want 500", rec.Code, rec.Body.String())
			}
			_, before := registryStorageState(t, f.db, f.org.ID, store)
			wantWritten := 1
			if failure == "commit rollback" {
				wantWritten = 3
			}
			if len(before) != wantWritten {
				t.Fatalf("interrupted publish wrote %d file(s), want %d", len(before), wantWritten)
			}
			if errs := sweepRegistryFiles(t, f.db, f.org.ID, store, 0); len(errs) != 0 {
				t.Fatalf("sweeping before the cleanup delay: %v", errs)
			}
			if _, early := registryStorageState(t, f.db, f.org.ID, store); len(early) != wantWritten {
				t.Errorf("the worker deleted files before five minutes had elapsed: %v", early)
			}
			if errs := sweepRegistryFiles(t, f.db, f.org.ID, store, 5*time.Minute+time.Second); len(errs) != 0 {
				t.Fatalf("sweeping the interrupted upload: %v", errs)
			}
			assertRegistryPublishRemoved(t, f, store, provider.ID)
		})
	}
}

func assertRegistryPublishRemoved(t *testing.T, f *registryStorageFixture, store *registryPublishTestStore, providerID uuid.UUID) {
	t.Helper()
	usage, files := registryStorageState(t, f.db, f.org.ID, store)
	versions, err := repository.NewProviderVersionRepository(f.db).ListByProvider(providerID)
	if err != nil || len(versions) != 0 || usage.PublishedBytes != 0 || usage.RemovingBytes != 0 || len(files) != 0 {
		t.Errorf("cleanup left %d versions, usage %+v and files %v (%v)", len(versions), usage, files, err)
	}
}

func TestRegistryPublish_LostCommitAnswer(t *testing.T) {
	f := setupRegistryStoragePublish(t, setupTestDB(t))
	hdb, conn := registryCommitConnection(t)
	store := &registryPublishTestStore{Memory: storagetest.NewMemory()}
	store.afterWrite = func(n int) {
		if n == 3 {
			conn.arm(commitLost, 0)
		}
	}
	provider := f.provider(t, "lost")
	req, size := f.providerRequest(t, provider, "amd64", []byte("binary"), false)
	rec := serveRegistryPublish(f.router(hdb, store), req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("publish with a lost answer returned %d %s, want 500", rec.Code, rec.Body.String())
	}
	if errs := sweepRegistryFiles(t, f.db, f.org.ID, store, time.Hour+time.Second); len(errs) != 0 {
		t.Fatalf("sweeping after the lost answer: %v", errs)
	}
	usage, files := registryStorageState(t, f.db, f.org.ID, store)
	if usage.PublishedBytes != size || usage.RemovingBytes != 0 || len(files) != 3 {
		t.Errorf("lost answer left usage %+v and files %v, want %d published bytes and three files", usage, files, size)
	}
	v, err := repository.NewProviderVersionRepository(f.db).GetByProviderAndVersion(provider.ID, "1.0.0")
	if err != nil || len(v.Platforms) != 1 {
		t.Fatalf("the publish did not commit: %v", err)
	}
	for _, key := range []string{v.ShasumsPath, v.ShasumsSigPath, v.Platforms[0].BinaryPath} {
		if data, err := store.Get(t.Context(), key); err != nil || len(data) == 0 {
			t.Errorf("reading published file %s: %v", key, err)
		}
	}
}

func TestRegistryPublish_SweepTakesOverFirst(t *testing.T) {
	f := setupRegistryStoragePublish(t, setupTestDB(t))
	store := &registryPublishTestStore{Memory: storagetest.NewMemory()}
	store.afterWrite = func(n int) {
		if n == 3 {
			if errs := sweepRegistryFiles(t, f.db, f.org.ID, store, time.Hour+time.Second); len(errs) != 0 {
				t.Fatalf("sweeping before the publish commit: %v", errs)
			}
			if _, files := registryStorageState(t, f.db, f.org.ID, store); len(files) != 0 {
				t.Errorf("the sweep left files before the publish attempted its commit: %v", files)
			}
		}
	}
	provider := f.provider(t, "swept")
	req, _ := f.providerRequest(t, provider, "amd64", []byte("binary"), false)
	rec := serveRegistryPublish(f.router(f.db, store), req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("publish after the sweep took its reservation returned %d %s, want 500", rec.Code, rec.Body.String())
	}
	assertRegistryPublishRemoved(t, f, store, provider.ID)
}
