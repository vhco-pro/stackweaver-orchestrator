// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestRegistryPublish_OverQuota(t *testing.T) {
	archive := moduleTarball(t, "output \"id\" { value = \"test\" }\n")
	key, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)

	t.Run("module and provider", func(t *testing.T) {
		f := setupRegistryStoragePublish(t, setupTestDB(t))
		store := storage.NewSealed(storagetest.NewMemory(), key, storage.ArtifactSealRules()...)
		router := f.router(f.db, store)
		module, provider := f.module(t, "quota"), f.provider(t, "quota")
		publishModule := func() *httptest.ResponseRecorder {
			return serveRegistryPublish(router, f.moduleRequest(t, module, "1.0.0", archive))
		}
		publishProvider := func() *httptest.ResponseRecorder {
			req, _ := f.providerRequest(t, provider, "amd64", []byte("provider binary"), false)
			return serveRegistryPublish(router, req)
		}
		setTotal := registryQuotaSnapshot(t, f.db, f.org.ID, 1024)
		setRegistryTestLimit(t, f.db, f.org.ID, 1)
		checkPublishQuotaTitle(t, publishModule(), "Registry Storage Limit Reached")
		checkPublishQuotaTitle(t, publishProvider(), "Registry Storage Limit Reached")
		setRegistryTestLimit(t, f.db, f.org.ID, 1<<20)

		checkPublishQuotaTitle(t, publishModule(), "Storage Quota Reached")
		checkPublishQuotaTitle(t, publishProvider(), "Storage Quota Reached")
		usage, keys := registryStorageState(t, f.db, f.org.ID, store)
		require.Zero(t, usage.PublishedBytes)
		require.Zero(t, usage.RemovingBytes)
		require.Empty(t, keys)
		require.False(t, repository.NewModuleVersionRepository(f.db).Exists(module.ID, "1.0.0"))
		versions, err := repository.NewProviderVersionRepository(f.db).ListByProvider(provider.ID)
		require.NoError(t, err)
		require.Empty(t, versions)

		setTotal(1023)
		for _, publish := range []func() *httptest.ResponseRecorder{publishModule, publishProvider} {
			rec := publish()
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		}
	})

	t.Run("tag capture", func(t *testing.T) {
		f := setupModuleCapture(t)
		removeRegistryDisposals(t, f.db, f.orgA)
		store := storage.NewSealed(storagetest.NewMemory(), key, storage.ArtifactSealRules()...)
		modules, orgs := repository.NewModuleRepository(f.db), repository.NewOrganizationRepository(f.db)
		f.h.SetModulePublisher(registry.NewModulePublisher(modules, f.versions, orgs, repository.NewVCSConnectionRepository(f.db), store))
		publish := func(item *models.WorkItem, token string) *httptest.ResponseRecorder {
			const manifest = `{"lfs_pointer_count":0}`
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot",
				io.MultiReader(bytes.NewReader(archive), strings.NewReader(manifest)))
			req.Header.Set("X-Test-Key", token)
			req.Header.Set(runnercontract.HeaderSnapshotCommit, captureCommit)
			req.Header.Set(runnercontract.HeaderSnapshotManifestSize, strconv.Itoa(len(manifest)))
			return serveRegistryPublish(f.r, req)
		}
		setRegistryTestLimit(t, f.db, f.orgA, 1<<20)
		setTotal := registryQuotaSnapshot(t, f.db, f.orgA, 1024)
		item := f.claimedCapture(t, "v1.0.0", "wi")
		checkPublishQuotaTitle(t, publish(item, "wi"), "Storage Quota Reached")
		current := f.reload(t, item.ID)
		require.Equal(t, models.WorkItemStatusFailed, current.Status)
		require.Equal(t, "Storage Quota Reached", current.ErrorMessage)
		require.False(t, f.versions.Exists(f.module.ID, "1.0.0"))
		usage, keys := registryStorageState(t, f.db, f.orgA, store)
		require.Zero(t, usage.PublishedBytes)
		require.Zero(t, usage.RemovingBytes)
		require.Empty(t, keys)

		setTotal(1023)
		retry := f.claimedCapture(t, "v1.0.0", "retry")
		rec := publish(retry, "retry")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.True(t, f.versions.Exists(f.module.ID, "1.0.0"))
	})

	t.Run("existing reservation", func(t *testing.T) {
		f := setupRegistryStoragePublish(t, setupTestDB(t))
		setTotal := registryQuotaSnapshot(t, f.db, f.org.ID, 1023)
		setRegistryTestLimit(t, f.db, f.org.ID, 1<<20)
		module := f.module(t, "reserved")
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		store := &pausedRegistryPut{
			Client:  storage.NewSealed(storagetest.NewMemory(), key, storage.ArtifactSealRules()...),
			started: make(chan struct{}), resume: make(chan struct{}),
		}
		done := make(chan *httptest.ResponseRecorder, 1)
		req := f.moduleRequest(t, module, "1.0.0", archive).WithContext(ctx)
		router := f.router(f.db, store)
		go func() {
			defer close(done)
			done <- serveRegistryPublish(router, req)
		}()
		defer func() {
			cancel()
			<-done
		}()
		select {
		case <-store.started:
		case <-ctx.Done():
			t.Fatal("the reserved publish did not reach object storage")
		}
		usage, keys := registryStorageState(t, f.db, f.org.ID, store)
		require.Positive(t, usage.RemovingBytes)
		require.Empty(t, keys)
		setTotal(1024)
		close(store.resume)
		rec := <-done
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		require.True(t, repository.NewModuleVersionRepository(f.db).Exists(module.ID, "1.0.0"))
	})
}

func registryQuotaSnapshot(t *testing.T, db *gorm.DB, orgID uuid.UUID, total int64) func(int64) {
	t.Helper()
	require.NoError(t, db.Model(&models.Organization{}).Where("id = ?", orgID).UpdateColumn("storage_quota", 1024).Error)
	now := time.Now()
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: orgID, TotalBytes: total, MeasuredAt: &now}
	require.NoError(t, db.Create(&snapshot).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&snapshot).Error) })
	return func(total int64) {
		t.Helper()
		require.NoError(t, db.Model(&snapshot).UpdateColumn("total_bytes", total).Error)
	}
}

func checkPublishQuotaTitle(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("publish returned %d, want 422 %s", rec.Code, want)
		return
	}
	var doc struct{ Errors []struct{ Title string } }
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
	require.Len(t, doc.Errors, 1)
	require.Equal(t, want, doc.Errors[0].Title)
}

type pausedRegistryPut struct {
	storage.Client
	started chan struct{}
	resume  chan struct{}
}

func (s *pausedRegistryPut) PutStream(ctx context.Context, key string, r io.Reader, size int64) error {
	close(s.started)
	select {
	case <-s.resume:
		return s.Client.PutStream(ctx, key, r, size)
	case <-ctx.Done():
		return ctx.Err()
	}
}
