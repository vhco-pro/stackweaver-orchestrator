// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	storageModuleDeleteRoute   = "/api/v2/organizations/:name/registry/modules/:module_name/:provider"
	storageProviderDeleteRoute = "/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name"
)

func (f *registryStorageFixture) deleteModuleRequest(t *testing.T, module *models.Module, version string) *http.Request {
	t.Helper()
	path := fmt.Sprintf("/api/v2/organizations/%s/registry/modules/%s/%s", f.org.Name, module.Name, module.Provider)
	if version != "" {
		path += "/versions/" + version
	}
	return httptest.NewRequestWithContext(t.Context(), http.MethodDelete, path, nil)
}

func (f *registryStorageFixture) deleteProviderRequest(t *testing.T, provider *models.Provider, byID bool) *http.Request {
	t.Helper()
	path := fmt.Sprintf("/api/v2/organizations/%s/registry-providers/%s/%s/%s", f.org.Name, provider.RegistryName, provider.Namespace, provider.Name)
	if byID {
		path = "/api/v2/registry-providers/" + provider.ID.String()
	}
	return httptest.NewRequestWithContext(t.Context(), http.MethodDelete, path, nil)
}

func expectRegistryStatus(t *testing.T, router http.Handler, req *http.Request, want int) {
	t.Helper()
	if rec := serveRegistryPublish(router, req); rec.Code != want {
		t.Fatalf("%s %s returned %d %s, want %d", req.Method, req.URL.Path, rec.Code, rec.Body.String(), want)
	}
}

func TestRegistryDelete_RemovesFiles(t *testing.T) {
	for _, kind := range []string{"module", "module version", "provider", "provider version", "provider by ID"} {
		t.Run(kind, func(t *testing.T) {
			f := setupRegistryStoragePublish(t, setupTestDB(t))
			store := &registryPublishTestStore{Memory: storagetest.NewMemory()}
			router := f.router(f.db, store)
			var remove *http.Request
			var download any
			var downloadID uuid.UUID
			if strings.HasPrefix(kind, "module") {
				module := f.module(t, "delete")
				archive := moduleTarball(t, "output \"id\" { value = \"test\" }\n")
				expectRegistryStatus(t, router, f.moduleRequest(t, module, "1.0.0", archive), http.StatusCreated)
				v, err := repository.NewModuleVersionRepository(f.db).GetByModuleAndVersion(module.ID, "1.0.0")
				if err != nil {
					t.Fatal(err)
				}
				downloadID = uuid.New()
				download = &models.ModuleDownload{ID: downloadID, ModuleVersionID: v.ID}
				version := ""
				if kind == "module version" {
					version = "1.0.0"
				}
				remove = f.deleteModuleRequest(t, module, version)
			} else {
				provider := f.provider(t, "delete")
				req, _ := f.providerRequest(t, provider, "amd64", []byte("private binary"), false)
				if kind == "provider version" {
					req.URL.Path = strings.Replace(req.URL.Path, "/versions/1.0.0/", "/versions/v1.0.0/", 1)
				}
				expectRegistryStatus(t, router, req, http.StatusCreated)
				v, err := repository.NewProviderVersionRepository(f.db).GetByProviderAndVersion(provider.ID, "1.0.0")
				if err != nil || len(v.Platforms) != 1 {
					t.Fatalf("loading the published platform: %v", err)
				}
				downloadID = uuid.New()
				download = &models.ProviderDownload{ID: downloadID, ProviderPlatformID: v.Platforms[0].ID}
				remove = f.deleteProviderRequest(t, provider, kind == "provider by ID")
				if kind == "provider version" {
					remove.URL.Path += "/versions/v1.0.0"
				}
			}
			registryTestInsert(t, f.db, download)
			t.Cleanup(func() {
				if err := f.db.Delete(download, "id = ?", downloadID).Error; err != nil {
					t.Error(err)
				}
			})
			removed, _ := registryStorageState(t, f.db, f.org.ID, store)

			if strings.HasPrefix(kind, "provider") {
				sibling := &models.Provider{ID: uuid.New(), OrganizationID: f.org.ID, Name: "delete", Namespace: f.org.Name, RegistryName: "public"}
				registryTestInsert(t, f.db, sibling)
				req, _ := f.providerRequest(t, sibling, "amd64", []byte("public binary"), false)
				expectRegistryStatus(t, router, req, http.StatusCreated)
			}
			before, keysBefore := registryStorageState(t, f.db, f.org.ID, store)
			store.deleteErr = errors.New("storage is unavailable")
			expectRegistryStatus(t, router, remove, http.StatusNoContent)
			var count int64
			if err := f.db.Model(download).Where("id = ?", downloadID).Count(&count).Error; err != nil || count != 0 {
				t.Errorf("delete left %d download rows (%v)", count, err)
			}
			pending, keysPending := registryStorageState(t, f.db, f.org.ID, store)
			if pending.RemovingBytes != removed.PublishedBytes || pending.PublishedBytes+pending.RemovingBytes != before.PublishedBytes ||
				!cmp.Equal(keysBefore, keysPending) {
				t.Errorf("pending delete changed tracked total or storage keys: usage %+v became %+v, keys %s", before, pending, cmp.Diff(keysBefore, keysPending))
			}
			if errs := sweepRegistryFiles(t, f.db, f.org.ID, store, 0); len(errs) == 0 {
				t.Error("the first sweep did not reach unavailable storage")
			}
			if retry, _ := registryStorageState(t, f.db, f.org.ID, store); retry != pending {
				t.Errorf("failed sweep changed usage from %+v to %+v", pending, retry)
			}
			store.deleteErr = nil
			if errs := sweepRegistryFiles(t, f.db, f.org.ID, store, time.Minute); len(errs) != 0 {
				t.Fatalf("retrying the removals: %v", errs)
			}
			after, keysAfter := registryStorageState(t, f.db, f.org.ID, store)
			want := before.PublishedBytes - removed.PublishedBytes
			var stored int64
			for key, size := range keysAfter {
				stored += size
				if size != keysBefore[key] {
					t.Errorf("the worker produced unexpected object %s", key)
				}
			}
			if after.PublishedBytes != want || after.RemovingBytes != 0 || stored != want {
				t.Errorf("sweep left usage %+v and %d stored bytes, want %d retained bytes", after, stored, want)
			}
			if strings.HasPrefix(kind, "provider") {
				survivor, err := repository.NewProviderRepository(f.db).GetByComposite(f.org.ID, "public", f.org.Name, "delete")
				if err != nil {
					t.Fatal(err)
				}
				v, err := repository.NewProviderVersionRepository(f.db).GetByProviderAndVersion(survivor.ID, "1.0.0")
				if err != nil || len(v.Platforms) != 1 {
					t.Fatalf("loading the surviving provider: %v", err)
				}
				for _, key := range []string{v.ShasumsPath, v.ShasumsSigPath, v.Platforms[0].BinaryPath} {
					if _, err := store.Get(t.Context(), key); err != nil {
						t.Errorf("reading surviving file %s: %v", key, err)
					}
				}
			}
		})
	}
}

func TestRegistryDelete_CancelStopsWaitingForPublishLock(t *testing.T) {
	for _, kind := range []string{"module", "all modules", "module version", "provider", "provider by ID"} {
		t.Run(kind, func(t *testing.T) {
			f := setupRegistryStoragePublish(t, setupTestDB(t))
			router := f.router(f.db, storagetest.NewMemory())
			var remove *http.Request
			var row any
			var id uuid.UUID
			if strings.HasPrefix(kind, "provider") {
				provider := f.provider(t, "cancel")
				row, id = provider, provider.ID
				remove = f.deleteProviderRequest(t, provider, kind == "provider by ID")
			} else {
				module := f.module(t, "cancel")
				row, id = module, module.ID
				remove = f.deleteModuleRequest(t, module, "")
				switch kind {
				case "all modules":
					remove.URL.Path = fmt.Sprintf("/api/v2/organizations/%s/registry/modules", f.org.Name)
				case "module version":
					registryTestInsert(t, f.db, &models.ModuleVersion{ModuleID: module.ID, Version: "1.0.0"})
					remove = f.deleteModuleRequest(t, module, "1.0.0")
				}
			}

			hold := f.db.Begin()
			if hold.Error != nil {
				t.Fatal(hold.Error)
			}
			t.Cleanup(func() { hold.Rollback() })
			if err := hold.Clauses(clause.Locking{Strength: "KEY SHARE"}).First(row, "id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			pid := dbtest.BackendPID(t, hold)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			var response *httptest.ResponseRecorder
			go func() {
				defer close(done)
				response = serveRegistryPublish(router, remove.WithContext(ctx))
			}()
			defer func() {
				hold.Rollback()
				<-done
			}()
			dbtest.WaitUntilBlocked(t, f.db, pid, done)
			cancel()
			select {
			case <-done:
				if response.Code == http.StatusNoContent {
					t.Fatal("canceled delete reported success while the publish lock was held")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("canceled delete kept waiting for the publish lock")
			}
			if err := hold.Rollback().Error; err != nil {
				t.Fatal(err)
			}
			expectRegistryStatus(t, router, remove, http.StatusNoContent)
		})
	}
}

func TestRegistryDelete_DuringAPublish(t *testing.T) {
	for _, kind := range []string{"module", "module version", "provider", "provider version"} {
		t.Run(kind, func(t *testing.T) {
			f := setupRegistryStoragePublish(t, setupTestDB(t))
			store := &blockedRegistryUpload{Memory: storagetest.NewMemory(), started: make(chan struct{}), release: make(chan struct{})}
			router := f.router(f.db, store)
			var upload, remove *http.Request
			var survivingModuleID uuid.UUID
			if strings.HasPrefix(kind, "provider") {
				provider := f.provider(t, "race")
				upload, _ = f.providerRequest(t, provider, "amd64", []byte("binary"), false)
				remove = f.deleteProviderRequest(t, provider, false)
				if kind == "provider version" {
					remove.URL.Path += "/versions/1.0.0"
				}
			} else {
				module := f.module(t, "race")
				archive := moduleTarball(t, "output \"id\" { value = \"test\" }\n")
				version := ""
				if kind == "module version" {
					version = "1.0.0"
					survivingModuleID = module.ID
					expectRegistryStatus(t, f.router(f.db, store.Memory), f.moduleRequest(t, module, version, archive), http.StatusCreated)
				}
				upload = f.moduleRequest(t, module, "2.0.0", archive)
				remove = f.deleteModuleRequest(t, module, version)
			}

			var pid int
			var pidErr error
			raw := f.db.Callback().Raw()
			const hook = "registry-test:publish-pid"
			if err := raw.After("gorm:raw").Register(hook, func(tx *gorm.DB) {
				if len(tx.Statement.Vars) == 1 {
					key, _ := tx.Statement.Vars[0].(string)
					if strings.HasPrefix(key, "module-version:") || strings.HasPrefix(key, "provider-version:") {
						pidErr = tx.Session(&gorm.Session{NewDB: true}).Raw("SELECT pg_backend_pid()").Scan(&pid).Error
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := raw.Remove(hook); err != nil {
					t.Error(err)
				}
			})

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			published := make(chan *httptest.ResponseRecorder, 1)
			go func() { published <- serveRegistryPublish(router, upload.WithContext(ctx)) }()
			defer func() {
				cancel()
				if published != nil {
					<-published
				}
			}()
			select {
			case <-store.started:
			case rec := <-published:
				published = nil
				t.Fatalf("publish exited before reaching storage: %d %s", rec.Code, rec.Body.String())
			case <-ctx.Done():
				t.Fatal("publish did not reach storage")
			}

			if pidErr != nil || pid == 0 {
				t.Fatalf("reading the publishing connection ID: %d, %v", pid, pidErr)
			}

			deleted := make(chan struct{})
			var deleteResponse *httptest.ResponseRecorder
			go func() {
				defer close(deleted)
				deleteResponse = serveRegistryPublish(router, remove.WithContext(ctx))
			}()
			defer func() {
				cancel()
				select {
				case <-store.release:
				default:
					close(store.release)
				}
				<-deleted
			}()
			dbtest.WaitUntilBlocked(t, f.db, pid, deleted)
			close(store.release)
			rec := <-published
			published = nil
			if rec.Code != http.StatusCreated {
				t.Fatalf("in-flight publish returned %d %s", rec.Code, rec.Body.String())
			}
			<-deleted
			if deleteResponse.Code != http.StatusNoContent {
				t.Fatalf("delete returned %d %s", deleteResponse.Code, deleteResponse.Body.String())
			}

			if errs := sweepRegistryFiles(t, f.db, f.org.ID, store, 0); len(errs) != 0 {
				t.Fatalf("sweeping deleted files: %v", errs)
			}
			usage, objects := registryStorageState(t, f.db, f.org.ID, store)
			var survivingBytes int64
			if survivingModuleID != uuid.Nil {
				versions := repository.NewModuleVersionRepository(f.db)
				survivor, err := versions.GetByModuleAndVersion(survivingModuleID, "2.0.0")
				if err != nil {
					t.Fatal(err)
				}
				survivingBytes = survivor.TarballSize
				if len(objects) != 1 || objects[survivor.TarballPath] != survivingBytes {
					t.Errorf("storage contains %v, want the later version's archive at %s", objects, survivor.TarballPath)
				}
			} else if len(objects) != 0 {
				t.Errorf("storage still contains %v", objects)
			}
			if usage.PublishedBytes != survivingBytes || usage.RemovingBytes != 0 {
				t.Errorf("usage after concurrent delete and publish is %+v, want %d published bytes", usage, survivingBytes)
			}
		})
	}
}

func TestRegistryStorageLimit_DeletesFail(t *testing.T) {
	f := setupRegistryStoragePublish(t, setupTestDB(t))
	store := &registryPublishTestStore{Memory: storagetest.NewMemory(), deleteErr: errors.New("storage refuses deletes")}
	router := f.router(f.db, store)
	var providers []*models.Provider
	var uploads []*http.Request
	var sizes []int64
	for _, name := range []string{"first", "other", "third"} {
		provider := f.provider(t, name)
		req, size := f.providerRequest(t, provider, "amd64", []byte("binary"), false)
		providers, uploads, sizes = append(providers, provider), append(uploads, req), append(sizes, size)
	}
	limit := sizes[0] + sizes[1]
	setRegistryTestLimit(t, f.db, f.org.ID, limit)
	for i, provider := range providers[:2] {
		expectRegistryStatus(t, router, uploads[i], http.StatusCreated)
		expectRegistryStatus(t, router, f.deleteProviderRequest(t, provider, false), http.StatusNoContent)
		if errs := sweepRegistryFiles(t, f.db, f.org.ID, store, 0); len(errs) == 0 {
			t.Error("the disposal worker did not attempt the delete")
		}
	}
	rec := serveRegistryPublish(router, uploads[2])
	checkRegistryLimitRefusal(t, rec, limit, sizes[2], limit)
	usage, files := registryStorageState(t, f.db, f.org.ID, store)
	var stored int64
	for _, size := range files {
		stored += size
	}
	if usage.PublishedBytes != 0 || usage.RemovingBytes != limit || stored != limit {
		t.Errorf("storage holds %d bytes with usage %+v, want %d bytes pending removal", stored, usage, limit)
	}
}
