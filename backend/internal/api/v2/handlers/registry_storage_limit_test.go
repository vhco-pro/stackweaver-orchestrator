// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

const (
	storageModuleRoute   = "/api/v2/organizations/:name/registry/modules/:module_name/:provider/versions"
	storageProviderRoute = "/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms"
)

type registryStorageFixture struct {
	db    *gorm.DB
	org   *models.Organization
	user  *models.User
	keyID string
	sign  func([]byte, bool) []byte
}

func setupRegistryStoragePublish(t *testing.T, db *gorm.DB) *registryStorageFixture {
	t.Helper()
	org := setupTestOrg(t, db)
	user := createRegistryTestUser(t, db)
	makeUserOrgOwner(t, db, org, user)
	armor, keyID, sign := freshPublisherKey(t)
	registryTestInsert(t, db, &models.GPGKey{OrganizationID: org.ID, KeyID: keyID, ASCIIArmor: armor, CreatedBy: user.ID})
	t.Cleanup(func() {
		for _, query := range []string{
			"DELETE FROM provider_downloads WHERE provider_platform_id IN (SELECT pp.id FROM provider_platforms pp JOIN provider_versions pv ON pv.id = pp.provider_version_id JOIN providers p ON p.id = pv.provider_id WHERE p.organization_id = ?)",
			"DELETE FROM provider_platforms WHERE provider_version_id IN (SELECT pv.id FROM provider_versions pv JOIN providers p ON p.id = pv.provider_id WHERE p.organization_id = ?)",
			"DELETE FROM provider_versions WHERE provider_id IN (SELECT id FROM providers WHERE organization_id = ?)",
			"DELETE FROM providers WHERE organization_id = ?",
			"DELETE FROM gpg_keys WHERE organization_id = ?",
		} {
			if err := db.Exec(query, org.ID).Error; err != nil {
				t.Error(err)
			}
		}
	})
	removeRegistryDisposals(t, db, org.ID)
	return &registryStorageFixture{db: db, org: org, user: user, keyID: keyID, sign: sign}
}

func removeRegistryDisposals(t *testing.T, db *gorm.DB, orgID uuid.UUID) {
	t.Helper()
	t.Cleanup(func() {
		if err := db.Delete(&models.ObjectDisposal{}, "organization_id = ?", orgID).Error; err != nil {
			t.Error(err)
		}
	})
}

func registryTestInsert(t *testing.T, db *gorm.DB, row any) {
	t.Helper()
	if err := db.Create(row).Error; err != nil {
		t.Fatalf("seeding %T: %v", row, err)
	}
}

func (f *registryStorageFixture) router(db *gorm.DB, store storage.Client, limiter ...*RegistryPublishLimiter) *gin.Engine {
	orgs := repository.NewOrganizationRepository(db)
	modules, versions := repository.NewModuleRepository(db), repository.NewModuleVersionRepository(db)
	authService, permissions := auth.NewService(repository.NewUserRepository(db)), newProviderRBAC(db)
	module := NewRegistryPublishingHandler(modules, versions, orgs, nil, authService, permissions, nil,
		registry.NewModulePublisher(modules, versions, orgs, nil, store))
	providers := repository.NewProviderRepository(db)
	provider := NewRegistryProviderPublishingHandler(providers, repository.NewProviderVersionRepository(db),
		orgs, repository.NewGPGKeyRepository(db), authService, permissions, store)
	if len(limiter) != 0 {
		module.SetRegistryPublishLimiter(limiter[0])
		provider.SetRegistryPublishLimiter(limiter[0])
	}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", f.user.ID) })
	router.POST(storageModuleRoute, middleware.MaxBodyBytes(MaxModuleUploadBytes), module.PublishVersion)
	router.POST(storageProviderRoute, middleware.MaxBodyBytes(MaxProviderUploadBytes), provider.PublishProviderPlatform)
	router.DELETE(storageModuleDeleteRoute, module.DeleteModule)
	router.DELETE("/api/v2/organizations/:name/registry/modules", module.DeleteAllModules)
	router.DELETE(storageModuleDeleteRoute+"/versions/:version", module.DeleteModuleVersion)
	providerResources := NewRegistryProviderResourceHandler(providers, repository.NewProviderVersionRepository(db), orgs, authService, permissions)
	router.DELETE(storageProviderDeleteRoute, providerResources.DeleteProvider)
	router.DELETE(storageProviderDeleteRoute+"/versions/:version", providerResources.DeleteProviderVersion)
	router.DELETE("/api/v2/registry-providers/:id", providerResources.DeleteProviderByID)
	return router
}

func (f *registryStorageFixture) module(t *testing.T, name string) *models.Module {
	t.Helper()
	module := &models.Module{ID: uuid.New(), OrganizationID: f.org.ID, Name: name, Provider: "aws"}
	registryTestInsert(t, f.db, module)
	return module
}

func (f *registryStorageFixture) provider(t *testing.T, name string) *models.Provider {
	t.Helper()
	provider := &models.Provider{ID: uuid.New(), OrganizationID: f.org.ID, Name: name, Namespace: f.org.Name, RegistryName: "private"}
	registryTestInsert(t, f.db, provider)
	return provider
}

func (f *registryStorageFixture) moduleRequest(t *testing.T, module *models.Module, version string, archive []byte) *http.Request {
	t.Helper()
	path := fmt.Sprintf("/api/v2/organizations/%s/registry/modules/%s/aws/versions", f.org.Name, module.Name)
	return publishFormRequest(t, path, map[string]string{"version": version}, map[string][]byte{"file": archive})
}

func (f *registryStorageFixture) providerRequest(t *testing.T, provider *models.Provider, arch string, binary []byte, armored bool, previousChecksums ...string) (*http.Request, int64) {
	t.Helper()
	path := fmt.Sprintf("/api/v2/organizations/%s/registry-providers/%s/%s/%s/versions/1.0.0/platforms", f.org.Name, provider.RegistryName, provider.Namespace, provider.Name)
	filename := "terraform-provider-" + provider.Name + "_1.0.0_linux_" + arch + ".zip"
	shasums := fmt.Appendf([]byte(strings.Join(previousChecksums, "")), "%x  %s\n", sha256.Sum256(binary), filename)
	sig := f.sign(shasums, armored)
	return providerPlatformRequest(t, path, arch, filename, f.keyID, "5.0", binary, shasums, sig), int64(len(binary) + len(shasums) + len(sig))
}

func serveRegistryPublish(router http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func setRegistryTestLimit(t *testing.T, db *gorm.DB, orgID uuid.UUID, limit int64) {
	t.Helper()
	if err := db.Model(&models.Organization{}).Where("id = ?", orgID).UpdateColumn("registry_storage_limit", limit).Error; err != nil {
		t.Fatal(err)
	}
}

func checkRegistryLimitRefusal(t *testing.T, rec *httptest.ResponseRecorder, used, size, limit int64) string {
	t.Helper()
	var response struct {
		Errors []struct{ Title, Detail string }
	}
	want := fmt.Sprintf("Registry storage uses %d bytes. Publishing %d bytes exceeds the limit of %d bytes.", used, size, limit)
	if err := json.Unmarshal(rec.Body.Bytes(), &response); rec.Code != http.StatusUnprocessableEntity || err != nil ||
		len(response.Errors) != 1 || response.Errors[0].Title != "Registry Storage Limit Reached" || response.Errors[0].Detail != want {
		t.Errorf("publish returned %d %s, want 422 Registry Storage Limit Reached with %q", rec.Code, rec.Body.String(), want)
	}
	return want
}

func registryStorageState(t *testing.T, db *gorm.DB, orgID uuid.UUID, store storage.Client) (repository.RegistryStorageUsage, map[string]int64) {
	t.Helper()
	usage, err := repository.NewRegistryStorageRepository(db).Usage(t.Context(), orgID)
	if err != nil {
		t.Fatal(err)
	}
	objects, err := store.List(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	keys := make(map[string]int64, len(objects))
	for _, object := range objects {
		keys[object.Key] = object.Size
	}
	return usage, keys
}

// The rebuilt archive contains filesystem timestamps. Measure the actual file after the
// publisher has built it, just as the first version lookup starts, to test one-byte boundaries.
func limitForRebuiltArchive(t *testing.T, db *gorm.DB, orgID uuid.UUID, delta int64) *int64 {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	var size int64
	name := "registry-test:measure-archive"
	query := db.Callback().Query()
	if err := query.Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if size != 0 || tx.Statement.Table != "module_versions" {
			return
		}
		files, err := filepath.Glob(filepath.Join(dir, "module-*", "module.tar.gz"))
		if err != nil || len(files) != 1 {
			return
		}
		info, err := os.Stat(files[0])
		if err != nil {
			t.Fatal(err)
		}
		size = info.Size()
		setRegistryTestLimit(t, db, orgID, size+delta)
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := query.Remove(name); err != nil {
			t.Error(err)
		}
	})
	return &size
}

func TestRegistryStorageLimit_RefusesAPublishPastIt(t *testing.T) {
	archive := moduleTarball(t, "output \"id\" { value = \"test\" }\n")
	for _, kind := range []string{"module", "provider", "second platform", "tag capture"} {
		for _, delta := range []int64{1, 0, -1} {
			t.Run(fmt.Sprintf("%s/%+d", kind, delta), func(t *testing.T) {
				if kind == "tag capture" {
					checkCaptureStorageLimit(t, archive, delta)
					return
				}
				f := setupRegistryStoragePublish(t, setupTestDB(t))
				store := storagetest.NewMemory()
				router := f.router(f.db, store)
				var req *http.Request
				var size int64
				sizeFromArchive := &size
				var module *models.Module
				var provider *models.Provider
				if kind == "module" {
					module = f.module(t, "boundary")
					req = f.moduleRequest(t, module, "1.0.0", archive)
					sizeFromArchive = limitForRebuiltArchive(t, f.db, f.org.ID, delta)
				} else {
					provider = f.provider(t, "boundary")
					var previousChecksums string
					if kind == "second platform" {
						firstBinary := []byte("first binary")
						first, _ := f.providerRequest(t, provider, "amd64", firstBinary, false)
						if rec := serveRegistryPublish(router, first); rec.Code != http.StatusCreated {
							t.Fatalf("publishing the first platform returned %d %s", rec.Code, rec.Body.String())
						}
						previousChecksums = fmt.Sprintf("%x  terraform-provider-%s_1.0.0_linux_amd64.zip\n", sha256.Sum256(firstBinary), provider.Name)
					}
					req, size = f.providerRequest(t, provider, "arm64", []byte("second binary"), true, previousChecksums)
				}
				before, keysBefore := registryStorageState(t, f.db, f.org.ID, store)
				var used int64
				for _, size := range keysBefore {
					used += size
				}
				if kind != "module" {
					setRegistryTestLimit(t, f.db, f.org.ID, used+size+delta)
				}
				rec := serveRegistryPublish(router, req)
				size = *sizeFromArchive
				if size == 0 {
					t.Fatal("the publish did not reach archive measurement")
				}
				if delta < 0 {
					checkRegistryLimitRefusal(t, rec, used, size, used+size+delta)
					after, keysAfter := registryStorageState(t, f.db, f.org.ID, store)
					if before != after || !cmp.Equal(keysBefore, keysAfter) {
						t.Errorf("refusal changed usage from %+v to %+v or storage keys: %s", before, after, cmp.Diff(keysBefore, keysAfter))
					}
					if module != nil && repository.NewModuleVersionRepository(f.db).Exists(module.ID, "1.0.0") {
						t.Error("refusal created a module version")
					}
					if provider != nil {
						versions, err := repository.NewProviderVersionRepository(f.db).ListByProvider(provider.ID)
						wantVersions := 0
						if kind == "second platform" {
							wantVersions = 1
						}
						if err != nil || len(versions) != wantVersions || (wantVersions == 1 && len(versions[0].Platforms) != 1) {
							t.Errorf("refusal changed the provider versions or platforms: %+v, %v", versions, err)
						}
					}
					return
				}
				if rec.Code != http.StatusCreated {
					t.Fatalf("publish returned %d %s, want 201", rec.Code, rec.Body.String())
				}
				after, keysAfter := registryStorageState(t, f.db, f.org.ID, store)
				var stored int64
				for _, size := range keysAfter {
					stored += size
				}
				if stored != used+size || after.PublishedBytes+after.RemovingBytes != stored {
					t.Errorf("storage holds %d bytes, want %d accounted bytes; usage %+v", stored, used+size, after)
				}
				if kind == "second platform" {
					var disposals []models.ObjectDisposal
					if err := f.db.Where("organization_id = ?", f.org.ID).Find(&disposals).Error; err != nil {
						t.Fatal(err)
					}
					if len(disposals) != 2 {
						t.Fatalf("found %d pending disposals, want the two replaced files", len(disposals))
					}
					for _, row := range disposals {
						if bytes, ok := keysBefore[row.Target]; !ok || row.SizeBytes != bytes || strings.HasSuffix(row.Target, "/binary.zip") {
							t.Errorf("incorrect charge for replaced object %s: %d bytes", row.Target, row.SizeBytes)
						}
					}
				}
			})
		}
	}
}

func checkCaptureStorageLimit(t *testing.T, archive []byte, delta int64) {
	t.Helper()
	f := setupModuleCapture(t)
	removeRegistryDisposals(t, f.db, f.orgA)
	item := f.claimedCapture(t, "v1.0.0", "wi")
	size := limitForRebuiltArchive(t, f.db, f.orgA, delta)
	manifest := `{"lfs_pointer_count":0}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot",
		io.MultiReader(bytes.NewReader(archive), strings.NewReader(manifest)))
	req.Header.Set("X-Test-Key", "wi")
	req.Header.Set(runnercontract.HeaderSnapshotCommit, captureCommit)
	req.Header.Set(runnercontract.HeaderSnapshotManifestSize, strconv.Itoa(len(manifest)))
	rec := serveRegistryPublish(f.r, req)
	if *size == 0 {
		t.Fatal("the capture did not reach archive measurement")
	}
	usage, keys := registryStorageState(t, f.db, f.orgA, f.store)
	if delta < 0 {
		detail := checkRegistryLimitRefusal(t, rec, 0, *size, *size+delta)
		if current := f.reload(t, item.ID); current.Status != models.WorkItemStatusFailed || current.ErrorMessage != detail {
			t.Errorf("capture ended with %s and %q, want failed and %q", current.Status, current.ErrorMessage, detail)
		}
		if len(keys) != 0 || usage.PublishedBytes != 0 || usage.RemovingBytes != 0 || f.versions.Exists(f.module.ID, "1.0.0") {
			t.Errorf("refusal left registry files or rows: %+v, %v", usage, keys)
		}
		return
	}
	if rec.Code != http.StatusOK || len(keys) != 1 || usage.PublishedBytes != *size || usage.RemovingBytes != 0 {
		t.Errorf("capture returned %d %s and usage %+v, want 200 and %d published bytes", rec.Code, rec.Body.String(), usage, *size)
	}
}

func TestRegistryStorageLimit_ConcurrentPublishes(t *testing.T) {
	f := setupRegistryStoragePublish(t, setupTestDB(t))
	store := storagetest.NewMemory()
	routers := [2]*gin.Engine{f.router(f.db, store), f.router(f.db, store)}
	// Give each archive and signed platform more than half of the same limit.
	binary := make([]byte, 200)
	padding := make([]byte, 280)
	random := rand.New(rand.NewPCG(1, 2))
	for i := range padding {
		padding[i] = byte(random.Uint32())
	}
	archive := moduleTarball(t, fmt.Sprintf("output \"id\" { value = \"test\" }\n# %x\n", padding))
	modules := [2]*models.Module{f.module(t, "first"), f.module(t, "second")}
	providers := [2]*models.Provider{f.provider(t, "first"), f.provider(t, "second")}
	var requests []*http.Request
	for _, module := range modules {
		requests = append(requests, f.moduleRequest(t, module, "1.0.0", archive))
	}
	var maxSize int64
	for _, provider := range providers {
		req, size := f.providerRequest(t, provider, "amd64", binary, false)
		maxSize = max(maxSize, size)
		requests = append(requests, req)
	}
	setRegistryTestLimit(t, f.db, f.org.ID, maxSize)
	// Hold the first admission before its insert until the other requests have
	// reached the advisory lock. Without the lock all four can instead reach
	// their insert, having read the same usage.
	type publishIndex struct{}
	var arrived [4]sync.Once
	ready := make(chan struct{}, len(arrived))
	proceed := make(chan struct{})
	announce := func(tx *gorm.DB) {
		if i, ok := tx.Statement.Context.Value(publishIndex{}).(int); ok {
			arrived[i].Do(func() { ready <- struct{}{} })
		}
	}
	const barrier = "registry-test:admission-barrier"
	raw, create := f.db.Callback().Raw(), f.db.Callback().Create()
	if err := raw.Before("gorm:raw").Register(barrier, func(tx *gorm.DB) {
		if strings.Contains(tx.Statement.SQL.String(), "pg_advisory_xact_lock") &&
			len(tx.Statement.Vars) == 1 && tx.Statement.Vars[0] == "registry-storage:"+f.org.ID.String() {
			announce(tx)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := create.Before("gorm:create").Register(barrier, func(tx *gorm.DB) {
		if tx.Statement.Table == "object_disposals" {
			announce(tx)
			select {
			case <-proceed:
			case <-tx.Statement.Context.Done():
				_ = tx.AddError(tx.Statement.Context.Err())
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(raw.Remove(barrier), create.Remove(barrier)); err != nil {
			t.Error(err)
		}
	})
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]*httptest.ResponseRecorder, len(requests))
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for i, req := range requests {
		wg.Go(func() {
			<-start
			results[i] = serveRegistryPublish(routers[i%2], req.WithContext(context.WithValue(ctx, publishIndex{}, i)))
		})
	}
	close(start)
	for range requests {
		select {
		case <-ready:
		case <-ctx.Done():
			close(proceed)
			wg.Wait()
			t.Fatal("publish requests did not all reach admission")
		}
	}
	close(proceed)
	wg.Wait()
	created := 0
	for _, rec := range results {
		switch rec.Code {
		case http.StatusCreated:
			created++
		case http.StatusUnprocessableEntity:
			if !strings.Contains(rec.Body.String(), "Registry Storage Limit Reached") {
				t.Errorf("unexpected refusal: %s", rec.Body.String())
			}
		default:
			t.Errorf("publish returned %d %s", rec.Code, rec.Body.String())
		}
	}
	if created != 1 {
		t.Errorf("%d successful publishes, want exactly one", created)
	}
	usage, keys := registryStorageState(t, f.db, f.org.ID, store)
	var stored int64
	for _, size := range keys {
		stored += size
	}
	if stored > maxSize || usage.PublishedBytes != stored || usage.RemovingBytes != 0 {
		t.Errorf("stored %d bytes under limit %d with usage %+v", stored, maxSize, usage)
	}
}
