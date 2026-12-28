// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

type blockedRegistryUpload struct {
	*storagetest.Memory
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *blockedRegistryUpload) PutStream(ctx context.Context, key string, reader io.Reader, size int64) error {
	s.once.Do(func() { close(s.started) })
	select {
	case <-s.release:
		return s.Memory.PutStream(ctx, key, reader, size)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestRegistryUploadAllowsSettingsEditAndProtectsPurge(t *testing.T) {
	for _, resource := range []string{"module", "provider platform"} {
		t.Run(resource, func(t *testing.T) {
			testRegistryUploadProtectsPurge(t, resource)
		})
	}
}

func testRegistryUploadProtectsPurge(t *testing.T, resource string) {
	t.Helper()
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	disposals := db.Where("starts_with(target, ?) OR starts_with(target, ?) OR target = ?",
		"modules/"+org.Name+"/", "providers/"+org.Name+"/", models.CacheStoragePrefix(org.ID)).Session(&gorm.Session{})
	t.Cleanup(func() {
		var rows []models.ObjectDisposal
		if err := disposals.Find(&rows).Error; err != nil {
			t.Error(err)
		}
		for _, row := range rows {
			db.Delete(&row)
		}
		db.Unscoped().Delete(org)
		db.Where("name = ?", org.Name).Delete(&models.ReservedOrganizationName{})
	})
	store := &blockedRegistryUpload{
		Memory:  storagetest.NewMemory(),
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	publish := blockedProviderPlatformPublish
	if resource == "module" {
		publish = blockedModulePublish
	}
	runPublish := publish(t, db, org, store)
	orgs := repository.NewOrganizationRepository(db)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	finished := make(chan struct{})
	var publishErr error
	go func() {
		defer close(finished)
		publishErr = runPublish(ctx)
	}()
	defer func() {
		cancel()
		<-finished
	}()
	select {
	case <-store.started:
	case <-finished:
		t.Fatalf("publish exited before reaching storage: %v", publishErr)
	case <-ctx.Done():
		t.Fatal("publish did not reach storage")
	}

	// Allow a bounded settings write while the upload holds its row lock.
	editCtx, stopEdit := context.WithTimeout(ctx, 2*time.Second)
	defer stopEdit()
	edited := *org
	edited.DeletionRetentionDays++
	if err := repository.NewOrganizationRepository(db.WithContext(editCtx)).Update(org, &edited, false, true); err != nil {
		t.Fatalf("saving organization settings while the upload is blocked: %v", err)
	}
	invite, err := orgs.CreateInvitation(editCtx, org.ID, org.Name+"@example.com", nil)
	if err != nil {
		t.Fatalf("inviting a member while the upload is blocked: %v", err)
	}
	t.Cleanup(func() {
		db.Delete(&models.OrganizationMember{}, "id = ?", invite.ID)
		db.Delete(&models.User{}, "id = ?", invite.UserID)
	})

	// Seed the tombstone using a non-key update so the test can exercise Purge
	// while the production upload still holds its organization lock.
	now := time.Now().UTC()
	if err := db.WithContext(ctx).Model(org).Updates(map[string]any{"deleted_at": now, "purge_after": now}).Error; err != nil {
		t.Fatal(err)
	}
	orgs = repository.NewOrganizationRepository(db.WithContext(ctx))
	if removed, err := orgs.Purge(org.ID, true); err != nil || removed {
		t.Fatalf("purge during the blocked upload = %t, %v, want it to skip the locked row", removed, err)
	}
	close(store.release)
	<-finished
	if publishErr != nil {
		t.Fatalf("finishing the upload: %v", publishErr)
	}
	if removed, err := orgs.Purge(org.ID, true); err != nil || !removed {
		t.Fatalf("purge after the upload = %t, %v, want removal", removed, err)
	}

	var rows []models.ObjectDisposal
	if err := disposals.Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if err := repository.DisposeObject(ctx, db, store, row.ID); err != nil {
			t.Fatal(err)
		}
	}
	if objects, err := store.List(ctx, ""); err != nil || len(objects) != 0 {
		t.Fatalf("purge left %v in storage: %v", objects, err)
	}
}

func blockedModulePublish(t *testing.T, db *gorm.DB, org *models.Organization, store *blockedRegistryUpload) func(context.Context) error {
	t.Helper()
	module := &models.Module{ID: uuid.New(), OrganizationID: org.ID, Name: "inflight", Provider: "aws"}
	if err := db.Create(module).Error; err != nil {
		t.Fatal(err)
	}
	publisher := registry.NewModulePublisher(repository.NewModuleRepository(db), repository.NewModuleVersionRepository(db), repository.NewOrganizationRepository(db), nil, store)
	archive := moduleTarball(t, "output \"id\" { value = \"test\" }\n")
	return func(ctx context.Context) error {
		_, err := publisher.PublishVersionFromTarball(ctx, module.ID, "1.0.0", bytes.NewReader(archive), int64(len(archive)))
		return err
	}
}

func blockedProviderPlatformPublish(t *testing.T, db *gorm.DB, org *models.Organization, store *blockedRegistryUpload) func(context.Context) error {
	t.Helper()
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	t.Cleanup(func() { cleanupProviderTables(db, org, user) })
	provider := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: "inflight", RegistryName: "private", Namespace: org.Name}
	if err := db.Create(provider).Error; err != nil {
		t.Fatal(err)
	}
	armor, keyID, sign := freshPublisherKey(t)
	key := &models.GPGKey{OrganizationID: org.ID, KeyID: keyID, ASCIIArmor: armor, CreatedBy: user.ID}
	if err := db.Create(key).Error; err != nil {
		t.Fatal(err)
	}
	handler := NewRegistryProviderPublishingHandler(
		repository.NewProviderRepository(db), repository.NewProviderVersionRepository(db),
		repository.NewOrganizationRepository(db), repository.NewGPGKeyRepository(db),
		auth.NewService(repository.NewUserRepository(db)), newProviderRBAC(db), store,
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID); c.Next() })
	router.POST("/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms", handler.PublishProviderPlatform)

	url := fmt.Sprintf("/organizations/%s/registry-providers/private/%s/%s/versions/1.0.0/platforms", org.Name, org.Name, provider.Name)
	filename := "terraform-provider-inflight_1.0.0_linux_amd64.zip"
	binary := []byte("provider binary")
	shasums := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(binary), filename)
	req := providerPlatformRequest(t, url, "amd64", filename, keyID, "5.0", binary, shasums, sign(shasums, false))
	return func(ctx context.Context) error {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, req.WithContext(ctx))
		if recorder.Code != http.StatusCreated {
			return fmt.Errorf("publishing provider platform returned %d: %s", recorder.Code, recorder.Body.String())
		}
		return nil
	}
}
