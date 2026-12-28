// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// Two providers of one organization may share a name, one private and one public. Deleting one
// removes the files its own versions and platforms name and leaves the other's where they are, by
// either delete route.
func TestDeleteProviderRemovesOnlyItsOwnFiles(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	defer cleanupProviderTables(db, org, user)

	store := storagetest.NewMemory()
	ctx := context.Background()
	// publish stores a provider with one version and one platform the way PublishPlatform does:
	// three files under a prefix of the organization, the provider's name and a random part.
	publish := func(t *testing.T, name, registry, namespace string) (*models.Provider, []string) {
		t.Helper()
		provider := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: name, RegistryName: registry, Namespace: namespace}
		prefix := fmt.Sprintf("providers/%s/%s/%s", org.Name, provider.Name, uuid.NewString())
		version := &models.ProviderVersion{
			ID: uuid.New(), ProviderID: provider.ID, Version: "1.0.0", Protocols: "5.0",
			ShasumsPath: prefix + "/SHA256SUMS", ShasumsSigPath: prefix + "/SHA256SUMS.sig",
		}
		platform := &models.ProviderPlatform{
			ProviderVersionID: version.ID, OS: "linux", Arch: "amd64", Filename: "terraform-provider-shared-name_1.0.0_linux_amd64.zip",
			Shasum: "0000000000000000000000000000000000000000000000000000000000000000", BinaryPath: prefix + "/binary.zip",
		}
		for _, row := range []any{provider, version, platform} {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
		keys := []string{platform.BinaryPath, version.ShasumsPath, version.ShasumsSigPath}
		for _, key := range keys {
			if err := store.Put(ctx, key, []byte(registry)); err != nil {
				t.Fatal(err)
			}
		}
		return provider, keys
	}
	stored := func(key string) bool {
		t.Helper()
		objects, err := store.List(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		return len(objects) > 0
	}

	handler := NewRegistryProviderResourceHandler(repository.NewProviderRepository(db), repository.NewProviderVersionRepository(db), repository.NewOrganizationRepository(db),
		auth.NewService(repository.NewUserRepository(db)), newProviderRBAC(db))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID); c.Next() })
	router.DELETE("/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name", handler.DeleteProvider)
	router.DELETE("/api/v2/registry-providers/:id", handler.DeleteProviderByID)

	del := func(t *testing.T, path string, keys []string) {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodDelete, path, nil))
		if w.Code != http.StatusNoContent {
			t.Fatalf("DELETE %s = %d %s", path, w.Code, w.Body.String())
		}
		var rows []models.ObjectDisposal
		if err := db.Where("target IN ?", keys).Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			t.Cleanup(func() { db.Delete(&row) })
		}
		if len(rows) == 0 {
			t.Fatal("provider deletion did not record its storage targets")
		}
		for _, row := range rows {
			if !stored(row.Target) {
				t.Errorf("provider deletion removed %q before the worker ran", row.Target)
			}
			if err := repository.DisposeObject(t.Context(), db, store, row.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(t *testing.T, what string, keys []string, want bool) {
		t.Helper()
		for _, key := range keys {
			if stored(key) != want {
				t.Errorf("%s: file %s stored = %t, want %t", what, key, !want, want)
			}
		}
	}
	routes := map[string]func(*models.Provider) string{
		"by address": func(p *models.Provider) string {
			return fmt.Sprintf("/api/v2/organizations/%s/registry-providers/%s/%s/%s", org.Name, p.RegistryName, p.Namespace, p.Name)
		},
		"by ID": func(p *models.Provider) string { return "/api/v2/registry-providers/" + p.ID.String() },
	}
	for name, path := range routes {
		for _, first := range []string{"public", "private"} {
			t.Run(name+", the "+first+" one first", func(t *testing.T) {
				providerName := "shared-" + uuid.NewString()[:8]
				private, privateKeys := publish(t, providerName, "private", org.Name)
				public, publicKeys := publish(t, providerName, "public", "upstream-"+uuid.NewString()[:8])
				deleted, deletedKeys, kept, keptKeys := public, publicKeys, private, privateKeys
				if first == "private" {
					deleted, deletedKeys, kept, keptKeys = private, privateKeys, public, publicKeys
				}
				del(t, path(deleted), deletedKeys)
				check(t, "the deleted provider", deletedKeys, false)
				check(t, "the other provider", keptKeys, true)
				del(t, path(kept), keptKeys)
				check(t, "the second deleted provider", keptKeys, false)
			})
		}
	}

	// Versions published under the earlier key layout, providers/<org>/<name>/<version>/..., share
	// their keys between two providers of one name. A shared file stays while either names it, and a
	// signature only a platform row names goes with its provider.
	t.Run("keys two providers share", func(t *testing.T) {
		private, _ := publish(t, "shared-name", "private", org.Name)
		public, _ := publish(t, "shared-name", "public", "upstream-"+uuid.NewString()[:8])
		prefix := fmt.Sprintf("providers/%s/shared-name/1.0.0", org.Name)
		shared := []string{prefix + "/SHA256SUMS", prefix + "/SHA256SUMS.sig", prefix + "/linux_amd64.zip"}
		own := prefix + "/public-only.sig"
		for _, key := range append([]string{own}, shared...) {
			if err := store.Put(ctx, key, []byte("legacy")); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range []*models.Provider{private, public} {
			if err := db.Model(&models.ProviderVersion{}).Where("provider_id = ?", p.ID).
				Updates(map[string]any{"shasums_path": shared[0], "shasums_sig_path": shared[1]}).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Model(&models.ProviderPlatform{}).
				Where("provider_version_id IN (?)", db.Model(&models.ProviderVersion{}).Select("id").Where("provider_id = ?", p.ID)).
				Update("binary_path", shared[2]).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := db.Model(&models.ProviderPlatform{}).
			Where("provider_version_id IN (?)", db.Model(&models.ProviderVersion{}).Select("id").Where("provider_id = ?", public.ID)).
			Update("gpg_signature_path", own).Error; err != nil {
			t.Fatal(err)
		}

		del(t, routes["by ID"](public), append([]string{own}, shared...))
		check(t, "files the private provider still names", shared, true)
		check(t, "the deleted provider's own signature", []string{own}, false)
		del(t, routes["by ID"](private), shared)
		check(t, "files no provider names any more", shared, false)
	})

	// Files keep the key they were published under, which carries the organization's name of that time.
	for name, path := range routes {
		t.Run(name+", after the organization was renamed", func(t *testing.T) {
			provider, keys := publish(t, "renamed-"+uuid.NewString()[:8], "private", org.Name)
			org.Name = "renamed-" + uuid.NewString()[:8]
			if err := db.Model(&models.Organization{}).Where("id = ?", org.ID).Update("name", org.Name).Error; err != nil {
				t.Fatal(err)
			}
			del(t, path(provider), keys)
			check(t, "the deleted provider", keys, false)
		})
	}
}
