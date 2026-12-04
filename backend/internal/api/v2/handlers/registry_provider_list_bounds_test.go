// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

type providerListPage struct {
	Meta struct {
		Limit      int `json:"limit"`
		NextOffset int `json:"next_offset"`
	} `json:"meta"`
	Providers []struct {
		Name string `json:"name"`
	} `json:"providers"`
}

// TestRegistryProviderListPageSize: a list or search asks for at most the default page when the
// requested limit is zero or negative, as module lists do.
func TestRegistryProviderListPageSize(t *testing.T) {
	db := setupTestDBForProvider(t)
	var org *models.Organization
	t.Cleanup(func() {
		if org == nil {
			return
		}
		db.Exec("DELETE FROM provider_versions WHERE provider_id IN (SELECT id FROM providers WHERE organization_id = ?)", org.ID)
		db.Exec("DELETE FROM providers WHERE organization_id = ?", org.ID)
		db.Exec("DELETE FROM organizations WHERE id = ?", org.ID)
	})
	org = setupTestOrgForProvider(t, db)
	prefix := "pagesize" + uuid.NewString()[:8]
	for i := range 20 {
		p := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: fmt.Sprintf("%s-%02d", prefix, i), RegistryName: "public", Namespace: org.Name}
		if err := db.Create(p).Error; err != nil {
			t.Fatalf("create provider: %v", err)
		}
		if err := db.Create(&models.ProviderVersion{ProviderID: p.ID, Version: "1.0.0", Protocols: "5.0"}).Error; err != nil {
			t.Fatalf("create provider version: %v", err)
		}
	}
	router := providerListRouter(t, db)

	for _, path := range []string{
		fmt.Sprintf("/v1/providers/%s?limit=-1", org.Name),
		fmt.Sprintf("/v1/providers/%s?limit=0", org.Name),
		fmt.Sprintf("/v1/providers/search?q=%s&namespace=%s&limit=-1", prefix, org.Name),
	} {
		page := getProviderPage(t, router, path, "")
		if len(page.Providers) != 15 || page.Meta.Limit != 15 {
			t.Errorf("%s: %d providers with meta limit %d, want the default page of 15", path, len(page.Providers), page.Meta.Limit)
		}
	}
}

func providerListRouter(t *testing.T, gdb *gorm.DB) *gin.Engine {
	t.Helper()
	orgRepo := repository.NewOrganizationRepository(gdb)
	storageClient := storagetest.NewMemory()
	providerService := registry.NewProviderService(
		repository.NewProviderRepository(gdb), repository.NewProviderVersionRepository(gdb),
		repository.NewProviderPlatformRepository(gdb), repository.NewProviderDownloadRepository(gdb),
		orgRepo, storageClient)
	h := NewRegistryProviderHandler(providerService, repository.NewGPGKeyRepository(gdb), auth.NewService(repository.NewUserRepository(gdb)), orgRepo, storageClient, middleware.NewDBOrgResolver(gdb))
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
		c.Next()
	})
	r.GET("/v1/providers/search", h.SearchProviders)
	r.GET("/v1/providers/:namespace", h.ListProviders)
	return r
}

func getProviderPage(t *testing.T, r *gin.Engine, path, user string) providerListPage {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, http.NoBody)
	if user != "" {
		req.Header.Set("X-Test-User", user)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", path, w.Code, w.Body.String())
	}
	var page providerListPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatalf("%s: parsing: %v", path, err)
	}
	return page
}

// TestRegistryProviderListPagingHidesPrivateProviders: the paging of a list or search counts only
// the providers the caller may see, so a page never points past them to private ones.
func TestRegistryProviderListPagingHidesPrivateProviders(t *testing.T) {
	db := setupTestDBForProvider(t)
	var org *models.Organization
	var member *models.User
	t.Cleanup(func() {
		if org != nil {
			db.Exec("DELETE FROM provider_versions WHERE provider_id IN (SELECT id FROM providers WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM providers WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM team_members WHERE team_id IN (SELECT id FROM teams WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM team_organization_accesses WHERE team_id IN (SELECT id FROM teams WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM teams WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM organizations WHERE id = ?", org.ID)
		}
		if member != nil {
			db.Exec("DELETE FROM users WHERE id = ?", member.ID)
		}
	})
	org = setupTestOrgForProvider(t, db)
	member = &models.User{ID: uuid.New(), Email: fmt.Sprintf("u-%s@example.com", uuid.NewString()[:8]), ZitadelSubject: uuid.NewString()}
	if err := db.Create(member).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	makeUserOrgOwner(t, db, org, member)
	prefix := "paging" + uuid.NewString()[:8]
	for _, reg := range []string{"public", "private"} {
		p := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: prefix + "-" + reg, RegistryName: reg, Namespace: org.Name}
		if err := db.Create(p).Error; err != nil {
			t.Fatalf("create provider: %v", err)
		}
		if err := db.Create(&models.ProviderVersion{ProviderID: p.ID, Version: "1.0.0", Protocols: "5.0"}).Error; err != nil {
			t.Fatalf("create provider version: %v", err)
		}
	}
	router := providerListRouter(t, db)
	list := fmt.Sprintf("/v1/providers/%s?limit=1", org.Name)
	search := fmt.Sprintf("/v1/providers/search?q=%s&namespace=%s&limit=1", prefix, org.Name)

	for _, path := range []string{list, search} {
		page := getProviderPage(t, router, path, "")
		if len(page.Providers) != 1 || page.Meta.NextOffset != 0 {
			t.Errorf("anonymous %s: %d providers and next_offset %d, want the one public provider and no next page", path, len(page.Providers), page.Meta.NextOffset)
		}
		page = getProviderPage(t, router, path, member.ID.String())
		if len(page.Providers) != 1 || page.Meta.NextOffset != 1 {
			t.Errorf("member %s: %d providers and next_offset %d, want one provider and a next page at 1", path, len(page.Providers), page.Meta.NextOffset)
		}
	}
}
