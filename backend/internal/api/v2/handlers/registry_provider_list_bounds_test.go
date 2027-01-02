// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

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
		Limit      int    `json:"limit"`
		NextOffset int    `json:"next_offset"`
		NextURL    string `json:"next_url"`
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

	t.Run("unpublished providers do not consume page slots", func(t *testing.T) {
		draft := &models.Provider{
			OrganizationID: org.ID, Name: prefix + "-draft", RegistryName: "private", Namespace: org.Name,
			CreatedAt: time.Now().Add(time.Hour),
		}
		if err := db.Create(draft).Error; err != nil {
			t.Fatalf("creating an unpublished provider: %v", err)
		}
		for _, path := range []string{
			fmt.Sprintf("/v1/providers/%s?limit=2", org.Name),
			fmt.Sprintf("/v1/providers/search?q=%s&namespace=%s&limit=2", prefix, org.Name),
		} {
			page := getProviderPage(t, router, path, member.ID.String())
			if len(page.Providers) != 2 || page.Meta.NextOffset != 0 {
				t.Errorf("%s: providers %v, next offset %d, want both published providers and no next page", path, page.Providers, page.Meta.NextOffset)
			}
		}
	})
}

// TestRegistryProviderNextURLKeepsFilters: following next_url walks the same filtered set, so a page
// neither repeats a provider nor skips one.
func TestRegistryProviderNextURLKeepsFilters(t *testing.T) {
	db := setupTestDBForProvider(t)
	prefix := "nexturl" + uuid.NewString()[:8]
	var orgs []*models.Organization
	t.Cleanup(func() {
		for _, org := range orgs {
			db.Exec("DELETE FROM provider_versions WHERE provider_id IN (SELECT id FROM providers WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM providers WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM organizations WHERE id = ?", org.ID)
		}
	})
	acme := setupTestOrgForProvider(t, db)
	orgs = append(orgs, acme)
	ops := setupTestOrgForProvider(t, db)
	orgs = append(orgs, ops)
	newest := time.Now()
	for i, p := range []struct {
		org      *models.Organization
		name     string
		verified bool
	}{{ops, "c", false}, {acme, "v", true}, {acme, "a", false}, {acme, "b", false}} {
		row := &models.Provider{
			ID: uuid.New(), OrganizationID: p.org.ID, Name: prefix + "-" + p.name, Description: prefix + " a&b",
			RegistryName: "public", Namespace: p.org.Name, Verified: p.verified, CreatedAt: newest.Add(-time.Duration(i) * time.Minute),
		}
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating a provider: %v", err)
		}
		if err := db.Create(&models.ProviderVersion{ProviderID: row.ID, Version: "1.0.0", Protocols: "5.0"}).Error; err != nil {
			t.Fatalf("creating a provider version: %v", err)
		}
	}
	router := providerListRouter(t, db)
	for _, path := range []string{
		fmt.Sprintf("/v1/providers/search?q=%s&namespace=%s&verified=false&limit=1", prefix, acme.Name),
		fmt.Sprintf("/v1/providers/search?q=%s&namespace=%s&verified=false&limit=1", url.QueryEscape(prefix+" a&b"), acme.Name),
		fmt.Sprintf("/v1/providers/%s?verified=false&limit=1", acme.Name),
	} {
		var got []string
		for next := path; next != "" && len(got) < 5; {
			page := getProviderPage(t, router, next, "")
			for _, p := range page.Providers {
				got = append(got, p.Name)
			}
			next = page.Meta.NextURL
		}
		if want := []string{prefix + "-a", prefix + "-b"}; !slices.Equal(got, want) {
			t.Errorf("%s: walked %v, want %v", path, got, want)
		}
	}
}

// TestRegistryProviderSearchIsLiteral: an underscore in the query is a character, not a wildcard.
func TestRegistryProviderSearchIsLiteral(t *testing.T) {
	db := setupTestDBForProvider(t)
	var org *models.Organization
	t.Cleanup(func() {
		if org != nil {
			db.Exec("DELETE FROM provider_versions WHERE provider_id IN (SELECT id FROM providers WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM providers WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM organizations WHERE id = ?", org.ID)
		}
	})
	org = setupTestOrgForProvider(t, db)
	prefix := "literal" + uuid.NewString()[:8]
	for _, name := range []string{prefix + "_net", prefix + "-net"} {
		p := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: name, RegistryName: "public", Namespace: org.Name}
		if err := db.Create(p).Error; err != nil {
			t.Fatalf("creating a provider: %v", err)
		}
		if err := db.Create(&models.ProviderVersion{ProviderID: p.ID, Version: "1.0.0", Protocols: "5.0"}).Error; err != nil {
			t.Fatalf("creating a provider version: %v", err)
		}
	}
	page := getProviderPage(t, providerListRouter(t, db), "/v1/providers/search?q="+prefix+"_net", "")
	if len(page.Providers) != 1 || page.Providers[0].Name != prefix+"_net" {
		t.Errorf("found %v, want only the name with the underscore", page.Providers)
	}
}

// TestRegistryModuleListPagingHidesOtherOrganizations: modules are private to their organization, so
// the paging of a list or search counts only those of the caller's organizations, and a namespace the
// caller cannot see answers as one that does not exist.
func TestRegistryModuleListPagingHidesOtherOrganizations(t *testing.T) {
	db := setupTestDBForProvider(t)
	var orgs []*models.Organization
	var member *models.User
	t.Cleanup(func() {
		for _, org := range orgs {
			db.Exec("DELETE FROM modules WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM team_members WHERE team_id IN (SELECT id FROM teams WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM team_organization_accesses WHERE team_id IN (SELECT id FROM teams WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM teams WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM organizations WHERE id = ?", org.ID)
		}
		if member != nil {
			db.Exec("DELETE FROM users WHERE id = ?", member.ID)
		}
	})
	mine := setupTestOrgForProvider(t, db)
	orgs = append(orgs, mine)
	other := setupTestOrgForProvider(t, db)
	orgs = append(orgs, other)
	member = &models.User{ID: uuid.New(), Email: fmt.Sprintf("u-%s@example.com", uuid.NewString()[:8]), ZitadelSubject: uuid.NewString()}
	if err := db.Create(member).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	makeUserOrgOwner(t, db, mine, member)
	prefix := "paging" + uuid.NewString()[:8]
	// The other organization's modules are the newest, so they fill the first page of an unfiltered query.
	for i, org := range []*models.Organization{mine, other, other} {
		m := &models.Module{ID: uuid.New(), OrganizationID: org.ID, Name: fmt.Sprintf("%s-%d", prefix, i), Provider: "aws", CreatedAt: time.Now().Add(time.Duration(i) * time.Minute)}
		if err := db.Create(m).Error; err != nil {
			t.Fatalf("create module: %v", err)
		}
	}
	orgRepo := repository.NewOrganizationRepository(db)
	h := NewRegistryModuleHandler(
		registry.NewModuleService(repository.NewModuleRepository(db), repository.NewModuleVersionRepository(db), repository.NewModuleDownloadRepository(db), orgRepo, storagetest.NewMemory()),
		auth.NewService(repository.NewUserRepository(db)), orgRepo, middleware.NewDBOrgResolver(db))
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
	})
	router.GET("/v1/modules/search", h.SearchModules)
	router.GET("/v1/modules/:namespace", h.ListModules)
	get := func(path, user string) (int, string, RegistryModuleListResponse) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", user)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		var page RegistryModuleListResponse
		_ = json.Unmarshal(w.Body.Bytes(), &page)
		return w.Code, w.Body.String(), page
	}
	search := "/v1/modules/search?limit=1&q=" + prefix
	if code, body, page := get(search, member.ID.String()); code != http.StatusOK || len(page.Modules) != 1 || page.Meta.NextOffset != 0 {
		t.Errorf("a member's search: %d %s, want their one module and no next page", code, body)
	}
	if code, body, page := get(search, ""); code != http.StatusOK || len(page.Modules) != 0 || page.Meta.NextOffset != 0 {
		t.Errorf("an anonymous search: %d %s, want nothing and no next page", code, body)
	}
	for _, user := range []string{"", member.ID.String()} {
		code, body, page := get("/v1/modules/"+other.Name+"?limit=1", user)
		absentCode, absentBody, _ := get("/v1/modules/absent-"+prefix+"?limit=1", user)
		if code != absentCode || body != absentBody || len(page.Modules) != 0 {
			t.Errorf("another organization's namespace: %d %s, absent: %d %s; want the same answer", code, body, absentCode, absentBody)
		}
	}
}

// TestRegistryListQueriesDoNotGrowWithOrganizations: a list without a namespace costs the caller the
// same number of queries however many other organizations own something that matches it.
func TestRegistryListQueriesDoNotGrowWithOrganizations(t *testing.T) {
	db := setupTestDBForProvider(t)
	var orgs []uuid.UUID
	member := &models.User{ID: uuid.New(), Email: fmt.Sprintf("u-%s@example.com", uuid.NewString()[:8]), ZitadelSubject: uuid.NewString()}
	t.Cleanup(func() {
		db.Exec("DELETE FROM modules WHERE organization_id IN ?", orgs)
		db.Exec("DELETE FROM provider_versions WHERE provider_id IN (SELECT id FROM providers WHERE organization_id IN ?)", orgs)
		db.Exec("DELETE FROM providers WHERE organization_id IN ?", orgs)
		db.Exec("DELETE FROM team_members WHERE user_id = ?", member.ID)
		db.Exec("DELETE FROM team_organization_accesses WHERE team_id IN (SELECT id FROM teams WHERE organization_id IN ?)", orgs)
		db.Exec("DELETE FROM teams WHERE organization_id IN ?", orgs)
		db.Exec("DELETE FROM organizations WHERE id IN ?", orgs)
		db.Exec("DELETE FROM users WHERE id = ?", member.ID)
	})
	if err := db.Create(member).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	prefix := "queries" + uuid.NewString()[:8]
	addOrg := func() *models.Organization {
		org := setupTestOrgForProvider(t, db)
		orgs = append(orgs, org.ID)
		provider := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: prefix, RegistryName: "private", Namespace: org.Name}
		for _, row := range []any{
			&models.Module{ID: uuid.New(), OrganizationID: org.ID, Name: prefix, Provider: "aws"},
			provider, &models.ProviderVersion{ProviderID: provider.ID, Version: "1.0.0", Protocols: "5.0"},
		} {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("create %T: %v", row, err)
			}
		}
		return org
	}
	makeUserOrgOwner(t, db, addOrg(), member)

	counted := db.Session(&gorm.Session{NewDB: true})
	var queries int
	name := "test:count:" + prefix
	if err := counted.Callback().Query().After("gorm:query").Register(name, func(*gorm.DB) { queries++ }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = counted.Callback().Query().Remove(name) })
	orgRepo := repository.NewOrganizationRepository(counted)
	modules := NewRegistryModuleHandler(
		registry.NewModuleService(repository.NewModuleRepository(counted), repository.NewModuleVersionRepository(counted), repository.NewModuleDownloadRepository(counted), orgRepo, storagetest.NewMemory()),
		auth.NewService(repository.NewUserRepository(counted)), orgRepo, middleware.NewDBOrgResolver(counted))
	router := providerListRouter(t, counted)
	router.GET("/v1/modules/search", modules.SearchModules)
	cost := func(path string) int {
		t.Helper()
		queries = 0
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", member.ID.String())
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK || strings.Count(w.Body.String(), `"name":"`+prefix+`"`) != 1 {
			t.Fatalf("%s: %d %s, want the member's one entry", path, w.Code, w.Body.String())
		}
		return queries
	}
	paths := []string{"/v1/modules/search?q=" + prefix, "/v1/providers/search?q=" + prefix}
	before := []int{cost(paths[0]), cost(paths[1])}
	for range 5 {
		addOrg()
	}
	for i, path := range paths {
		if after := cost(path); after != before[i] {
			t.Errorf("%s: %d queries with one organization, %d with six", path, before[i], after)
		}
	}
}

// TestRegistryProviderListReportsAFailedMembershipLookup: a list that cannot tell whether the caller
// belongs to an organization answers 500, not a page without that organization's private providers.
func TestRegistryProviderListReportsAFailedMembershipLookup(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	user := &models.User{ID: uuid.New(), ZitadelSubject: "listfail-" + uuid.NewString()[:8]}
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: user.ID}
	t.Cleanup(func() {
		db.Delete(&models.OrganizationMember{}, "id = ?", member.ID)
		db.Delete(&models.User{}, "id = ?", user.ID)
		db.Delete(&models.Organization{}, "id = ?", org.ID)
	})
	for _, row := range []any{user, member} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	router := providerListRouter(t, db)
	const callback = "test:fail-membership"
	if err := db.Callback().Query().Before("gorm:query").Register(callback, func(tx *gorm.DB) {
		if _, counting := tx.Statement.Model.(*models.OrganizationMember); counting {
			_ = tx.AddError(errors.New("membership lookup failed"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Callback().Query().Remove(callback) })

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/providers/"+org.Name, http.NoBody)
	req.Header.Set("X-Test-User", user.ID.String())
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500 (%s)", w.Code, w.Body.String())
	}
}
