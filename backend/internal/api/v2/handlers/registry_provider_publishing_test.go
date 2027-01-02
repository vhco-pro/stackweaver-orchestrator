// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

// Integration-only tests - require a live PostgreSQL reachable at
// `$TEST_DATABASE_URL` (or the local default
// `postgres://iac:iac_password@localhost:5432/iac_platform`). Compiled
// into the test binary ONLY when the `integration` build tag is set:
//
//	go test -tags=integration ./backend/internal/api/v2/handlers/...
//
// Companion to `registry_modules_test.go`. See that file for the
// rationale on why DB-needing tests are gated rather than left to
// `t.Skipf` at runtime.

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

func setupTestDBForProvider(t *testing.T) *gorm.DB {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://iac:iac_password@localhost:5432/iac_platform?sslmode=disable" //nolint:gosec // G101: test database URL, not a production credential
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Skipf("Failed to connect to test database (set TEST_DATABASE_URL or ensure local DB is running): %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("Failed to run migrations: %v", err)
	}
	return db
}

// makeUserOrgOwner puts the user in the org's "owners" team so that
// CheckOrgManageProviders (owners-team shortcut) authorizes registry mutations.
// Returns the team id for cleanup.
func makeUserOrgOwner(t *testing.T, db *gorm.DB, org *models.Organization, user *models.User) uuid.UUID {
	t.Helper()
	team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	if err := db.Create(team).Error; err != nil {
		t.Fatalf("create owners team: %v", err)
	}
	if err := db.Create(&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID}).Error; err != nil {
		t.Fatalf("create team member: %v", err)
	}
	return team.ID
}

// newProviderRBAC builds an rbac.Service wired to the test DB.
func newProviderRBAC(db *gorm.DB) *rbac.Service {
	return rbac.NewServiceWithTeams(
		repository.NewOrganizationRepository(db),
		repository.NewTeamRepository(db),
		repository.NewProjectRepository(db),
	)
}

func setupTestOrgForProvider(t *testing.T, db *gorm.DB) *models.Organization {
	org := &models.Organization{ID: uuid.New(), Name: fmt.Sprintf("test-org-%s", uuid.New().String()[:8])}
	if err := db.Create(org).Error; err != nil {
		t.Fatalf("Failed to create test organization: %v", err)
	}
	return org
}

func setupTestUserForProvider(t *testing.T, db *gorm.DB) *models.User {
	user := &models.User{ID: uuid.New(), ZitadelSubject: "test-" + uuid.NewString(), Email: fmt.Sprintf("test-%s@example.com", uuid.New().String()[:8])}
	if err := db.Create(user).Error; err != nil {
		t.Fatalf("Failed to create test user: %v", err)
	}
	return user
}

// cleanupProviderTables removes only this test's rows. Every delete is scoped to
// the test org - these tests run against $TEST_DATABASE_URL, which in dev points
// at the live app database, so an unscoped `DELETE FROM providers` would wipe real
// registry data. Deletes bottom-up through the provider → version → platform →
// download FK chain, then the org-scoped providers/gpg_keys, then the org + user.
func cleanupProviderTables(db *gorm.DB, org *models.Organization, user *models.User) {
	db.Exec(`DELETE FROM provider_downloads WHERE provider_platform_id IN (
		SELECT pp.id FROM provider_platforms pp
		JOIN provider_versions pv ON pv.id = pp.provider_version_id
		JOIN providers p ON p.id = pv.provider_id WHERE p.organization_id = ?)`, org.ID)
	db.Exec(`DELETE FROM provider_platforms WHERE provider_version_id IN (
		SELECT pv.id FROM provider_versions pv
		JOIN providers p ON p.id = pv.provider_id WHERE p.organization_id = ?)`, org.ID)
	db.Exec(`DELETE FROM provider_versions WHERE provider_id IN (
		SELECT id FROM providers WHERE organization_id = ?)`, org.ID)
	db.Exec("DELETE FROM providers WHERE organization_id = ?", org.ID)
	db.Exec("DELETE FROM gpg_keys WHERE organization_id = ?", org.ID)
	db.Exec("DELETE FROM team_members WHERE team_id IN (SELECT id FROM teams WHERE organization_id = ?)", org.ID)
	db.Exec("DELETE FROM team_organization_accesses WHERE team_id IN (SELECT id FROM teams WHERE organization_id = ?)", org.ID)
	db.Exec("DELETE FROM teams WHERE organization_id = ?", org.ID)
	db.Exec("DELETE FROM organizations WHERE id = ?", org.ID)
	db.Exec("DELETE FROM users WHERE id = ?", user.ID)
}

// TestCreateRegistryProvider exercises the go-tfe tfe_registry_provider create surface: a JSON:API
// body with a kebab-case registry-name, and a response whose attributes are kebab-case with the
// organization's spelling for a private namespace supplied in a different case.
func TestCreateRegistryProvider(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	defer cleanupProviderTables(db, org, user)

	providerRepo := repository.NewProviderRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	handler := NewRegistryProviderResourceHandler(providerRepo, repository.NewProviderVersionRepository(db), orgRepo, authService, newProviderRBAC(db))

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID); c.Next() })
	router.POST("/api/v2/organizations/:name/registry-providers", handler.CreateProvider)

	reqBody := map[string]any{
		"data": map[string]any{
			"type": "registry-providers",
			"attributes": map[string]any{
				"name":          "test-provider",
				"registry-name": "private",
				"namespace":     strings.ToUpper(org.Name),
			},
		},
	}
	bodyBytes, _ := json.Marshal(reqBody) //nolint:errchkjson // test helper
	req := httptest.NewRequestWithContext(context.Background(), "POST",
		fmt.Sprintf("/api/v2/organizations/%s/registry-providers", org.Name), bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d. Body: %s", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			Attributes struct {
				Name         string `json:"name"`
				Namespace    string `json:"namespace"`
				RegistryName string `json:"registry-name"`
				CreatedAt    string `json:"created-at"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}
	if response.Data.Type != "registry-providers" {
		t.Errorf("type = %q, want registry-providers", response.Data.Type)
	}
	if response.Data.Attributes.Name != "test-provider" {
		t.Errorf("name = %q, want test-provider", response.Data.Attributes.Name)
	}
	if response.Data.Attributes.RegistryName != "private" {
		t.Errorf("registry-name = %q, want private", response.Data.Attributes.RegistryName)
	}
	if response.Data.Attributes.Namespace != org.Name {
		t.Errorf("namespace = %q, want the org name %q (private provider)", response.Data.Attributes.Namespace, org.Name)
	}
	if response.Data.Attributes.CreatedAt == "" {
		t.Error("created-at is empty (kebab-case attribute missing)")
	}

	t.Run("case-only rename preserves duplicate conflict", func(t *testing.T) {
		renamed := *org
		renamed.Name = strings.ToUpper(org.Name)
		t.Cleanup(func() {
			if err := db.Delete(&models.ReservedOrganizationName{}, "organization_id = ? AND name IN ?", org.ID,
				[]string{org.Name, renamed.Name}).Error; err != nil {
				t.Errorf("removing the test organization's name reservations: %v", err)
			}
		})
		if err := orgRepo.Update(org, &renamed, false); err != nil {
			t.Fatalf("renaming the organization: %v", err)
		}

		body := strings.NewReader(`{"data":{"type":"registry-providers","attributes":{"name":"test-provider","registry-name":"private"}}}`)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			"/api/v2/organizations/"+renamed.Name+"/registry-providers", body)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "a private provider named test-provider already exists in this organization") {
			t.Fatalf("creating the same private provider after renaming = %d %s, want the existing 409 duplicate error", w.Code, w.Body)
		}
	})
}

func TestCreateRegistryProviderConcurrentCaseOnlyDuplicate(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	user := setupTestUserForProvider(t, db)
	teamID := makeUserOrgOwner(t, db, org, user)
	t.Cleanup(func() {
		for _, row := range []struct {
			model any
			where string
			id    uuid.UUID
		}{
			{&models.Provider{}, "organization_id = ?", org.ID},
			{&models.TeamMember{}, "team_id = ?", teamID},
			{&models.Team{}, "id = ?", teamID},
			{org, "id = ?", org.ID},
			{user, "id = ?", user.ID},
		} {
			if err := db.Delete(row.model, row.where, row.id).Error; err != nil {
				t.Errorf("removing test %T: %v", row.model, err)
			}
		}
	})

	providers := repository.NewProviderRepository(db)
	handler := NewRegistryProviderResourceHandler(providers, repository.NewProviderVersionRepository(db),
		repository.NewOrganizationRepository(db), auth.NewService(repository.NewUserRepository(db)), newProviderRBAC(db))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID); c.Next() })
	router.POST("/api/v2/organizations/:name/registry-providers", handler.CreateProvider)

	// Hold both requests after their organization lookups. A case-only rename between
	// those reads gives each request a different namespace for the same organization ID.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	var requests sync.WaitGroup
	defer func() {
		cancel()
		requests.Wait()
	}()
	resolved := make(chan string, 2)
	start := make(chan struct{})
	const hook = "test:hold-provider-organization-lookup"
	if err := db.Callback().Query().After("gorm:after_query").Register(hook, func(query *gorm.DB) {
		row, ok := query.Statement.Dest.(*models.Organization)
		if !ok || row.ID != org.ID || query.Error != nil ||
			len(query.Statement.Vars) == 0 || query.Statement.Vars[0] != row.Name {
			return
		}
		select {
		case resolved <- row.Name:
		case <-ctx.Done():
			return
		}
		select {
		case <-start:
		case <-ctx.Done():
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Callback().Query().Remove(hook); err != nil {
			t.Errorf("removing the organization lookup hook: %v", err)
		}
	})
	const providerName = "concurrent-provider"
	create := func(namespace string) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"data":{"type":"registry-providers","attributes":{"registry-name":"private","name":%q,"namespace":%q}}}`, providerName, namespace)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost,
			"/api/v2/organizations/"+namespace+"/registry-providers", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		requests.Go(func() { router.ServeHTTP(w, req) })
		select {
		case got := <-resolved:
			if got != namespace {
				t.Fatalf("resolved namespace = %q, want %q", got, namespace)
			}
		case <-ctx.Done():
			t.Fatalf("waiting for the %q organization lookup: %v", namespace, ctx.Err())
		}
		return w
	}

	first := create(org.Name)
	renamed := strings.ToUpper(org.Name)
	if err := db.Model(&models.Organization{}).Where("id = ?", org.ID).Update("name", renamed).Error; err != nil {
		t.Fatalf("renaming the test organization: %v", err)
	}
	second := create(renamed)
	close(start)
	requests.Wait()

	_, total, err := providers.ListByOrganization(org.ID, "private", 10, 0)
	if err != nil {
		t.Fatalf("counting private providers: %v", err)
	}
	if min(first.Code, second.Code) != http.StatusCreated || max(first.Code, second.Code) != http.StatusConflict || total != 1 {
		t.Fatalf("concurrent creates = %d %s and %d %s, stored rows = %d, want one 201, one 409 and one row",
			first.Code, first.Body, second.Code, second.Body, total)
	}
}

// TestPublishProviderPlatform registers a private provider in a mixed-case organization, publishes
// a signed platform, and checks its protocol address and persisted artifacts.
func TestPublishProviderPlatform(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	removeRegistryDisposals(t, db, org.ID)
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	defer cleanupProviderTables(db, org, user)

	org.Name = "Acme-" + org.Name
	if err := db.Model(org).Update("name", org.Name).Error; err != nil {
		t.Fatalf("setting a mixed-case organization name: %v", err)
	}
	// AUD-106: the publisher signs SHA256SUMS offline with the private half of a key whose
	// public half is registered here; the server verifies that signature against THIS key at
	// publish time, so the fixtures must be genuinely signed (dummy armor/sig would 422).
	binaryName := "terraform-provider-test_1.0.0_linux_amd64.zip"
	registerPublisher := func(t *testing.T) (string, func([]byte, bool) []byte) {
		t.Helper()
		asciiArmor, keyID, sign := freshPublisherKey(t)
		key := &models.GPGKey{OrganizationID: org.ID, KeyID: keyID, ASCIIArmor: asciiArmor, CreatedBy: user.ID}
		if err := db.Create(key).Error; err != nil {
			t.Fatalf("create test GPG key: %v", err)
		}
		return keyID, sign
	}

	store := &providerPublishStorage{Memory: storagetest.NewMemory()}
	providerRepo := repository.NewProviderRepository(db)
	versionRepo := repository.NewProviderVersionRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	keyRepo := repository.NewGPGKeyRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := newProviderRBAC(db)
	resource := NewRegistryProviderResourceHandler(providerRepo, versionRepo, orgRepo, authService, rbacService)
	handler := NewRegistryProviderPublishingHandler(providerRepo, versionRepo, orgRepo, keyRepo, authService, rbacService, store)
	service := registry.NewProviderService(providerRepo, versionRepo, repository.NewProviderPlatformRepository(db),
		repository.NewProviderDownloadRepository(db), orgRepo, store)
	protocol := NewRegistryProviderHandler(service, keyRepo, authService, orgRepo, store, middleware.NewDBOrgResolver(db))

	gin.SetMode(gin.TestMode)
	router := gin.New()
	// Publishing is done by user. Every other request is signed in only as the user it names, since
	// OpenTofu fetches the checksum files without a credential.
	router.Use(func(c *gin.Context) {
		if name := c.GetHeader("X-Test-User"); name != "" {
			c.Set("user_id", uuid.MustParse(name))
		} else if c.Request.Method == http.MethodPost {
			c.Set("user_id", user.ID)
		}
		c.Next()
	})
	router.POST("/api/v2/organizations/:name/registry-providers", resource.CreateProvider)
	router.POST("/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms", handler.PublishProviderPlatform)
	keys := NewGPGKeyHandler(keyRepo, orgRepo, authService, rbacService, middleware.NewDBOrgResolver(db))
	router.DELETE("/api/registry/:registry/v2/gpg-keys/:namespace/:key_id", keys.DeleteGPGKey)
	SetArtifactTokenSecret([]byte("provider-publish-test-secret"))
	t.Cleanup(func() { SetArtifactTokenSecret(nil) })
	router.GET("/v1/providers/:namespace/:name/versions", protocol.GetProviderVersions)
	var served atomic.Int64
	router.GET("/v1/providers/:namespace/:name/:version/download/:os/:arch", func(c *gin.Context) {
		protocol.DownloadProvider(c)
		if c.Writer.Status() == http.StatusOK {
			served.Add(1)
		}
	})
	router.GET("/v1/providers/:namespace/:name/:version/sha256sums", protocol.DownloadShasums)
	router.GET("/v1/providers/:namespace/:name/:version/sha256sums.sig", protocol.DownloadShasumsSig)

	const providerName = "test-provider"
	create := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/organizations/"+org.Name+"/registry-providers",
		strings.NewReader(`{"data":{"type":"registry-providers","attributes":{"name":"test-provider","registry-name":"private"}}}`))
	create.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	router.ServeHTTP(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("registering private provider in %q = %d %s, want 201", org.Name, created.Code, created.Body)
	}
	provider, err := providerRepo.GetByComposite(org.ID, "private", org.Name, providerName)
	if err != nil {
		t.Fatalf("reading provider by its stored mixed-case namespace: %v", err)
	}

	url := fmt.Sprintf("/api/v2/organizations/%s/registry-providers/private/%s/%s/versions/1.0.0/platforms", org.Name, org.Name, providerName)
	makeRequest := func(t *testing.T, arch, filename, keyID, protocols string, binary, shasums, signature []byte) *http.Request {
		t.Helper()
		return providerPlatformRequest(t, url, arch, filename, keyID, protocols, binary, shasums, signature)
	}
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	keyID, sign := registerPublisher(t)
	binary := []byte("first provider binary")
	t.Run("key_deleted_after_lookup", func(t *testing.T) {
		keyID, sign := registerPublisher(t)
		key, err := keyRepo.GetByKeyID(org.ID, keyID)
		if err != nil {
			t.Fatal(err)
		}

		// Delete the key after its initial lookup returns the data needed for verification.
		const callback = "test:delete_key_after_lookup"
		deleted := false
		if err := db.Callback().Query().After("gorm:after_query").Register(callback, func(tx *gorm.DB) {
			read, ok := tx.Statement.Dest.(*models.GPGKey)
			if deleted || tx.Error != nil || !ok || read.ID != key.ID {
				return
			}
			deleted = true
			if err := keyRepo.Delete(key.ID); err != nil {
				t.Error(err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Callback().Query().Remove(callback); err != nil {
				t.Error(err)
			}
		})
		url := strings.Replace(url, "/versions/1.0.0/", "/versions/1.0.1/", 1)
		filename := strings.Replace(binaryName, "1.0.0", "1.0.1", 1)
		shasums := fmt.Appendf(nil, "%s  %s\n", fmt.Sprintf("%x", sha256.Sum256(binary)), filename)
		rec := serve(providerPlatformRequest(t, url, "amd64", filename, keyID, "5.0", binary, shasums, sign(shasums, true)))
		if !deleted || rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "the signing key was deleted while publishing") || !strings.Contains(rec.Body.String(), "key_id") {
			t.Errorf("publishing after deleting the key = %d %s, want 422 for key_id", rec.Code, rec.Body.String())
		}
		var count int64
		if err := db.Model(&models.ProviderVersion{}).Where("provider_id = ? AND version = ?", provider.ID, "1.0.1").Count(&count).Error; err != nil || count != 0 {
			t.Errorf("versions published after deleting the key = %d, %v, want none", count, err)
		}
	})

	shasum := fmt.Sprintf("%x", sha256.Sum256(binary))
	shasums := fmt.Appendf(nil, "%s  %s\n", shasum, binaryName)
	sig := sign(shasums, true)
	t.Run("overlong platform is rejected before storing files", func(t *testing.T) {
		for _, field := range []string{"arch", "os"} {
			os, arch := "linux", "amd64"
			if field == "arch" {
				arch = strings.Repeat("a", 51)
			} else {
				os = strings.Repeat("a", 51)
			}
			req := providerPlatformRequestWithOS(t, url, os, arch, binaryName, keyID, "5.0", binary, shasums, sig)
			before := store.writes.Load()
			w := serve(req)
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), field+" must be at most 50 characters") {
				t.Errorf("publish with long %s = %d (%s), want 422 with the field maximum", field, w.Code, w.Body)
			}
			if store.writes.Load() != before {
				t.Errorf("rejection for %s attempted %d storage writes", field, store.writes.Load()-before)
			}
		}
	})
	signingKey, err := keyRepo.GetByKeyID(org.ID, keyID)
	if err != nil {
		t.Fatal(err)
	}
	// The first storage write is after the key lock and before any version row is saved.
	store.beforeWrite = func() {
		err := db.WithContext(t.Context()).Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec("SET LOCAL lock_timeout = '500ms'").Error; err != nil {
				return err
			}
			return repository.NewGPGKeyRepository(tx).Delete(signingKey.ID)
		})
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "55P03" {
			t.Errorf("deleting the key during publishing = %v, want the delete to wait for the publish lock", err)
		}
	}
	w := serve(makeRequest(t, "amd64", binaryName, keyID, "5.0", binary, shasums, sig))

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d. Body: %s", w.Code, w.Body.String())
	}

	deleteKey := func(id string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/api/registry/private/v2/gpg-keys/"+org.Name+"/"+id, nil)
		req.Header.Set("X-Test-User", user.ID.String())
		return serve(req)
	}
	w = deleteKey(keyID)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "test-provider 1.0.0") {
		t.Fatalf("delete published signing key = %d %s, want conflict naming the provider version", w.Code, w.Body.String())
	}
	unusedID, _ := registerPublisher(t)
	if w := deleteKey(unusedID); w.Code != http.StatusNoContent {
		t.Fatalf("delete unused signing key = %d %s, want 204", w.Code, w.Body.String())
	}

	var version models.ProviderVersion
	if err := db.Where("provider_id = ? AND version = ?", provider.ID, "1.0.0").First(&version).Error; err != nil {
		t.Fatalf("Version was not created: %v", err)
	}
	if version.KeyID != keyID {
		t.Errorf("version key_id = %q, want %q", version.KeyID, keyID)
	}
	if version.ShasumsPath == "" || version.ShasumsSigPath == "" {
		t.Errorf("version SHA256SUMS paths not recorded: %q / %q", version.ShasumsPath, version.ShasumsSigPath)
	}
	var platform models.ProviderPlatform
	if err := db.Where("provider_version_id = ? AND os = ? AND arch = ?", version.ID, "linux", "amd64").First(&platform).Error; err != nil {
		t.Fatalf("platform was not created: %v", err)
	}
	if version.Protocols != "5.0" {
		t.Errorf("version protocols = %q, want 5.0", version.Protocols)
	}
	if platform.Filename != binaryName || platform.Shasum != shasum || platform.BinarySize != int64(len(binary)) || platform.GPGKeyID != keyID {
		t.Errorf("platform metadata does not match the first upload: %+v", platform)
	}

	assertArtifacts := func(t *testing.T, wantCount int) {
		t.Helper()
		for _, artifact := range []struct {
			key  string
			want []byte
		}{
			{platform.BinaryPath, binary},
			{version.ShasumsPath, shasums},
			{version.ShasumsSigPath, sig},
		} {
			got, err := store.Get(t.Context(), artifact.key)
			if err != nil {
				t.Errorf("read published object %q: %v", artifact.key, err)
				continue
			}
			if !bytes.Equal(got, artifact.want) {
				t.Errorf("published object %q differs from the original upload", artifact.key)
			}
		}
		objects, err := store.List(t.Context(), "")
		if err != nil || len(objects) != wantCount {
			t.Errorf("published object count = %d, want %d (list error: %v)", len(objects), wantCount, err)
		}
	}
	assertArtifacts(t, 3)

	location := func(t *testing.T) ProviderDownloadResponse {
		t.Helper()
		path := fmt.Sprintf("/v1/providers/%s/%s/1.0.0/download/linux/amd64", org.Name, provider.Name)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", user.ID.String())
		w := serve(req)
		var metadata ProviderDownloadResponse
		if err := json.Unmarshal(w.Body.Bytes(), &metadata); w.Code != http.StatusOK || err != nil {
			t.Fatalf("reading package metadata: status %d, body %s, error %v", w.Code, w.Body, err)
		}
		return metadata
	}
	fetch := func(t *testing.T, target string) *httptest.ResponseRecorder {
		t.Helper()
		return serve(httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
	}
	t.Run("serves_armored_upload_as_binary_signature", func(t *testing.T) {
		path := fmt.Sprintf("/v1/providers/%s/%s/1.0.0/sha256sums.sig", org.Name, provider.Name)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", user.ID.String())
		w := serve(req)
		if w.Code != http.StatusOK {
			t.Fatalf("signature download returned %d: %s", w.Code, w.Body)
		}
		if bytes.HasPrefix(w.Body.Bytes(), []byte("-----BEGIN PGP SIGNATURE-----")) {
			t.Fatal("download returned the ASCII armor instead of the binary signature")
		}
		var key models.GPGKey
		if err := db.Take(&key, "organization_id = ? AND key_id = ?", org.ID, keyID).Error; err != nil {
			t.Fatal(err)
		}
		keyring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(key.ASCIIArmor))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openpgp.CheckDetachedSignature(keyring, bytes.NewReader(shasums), w.Body, nil); err != nil {
			t.Fatalf("checking the downloaded binary signature: %v", err)
		}
	})

	t.Run("duplicate_leaves_publication_unchanged", func(t *testing.T) {
		otherKeyID, otherSign := registerPublisher(t)
		otherBinary := []byte("different binary for the same platform and version")
		otherShasums := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(otherBinary), binaryName)
		w := serve(makeRequest(t, "amd64", binaryName, otherKeyID, "6.0", otherBinary, otherShasums, otherSign(otherShasums, false)))

		if w.Code != http.StatusConflict {
			t.Errorf("duplicate HTTP status = %d, want 409. Body: %s", w.Code, w.Body.String())
		}
		var response jsonapi.ErrorDocument
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Errorf("decode duplicate error: %v", err)
		} else if len(response.Errors) != 1 || response.Errors[0].Status != "409" ||
			response.Errors[0].Title != jsonapi.TitleConflict || response.Errors[0].Detail == nil ||
			!strings.Contains(*response.Errors[0].Detail, "linux/amd64") {
			t.Errorf("want one JSON:API 409 Conflict identifying linux/amd64, got %s", w.Body.String())
		}
		assertArtifacts(t, 3)

		var storedVersion models.ProviderVersion
		if err := db.First(&storedVersion, "id = ?", version.ID).Error; err != nil {
			t.Errorf("reload published version: %v", err)
		} else if !reflect.DeepEqual(storedVersion, version) {
			t.Errorf("version metadata changed after duplicate: got %+v, want %+v", storedVersion, version)
		}
		var storedPlatform models.ProviderPlatform
		if err := db.First(&storedPlatform, "id = ?", platform.ID).Error; err != nil {
			t.Errorf("reload published platform: %v", err)
		} else if !reflect.DeepEqual(storedPlatform, platform) {
			t.Errorf("platform metadata changed after duplicate: got %+v, want %+v", storedPlatform, platform)
		}
	})
	t.Run("replacement_checksums_must_cover_existing_platforms", func(t *testing.T) {
		const filename = "terraform-provider-test_1.0.0_linux_arm64.zip"
		content := []byte("arm64 provider binary")
		newChecksum := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(content), filename)
		for _, tc := range []struct {
			name, existing string
		}{
			{name: "missing"},
			{name: "wrong_digest", existing: fmt.Sprintf("%x  %s\n", sha256.Sum256(content), binaryName)},
			{name: "wrong_filename", existing: fmt.Sprintf("%s  other.zip\n", shasum)},
			{name: "conflicting_rows", existing: fmt.Sprintf("%064x  %s\n%s", 0, binaryName, shasums)},
			{name: "duplicate_rows", existing: string(shasums) + string(shasums)},
			{name: "binary_marker", existing: fmt.Sprintf("%s *%s\n", shasum, binaryName)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				checksums := append(bytes.Clone(newChecksum), tc.existing...)
				w := serve(makeRequest(t, "arm64", filename, keyID, "5.0", content, checksums, sign(checksums, false)))
				if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), binaryName) {
					t.Fatalf("want 422 identifying the existing archive, got %d: %s", w.Code, w.Body.String())
				}
				assertArtifacts(t, 3)
				var current models.ProviderVersion
				if err := db.First(&current, "id = ?", version.ID).Error; err != nil {
					t.Fatalf("reload version after refusal: %v", err)
				}
				if !reflect.DeepEqual(current, version) {
					t.Errorf("version metadata changed after refusal: got %+v, want %+v", current, version)
				}
			})
		}
	})
	t.Run("validation_identifies_the_shared_input", func(t *testing.T) {
		for _, tc := range []struct {
			field, version, keyID string
			signature             []byte
		}{
			{field: "version", version: "invalid", keyID: keyID, signature: sig},
			{field: "key_id", version: "1.0.0", signature: sig},
			{field: "key_id", version: "1.0.0", keyID: "unknown", signature: sig},
			{field: "shasums_sig", version: "1.0.0", keyID: keyID, signature: sign(append(bytes.Clone(shasums), '\n'), false)},
		} {
			req := providerPlatformRequest(t, strings.Replace(url, "/versions/1.0.0/", "/versions/"+tc.version+"/", 1),
				"amd64", binaryName, tc.keyID, "5.0", binary, shasums, tc.signature)
			w := serve(req)
			var body struct {
				Meta struct {
					Field string `json:"field"`
				} `json:"meta"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusUnprocessableEntity || body.Meta.Field != tc.field {
				t.Errorf("want 422 with field %q, got %d: %s", tc.field, w.Code, w.Body.String())
			}
		}
	})
	t.Run("failed_distinct_upload_can_be_retried_concurrently", func(t *testing.T) {
		const filename = "terraform-provider-test_1.0.0_linux_arm64.zip"
		replacementKeyID, replacementSign := registerPublisher(t)
		type upload struct {
			binary, shasums, signature []byte
			req                        *http.Request
		}
		newUpload := func(text string) upload {
			content := []byte(text)
			checksums := fmt.Appendf(bytes.Clone(shasums), "%x  %s\n", sha256.Sum256(content), filename)
			signature := replacementSign(checksums, false)
			return upload{
				binary: content, shasums: checksums, signature: signature,
				req: makeRequest(t, "arm64", filename, replacementKeyID, "5.0", content, checksums, signature),
			}
		}

		store.failSignature = true
		failed := serve(newUpload("arm64 provider binary A").req)
		store.failSignature = false
		if failed.Code != http.StatusInternalServerError {
			t.Fatalf("failed storage write status = %d, want 500. Body: %s", failed.Code, failed.Body.String())
		}
		// The attempted binary and checksum have new keys. Neither is referenced by metadata.
		assertArtifacts(t, 5)
		var afterFailure models.ProviderVersion
		if err := db.First(&afterFailure, "id = ?", version.ID).Error; err != nil {
			t.Fatalf("reload version after storage failure: %v", err)
		}
		if !reflect.DeepEqual(afterFailure, version) {
			t.Errorf("version metadata changed after storage failure: got %+v, want %+v", afterFailure, version)
		}

		beforeMetadata := time.Now()
		old := location(t)
		uploads := []upload{newUpload("arm64 provider binary A"), newUpload("arm64 provider binary B")}
		start := make(chan struct{})
		responses := make([]chan *httptest.ResponseRecorder, len(uploads))
		for i, candidate := range uploads {
			responses[i] = make(chan *httptest.ResponseRecorder, 1)
			go func(req *http.Request, result chan<- *httptest.ResponseRecorder) {
				<-start
				result <- serve(req)
			}(candidate.req, responses[i])
		}
		close(start)

		created, conflicts := 0, 0
		var winner upload
		for i, result := range responses {
			w := <-result
			switch w.Code {
			case http.StatusCreated:
				created++
				winner = uploads[i]
			case http.StatusConflict:
				conflicts++
			default:
				t.Errorf("concurrent upload status = %d. Body: %s", w.Code, w.Body.String())
			}
		}
		if created != 1 || conflicts != 1 {
			t.Fatalf("concurrent uploads returned %d creates and %d conflicts, want one of each", created, conflicts)
		}
		assertArtifacts(t, 8)

		var current models.ProviderVersion
		if err := db.Preload("Platforms").First(&current, "id = ?", version.ID).Error; err != nil {
			t.Fatalf("load final published version: %v", err)
		}
		if len(current.Platforms) != 2 {
			t.Fatalf("published platforms = %d, want 2", len(current.Platforms))
		}
		for _, published := range current.Platforms {
			switch published.Arch {
			case "amd64":
				if !reflect.DeepEqual(published, platform) {
					t.Errorf("original platform metadata changed: got %+v, want %+v", published, platform)
				}
			case "arm64":
				wantDigest := fmt.Sprintf("%x", sha256.Sum256(winner.binary))
				if published.Filename != filename || published.Shasum != wantDigest || published.GPGKeyID != replacementKeyID ||
					published.BinarySize != int64(len(winner.binary)) {
					t.Errorf("new platform metadata does not match the winning upload: %+v", published)
				}
				got, err := store.Get(t.Context(), published.BinaryPath)
				if err != nil || !bytes.Equal(got, winner.binary) {
					t.Errorf("new platform binary does not match successful upload: %v", err)
				}
			default:
				t.Errorf("unexpected published architecture %q", published.Arch)
			}
		}
		gotShasums, err := store.Get(t.Context(), current.ShasumsPath)
		if err != nil || !bytes.Equal(gotShasums, winner.shasums) {
			t.Errorf("current checksums do not match successful upload: %v", err)
		}
		gotSig, err := store.Get(t.Context(), current.ShasumsSigPath)
		if err != nil || !bytes.Equal(gotSig, winner.signature) {
			t.Errorf("current signature does not match successful upload: %v", err)
		}

		t.Run("checksum_urls_keep_the_pair_from_package_metadata", func(t *testing.T) {
			replacement := location(t)
			for _, entry := range []struct {
				metadata ProviderDownloadResponse
				keyID    string
			}{{old, keyID}, {replacement, replacementKeyID}} {
				keys := entry.metadata.SigningKeys.GPGPublicKeys
				if len(keys) != 1 || keys[0].KeyID != entry.keyID {
					t.Errorf("metadata did not advertise signing key %s", entry.keyID)
				}
			}
			for _, entry := range []struct {
				target string
				want   []byte
			}{
				{old.ShasumsURL, shasums},
				{replacement.ShasumsURL, winner.shasums},
				{replacement.ShasumsSignatureURL, winner.signature},
			} {
				w := fetch(t, entry.target)
				if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), entry.want) {
					t.Errorf("checksum download status %d, body length %d, want the original %d bytes", w.Code, w.Body.Len(), len(entry.want))
				}
			}
			block, err := armor.Decode(bytes.NewReader(sig))
			if err != nil {
				t.Fatal(err)
			}
			oldSignature, err := io.ReadAll(block.Body)
			if err != nil {
				t.Fatal(err)
			}
			if w := fetch(t, old.ShasumsSignatureURL); w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), oldSignature) {
				t.Errorf("old signature URL returned status %d, want its original binary signature", w.Code)
			}
			u, err := neturl.Parse(old.ShasumsURL)
			if err != nil {
				t.Fatal(err)
			}
			query := u.Query()
			query.Set("object", current.ShasumsPath)
			u.RawQuery = query.Encode()
			outsider := setupTestUserForProvider(t, db)
			t.Cleanup(func() { db.Exec("DELETE FROM users WHERE id = ?", outsider.ID) })
			absent := *u
			absent.Path = strings.Replace(u.Path, "/"+provider.Name+"/", "/no-such-provider/", 1)
			for _, caller := range []struct {
				name, user string
				status     int
			}{
				{"without a credential", "", http.StatusUnauthorized},
				{"outside the organization", outsider.ID.String(), http.StatusNotFound},
			} {
				answer := func(target string) *httptest.ResponseRecorder {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
					if caller.user != "" {
						req.Header.Set("X-Test-User", caller.user)
					}
					return serve(req)
				}
				got, missing := answer(u.String()), answer(absent.String())
				if got.Code != caller.status || got.Code != missing.Code || got.Body.String() != missing.Body.String() {
					t.Errorf("altered object selector %s returned %d %s, want %d and the answer for a missing provider, %d %s",
						caller.name, got.Code, got.Body, caller.status, missing.Code, missing.Body)
				}
			}
			member := httptest.NewRequestWithContext(t.Context(), http.MethodGet, u.String(), nil)
			member.Header.Set("X-Test-User", user.ID.String())
			if w := serve(member); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Object not available") {
				t.Errorf("altered object selector of a member returned %d %s, want 404 Object not available", w.Code, w.Body)
			}
			for _, key := range []string{version.ShasumsPath, version.ShasumsSigPath} {
				var pending models.ObjectDisposal
				if err := db.Take(&pending, "organization_id = ? AND target = ?", org.ID, key).Error; err != nil {
					t.Fatal(err)
				}
				if pending.NextAttemptAt.Before(beforeMetadata.Add(artifactTokenTTL)) {
					t.Errorf("disposal of %s is due before the checksum URL expires", key)
				}
				if err := repository.DisposeObject(t.Context(), db, store, pending.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := store.Get(t.Context(), key); err != nil {
					t.Errorf("disposing %s before the URL expired: %v", key, err)
				}
			}
		})
	})

	t.Run("lowercase_namespace", func(t *testing.T) {
		base := "/v1/providers/" + strings.ToLower(org.Name) + "/" + providerName
		asUser := func(req *http.Request) *httptest.ResponseRecorder {
			req.Header.Set("X-Test-User", user.ID.String())
			return serve(req)
		}
		t.Run("versions", func(t *testing.T) {
			w := asUser(httptest.NewRequestWithContext(t.Context(), http.MethodGet, base+"/versions", http.NoBody))
			if w.Code != http.StatusOK {
				t.Fatalf("listing versions = %d %s, want 200", w.Code, w.Body)
			}
			var response ProviderVersionsResponse
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatalf("decoding versions: %v", err)
			}
			if len(response.Versions) != 1 || response.Versions[0].Version != version.Version {
				t.Errorf("versions = %+v, want only %s", response.Versions, version.Version)
			}
		})
		t.Run("download", func(t *testing.T) {
			w := asUser(httptest.NewRequestWithContext(t.Context(), http.MethodGet, base+"/1.0.0/download/linux/amd64", http.NoBody))
			if w.Code != http.StatusOK {
				t.Fatalf("reading download metadata = %d %s, want 200", w.Code, w.Body)
			}
			// Let the handler's asynchronous download records finish before removing the fixture.
			waitFor(t, "every served download to be recorded", func() bool {
				var downloaded models.ProviderVersion
				if err := db.Select("downloads").Take(&downloaded, "id = ?", version.ID).Error; err != nil {
					t.Fatalf("reading the download count: %v", err)
				}
				return int64(downloaded.Downloads) == served.Load()
			})
			var response ProviderDownloadResponse
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatalf("decoding download metadata: %v", err)
			}
			if response.Filename != binaryName || response.Shasum != shasum {
				t.Errorf("download filename and checksum = %q and %q, want %q and %q", response.Filename, response.Shasum, binaryName, shasum)
			}
		})
	})
}

// providerPublishStorage can fail the final storage write in a serial request.
func providerPlatformRequest(t *testing.T, url, arch, filename, keyID, protocols string, binary, shasums, signature []byte) *http.Request {
	t.Helper()
	return providerPlatformRequestWithOS(t, url, "linux", arch, filename, keyID, protocols, binary, shasums, signature)
}

func providerPlatformRequestWithOS(t *testing.T, url, os, arch, filename, keyID, protocols string, binary, shasums, signature []byte) *http.Request {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	for k, v := range map[string]string{"os": os, "arch": arch, "key_id": keyID, "protocols": protocols} {
		if err := writer.WriteField(k, v); err != nil {
			t.Fatalf("write field: %v", err)
		}
	}
	writeFile := func(field, filename string, data []byte) {
		part, err := writer.CreateFormFile(field, filename)
		if err != nil {
			t.Fatalf("create form file %s: %v", field, err)
		}
		if _, err := io.Copy(part, bytes.NewReader(data)); err != nil {
			t.Fatalf("write file %s: %v", field, err)
		}
	}
	writeFile("file", filename, binary)
	writeFile("shasums", "SHA256SUMS", shasums)
	writeFile("shasums_sig", "SHA256SUMS.sig", signature)
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, url, body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req
}

type providerPublishStorage struct {
	*storagetest.Memory
	failSignature bool
	beforeWrite   func()
	writes        atomic.Int64
}

func (s *providerPublishStorage) PutStream(ctx context.Context, key string, reader io.Reader, size int64) error {
	s.writes.Add(1)
	if before := s.beforeWrite; before != nil {
		s.beforeWrite = nil
		before()
	}
	if s.failSignature && strings.HasSuffix(key, "/SHA256SUMS.sig") {
		return fmt.Errorf("test signature write failure")
	}
	return s.Memory.PutStream(ctx, key, reader, size)
}

// TestPublishProviderPlatform_RejectsPathInjection keeps the AUD-107 validation for
// platform and filename inputs. Invalid segments return 422 before any storage write.
func TestPublishProviderPlatform_RejectsPathInjection(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	defer cleanupProviderTables(db, org, user)

	provider := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: "test-provider", RegistryName: "private", Namespace: org.Name}
	if err := db.Create(provider).Error; err != nil {
		t.Fatalf("create provider: %v", err)
	}
	gpgKey := &models.GPGKey{OrganizationID: org.ID, KeyID: "ABCD1234", ASCIIArmor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\ndummy\n-----END PGP PUBLIC KEY BLOCK-----", CreatedBy: user.ID}
	if err := db.Create(gpgKey).Error; err != nil {
		t.Fatalf("create gpg key: %v", err)
	}

	mockStore := storagetest.NewMemory()
	handler := NewRegistryProviderPublishingHandler(
		repository.NewProviderRepository(db), repository.NewProviderVersionRepository(db),
		repository.NewOrganizationRepository(db),
		repository.NewGPGKeyRepository(db), auth.NewService(repository.NewUserRepository(db)),
		newProviderRBAC(db), mockStore,
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID); c.Next() })
	router.POST("/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms", handler.PublishProviderPlatform)

	// os/arch come from PostForm and are NOT sanitized by the stdlib, so traversal there
	// is the real injectable vector. The multipart filename is already reduced to its base
	// by Go's mime/multipart before the handler sees it, so it can't carry separators - but
	// the handler's charset allowlist still rejects a filename with disallowed characters
	// (and embedded `..`) as defense in depth.
	cases := []struct{ name, os, arch, filename string }{
		{"arch traversal", "linux", "../../other-org", "p.zip"},
		{"os traversal", "../../etc", "amd64", "p.zip"},
		{"arch separator", "linux", "amd64/sub", "p.zip"},
		{"arch uppercase", "linux", "AMD64", "p.zip"},
		{"filename bad char", "linux", "amd64", "evil;rm.zip"},
		{"filename embedded traversal", "linux", "amd64", "evil..zip"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			for k, v := range map[string]string{"os": tc.os, "arch": tc.arch, "key_id": gpgKey.KeyID} {
				if err := writer.WriteField(k, v); err != nil {
					t.Fatalf("write field: %v", err)
				}
			}
			part, err := writer.CreateFormFile("file", tc.filename)
			if err != nil {
				t.Fatalf("create form file: %v", err)
			}
			if _, err := io.Copy(part, bytes.NewReader([]byte("dummy"))); err != nil {
				t.Fatalf("copy: %v", err)
			}
			// shasums/shasums_sig use fixed server-side names; include them so the only
			// rejection reason is the injected os/arch/filename.
			for _, f := range []struct{ field, fn string }{{"shasums", "SHA256SUMS"}, {"shasums_sig", "SHA256SUMS.sig"}} {
				p, err := writer.CreateFormFile(f.field, f.fn)
				if err != nil {
					t.Fatalf("create %s: %v", f.field, err)
				}
				if _, err := io.Copy(p, bytes.NewReader([]byte("x"))); err != nil {
					t.Fatalf("copy %s: %v", f.field, err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatalf("close writer: %v", err)
			}

			url := fmt.Sprintf("/api/v2/organizations/%s/registry-providers/private/%s/%s/versions/1.0.0/platforms", org.Name, org.Name, provider.Name)
			req := httptest.NewRequestWithContext(context.Background(), "POST", url, body)
			req.Header.Set("Content-Type", writer.FormDataContentType())
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("%s: got %d, want 422. Body: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}

	// Nothing should have been written to storage under a traversal key.
	objs, err := mockStore.List(context.Background(), "")
	if err != nil {
		t.Fatalf("list storage: %v", err)
	}
	for _, obj := range objs {
		if strings.Contains(obj.Key, "..") || strings.Contains(obj.Key, "other-org") {
			t.Fatalf("storage key escaped the prefix: %q", obj.Key)
		}
	}
}

// freshPublisherKey generates a throwaway OpenPGP key in-process (no gpg binary) and returns
// its ASCII-armored public half (to register as the org's GPG key), the 16-char long key id,
// and a sign closure that produces a detached signature over a payload with that same key -
// so a test can register one key and sign multiple payloads with it. armored selects the
// ASCII-armored detached signature form (SHA256SUMS.sig is conventionally binary).
func freshPublisherKey(t *testing.T) (asciiArmor, keyID string, sign func(payload []byte, armored bool) []byte) {
	t.Helper()
	entity, err := openpgp.NewEntity("Stackweaver Publisher", "aud106", "publisher@stackweaver.local", nil)
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}
	var pub bytes.Buffer
	w, err := armor.Encode(&pub, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatalf("armor.Encode: %v", err)
	}
	if err := entity.Serialize(w); err != nil {
		t.Fatalf("serialize public key: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close armor: %v", err)
	}
	sign = func(payload []byte, armored bool) []byte {
		var sig bytes.Buffer
		var serr error
		if armored {
			serr = openpgp.ArmoredDetachSign(&sig, entity, bytes.NewReader(payload), nil)
		} else {
			serr = openpgp.DetachSign(&sig, entity, bytes.NewReader(payload), nil)
		}
		if serr != nil {
			t.Fatalf("DetachSign: %v", serr)
		}
		return sig.Bytes()
	}
	return pub.String(), strings.ToUpper(entity.PrimaryKey.KeyIdString()), sign
}

// TestPublishProviderPlatform_RejectsUnverifiedSignature is the AUD-106 assertion: publish
// must reject an artifact whose SHA256SUMS signature does not verify against the org's
// registered key, or whose (validly signed) SHA256SUMS does not list the uploaded binary.
// Before the fix the publisher-supplied signature was stored blind - a provider signed by
// nobody the org trusts (or covering different bytes) was accepted 201 and then served as if
// the registry vouched for it.
func TestPublishProviderPlatform_RejectsUnverifiedSignature(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	defer cleanupProviderTables(db, org, user)

	provider := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: "test-provider", RegistryName: "private", Namespace: org.Name}
	if err := db.Create(provider).Error; err != nil {
		t.Fatalf("create provider: %v", err)
	}

	binaryName := "terraform-provider-test_1.0.0_linux_amd64.zip"
	binaryContent := []byte("dummy provider zip")
	sum := sha256.Sum256(binaryContent)
	shasumsContent := []byte(fmt.Sprintf("%x  %s\n", sum, binaryName))

	// The org registers ONE key.
	registeredArmor, keyID, registeredSign := freshPublisherKey(t)
	gpgKey := &models.GPGKey{OrganizationID: org.ID, KeyID: keyID, ASCIIArmor: registeredArmor, CreatedBy: user.ID}
	if err := db.Create(gpgKey).Error; err != nil {
		t.Fatalf("create gpg key: %v", err)
	}
	// An attacker's key that is NOT registered to the org, signing the correct SHA256SUMS.
	_, _, foreignSign := freshPublisherKey(t)
	// A SHA256SUMS that does NOT list the uploaded binary, signed by the registered key.
	otherShasums := []byte(fmt.Sprintf("%x  some-other-artifact.zip\n", sha256.Sum256([]byte("something else"))))

	mockStore := storagetest.NewMemory()
	handler := NewRegistryProviderPublishingHandler(
		repository.NewProviderRepository(db), repository.NewProviderVersionRepository(db),
		repository.NewOrganizationRepository(db),
		repository.NewGPGKeyRepository(db), auth.NewService(repository.NewUserRepository(db)),
		newProviderRBAC(db), mockStore,
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID); c.Next() })
	router.POST("/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms", handler.PublishProviderPlatform)

	cases := []struct {
		name    string
		shasums []byte
		sig     []byte
	}{
		{"signature by unregistered key", shasumsContent, foreignSign(shasumsContent, false)},
		{"binary not listed in signed SHA256SUMS", otherShasums, registeredSign(otherShasums, false)},
		{"garbage signature", shasumsContent, []byte("not a signature")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			for k, v := range map[string]string{"os": "linux", "arch": "amd64", "key_id": keyID} {
				if err := writer.WriteField(k, v); err != nil {
					t.Fatalf("write field: %v", err)
				}
			}
			for _, f := range []struct {
				field, fn string
				data      []byte
			}{
				{"file", binaryName, binaryContent},
				{"shasums", "SHA256SUMS", tc.shasums},
				{"shasums_sig", "SHA256SUMS.sig", tc.sig},
			} {
				p, err := writer.CreateFormFile(f.field, f.fn)
				if err != nil {
					t.Fatalf("create %s: %v", f.field, err)
				}
				if _, err := io.Copy(p, bytes.NewReader(f.data)); err != nil {
					t.Fatalf("copy %s: %v", f.field, err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatalf("close writer: %v", err)
			}

			url := fmt.Sprintf("/api/v2/organizations/%s/registry-providers/private/%s/%s/versions/1.0.0/platforms", org.Name, org.Name, provider.Name)
			req := httptest.NewRequestWithContext(context.Background(), "POST", url, body)
			req.Header.Set("Content-Type", writer.FormDataContentType())
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("%s: got %d, want 422. Body: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}

	// A rejected publish must leave no artifacts and no version/platform rows behind.
	objs, err := mockStore.List(context.Background(), "")
	if err != nil {
		t.Fatalf("list storage: %v", err)
	}
	if len(objs) != 0 {
		t.Errorf("rejected publish wrote %d object(s) to storage; want 0", len(objs))
	}
	var versions int64
	db.Model(&models.ProviderVersion{}).Where("provider_id = ?", provider.ID).Count(&versions)
	if versions != 0 {
		t.Errorf("rejected publish created %d provider version(s); want 0", versions)
	}
}

func TestCreateRegistryProviderValidatesAddress(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	org.Name = strings.Replace(org.Name, "-", "_", 1)
	if err := db.Model(org).Update("name", org.Name).Error; err != nil {
		t.Fatalf("setting an organization name with an underscore: %v", err)
	}
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	t.Cleanup(func() { cleanupProviderTables(db, org, user) })

	providerRepo := repository.NewProviderRepository(db)
	handler := NewRegistryProviderResourceHandler(providerRepo, repository.NewProviderVersionRepository(db),
		repository.NewOrganizationRepository(db), auth.NewService(repository.NewUserRepository(db)), newProviderRBAC(db))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID); c.Next() })
	router.POST("/api/v2/organizations/:name/registry-providers", handler.CreateProvider)

	create := func(t *testing.T, registry, name, namespace string) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"data":{"type":"registry-providers","attributes":{"registry-name":%q,"name":%q,"namespace":%q}}}`, registry, name, namespace)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			"/api/v2/organizations/"+org.Name+"/registry-providers", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	for _, tc := range []struct {
		field, name, namespace string
	}{
		{"name", "MixedCase", "upstream"},
		{"name", "with_underscore", "upstream"},
		{"name", "double--dash", "upstream"},
		{"namespace", "provider", "-upstream"},
		{"namespace", "provider", "MixedCase"},
		{"namespace", "provider", "double--dash"},
		{"name", strings.Repeat("a", 65), "upstream"},
		{"namespace", "provider", strings.Repeat("a", 65)},
	} {
		w := create(t, "public", tc.name, tc.namespace)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), tc.field+" must be") {
			t.Errorf("create %s/%s = %d %s, want 422 with a %s error", tc.namespace, tc.name, w.Code, w.Body, tc.field)
		}
	}
	for _, tc := range []struct{ registry, namespace string }{
		{"private", ""},
		{"public", "upstream"},
	} {
		w := create(t, tc.registry, "terraform-provider-example", tc.namespace)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"pointer":"/data/attributes/name"`) {
			t.Errorf("create %s provider with a terraform- prefix = %d %s, want 422 with a name error", tc.registry, w.Code, w.Body)
		}
	}
	w := create(t, "public", "provider", "my_org")
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"pointer":"/data/attributes/namespace"`) {
		t.Errorf("create public provider with underscore in namespace = %d %s, want 422 with a namespace error", w.Code, w.Body)
	}
	for _, namespace := range []string{"", org.Name} {
		w = create(t, "private", "provider", namespace)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"pointer":"/data/attributes/namespace"`) {
			t.Errorf("create private provider in %q with namespace %q = %d %s, want 422 with a namespace error", org.Name, namespace, w.Code, w.Body)
		}
	}
	validOrgName := strings.Replace(org.Name, "_", "-", 1)
	if err := db.Model(org).Update("name", validOrgName).Error; err != nil {
		t.Fatalf("restoring a valid organization name: %v", err)
	}
	w = create(t, "private", "provider", "my_org")
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"pointer":"/data/attributes/namespace"`) {
		t.Errorf("creating a private provider with an invalid explicit namespace = %d %s, want 422 with a namespace pointer", w.Code, w.Body)
	}
	if _, total, err := providerRepo.ListByOrganization(org.ID, "", 10, 0); err != nil || total != 0 {
		t.Errorf("provider count = %d, error %v, want zero providers", total, err)
	}
	name, namespace := strings.Repeat("a", 64), "my-org"
	if w := create(t, "public", name, namespace); w.Code != http.StatusCreated {
		t.Fatalf("create %s/%s = %d %s, want 201", namespace, name, w.Code, w.Body)
	}
	if _, err := providerRepo.GetByComposite(org.ID, "public", namespace, name); err != nil {
		t.Errorf("reading the created provider: %v", err)
	}
}
