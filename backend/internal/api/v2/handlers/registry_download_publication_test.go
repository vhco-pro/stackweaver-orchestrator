// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// The location a download answers with opens the publication it was issued for and no other. A
// version that is deleted and published again at the same address is another publication: the
// location issued for the first one opens neither nothing nor the second, and a download that asks
// again gets the second. An archive that is already open is read to its end.
func TestRegistryDownloadLocationIsForOnePublication(t *testing.T) {
	db := setupTestDBForProvider(t)
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var org *models.Organization
	var member *models.User
	t.Cleanup(func() {
		if org != nil {
			db.Exec(`DELETE FROM module_downloads WHERE module_version_id IN (
				SELECT mv.id FROM module_versions mv JOIN modules m ON m.id = mv.module_id WHERE m.organization_id = ?)`, org.ID)
			db.Exec("DELETE FROM module_versions WHERE module_id IN (SELECT id FROM modules WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM modules WHERE organization_id = ?", org.ID)
			db.Exec(`DELETE FROM provider_downloads WHERE provider_platform_id IN (
				SELECT pp.id FROM provider_platforms pp JOIN provider_versions pv ON pv.id = pp.provider_version_id
				JOIN providers p ON p.id = pv.provider_id WHERE p.organization_id = ?)`, org.ID)
			db.Exec(`DELETE FROM provider_platforms WHERE provider_version_id IN (
				SELECT pv.id FROM provider_versions pv JOIN providers p ON p.id = pv.provider_id WHERE p.organization_id = ?)`, org.ID)
			db.Exec("DELETE FROM provider_versions WHERE provider_id IN (SELECT id FROM providers WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM providers WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM team_members WHERE team_id IN (SELECT id FROM teams WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM team_organization_accesses WHERE team_id IN (SELECT id FROM teams WHERE organization_id = ?)", org.ID)
			db.Exec("DELETE FROM teams WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM organization_members WHERE organization_id = ?", org.ID)
			db.Exec("DELETE FROM organizations WHERE id = ?", org.ID)
		}
		if member != nil {
			db.Exec("DELETE FROM users WHERE id = ?", member.ID)
		}
	})
	org = setupTestOrgForProvider(t, db)
	member = &models.User{ID: uuid.New(), Email: fmt.Sprintf("u-%s@example.com", uuid.New().String()[:8]), ZitadelSubject: uuid.New().String()}
	if err := db.Create(member).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	makeUserOrgOwner(t, db, org, member)

	store := storagetest.NewMemory()
	put := func(key, content string) string {
		t.Helper()
		if err := store.Put(context.Background(), key, []byte(content)); err != nil {
			t.Fatal(err)
		}
		return key
	}
	SetArtifactTokenSecret([]byte("test-secret-key-32-bytes-long!!!"))
	t.Cleanup(func() { SetArtifactTokenSecret(nil) })

	orgRepo := repository.NewOrganizationRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	moduleService := registry.NewModuleService(
		repository.NewModuleRepository(db), repository.NewModuleVersionRepository(db),
		repository.NewModuleDownloadRepository(db), orgRepo, store)
	providerService := registry.NewProviderService(
		repository.NewProviderRepository(db), repository.NewProviderVersionRepository(db),
		repository.NewProviderPlatformRepository(db), repository.NewProviderDownloadRepository(db), orgRepo, store)
	modH := NewRegistryModuleHandler(moduleService, authService, orgRepo, middleware.NewDBOrgResolver(db))
	provH := NewRegistryProviderHandler(providerService, repository.NewGPGKeyRepository(db), authService, orgRepo, store, middleware.NewDBOrgResolver(db))

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
		c.Next()
	})
	router.GET("/v1/modules/:namespace/:name/:provider/:version/download", modH.DownloadModule)
	router.GET("/v1/modules/:namespace/:name/:provider/:version/archive.tar.gz", modH.DownloadModuleArchive)
	router.GET("/v1/providers/:namespace/:name/:version/download/:os/:arch", provH.DownloadProvider)
	router.GET("/v1/providers/:namespace/:name/:version/binary/:os/:arch", provH.DownloadBinary)
	router.GET("/v1/providers/:namespace/:name/:version/sha256sums", provH.DownloadShasums)
	router.GET("/v1/providers/:namespace/:name/:version/sha256sums.sig", provH.DownloadShasumsSig)
	do := func(target, user string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), "GET", target, nil)
		if user != "" {
			req.Header.Set("X-Test-User", user)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	// pathOf is the path and query of a location, which the client fetches without credentials.
	pathOf := func(location string) string {
		t.Helper()
		u, err := url.Parse(location)
		if err != nil || u.Query().Get("token") == "" {
			t.Fatalf("location %q carries no token (%v)", location, err)
		}
		return u.RequestURI()
	}

	t.Run("a module version", func(t *testing.T) {
		mod := &models.Module{ID: uuid.New(), OrganizationID: org.ID, Name: "greeting", Provider: "null"}
		if err := db.Create(mod).Error; err != nil {
			t.Fatal(err)
		}
		publish := func(content string) *models.ModuleVersion {
			t.Helper()
			v := &models.ModuleVersion{
				ModuleID: mod.ID, Version: "1.0.0", PublishedAt: time.Now(),
				TarballPath: put("modules/"+org.Name+"/greeting/null/1.0.0-"+uuid.NewString()[:8]+".tar.gz", content),
			}
			if err := db.Create(v).Error; err != nil {
				t.Fatal(err)
			}
			return v
		}
		base := "/v1/modules/" + org.Name + "/greeting/null/1.0.0"
		location := func() string {
			t.Helper()
			w := do(base+"/download", member.ID.String())
			if w.Code != http.StatusNoContent {
				t.Fatalf("download = %d %s", w.Code, w.Body.String())
			}
			return pathOf(w.Header().Get("X-Terraform-Get"))
		}

		first := publish("first publication")
		old := location()
		if w := do(old, ""); w.Code != http.StatusOK || w.Body.String() != "first publication" {
			t.Fatalf("the location of the first publication = %d %q", w.Code, w.Body.String())
		}
		// An archive that is open when its publication goes is read to its end.
		open, err := moduleService.OpenArchiveOf(context.Background(), first)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Delete(&models.ModuleVersion{}, "id = ?", first.ID).Error; err != nil {
			t.Fatal(err)
		}
		if w := do(old, ""); w.Code < 400 {
			t.Errorf("the location of a deleted publication = %d %q, want a refusal", w.Code, w.Body.String())
		}
		publish("second publication")
		if w := do(old, ""); w.Code < 400 || w.Body.String() == "second publication" {
			t.Errorf("the location of the first publication opened the second: %d %q", w.Code, w.Body.String())
		}
		if w := do(location(), ""); w.Code != http.StatusOK || w.Body.String() != "second publication" {
			t.Errorf("a new location = %d %q, want the second publication", w.Code, w.Body.String())
		}
		// A member's own credentials open what is published now.
		if w := do(base+"/archive.tar.gz", member.ID.String()); w.Code != http.StatusOK || w.Body.String() != "second publication" {
			t.Errorf("a member's fetch = %d %q, want the second publication", w.Code, w.Body.String())
		}
		got, err := io.ReadAll(open)
		_ = open.Close()
		if err != nil || string(got) != "first publication" {
			t.Errorf("the archive opened before the delete read %q (%v), want the first publication to its end", got, err)
		}
	})

	t.Run("a provider version", func(t *testing.T) {
		prov := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: "widget", RegistryName: "private", Namespace: org.Name}
		if err := db.Create(prov).Error; err != nil {
			t.Fatal(err)
		}
		publish := func(content string) *models.ProviderVersion {
			t.Helper()
			sfx := uuid.NewString()[:8]
			v := &models.ProviderVersion{
				ID: uuid.New(), ProviderID: prov.ID, Version: "1.0.0", Protocols: "5.0", PublishedAt: time.Now(),
				ShasumsPath: put("providers/"+sfx+"/SHA256SUMS", content+" sums"), ShasumsSigPath: put("providers/"+sfx+"/SHA256SUMS.sig", content+" sig"),
			}
			if err := db.Create(v).Error; err != nil {
				t.Fatal(err)
			}
			p := &models.ProviderPlatform{ProviderVersionID: v.ID, OS: "linux", Arch: "amd64", Filename: "widget.zip", Shasum: "0", BinaryPath: put("providers/"+sfx+"/widget.zip", content+" binary")}
			if err := db.Create(p).Error; err != nil {
				t.Fatal(err)
			}
			return v
		}
		base := "/v1/providers/" + org.Name + "/widget/1.0.0"
		locations := func() map[string]string {
			t.Helper()
			w := do(base+"/download/linux/amd64", member.ID.String())
			if w.Code != http.StatusOK {
				t.Fatalf("download = %d %s", w.Code, w.Body.String())
			}
			var answer struct {
				DownloadURL         string `json:"download_url"`
				ShasumsURL          string `json:"shasums_url"`
				ShasumsSignatureURL string `json:"shasums_signature_url"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			return map[string]string{"binary": pathOf(answer.DownloadURL), "sums": pathOf(answer.ShasumsURL), "sig": pathOf(answer.ShasumsSignatureURL)}
		}

		first := publish("first")
		old := locations()
		for what, target := range old {
			if w := do(target, ""); w.Code != http.StatusOK || w.Body.String() != "first "+what {
				t.Fatalf("the %s location of the first publication = %d %q", what, w.Code, w.Body.String())
			}
		}
		if err := db.Delete(&models.ProviderPlatform{}, "provider_version_id = ?", first.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Delete(&models.ProviderVersion{}, "id = ?", first.ID).Error; err != nil {
			t.Fatal(err)
		}
		for what, target := range old {
			if w := do(target, ""); w.Code < 400 {
				t.Errorf("the %s location of a deleted publication = %d %q, want a refusal", what, w.Code, w.Body.String())
			}
		}
		publish("second")
		for what, target := range old {
			if w := do(target, ""); w.Code < 400 || w.Body.String() == "second "+what {
				t.Errorf("the %s location of the first publication opened the second: %d %q", what, w.Code, w.Body.String())
			}
		}
		for what, target := range locations() {
			if w := do(target, ""); w.Code != http.StatusOK || w.Body.String() != "second "+what {
				t.Errorf("a new %s location = %d %q, want the second publication", what, w.Code, w.Body.String())
			}
		}
	})
}
