//go:build integration

// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// One organization may hold a private and a public provider of one name. The install address
// <organization>/<name> is the private one's, whichever of the two rows sorts first, and a write to
// one of them leaves the other alone.
func TestSameNamePublicAndPrivateProvidersKeepTheirOwnContent(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	removeRegistryDisposals(t, db, org.ID)
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	defer cleanupProviderTables(db, org, user)
	outsider := setupTestUserForProvider(t, db)
	t.Cleanup(func() { db.Exec("DELETE FROM users WHERE id = ?", outsider.ID) })

	armored, keyID, sign := freshPublisherKey(t)
	if err := db.Create(&models.GPGKey{OrganizationID: org.ID, KeyID: keyID, ASCIIArmor: armored, CreatedBy: user.ID}).Error; err != nil {
		t.Fatal(err)
	}

	store := storagetest.NewMemory()
	providers, versions := repository.NewProviderRepository(db), repository.NewProviderVersionRepository(db)
	orgs, keys := repository.NewOrganizationRepository(db), repository.NewGPGKeyRepository(db)
	authService, permissions := auth.NewService(repository.NewUserRepository(db)), newProviderRBAC(db)
	resource := NewRegistryProviderResourceHandler(providers, versions, orgs, authService, permissions)
	publishing := NewRegistryProviderPublishingHandler(providers, versions, orgs, keys, authService, permissions, store)
	protocol := NewRegistryProviderHandler(registry.NewProviderService(providers, versions, repository.NewProviderPlatformRepository(db),
		repository.NewProviderDownloadRepository(db), orgs, store), keys, authService, orgs, store, middleware.NewDBOrgResolver(db))
	SetArtifactTokenSecret([]byte("provider-same-name-test-secret"))
	t.Cleanup(func() { SetArtifactTokenSecret(nil) })

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if id := c.GetHeader("X-Test-User"); id != "" {
			c.Set("user_id", uuid.MustParse(id))
		}
		c.Next()
	})
	const address = "/api/v2/organizations/:name/registry-providers"
	router.POST(address, resource.CreateProvider)
	router.POST(address+"/:registry_name/:namespace/:provider_name/versions/:version/platforms", publishing.PublishProviderPlatform)
	router.DELETE(address+"/:registry_name/:namespace/:provider_name/versions/:version", resource.DeleteProviderVersion)
	router.DELETE(address+"/:registry_name/:namespace/:provider_name", resource.DeleteProvider)
	router.GET("/v1/providers/:namespace/:name/versions", protocol.GetProviderVersions)
	router.GET("/v1/providers/:namespace/:name/:version/download/:os/:arch", protocol.DownloadProvider)
	router.GET("/v1/providers/:namespace/:name/:version/binary/:os/:arch", protocol.DownloadBinary)
	router.GET("/v1/providers/:namespace/:name/:version/sha256sums", protocol.DownloadShasums)
	router.GET("/v1/providers/:namespace/:name/:version/sha256sums.sig", protocol.DownloadShasumsSig)
	// as is the user who sends the request, or nil for a caller without a credential.
	serve := func(as *models.User, req *http.Request) *httptest.ResponseRecorder {
		if as != nil {
			req.Header.Set("X-Test-User", as.ID.String())
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	call := func(t *testing.T, as *models.User, method, target string) *httptest.ResponseRecorder {
		t.Helper()
		return serve(as, httptest.NewRequestWithContext(t.Context(), method, target, nil))
	}

	for _, first := range []string{"public", "private"} {
		t.Run("the "+first+" one sorts first", func(t *testing.T) {
			name := "shared-" + uuid.NewString()[:8]
			install := fmt.Sprintf("/v1/providers/%s/%s", org.Name, name)
			filename := fmt.Sprintf("terraform-provider-%s_1.0.0_linux_amd64.zip", name)
			ids := []uuid.UUID{uuid.New(), uuid.New()}
			slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })

			providerOf := map[string]*models.Provider{}
			api, binaries, sums, signatures := map[string]string{}, map[string][]byte{}, map[string][]byte{}, map[string][]byte{}
			for kind, namespace := range map[string]string{"private": org.Name, "public": "upstream-" + uuid.NewString()[:8]} {
				body := fmt.Sprintf(`{"data":{"type":"registry-providers","attributes":{"name":%q,"registry-name":%q,"namespace":%q}}}`, name, kind, namespace)
				create := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/organizations/"+org.Name+"/registry-providers", strings.NewReader(body))
				create.Header.Set("Content-Type", "application/json")
				if w := serve(user, create); w.Code != http.StatusCreated {
					t.Fatalf("registering the %s provider = %d %s", kind, w.Code, w.Body)
				}
				id := ids[1]
				if kind == first {
					id = ids[0]
				}
				if err := db.Model(&models.Provider{}).
					Where("organization_id = ? AND registry_name = ? AND name = ?", org.ID, kind, name).
					Update("id", id).Error; err != nil {
					t.Fatal(err)
				}
				api[kind] = fmt.Sprintf("/api/v2/organizations/%s/registry-providers/%s/%s/%s", org.Name, kind, namespace, name)

				binaries[kind] = []byte("the " + kind + " binary")
				sums[kind] = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(binaries[kind]), filename)
				signatures[kind] = sign(sums[kind], false)
				publish := providerPlatformRequest(t, api[kind]+"/versions/1.0.0/platforms", "amd64", filename, keyID, "5.0", binaries[kind], sums[kind], signatures[kind])
				if w := serve(user, publish); w.Code != http.StatusCreated {
					t.Fatalf("publishing the %s provider = %d %s", kind, w.Code, w.Body)
				}
				provider, err := providers.GetByComposite(org.ID, kind, namespace, name)
				if err != nil {
					t.Fatal(err)
				}
				providerOf[kind] = provider
			}

			// Each row names its own files, and no upload replaced one of the other's.
			for kind, provider := range providerOf {
				version, err := versions.GetPublication(provider.ID, "1.0.0")
				if err != nil || len(version.Platforms) != 1 {
					t.Fatalf("the %s provider's publication = %+v, %v", kind, version, err)
				}
				for key, want := range map[string][]byte{
					version.Platforms[0].BinaryPath: binaries[kind], version.ShasumsPath: sums[kind], version.ShasumsSigPath: signatures[kind],
				} {
					if got, err := store.Get(t.Context(), key); err != nil || !bytes.Equal(got, want) {
						t.Errorf("the %s provider's file %s = %.60q, %v, want %.60q", kind, key, got, err, want)
					}
				}
			}

			// installs checks that the install address delivers this one's files to a member.
			installs := func(t *testing.T, kind string) {
				t.Helper()
				w := call(t, user, http.MethodGet, install+"/1.0.0/download/linux/amd64")
				var meta ProviderDownloadResponse
				if err := json.Unmarshal(w.Body.Bytes(), &meta); w.Code != http.StatusOK || err != nil {
					t.Fatalf("package metadata = %d %s", w.Code, w.Body)
				}
				if want := fmt.Sprintf("%x", sha256.Sum256(binaries[kind])); meta.Shasum != want {
					t.Errorf("metadata checksum = %s, want the %s provider's %s", meta.Shasum, kind, want)
				}
				for _, file := range []struct {
					path, link string
					want       []byte
				}{
					{"/1.0.0/binary/linux/amd64", meta.DownloadURL, binaries[kind]},
					{"/1.0.0/sha256sums", meta.ShasumsURL, sums[kind]},
					{"/1.0.0/sha256sums.sig", meta.ShasumsSignatureURL, signatures[kind]},
				} {
					// OpenTofu follows the link without a credential; a member may also use the plain address.
					for _, got := range []*httptest.ResponseRecorder{call(t, nil, http.MethodGet, file.link), call(t, user, http.MethodGet, install+file.path)} {
						if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), file.want) {
							t.Errorf("%s = %d %.60q, want the %s provider's %.60q", file.path, got.Code, got.Body, kind, file.want)
						}
					}
				}
			}
			installs(t, "private")

			// Who may not read the private provider is refused, not handed the public one's files.
			for _, path := range []string{"/versions", "/1.0.0/download/linux/amd64", "/1.0.0/binary/linux/amd64", "/1.0.0/sha256sums", "/1.0.0/sha256sums.sig"} {
				if w := call(t, outsider, http.MethodGet, install+path); w.Code != http.StatusNotFound {
					t.Errorf("%s for a user of no organization = %d %.60q, want 404", path, w.Code, w.Body)
				}
				if w := call(t, nil, http.MethodGet, install+path); w.Code != http.StatusUnauthorized {
					t.Errorf("%s without a credential = %d %.60q, want 401", path, w.Code, w.Body)
				}
			}

			// Deleting reaches only the addressed one, also when the private provider has no such version.
			published := func(t *testing.T, kind string, want bool) {
				t.Helper()
				if _, err := versions.GetPublication(providerOf[kind].ID, "1.0.0"); (err == nil) != want {
					t.Errorf("the %s provider's version is there = %t, want %t", kind, err == nil, want)
				}
			}
			if w := call(t, user, http.MethodDelete, api["private"]+"/versions/1.0.0"); w.Code != http.StatusNoContent {
				t.Fatalf("deleting the private provider's version = %d %s", w.Code, w.Body)
			}
			published(t, "private", false)
			published(t, "public", true)
			if w := call(t, user, http.MethodGet, install+"/1.0.0/download/linux/amd64"); w.Code != http.StatusNotFound {
				t.Errorf("the install address after the private version is gone = %d %s, want 404", w.Code, w.Body)
			}
			if w := call(t, user, http.MethodDelete, api["private"]); w.Code != http.StatusNoContent {
				t.Fatalf("deleting the private provider = %d %s", w.Code, w.Body)
			}
			published(t, "public", true)

			// Without a private provider of that name, the address is the public one's.
			installs(t, "public")
			if w := call(t, user, http.MethodDelete, api["public"]+"/versions/1.0.0"); w.Code != http.StatusNoContent {
				t.Fatalf("deleting the public provider's version = %d %s", w.Code, w.Body)
			}
			published(t, "public", false)
		})
	}
}
