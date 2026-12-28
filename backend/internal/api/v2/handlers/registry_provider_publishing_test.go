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
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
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
// namespace defaulted to the organization for a private provider.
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
}

// TestPublishProviderPlatform publishes a signed platform under the composite provider address and
// checks the persisted artifacts before trying to publish a different binary for the same platform.
func TestPublishProviderPlatform(t *testing.T) {
	db := setupTestDBForProvider(t)
	org := setupTestOrgForProvider(t, db)
	removeRegistryDisposals(t, db, org.ID)
	user := setupTestUserForProvider(t, db)
	makeUserOrgOwner(t, db, org, user)
	defer cleanupProviderTables(db, org, user)

	provider := &models.Provider{
		ID:             uuid.New(),
		OrganizationID: org.ID,
		Name:           "test-provider",
		RegistryName:   "private",
		Namespace:      org.Name,
	}
	if err := db.Create(provider).Error; err != nil {
		t.Fatalf("Failed to create test provider: %v", err)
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
	handler := NewRegistryProviderPublishingHandler(
		repository.NewProviderRepository(db),
		repository.NewProviderVersionRepository(db),
		repository.NewOrganizationRepository(db),
		repository.NewGPGKeyRepository(db),
		auth.NewService(repository.NewUserRepository(db)),
		newProviderRBAC(db),
		store,
	)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID); c.Next() })
	router.POST("/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms", handler.PublishProviderPlatform)

	url := fmt.Sprintf("/api/v2/organizations/%s/registry-providers/private/%s/%s/versions/1.0.0/platforms", org.Name, org.Name, provider.Name)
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
	shasum := fmt.Sprintf("%x", sha256.Sum256(binary))
	shasums := fmt.Appendf(nil, "%s  %s\n", shasum, binaryName)
	sig := sign(shasums, false)
	w := serve(makeRequest(t, "amd64", binaryName, keyID, "5.0", binary, shasums, sig))

	if w.Code != http.StatusCreated {
		t.Fatalf("Expected 201, got %d. Body: %s", w.Code, w.Body.String())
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
	t.Run("failed_distinct_upload_can_be_retried_concurrently", func(t *testing.T) {
		const filename = "terraform-provider-test_1.0.0_linux_arm64.zip"
		type upload struct {
			binary, shasums, signature []byte
			req                        *http.Request
		}
		newUpload := func(text string) upload {
			content := []byte(text)
			checksums := fmt.Appendf(bytes.Clone(shasums), "%x  %s\n", sha256.Sum256(content), filename)
			signature := sign(checksums, false)
			return upload{
				binary: content, shasums: checksums, signature: signature,
				req: makeRequest(t, "arm64", filename, keyID, "5.0", content, checksums, signature),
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
				if published.Filename != filename || published.Shasum != wantDigest || published.GPGKeyID != keyID ||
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
	})
}

// providerPublishStorage can fail the final storage write in a serial request.
func providerPlatformRequest(t *testing.T, url, arch, filename, keyID, protocols string, binary, shasums, signature []byte) *http.Request {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	for k, v := range map[string]string{"os": "linux", "arch": arch, "key_id": keyID, "protocols": protocols} {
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
}

func (s *providerPublishStorage) PutStream(ctx context.Context, key string, reader io.Reader, size int64) error {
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
