// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

const publishKeyID = "00112233445566AA"

// publishRouter serves both publish routes for the owner of a new organization, which holds one
// module, one provider and the key publishKeyID, behind a body limit of the given size. It serves the
// version list of the registry protocol too.
func publishRouter(t *testing.T, limit int64) (router *gin.Engine, modulePath, providerPath string) {
	t.Helper()
	db := setupTestDB(t)
	org := setupTestOrg(t, db)
	user := &models.User{ID: uuid.New(), ZitadelSubject: "upload-" + uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	module := &models.Module{ID: uuid.New(), OrganizationID: org.ID, Name: "limits", Provider: "aws"}
	provider := &models.Provider{ID: uuid.New(), OrganizationID: org.ID, Name: "limits", RegistryName: "private", Namespace: org.Name}
	team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	for _, row := range []any{
		user, module, provider, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
		&models.GPGKey{OrganizationID: org.ID, KeyID: publishKeyID, ASCIIArmor: "not a key", CreatedBy: user.ID},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		db.Where("id = ?", team.ID).Delete(&models.Team{})
		db.Where("user_id = ?", user.ID).Delete(&models.OrganizationMember{})
		db.Where("module_id = ?", module.ID).Delete(&models.ModuleVersion{})
		db.Where("id = ?", module.ID).Delete(&models.Module{})
		db.Where("id = ?", provider.ID).Delete(&models.Provider{})
		db.Where("organization_id = ? AND key_id = ?", org.ID, publishKeyID).Delete(&models.GPGKey{})
		db.Where("id = ?", user.ID).Delete(&models.User{})
	})

	modules, versions := repository.NewModuleRepository(db), repository.NewModuleVersionRepository(db)
	orgs, connections := repository.NewOrganizationRepository(db), repository.NewVCSConnectionRepository(db)
	store, authService := storagetest.NewMemory(), auth.NewService(repository.NewUserRepository(db))
	moduleHandler := NewRegistryPublishingHandler(modules, versions, orgs, connections, authService, newProviderRBAC(db), nil,
		registry.NewModulePublisher(modules, versions, orgs, connections, store))
	providerHandler := NewRegistryProviderPublishingHandler(repository.NewProviderRepository(db), repository.NewProviderVersionRepository(db),
		orgs, repository.NewGPGKeyRepository(db), authService, newProviderRBAC(db), store)

	gin.SetMode(gin.TestMode)
	router = gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
	})
	router.POST("/api/v2/organizations/:name/registry/modules/:module_name/:provider/versions", moduleHandler.PublishVersion)
	router.POST("/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms", providerHandler.PublishProviderPlatform)
	protocolHandler := NewRegistryModuleHandler(registry.NewModuleService(modules, versions, repository.NewModuleDownloadRepository(db), orgs, store),
		authService, orgs, middleware.NewDBOrgResolver(db))
	router.GET("/v1/modules/:namespace/:name/:provider/versions", protocolHandler.GetModuleVersions)
	return router, "/api/v2/organizations/" + org.Name + "/registry/modules/limits/aws/versions",
		"/api/v2/organizations/" + org.Name + "/registry-providers/private/" + org.Name + "/limits/versions/1.0.0/platforms"
}

// publishForm posts a form of the given fields and files, without declaring its length.
func publishForm(t *testing.T, router http.Handler, path string, fields map[string]string, files map[string][]byte) *httptest.ResponseRecorder {
	t.Helper()
	return serveRegistryPublish(router, publishFormRequest(t, path, fields, files))
}

func publishFormRequest(t *testing.T, path string, fields map[string]string, files map[string][]byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for name, value := range fields {
		if err := form.WriteField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range files {
		part, err := form.CreateFormFile(name, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, &body)
	req.ContentLength = -1
	req.Header.Set("Content-Type", form.FormDataContentType())
	return req
}

// A form cut off at the route's limit is answered as too large, not as a form missing a field.
func TestRegistryPublishRefusesAFormOverTheLimit(t *testing.T) {
	router, modulePath, providerPath := publishRouter(t, 64<<10)
	large := map[string][]byte{"file": make([]byte, 65<<10)}
	if rec := publishForm(t, router, modulePath, map[string]string{"version": "1.0.0"}, large); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("the module route answered %d %s, want 413", rec.Code, rec.Body)
	}
	if rec := publishForm(t, router, providerPath, map[string]string{"os": "linux", "arch": "amd64"}, large); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("the provider route answered %d %s, want 413", rec.Code, rec.Body)
	}
}

// What follows the form counts towards the limit too, and so does a form of large fields.
func TestRegistryPublishRefusesWhatTheFormReaderLeaves(t *testing.T) {
	router, modulePath, _ := publishRouter(t, 64<<10)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := errors.Join(form.WriteField("version", "1.0.0"), form.Close()); err != nil {
		t.Fatal(err)
	}
	body.Write(make([]byte, 65<<10))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, modulePath, &body)
	req.ContentLength = -1
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body that goes on after its form was answered %d %s, want 413", rec.Code, rec.Body)
	}

	router, modulePath, _ = publishRouter(t, 64<<20)
	router.MaxMultipartMemory = 1
	if rec := publishForm(t, router, modulePath, map[string]string{"version": strings.Repeat("1", 11<<20)}, nil); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a form of large fields was answered %d %s, want 413", rec.Code, rec.Body)
	}
}

// An archive within the request limit that unpacks past the publisher's is refused as too large.
func TestModulePublishRefusesAnArchiveThatUnpacksTooLarge(t *testing.T) {
	archive := archiveOverTheLimit(t)
	router, modulePath, _ := publishRouter(t, 1<<20)
	rec := publishForm(t, router, modulePath, map[string]string{"version": "1.0.0"}, map[string][]byte{"file": archive})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("answered %d %s, want 413", rec.Code, rec.Body)
	}
	f := setupModuleCapture(t)
	item := f.claimedCapture(t, "v3.0.0", "wi")
	if code := f.uploadAs(t, "wi", item.ID, captureCommit, archive); code != http.StatusRequestEntityTooLarge {
		t.Errorf("a capture of it was answered %d, want 413", code)
	}
}

// archiveOverTheLimit is a small archive whose header alone declares a file over the publisher's
// limit; the extraction refuses it before reading the content.
func archiveOverTheLimit(t *testing.T) []byte {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	if err := errors.Join(tar.NewWriter(gz).WriteHeader(&tar.Header{Name: "big.bin", Typeflag: tar.TypeReg, Mode: 0o644, Size: 101 << 20}), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// The checksum list and its signature are held in memory, so they have a small limit of their own.
func TestProviderPublishRefusesALargeChecksumFile(t *testing.T) {
	router, _, providerPath := publishRouter(t, 8<<20)
	fields := map[string]string{"os": "linux", "arch": "amd64", "key_id": publishKeyID}
	for _, large := range []string{"shasums", "shasums_sig"} {
		files := map[string][]byte{"file": []byte("binary"), "shasums": []byte("sums"), "shasums_sig": []byte("sig")}
		files[large] = make([]byte, 1<<20+1)
		if rec := publishForm(t, router, providerPath, fields, files); rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("a large %s was answered %d %s, want 413", large, rec.Code, rec.Body)
		}
	}
}

// A module capture goes through a temporary file: it is not held in memory, and no file is left.
func TestModuleTagCapture_SpoolsTheSnapshot(t *testing.T) {
	f := setupModuleCapture(t)
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	item := f.claimedCapture(t, "v3.0.0", "wi")

	body := make([]byte, 32<<20) // no archive, so it is refused once it has been received
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	code := f.uploadAs(t, "wi", item.ID, captureCommit, body)
	runtime.ReadMemStats(&after)
	if code != http.StatusUnprocessableEntity {
		t.Errorf("a body that is no archive answered %d, want 422", code)
	}
	if took := after.TotalAlloc - before.TotalAlloc; took > uint64(len(body)/2) {
		t.Errorf("receiving %d bytes allocated %d", len(body), took)
	}
	if code := f.uploadAs(t, "wi", item.ID, captureCommit, moduleTarball(t, `variable "a" {}`)); code != http.StatusOK {
		t.Errorf("the capture's snapshot answered %d, want 200", code)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("left in the temporary directory: %v, %v", left, err)
	}
}

// A body that breaks off after a complete form is refused: what was sent is not what was received.
func TestRegistryPublishRefusesABodyThatBreaksOff(t *testing.T) {
	router, modulePath, _ := publishRouter(t, 1<<20)
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := errors.Join(form.WriteField("version", "1.0.0"), form.Close()); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, modulePath, io.MultiReader(&body, iotest.ErrReader(io.ErrUnexpectedEOF)))
	req.ContentLength = -1
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ended before") {
		t.Errorf("answered %d %s, want 400 for the broken body", rec.Code, rec.Body)
	}
}

// A snapshot that the API cannot store for itself is the API's failure, not a bad snapshot.
func TestModuleTagCapture_ReportsAFailedSpool(t *testing.T) {
	f := setupModuleCapture(t)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	item := f.claimedCapture(t, "v3.1.0", "wi")
	if code := f.uploadAs(t, "wi", item.ID, captureCommit, moduleTarball(t, `variable "a" {}`)); code != http.StatusInternalServerError {
		t.Errorf("answered %d, want 500", code)
	}
}
