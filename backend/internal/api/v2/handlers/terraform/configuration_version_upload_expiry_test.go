// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The upload address of a configuration version is good for one hour after the version was
// created. After that the address is refused, whatever it carries, and the version stays as it is.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestConfigurationVersionUploadAddressExpires

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

func TestConfigurationVersionUploadAddressExpires(t *testing.T) {
	f := setupRunCreateScope(t)
	orgRepo := repository.NewOrganizationRepository(f.db)
	h := NewConfigurationVersionHandlerV2(
		repository.NewConfigurationVersionRepository(f.db), repository.NewWorkspaceRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), storagetest.NewMemory(),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
		c.Next()
	})
	router.POST("/api/v2/workspaces/:id/configuration-versions", h.Create)
	router.PUT("/api/v2/configuration-versions/:id/upload", h.Upload)

	// created makes a version through the API and returns it with the path of its upload address.
	created := func(t *testing.T, age time.Duration) (models.ConfigurationVersion, string) {
		t.Helper()
		body := []byte(`{"data":{"type":"configuration-versions","attributes":{"auto-queue-runs":false}}}`)
		req := httptest.NewRequest(http.MethodPost, "/api/v2/workspaces/"+f.workspace+"/configuration-versions", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Test-User", f.ownerID.String())
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		var doc struct {
			Data struct {
				ID         string `json:"id"`
				Attributes struct {
					UploadURL string `json:"upload-url"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || w.Code != http.StatusCreated {
			t.Fatalf("creating a configuration version: %d %s", w.Code, w.Body.String())
		}
		_, token, ok := strings.Cut(doc.Data.Attributes.UploadURL, "token=")
		if !ok {
			t.Fatalf("no token in %q", doc.Data.Attributes.UploadURL)
		}
		t.Cleanup(func() {
			if err := f.db.Where("id = ?", doc.Data.ID).Delete(&models.ConfigurationVersion{}).Error; err != nil {
				t.Errorf("removing configuration version %s: %v", doc.Data.ID, err)
			}
		})
		if err := f.db.Model(&models.ConfigurationVersion{}).Where("id = ?", doc.Data.ID).Update("created_at", time.Now().Add(-age)).Error; err != nil {
			t.Fatal(err)
		}
		var version models.ConfigurationVersion
		if err := f.db.First(&version, "id = ?", doc.Data.ID).Error; err != nil {
			t.Fatal(err)
		}
		return version, "/api/v2/configuration-versions/" + doc.Data.ID + "/upload?token=" + token
	}
	upload := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPut, path, strings.NewReader("configuration")))
		return w
	}

	// Within the hour the upload is stored.
	recent, fresh := created(t, 59*time.Minute)
	if w := upload(fresh); w.Code != http.StatusOK {
		t.Errorf("an upload 59 minutes after creation = %d %s, want 200", w.Code, w.Body.String())
	}
	var uploaded models.ConfigurationVersion
	if err := f.db.First(&uploaded, "id = ?", recent.ID).Error; err != nil {
		t.Fatal(err)
	}
	if uploaded.Status == models.ConfigurationVersionStatusPending {
		t.Errorf("the upload left the version pending")
	}

	version, old := created(t, 61*time.Minute)
	w := upload(old)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "expired") || !strings.Contains(w.Body.String(), "new configuration version") {
		t.Errorf("an upload 61 minutes after creation = %d %s, want 401 that says the address expired and what to do", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), version.UploadToken) {
		t.Errorf("the refusal repeats the token: %s", w.Body.String())
	}
	var after models.ConfigurationVersion
	if err := f.db.First(&after, "id = ?", version.ID).Error; err != nil {
		t.Fatal(err)
	}
	if after.Status != models.ConfigurationVersionStatusPending {
		t.Errorf("the refused upload left the version %s, want pending", after.Status)
	}
	// A wrong token is answered as before, also for an old version: the answer does not say
	// whether a version is old to someone who does not hold its address.
	wrong := upload("/api/v2/configuration-versions/" + version.ID + "/upload?token=not-the-token")
	if wrong.Code != http.StatusUnauthorized || strings.Contains(wrong.Body.String(), "expired") {
		t.Errorf("a wrong token on an old version = %d %s, want the plain refusal", wrong.Code, wrong.Body.String())
	}
}
