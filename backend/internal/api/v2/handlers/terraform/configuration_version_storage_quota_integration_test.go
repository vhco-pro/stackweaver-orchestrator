// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

func TestConfigurationVersionCreate_OverQuota(t *testing.T) {
	f := setupRunCreateScope(t)
	key, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	raw := storagetest.NewMemory()
	store := storage.NewSealed(raw, key, storage.ArtifactSealRules()...)
	orgs := repository.NewOrganizationRepository(f.db)
	handler := NewConfigurationVersionHandlerV2(
		repository.NewConfigurationVersionRepository(f.db), repository.NewWorkspaceRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), store,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	)
	router := gin.New()
	router.POST("/api/v2/workspaces/:id/configuration-versions", func(c *gin.Context) {
		c.Set("user_id", f.ownerID)
		handler.Create(c)
	})
	router.PUT("/api/v2/configuration-versions/:id/upload", handler.Upload)
	post := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		body := strings.NewReader(`{"data":{"type":"configuration-versions","attributes":{"auto-queue-runs":false}}}`)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/workspaces/"+f.workspace+"/configuration-versions", body)
		router.ServeHTTP(rec, req)
		return rec
	}
	initial := post()
	require.Equal(t, http.StatusCreated, initial.Code, initial.Body.String())
	var created struct {
		Data struct {
			ID         string
			Attributes struct {
				UploadURL string `json:"upload-url"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(initial.Body.Bytes(), &created))
	require.NotEmpty(t, created.Data.Attributes.UploadURL)
	require.NoError(t, f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).UpdateColumn("storage_quota", 1024).Error)
	now := time.Now()
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: f.orgA, TotalBytes: 1024, MeasuredAt: &now}
	require.NoError(t, f.db.Create(&snapshot).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(&snapshot).Error) })

	countVersions := func() int64 {
		t.Helper()
		var count int64
		require.NoError(t, f.db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ?", f.workspace).Count(&count).Error)
		return count
	}
	before := countVersions()
	refused := post()
	if refused.Code != http.StatusUnprocessableEntity || !strings.Contains(refused.Body.String(), "Storage Quota Reached") {
		t.Errorf("configuration create returned %d, want 422 Storage Quota Reached", refused.Code)
	}
	if after := countVersions(); after != before {
		t.Errorf("refusal changed the number of versions from %d to %d", before, after)
	}

	upload := httptest.NewRecorder()
	router.ServeHTTP(upload, httptest.NewRequestWithContext(t.Context(), http.MethodPut,
		created.Data.Attributes.UploadURL, strings.NewReader("configuration")))
	require.Equal(t, http.StatusOK, upload.Code, upload.Body.String())
	var version models.ConfigurationVersion
	require.NoError(t, f.db.Take(&version, "id = ?", created.Data.ID).Error)
	require.Equal(t, models.ConfigurationVersionStatusUploaded, version.Status)
	contents, err := store.Get(t.Context(), version.TarballKey())
	require.NoError(t, err)
	require.Equal(t, "configuration", string(contents))

	require.NoError(t, f.db.Model(&snapshot).UpdateColumn("total_bytes", 1023).Error)
	resumed := post()
	require.Equal(t, http.StatusCreated, resumed.Code, resumed.Body.String())
}
