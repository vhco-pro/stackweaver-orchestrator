// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

type identitySealer struct{}

func (identitySealer) EncryptAtRest(data []byte) ([]byte, error) { return data, nil }

func (identitySealer) DecryptAtRest(data []byte, _ func([]byte) bool) ([]byte, error) {
	return data, nil
}

// An upload that would be stored encrypted is held to the installation's size.
func TestConfigurationVersionUploadOverTheSealedSize(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	store := storage.NewSealed(storagetest.NewMemory(), identitySealer{},
		storage.SealRule{Prefix: "configuration-versions/", Suffix: "/config.tar.gz", MaxBytes: 16})
	h := NewConfigurationVersionHandlerV2(repository.NewConfigurationVersionRepository(f.db), nil, nil, store, nil)
	f.router.PUT("/configuration-versions/:id/upload", h.Upload)
	cv := &models.ConfigurationVersion{WorkspaceID: f.workspaceID, Status: models.ConfigurationVersionStatusPending, UploadToken: "token"}
	if err := f.db.Create(cv).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(cv) })
	upload := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/configuration-versions/"+cv.ID+"/upload?token=token", strings.NewReader(body))
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}
	rec := upload(strings.Repeat("x", 17))
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "STACKWEAVER_SEALED_ARCHIVE_MAX_SIZE") {
		t.Errorf("%d %s, want 413 naming the setting", rec.Code, rec.Body.String())
	}
	if rec := upload(strings.Repeat("x", 16)); rec.Code != http.StatusOK {
		t.Errorf("at the limit: %d %s", rec.Code, rec.Body.String())
	}
}
