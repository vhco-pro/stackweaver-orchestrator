// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

func TestConfigurationCapture_OverQuota(t *testing.T) {
	f := setupWorkItemRunner(t)
	key, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	f.h.storageClient = storage.NewSealed(storagetest.NewMemory(), key, storage.ArtifactSealRules()...)
	f.h.cryptoService = key
	run, version := f.fetchingRun(t, captureCommit, "refs/heads/main")
	item := f.captureClaimed(t, run)

	require.NoError(t, f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).UpdateColumn("storage_quota", 1024).Error)
	now := time.Now()
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: f.orgA, TotalBytes: 1024, MeasuredAt: &now}
	require.NoError(t, f.db.Create(&snapshot).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(&snapshot).Error) })

	const archive = "\x1f\x8b captured configuration"
	rec := f.upload(t, item.ID, captureCommit, archive)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, f.db.Take(version, "id = ?", version.ID).Error)
	require.Equal(t, models.ConfigurationVersionStatusUploaded, version.Status)
	data, err := f.h.storageClient.Get(t.Context(), version.TarballKey())
	require.NoError(t, err)
	require.Equal(t, archive, string(data))
}
