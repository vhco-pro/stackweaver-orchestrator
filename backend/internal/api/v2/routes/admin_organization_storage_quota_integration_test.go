// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminStorageQuota(t *testing.T) {
	t.Setenv("STORAGE_QUOTA", "512")
	f := newStorageQuotaFixture(t)
	const deployment int64 = 512
	previous := repository.DeploymentStorageQuota()
	repository.SetDeploymentStorageQuota(deployment)
	t.Cleanup(func() { repository.SetDeploymentStorageQuota(previous) })
	measured := time.Now().UTC()
	require.NoError(t, f.db.Create(&models.OrganizationStorageSnapshot{
		OrganizationID: f.orgA.ID, TotalBytes: 900, MeasuredAt: &measured,
	}).Error)
	_, plain, err := f.keys.CreateUserToken(f.admin.ID, "admin without scope", nil)
	require.NoError(t, err)
	path := adminOrganizationsPath + "/" + f.orgA.Name
	get := func(path, token string, cookie string) *httptest.ResponseRecorder {
		return performAdminOrganizationRequest(t.Context(), f.router, http.MethodGet, path, token, cookie, "")
	}
	patch := func(token, cookie, attrs string) *httptest.ResponseRecorder {
		return performAdminOrganizationPatch(t.Context(), f.router, f.orgA.Name, token, cookie, attrs)
	}
	for _, caller := range []struct {
		name, token, cookie string
		want                int
	}{
		{"admin session", "", f.sessions["admin"].Value, 200},
		{"platform token", f.tokens["admin-platform"], "", 200},
		{"plain admin token", plain, "", 404},
		{"owner session", "", f.sessions["owner"].Value, 404},
		{"organization token", f.tokens["organization"], "", 404},
	} {
		t.Run(caller.name, func(t *testing.T) {
			read := get(path+"/storage", caller.token, caller.cookie)
			if assert.Equal(t, caller.want, read.Code, "%s", read.Body) && caller.want == 200 {
				storageAttributes(t, read, f.orgA.ID)
			}
			edit := patch(caller.token, caller.cookie, `{"storage-quota":750}`)
			assert.Equal(t, caller.want, edit.Code, "%s", edit.Body)
		})
	}

	token := f.tokens["admin-platform"]
	t.Run("unmeasured and measured empty", func(t *testing.T) {
		otherPath := adminOrganizationsPath + "/" + f.orgB.Name
		read := func() map[string]any {
			return quotaAdminAttributes(t, get(otherPath, token, ""))
		}
		unmeasured := read()
		require.Contains(t, unmeasured, "storage-total-bytes")
		assert.Nil(t, unmeasured["storage-total-bytes"])
		claimedAt, _, err := repository.ClaimStorageMeasure(f.db, f.orgB.ID)
		require.NoError(t, err)
		require.False(t, claimedAt.IsZero())
		assert.Nil(t, read()["storage-total-bytes"])
		_, err = repository.MeasureOrganizationStorage(t.Context(), f.db, f.orgB.ID)
		require.NoError(t, err)
		require.Equal(t, float64(0), read()["storage-total-bytes"])
	})
	check := func(rec *httptest.ResponseRecorder, stored, effective any, over bool) {
		t.Helper()
		attrs := quotaAdminAttributes(t, rec)
		require.Contains(t, attrs, "storage-quota")
		require.Equal(t, stored, attrs["storage-quota"])
		require.Contains(t, attrs, "effective-storage-quota")
		require.Equal(t, effective, attrs["effective-storage-quota"])
		require.Equal(t, float64(900), attrs["storage-total-bytes"])
		require.Equal(t, over, attrs["storage-over-quota"])
	}

	for _, bad := range []string{
		`{"storage-quota":-1}`,
		`{"storage-quota":1.5}`,
		`{"storage-quota":1000,"cache-size-limit":-1}`,
	} {
		edit := patch(token, "", bad)
		require.Equal(t, http.StatusUnprocessableEntity, edit.Code, "%s", edit.Body)
	}
	var stored models.Organization
	require.NoError(t, f.db.Take(&stored, "id = ?", f.orgA.ID).Error)
	require.Equal(t, new(int64(750)), stored.StorageQuota)
	require.Zero(t, stored.CacheSizeLimit)
	check(get(path, token, ""), float64(750), float64(750), true)
	check(patch(token, "", `{"storage-quota":null}`), nil, float64(deployment), true)
	require.NoError(t, f.db.Take(&stored, "id = ?", f.orgA.ID).Error)
	require.Nil(t, stored.StorageQuota)
	check(patch(token, "", `{"storage-quota":0}`), float64(0), nil, false)
	require.NoError(t, f.db.Take(&stored, "id = ?", f.orgA.ID).Error)
	require.Equal(t, new(int64(0)), stored.StorageQuota)
	check(patch(token, "", `{"cache-size-limit":256}`), float64(0), nil, false)

	list := get(adminOrganizationsPath+"?q%5Bname%5D="+url.QueryEscape(f.orgA.Name), token, "")
	require.Equal(t, http.StatusOK, list.Code, "%s", list.Body)
	var organizations struct {
		Data []struct {
			ID         string         `json:"id"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(list.Body.Bytes(), &organizations))
	require.Len(t, organizations.Data, 1)
	require.Equal(t, f.orgA.Name, organizations.Data[0].ID)
	require.Equal(t, quotaAdminAttributes(t, get(path, token, "")), organizations.Data[0].Attributes)

	memberPath := "/api/v2/organizations/" + f.orgA.Name
	ownerEdit := performAdminOrganizationRequest(t.Context(), f.router, http.MethodPatch, memberPath, f.tokens["owner-user"], "",
		`{"data":{"type":"organizations","attributes":{"storage-quota":400}}}`)
	require.Equal(t, http.StatusUnprocessableEntity, ownerEdit.Code, "%s", ownerEdit.Body)
	check(get(path, token, ""), float64(0), nil, false)
	memberAttrs := quotaAdminAttributes(t, get(memberPath, f.tokens["member-user"], ""))
	for _, field := range []string{"storage-quota", "effective-storage-quota", "storage-total-bytes", "storage-over-quota"} {
		require.NotContains(t, memberAttrs, field)
	}
	settings := quotaAdminAttributes(t, get("/api/v2/platform/settings", f.tokens["member-user"], ""))
	require.Equal(t, float64(deployment), settings["deployment"].(map[string]any)["storage-quota"])

	var audits []models.AuditLog
	require.NoError(t, f.db.Where("organization_id = ? AND jsonb_exists(details, 'storage-quota')", f.orgA.ID).
		Order("seq").Find(&audits).Error)
	require.Len(t, audits, 3)
	for i, want := range []map[string]any{
		{"old": nil, "new": float64(750)}, {"old": float64(750), "new": nil}, {"old": nil, "new": float64(0)},
	} {
		require.Equal(t, want, audits[i].Details["storage-quota"])
	}

	changed, err := repository.NewUserRepository(f.db).SetPlatformAdmin(f.admin.ID, false, false)
	require.NoError(t, err)
	require.True(t, changed)
	for _, credentials := range [][2]string{{token, ""}, {"", f.sessions["admin"].Value}} {
		require.Equal(t, http.StatusNotFound, get(path+"/storage", credentials[0], credentials[1]).Code)
		require.Equal(t, http.StatusNotFound, patch(credentials[0], credentials[1], `{"storage-quota":1}`).Code)
	}
}

func quotaAdminAttributes(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, "%s", rec.Body)
	var doc struct {
		Data struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
	return doc.Data.Attributes
}
