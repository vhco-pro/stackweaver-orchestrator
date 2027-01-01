// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

const fixtureStorageQuota = 18791

func newStorageQuotaFixture(t *testing.T, opts ...v2routes.Option) *verifyFixture {
	t.Helper()
	redis := miniredis.RunT(t)
	t.Setenv("REDIS_HOST", redis.Host())
	t.Setenv("REDIS_PORT", redis.Port())
	t.Setenv("REDIS_PASSWORD", "")
	t.Setenv("REDIS_DB", "0")
	if os.Getenv("CACHE_JANITOR") != "on" {
		t.Setenv("CACHE_JANITOR", "off")
	}
	t.Setenv("ENCRYPTION_KEY", "quota-fixture-key-for-tests-only")
	t.Cleanup(func() { repository.SetRunWaker(nil) })
	return newVerifyFixture(t, append([]v2routes.Option{
		v2routes.WithStorage(storagetest.NewMemory()),
		v2routes.WithStartupContext(t.Context()),
	}, opts...)...)
}

func quotaWorkspace(t *testing.T, f *verifyFixture) models.Workspace {
	t.Helper()
	project := models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "quota"}
	ws := models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: project.ID, Name: "quota"}
	require.NoError(t, f.db.Create(&project).Error)
	require.NoError(t, f.db.Create(&ws).Error)
	return ws
}

func quotaSnapshot(t *testing.T, f *verifyFixture, total int64, measured time.Time) models.OrganizationStorageSnapshot {
	t.Helper()
	require.NoError(t, f.db.Model(f.orgA).UpdateColumn("storage_quota", fixtureStorageQuota).Error)
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: f.orgA.ID, TotalBytes: total, MeasuredAt: &measured}
	require.NoError(t, f.db.Create(&snapshot).Error)
	return snapshot
}

func quotaPublishModule(t *testing.T, f *verifyFixture, token, name, version string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	require.NoError(t, form.WriteField("version", version))
	file, err := form.CreateFormFile("file", "module.tar.gz")
	require.NoError(t, err)
	_, err = file.Write(tinyConfigArchive(t))
	require.NoError(t, err)
	require.NoError(t, form.Close())
	path := "/api/v2/organizations/" + f.orgA.Name + "/registry/modules/" + name + "/aws/versions"
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func TestStorageQuotaRefusal_DeploymentDefault(t *testing.T) {
	f := newStorageQuotaFixture(t)
	ws := quotaWorkspace(t, f)
	now := time.Now()
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: f.orgA.ID, TotalBytes: 1024, MeasuredAt: &now}
	require.NoError(t, f.db.Create(&snapshot).Error)
	previous := repository.DeploymentStorageQuota()
	t.Cleanup(func() { repository.SetDeploymentStorageQuota(previous) })

	zero := int64(0)
	for _, tc := range []struct {
		name       string
		deployment int64
		override   *int64
		status     int
	}{
		{name: "no quota", status: http.StatusCreated},
		{name: "inherits at equality", deployment: 1024, status: http.StatusUnprocessableEntity},
		{name: "zero disables default", deployment: 1024, override: &zero, status: http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repository.SetDeploymentStorageQuota(tc.deployment)
			require.NoError(t, f.db.Model(f.orgA).UpdateColumn("storage_quota", tc.override).Error)
			body := `{"data":{"type":"configuration-versions","attributes":{"auto-queue-runs":false}}}`
			rec := performAdminOrganizationRequest(t.Context(), f.router, http.MethodPost,
				"/api/v2/workspaces/"+ws.ID+"/configuration-versions", f.tokens["owner-user"], "", body)
			require.Equal(t, tc.status, rec.Code, "%s", rec.Body.String())
			if tc.status == http.StatusUnprocessableEntity {
				require.Contains(t, rec.Body.String(), "Storage Quota Reached")
			}
		})
	}
}

func TestStorageQuotaRefusal_CarriesNoFigure(t *testing.T) {
	f := newStorageQuotaFixture(t)
	ws := quotaWorkspace(t, f)
	configuration := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded}
	require.NoError(t, f.db.Create(&configuration).Error)
	module := models.Module{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "quota", Provider: "aws"}
	require.NoError(t, f.db.Create(&module).Error)

	var team models.Team
	require.NoError(t, f.db.Take(&team, "organization_id = ? AND name = ?", f.orgA.ID, "developers").Error)
	write := "write"
	require.NoError(t, f.db.Create(&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: ws.ID, Access: &write}).Error)
	_, teamToken, err := f.keys.CreateTeamToken(f.owner.ID, team.ID, f.orgA.ID, nil)
	require.NoError(t, err)
	_, publishToken, err := f.keys.CreateAPIKey(f.owner.ID, "quota-publisher", []string{"org:" + f.orgA.ID.String() + ":write"}, nil)
	require.NoError(t, err)

	measured := time.Date(2026, 8, 24, 17, 38, 51, 0, time.UTC)
	snapshot := quotaSnapshot(t, f, fixtureStorageQuota-1, measured)
	runMessage := "below the quota"
	run := func(token, caller string) *httptest.ResponseRecorder {
		runBody := fmt.Sprintf(`{"data":{"type":"runs","attributes":{"plan-only":true,"message":%q},"relationships":{"workspace":{"data":{"type":"workspaces","id":%q}}}}}`, caller+" "+runMessage, ws.ID)
		return performAdminOrganizationRequest(t.Context(), f.router, http.MethodPost, "/api/v2/runs", token, "", runBody)
	}
	config := func(token string) *httptest.ResponseRecorder {
		body := `{"data":{"type":"configuration-versions","attributes":{"auto-queue-runs":false}}}`
		return performAdminOrganizationRequest(t.Context(), f.router, http.MethodPost, "/api/v2/workspaces/"+ws.ID+"/configuration-versions", token, "", body)
	}
	publishVersion := "1.0.0"
	requests := []struct {
		name string
		send func() *httptest.ResponseRecorder
	}{
		{"team configuration version", func() *httptest.ResponseRecorder { return config(teamToken) }},
		{"owner configuration version", func() *httptest.ResponseRecorder { return config(f.tokens["owner-user"]) }},
		{"registry publish", func() *httptest.ResponseRecorder {
			return quotaPublishModule(t, f, publishToken, module.Name, publishVersion)
		}},
	}
	for _, request := range requests {
		rec := request.send()
		require.Equal(t, http.StatusCreated, rec.Code, "%s: %s", request.name, rec.Body.String())
	}

	const total = 29381
	require.NoError(t, f.db.Model(&snapshot).UpdateColumn("total_bytes", total).Error)
	runMessage = "over the quota"
	for _, caller := range []struct{ token, name string }{{teamToken, "team"}, {f.tokens["owner-user"], "owner"}} {
		rec := run(caller.token, caller.name)
		require.Equal(t, http.StatusCreated, rec.Code, "%s run: %s", caller.name, rec.Body.String())
	}
	require.NoError(t, f.db.Model(&ws).UpdateColumn("allow_destroy_plan", true).Error)
	destroy, err := json.Marshal(runCreateDocument(ws.ID, configuration.ID, map[string]any{"is-destroy": true}))
	require.NoError(t, err)
	rec := performAdminOrganizationRequest(t.Context(), f.router, http.MethodPost, "/api/v2/runs", f.tokens["owner-user"], "", string(destroy))
	require.Equal(t, http.StatusCreated, rec.Code, "destroy with an existing configuration: %s", rec.Body.String())
	require.Contains(t, rec.Body.String(), `"is-destroy":true`)
	publishVersion = "1.0.1"
	var want []byte
	for _, request := range requests {
		t.Run(request.name, func(t *testing.T) {
			rec := request.send()
			body := rec.Body.Bytes()
			require.Equal(t, http.StatusUnprocessableEntity, rec.Code, "%s", body)
			for _, figure := range []string{
				strconv.Itoa(total), strconv.Itoa(fixtureStorageQuota), measured.Format(time.RFC3339),
				measured.Format("20060102150405"), strconv.FormatInt(measured.Unix(), 10),
			} {
				require.NotContains(t, string(body), figure)
			}
			var doc struct {
				Errors []json.RawMessage `json:"errors"`
			}
			require.NoError(t, json.Unmarshal(body, &doc))
			require.Len(t, doc.Errors, 1)
			require.JSONEq(t, `{"status":"422","title":"Storage Quota Reached","detail":"The organization is over its storage quota. Its owners can see the figures on the Storage page."}`, string(doc.Errors[0]))
			if want == nil {
				want = bytes.Clone(doc.Errors[0])
			}
			require.Equal(t, want, []byte(doc.Errors[0]))
		})
	}
}
