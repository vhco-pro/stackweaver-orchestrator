// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/cachejanitor"
	"github.com/michielvha/stackweaver/backend/internal/services/storageusage"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const storageMeasureRoute = "/api/v2/organizations/:name/storage/actions/measure"

var storageMeasureCooldownCase = errorCase{
	route: "POST " + storageMeasureRoute, name: "measurement-cooldown",
	summary: "An organization can request one measurement every ten minutes. Retry-After gives a delay in seconds.",
	status:  http.StatusTooManyRequests,
	prepare: func(t *testing.T, w *writeRun) *http.Request {
		path := storagePath(w.org()) + "/actions/measure"
		w.mustSend(t, w.jsonRequest(t, http.MethodPost, path, nil))
		return w.jsonRequest(t, http.MethodPost, path, nil)
	},
}

func init() { registerErrorCases(storageMeasureCooldownCase) }

func storagePath(name string) string { return "/api/v2/organizations/" + name + "/storage" }

func storageAttributes(t *testing.T, rec *httptest.ResponseRecorder, orgID uuid.UUID) map[string]any {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, "%s", rec.Body)
	var doc struct {
		Data struct {
			Type       string         `json:"type"`
			ID         string         `json:"id"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
	require.Equal(t, "storage-usage", doc.Data.Type)
	require.Equal(t, orgID.String(), doc.Data.ID)
	return doc.Data.Attributes
}

func TestOrganizationStorage_Readers(t *testing.T) {
	f := newStorageQuotaFixture(t)
	ws := quotaWorkspace(t, f)
	var team models.Team
	require.NoError(t, f.db.Take(&team, "organization_id = ? AND name = ?", f.orgA.ID, "owners").Error)
	pool := models.AgentPool{OrganizationID: f.orgA.ID, Name: "storage-readers"}
	require.NoError(t, f.db.Create(&pool).Error)
	_, projectToken, err := f.keys.CreateAPIKey(f.owner.ID, "storage project", []string{"project:" + ws.ProjectID.String() + ":read"}, nil)
	require.NoError(t, err)
	_, teamScoped, err := f.keys.CreateAPIKey(f.owner.ID, "storage team", []string{"team:" + team.ID.String() + ":read"}, nil)
	require.NoError(t, err)
	_, launcher, err := f.keys.CreateRunnerToken(f.owner.ID, uuid.New(), f.orgA.ID, pool.ID, "storage launcher")
	require.NoError(t, err)

	path := storagePath(f.orgA.Name)
	for _, tc := range []struct {
		name, path, token string
		session           *http.Cookie
		want              int
	}{
		{"member session", path, "", f.sessions["member"], 200},
		{"member user token", path, f.tokens["member-user"], nil, 200},
		{"organization token", path, f.tokens["organization"], nil, 200},
		{"nonmember session", path, "", f.sessions["outsider"], 403},
		{"other organization", storagePath(f.orgB.Name), f.tokens["organization"], nil, 404},
		{"team token", path, f.tokens["team"], nil, 403},
		{"team scoped", path, teamScoped, nil, 403},
		{"project scoped", path, projectToken, nil, 403},
		{"launcher", path, launcher, nil, 403},
		{"job", path, f.tokens["job"], nil, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := usageGET(f, tc.path, tc.token, tc.session)
			require.Equal(t, tc.want, rec.Code, "%s", rec.Body)
			if tc.want == http.StatusOK {
				attrs := storageAttributes(t, rec, f.orgA.ID)
				require.Contains(t, attrs, "measured-at")
				require.Nil(t, attrs["measured-at"])
				require.Equal(t, false, attrs["over-quota"])
				require.Equal(t, false, attrs["complete"])
			} else if tc.want == http.StatusNotFound {
				require.Contains(t, strings.ToLower(rec.Body.String()), "resource not found")
			}
		})
	}
	t.Run("organization identity requires a read grant", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		c.AddParam("name", f.orgA.Name)
		c.Set("auth_method", "api_key")
		c.Set("api_key", &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &f.orgA.ID})

		handler := handlers.NewOrganizationStorageHandler(f.db, repository.NewOrganizationRepository(f.db), nil, nil, false, nil)
		handler.Get(c)
		require.Equal(t, http.StatusForbidden, rec.Code, "%s", rec.Body)
	})
	for _, tc := range []struct {
		name, token string
		session     *http.Cookie
		want        int
	}{
		{"owner session", "", f.sessions["owner"], 200},
		{"owner user token", f.tokens["owner-user"], nil, 200},
		{"member session", "", f.sessions["member"], 403},
		{"member user token", f.tokens["member-user"], nil, 403},
		{"organization token", f.tokens["organization"], nil, 403},
		{"team token owned by owner", f.tokens["team"], nil, 403},
	} {
		t.Run("measure as "+tc.name, func(t *testing.T) {
			require.NoError(t, f.db.Model(&models.OrganizationStorageSnapshot{}).
				Where("organization_id = ?", f.orgA.ID).
				UpdateColumn("measure_requested_at", gorm.Expr("now() - interval '11 minutes'")).Error)
			rec := storageMeasure(t, f, tc.token, tc.session)
			require.Equal(t, tc.want, rec.Code, "%s", rec.Body)
			if tc.want == http.StatusOK {
				require.NotNil(t, storageAttributes(t, rec, f.orgA.ID)["measured-at"])
			}
		})
	}
}

func storageMeasure(t *testing.T, f *verifyFixture, token string, session *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var cookie string
	if session != nil {
		cookie = session.Value
	}
	return performAdminOrganizationRequest(t.Context(), f.router, http.MethodPost, storagePath(f.orgA.Name)+"/actions/measure", token, cookie, "")
}

func TestOrganizationStorage_ReportsEnforcedCacheLimit(t *testing.T) {
	t.Setenv("CACHE_JANITOR", "on")
	f := newStorageQuotaFixture(t)
	const savedLimit = 256
	require.NoError(t, f.db.Model(f.orgA).Updates(map[string]any{
		"cache_size_limit": savedLimit, "storage_quota": 100,
	}).Error)
	read := func() map[string]any {
		return storageAttributes(t, usageGET(f, storagePath(f.orgA.Name), "", f.sessions["owner"]), f.orgA.ID)
	}
	require.Equal(t, float64(savedLimit), read()["cache-size-limit"])
	measured := time.Now().UTC()
	snapshot := models.OrganizationStorageSnapshot{
		OrganizationID: f.orgA.ID, TotalBytes: 100, MeasuredAt: &measured,
	}
	require.NoError(t, f.db.Create(&snapshot).Error)
	atQuota := read()
	require.Equal(t, true, atQuota["over-quota"])
	assert.Equal(t, float64(0), atQuota["cache-size-limit"])
	member := usageGET(f, "/api/v2/organizations/"+f.orgA.Name, "", f.sessions["owner"])
	require.Equal(t, float64(savedLimit), quotaAdminAttributes(t, member)["cache-size-limit"])
	require.NoError(t, f.db.Model(&snapshot).UpdateColumn("total_bytes", 99).Error)
	require.Equal(t, float64(savedLimit), read()["cache-size-limit"])
}

func TestOrganizationStorage_CacheCleanupOff(t *testing.T) {
	t.Setenv("CACHE_JANITOR", "off")
	f := newStorageQuotaFixture(t)
	const savedLimit = 256
	require.NoError(t, f.db.Model(f.orgA).UpdateColumn("cache_size_limit", savedLimit).Error)
	check := func() {
		t.Helper()
		attrs := storageAttributes(t, usageGET(f, storagePath(f.orgA.Name), "", f.sessions["owner"]), f.orgA.ID)
		require.Contains(t, attrs, "cache-size-limit")
		require.Nil(t, attrs["cache-size-limit"])
	}
	check()
	quotaSnapshot(t, f, fixtureStorageQuota+1, time.Now())
	check()
}

func TestOrganizationStorage_MeasureNow(t *testing.T) {
	f := newStorageQuotaFixture(t)
	ws := quotaWorkspace(t, f)
	retained := models.Workspace{ProjectID: ws.ProjectID, Name: "other"}
	state := models.StateVersion{WorkspaceID: ws.ID, Size: 100}
	logs, artifacts, configuration := int64(200), int64(300), int64(400)
	run := models.Run{WorkspaceID: ws.ID, Status: models.RunStatusApplied, LogBytes: &logs, ArtifactBytes: &artifacts}
	config := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, SizeBytes: &configuration}
	module := models.Module{OrganizationID: f.orgA.ID, Name: "measure", Provider: "aws"}
	require.NoError(t, f.db.Create(&module).Error)
	version := models.ModuleVersion{ModuleID: module.ID, Version: "1.0.0", TarballPath: "registry/modules/" + module.ID.String() + "/test.tar.gz", TarballSize: 500}
	require.NoError(t, f.db.Create(&retained).Error)
	deletedState := models.StateVersion{WorkspaceID: retained.ID, Version: 1, Size: 600}
	keptState := models.StateVersion{WorkspaceID: retained.ID, Version: 2, Size: 700}
	recentRun := models.Run{WorkspaceID: retained.ID, Status: models.RunStatusApplied}
	recentConfig := models.ConfigurationVersion{WorkspaceID: retained.ID, Status: models.ConfigurationVersionStatusUploaded}
	cacheA := models.CacheEntry{OrganizationID: f.orgA.ID, Kind: "provider", SHA256: "cache-a", SizeBytes: 800}
	cacheB := models.CacheEntry{OrganizationID: f.orgA.ID, Kind: "provider", SHA256: "cache-b", SizeBytes: 900}
	for _, row := range []any{&state, &run, &config, &version, &deletedState, &keptState, &recentRun, &recentConfig, &cacheA, &cacheB} {
		require.NoError(t, f.db.Create(row).Error)
	}
	ctx := t.Context()
	ageUnsized := func(interval string) {
		require.NoError(t, f.db.Model(&recentRun).UpdateColumn("completed_at", gorm.Expr("now() - CAST(? AS interval)", interval)).Error)
		require.NoError(t, f.db.Model(&recentConfig).UpdateColumn("updated_at", gorm.Expr("now() - CAST(? AS interval)", interval)).Error)
	}
	ageUnsized("1 hour")
	key, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	store := storage.NewSealed(storagetest.NewMemory(), key, storage.ArtifactSealRules()...)
	require.NoError(t, store.Put(ctx, version.TarballPath, []byte("archive")))
	sizer := storageusage.NewSizer(f.db, store)
	require.NoError(t, sizer.Run(ctx))

	first := storageAttributes(t, storageMeasure(t, f, "", f.sessions["owner"]), f.orgA.ID)
	firstMeasuredAt := snapshotMeasuredAt(t, f)
	want := map[string]any{
		"state-bytes": float64(1400), "configuration-bytes": float64(400), "logs-bytes": float64(200),
		"artifacts-bytes": float64(300), "cache-bytes": float64(1700), "registry-bytes": float64(500),
		"total-bytes": float64(4500), "complete": false, "unsized-count": float64(2),
	}
	for attr, value := range want {
		require.Equal(t, value, first[attr], attr)
	}

	removed, err := repository.NewWorkspaceRepository(f.db).Remove(ws.ID)
	require.NoError(t, err)
	require.True(t, removed)
	require.NoError(t, repository.NewStateVersionRepository(f.db).Delete(deletedState.ID))
	require.NoError(t, (&cachejanitor.Janitor{DB: f.db, Store: store}).Sweep(ctx))
	require.NoError(t, repository.NewModuleVersionRepository(f.db).Delete(version.ID))

	ageClaim := func() {
		require.NoError(t, f.db.Model(&models.OrganizationStorageSnapshot{}).Where("organization_id = ?", f.orgA.ID).
			UpdateColumn("measure_requested_at", gorm.Expr("now() - interval '11 minutes'")).Error)
	}
	ageClaim()
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() {
			<-start
			responses <- storageMeasure(t, f, f.tokens["owner-user"], nil)
		}()
	}
	close(start)
	a, b := <-responses, <-responses
	if a.Code == http.StatusTooManyRequests {
		a, b = b, a
	}
	after := storageAttributes(t, a, f.orgA.ID)
	require.Equal(t, http.StatusTooManyRequests, b.Code, "%s", b.Body)
	require.NotEmpty(t, b.Header().Get("Retry-After"))
	_, recorded, err := checkCaseResponse(storageMeasureCooldownCase, b.Code, b.Body.Bytes())
	require.NoError(t, err)
	name := errorcases.CaseFileName(http.MethodPost, storageMeasureRoute, storageMeasureCooldownCase.name)
	if *updateGolden {
		require.NoError(t, writeGoldenCaseFile(name, recorded))
	} else {
		committed, err := readGoldenCaseFile(name)
		require.NoError(t, err)
		require.NoError(t, compareCase(storageMeasureCooldownCase, name, committed, recorded, goldenListed(t)))
	}
	for attr, value := range map[string]float64{
		"state-bytes": 700, "configuration-bytes": 0, "logs-bytes": 0, "artifacts-bytes": 0,
		"cache-bytes": 0, "registry-bytes": 500, "total-bytes": 1200,
	} {
		require.Equal(t, value, after[attr], attr)
	}

	var disposal models.ObjectDisposal
	require.NoError(t, f.db.Take(&disposal, "organization_id = ? AND target = ?", f.orgA.ID, version.TarballPath).Error)
	require.NoError(t, repository.DisposeObject(ctx, f.db, store, disposal.ID))
	ageUnsized("2 days")
	require.NoError(t, sizer.Run(ctx))
	ageClaim()
	last := storageAttributes(t, storageMeasure(t, f, f.tokens["owner-user"], nil), f.orgA.ID)
	require.Equal(t, float64(0), last["registry-bytes"])
	require.Equal(t, float64(700), last["total-bytes"])
	require.Equal(t, true, last["complete"])
	require.Equal(t, float64(0), last["unsized-count"])
	require.True(t, snapshotMeasuredAt(t, f).After(firstMeasuredAt), "the last measurement replaced the first")
}

// snapshotMeasuredAt reads the stored time: the API answers whole seconds, which two measurements can share.
func snapshotMeasuredAt(t *testing.T, f *verifyFixture) time.Time {
	t.Helper()
	var snapshot models.OrganizationStorageSnapshot
	require.NoError(t, f.db.Take(&snapshot, "organization_id = ?", f.orgA.ID).Error)
	require.NotNil(t, snapshot.MeasuredAt)
	return *snapshot.MeasuredAt
}

func TestOrganizationStorage_MeasureWithHealthyBacklog(t *testing.T) {
	f := newStorageQuotaFixture(t)
	ws := quotaWorkspace(t, f)
	state := models.StateVersion{WorkspaceID: ws.ID, Size: fixtureStorageQuota}
	require.NoError(t, f.db.Create(&state).Error)
	require.NoError(t, f.db.Model(f.orgA).UpdateColumn("storage_quota", fixtureStorageQuota).Error)
	before := storageAttributes(t, storageMeasure(t, f, f.tokens["owner-user"], nil), f.orgA.ID)
	require.Equal(t, true, before["over-quota"])
	beforeMeasuredAt := snapshotMeasuredAt(t, f)

	version := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded}
	require.NoError(t, f.db.Create(&version).Error)
	require.NoError(t, f.db.Model(&version).UpdateColumn("updated_at", gorm.Expr("now() - interval '25 hours'")).Error)
	require.NoError(t, repository.NewStateVersionRepository(f.db).Delete(state.ID))
	require.NoError(t, f.db.Model(&models.OrganizationStorageSnapshot{}).Where("organization_id = ?", f.orgA.ID).
		UpdateColumn("measure_requested_at", gorm.Expr("now() - interval '11 minutes'")).Error)

	after := storageAttributes(t, storageMeasure(t, f, f.tokens["owner-user"], nil), f.orgA.ID)
	assert.Equal(t, float64(0), after["total-bytes"])
	assert.Equal(t, false, after["over-quota"])
	assert.Equal(t, false, after["complete"])
	assert.Equal(t, float64(1), after["unsized-count"])
	assert.True(t, snapshotMeasuredAt(t, f).After(beforeMeasuredAt), "the second measurement replaced the first")
}

func TestOrganizationStorage_MeasureFailureCooldown(t *testing.T) {
	for _, outcome := range []string{"database error", "newer claim", "request cancelled"} {
		t.Run(outcome, func(t *testing.T) {
			f := newStorageQuotaFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var injected bool
			require.NoError(t, f.db.Callback().Row().Before("gorm:row").Register("storage:test_measure_failure", func(tx *gorm.DB) {
				if injected || !strings.Contains(tx.Statement.SQL.String(), "SUM(b.size)") {
					return
				}
				injected = true
				switch outcome {
				case "newer claim":
					err := f.db.Exec("UPDATE organization_storage_snapshots SET measure_requested_at = measure_requested_at + interval '1 second' WHERE organization_id = ?", f.orgA.ID).Error
					require.NoError(t, err)
				case "request cancelled":
					cancel()
					return
				}
				tx.Statement.SQL.Reset()
				tx.Statement.SQL.WriteString("SELECT 1 / 0")
				tx.Statement.Vars = nil
			}))

			rec := performAdminOrganizationRequest(ctx, f.router, http.MethodPost, storagePath(f.orgA.Name)+"/actions/measure", f.tokens["owner-user"], "", "")
			require.True(t, injected)
			require.Equal(t, http.StatusInternalServerError, rec.Code, "%s", rec.Body)
			retry := storageMeasure(t, f, f.tokens["owner-user"], nil)
			if outcome == "database error" {
				require.NotNil(t, storageAttributes(t, retry, f.orgA.ID)["measured-at"])
			} else {
				require.Equal(t, http.StatusTooManyRequests, retry.Code, "%s", retry.Body)
			}
		})
	}
}

func TestOrganizationStorage_RetryAfterRemainingCooldown(t *testing.T) {
	f := newStorageQuotaFixture(t)
	storageAttributes(t, storageMeasure(t, f, f.tokens["owner-user"], nil), f.orgA.ID)
	require.NoError(t, f.db.Model(&models.OrganizationStorageSnapshot{}).Where("organization_id = ?", f.orgA.ID).
		UpdateColumn("measure_requested_at", gorm.Expr("clock_timestamp() - interval '9 minutes'")).Error)
	rec := storageMeasure(t, f, f.tokens["owner-user"], nil)
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "%s", rec.Body)
	seconds, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, seconds, 55)
	require.LessOrEqual(t, seconds, 60)
}

type storageListingOutage struct {
	storage.Client
	probes int
}

func (s *storageListingOutage) ListPages(_ context.Context, _ string, _ func([]storage.ObjectInfo) error) error {
	s.probes++
	return errors.New("listing storage during an outage")
}

func TestOrganizationStorage_PreservesSnapshotDuringListingOutage(t *testing.T) {
	store := &storageListingOutage{Client: storagetest.NewMemory()}
	f := newStorageQuotaFixture(t, v2routes.WithStorage(store))
	ws := quotaWorkspace(t, f)
	state := models.StateVersion{WorkspaceID: ws.ID, Size: fixtureStorageQuota}
	require.NoError(t, f.db.Create(&state).Error)
	require.NoError(t, f.db.Model(f.orgA).UpdateColumn("storage_quota", fixtureStorageQuota).Error)
	before := storageAttributes(t, storageMeasure(t, f, f.tokens["owner-user"], nil), f.orgA.ID)
	require.Equal(t, true, before["over-quota"])

	version := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded}
	require.NoError(t, f.db.Create(&version).Error)
	require.NoError(t, f.db.Model(&version).UpdateColumn("updated_at", gorm.Expr("now() - interval '2 days'")).Error)
	require.NoError(t, repository.NewStateVersionRepository(f.db).Delete(state.ID))

	require.Zero(t, store.probes, "the SQL-only measurement does not need a storage listing")

	require.NoError(t, f.db.Model(&models.OrganizationStorageSnapshot{}).Where("organization_id = ?", f.orgA.ID).
		UpdateColumn("measure_requested_at", gorm.Expr("now() - interval '11 minutes'")).Error)
	var logs bytes.Buffer
	logger.InitWithOptions(logger.Options{Level: "warn", Output: &logs})
	t.Cleanup(func() { logger.Init("") })
	for range 2 {
		rec := storageMeasure(t, f, f.tokens["owner-user"], nil)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, "%s", rec.Body)
	}
	assert.Contains(t, logs.String(), "listing storage during an outage")
	require.Equal(t, 2, store.probes)
	read := usageGET(f, storagePath(f.orgA.Name), "", f.sessions["owner"])
	require.Equal(t, before, storageAttributes(t, read, f.orgA.ID))
}

func TestStorage_AgreesWithRegistryAndJanitor(t *testing.T) {
	f := newStorageQuotaFixture(t)
	pool := models.AgentPool{OrganizationID: f.orgA.ID, Name: "storage-agreement"}
	module := models.Module{OrganizationID: f.orgA.ID, Name: "agreement", Provider: "aws"}
	require.NoError(t, f.db.Create(&pool).Error)
	require.NoError(t, f.db.Create(&module).Error)
	store := storagetest.NewMemory()
	janitor := cachejanitor.Janitor{DB: f.db, Store: store, DefaultLimit: 120}
	writeCache := func(digest string, size int64) models.CacheEntry {
		t.Helper()
		entry := models.CacheEntry{OrganizationID: f.orgA.ID, AgentPoolID: &pool.ID, Kind: "provider", SHA256: digest, SizeBytes: size}
		require.NoError(t, store.Put(t.Context(), entry.ObjectKey(), make([]byte, size)))
		require.NoError(t, f.db.Create(&entry).Error)
		return entry
	}
	initial := writeCache("initial", 120)
	require.NoError(t, f.db.Model(&initial).UpdateColumn("last_used_at", gorm.Expr("now() - interval '1 minute'")).Error)
	publish := func(version string) {
		t.Helper()
		_, token, err := f.keys.CreateAPIKey(f.owner.ID, "publisher "+version, []string{"org:" + f.orgA.ID.String() + ":write"}, nil)
		require.NoError(t, err)
		rec := quotaPublishModule(t, f, token, module.Name, version)
		require.Equal(t, http.StatusCreated, rec.Code, "%s", rec.Body)
	}
	registry := func() float64 {
		t.Helper()
		rec := usageGET(f, "/api/v2/organizations/"+f.orgA.Name+"/registry/storage", "", f.sessions["owner"])
		return quotaAdminAttributes(t, rec)["used-bytes"].(float64)
	}
	measure := func() map[string]any {
		t.Helper()
		return storageAttributes(t, storageMeasure(t, f, f.tokens["owner-user"], nil), f.orgA.ID)
	}
	cache := func() float64 {
		t.Helper()
		var total int64
		require.NoError(t, f.db.Raw("SELECT COALESCE(SUM(size_bytes), 0) FROM cache_entries WHERE organization_id = ?", f.orgA.ID).Scan(&total).Error)
		return float64(total)
	}

	publish("1.0.0")
	require.NoError(t, janitor.Sweep(t.Context()))
	first := measure()
	require.Positive(t, registry())
	require.Equal(t, registry(), first["registry-bytes"])
	require.Equal(t, float64(120), cache())
	require.Equal(t, cache(), first["cache-bytes"])

	publish("1.1.0")
	writeCache("later", 131)
	require.Greater(t, registry(), first["registry-bytes"].(float64))
	require.Greater(t, cache(), first["cache-bytes"].(float64))
	read := usageGET(f, storagePath(f.orgA.Name), "", f.sessions["owner"])
	require.Equal(t, first, storageAttributes(t, read, f.orgA.ID))

	// The janitor keeps both entries at their summed size, then evicts the older one.
	janitor.DefaultLimit = 251
	require.NoError(t, janitor.Sweep(t.Context()))
	require.Equal(t, float64(251), cache())
	janitor.DefaultLimit = 250
	require.NoError(t, janitor.Sweep(t.Context()))
	require.Equal(t, float64(131), cache())

	require.NoError(t, f.db.Model(&models.OrganizationStorageSnapshot{}).Where("organization_id = ?", f.orgA.ID).
		UpdateColumn("measure_requested_at", gorm.Expr("now() - interval '11 minutes'")).Error)
	last := measure()
	require.Equal(t, registry(), last["registry-bytes"])
	require.Equal(t, cache(), last["cache-bytes"])
}
