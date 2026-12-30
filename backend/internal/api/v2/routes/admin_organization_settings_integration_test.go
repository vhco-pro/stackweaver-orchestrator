// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/cachejanitor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const adminOrganizationsPath = "/api/v2/admin/organizations"

func setupAdminOrganizationSettingsFixture(t *testing.T) *platformTokenFixture {
	t.Helper()
	t.Setenv("STORAGE_BACKEND", "disabled")
	return setupPlatformTokenFixture(t)
}

func adminOrganizationPatch(t *testing.T, f *platformTokenFixture, name, token, cookie, attrs string, want int) *httptest.ResponseRecorder {
	t.Helper()
	rec := performAdminOrganizationPatch(t.Context(), f.router, name, token, cookie, attrs)
	require.Equal(t, want, rec.Code, "%s", rec.Body.String())
	return rec
}

func performAdminOrganizationPatch(ctx context.Context, router http.Handler, name, token, cookie, attrs string) *httptest.ResponseRecorder {
	body := `{"data":{"type":"organizations","attributes":` + attrs + `}}`
	return performAdminOrganizationRequest(ctx, router, http.MethodPatch, adminOrganizationsPath+"/"+name, token, cookie, body)
}

func performAdminOrganizationRequest(ctx context.Context, router http.Handler, method, path, token, cookie, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
		browserHeaders(req)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func adminOrganizationSession(t *testing.T, db *gorm.DB, user *models.User) string {
	t.Helper()
	sessions := auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now)
	raw, session, err := sessions.Start(&models.BrowserSession{
		UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "org-settings-" + uuid.NewString(), Email: user.Email,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Delete(session).Error) })
	return raw
}

func seedAdminOrganizationSettingRow(t *testing.T, db *gorm.DB, row any) {
	t.Helper()
	require.NoError(t, db.Create(row).Error)
	t.Cleanup(func() { require.NoError(t, db.Unscoped().Delete(row).Error) })
}

func TestAdminOrganizationSettings_SetByANonMember(t *testing.T) {
	f := setupAdminOrganizationSettingsFixture(t)
	member, err := repository.NewOrganizationRepository(f.db).UserInOrg(f.admin.ID, f.orgA.ID)
	require.NoError(t, err)
	require.False(t, member)
	cookie := adminOrganizationSession(t, f.db, f.admin)
	for _, caller := range []struct{ name, token, cookie string }{
		{"session", "", cookie},
		{"platform token", f.tokens["admin"]["platform"], ""},
	} {
		t.Run(caller.name, func(t *testing.T) {
			patch := func(attrs string) {
				t.Helper()
				adminOrganizationPatch(t, f, f.orgA.Name, caller.token, caller.cookie, attrs, http.StatusOK)
			}
			// Hosted reservations span all pools in a group, so give this fixture both groups.
			originalGroup := "settings-" + uuid.NewString()
			movedGroup := originalGroup + "-moved"
			patch(fmt.Sprintf(`{"hosted-max-concurrent-jobs":null,"hosted-placement-group":%q}`, originalGroup))
			pool, err := repository.NewAgentPoolRepository(f.db).GetHosted(f.orgA.ID)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, f.db.Delete(pool).Error) })

			launcher := func(group string) *models.Runner {
				r := &models.Runner{
					ID: uuid.New(), Kind: models.RunnerKindHosted, Name: "settings-" + uuid.NewString()[:8],
					HostedGroup: group, Status: models.RunnerStatusOnline, LastHeartbeatAt: new(time.Now()), MaxConcurrentJobs: 3,
				}
				seedAdminOrganizationSettingRow(t, f.db, r)
				return r
			}
			original, moved := launcher(originalGroup), launcher(movedGroup)
			project := &models.Project{OrganizationID: f.orgA.ID, Name: "settings-" + uuid.NewString()[:8]}
			seedAdminOrganizationSettingRow(t, f.db, project)
			var runs []string
			for i := range 3 {
				ws := &models.Workspace{ProjectID: project.ID, Name: fmt.Sprintf("settings-%d", i), ExecutionMode: "remote"}
				seedAdminOrganizationSettingRow(t, f.db, ws)
				run := &models.Run{
					WorkspaceID: ws.ID, AgentPoolID: &pool.ID, Status: models.RunStatusPending,
					Operation: models.RunOperationPlanOnly, CreatedAt: time.Now().Add(time.Duration(i) * time.Second),
				}
				seedAdminOrganizationSettingRow(t, f.db, run)
				runs = append(runs, run.ID)
			}

			reserve := func(r *models.Runner, want ...string) {
				t.Helper()
				got, err := repository.ReserveHosted(f.db, r.ID, r.HostedGroup, 3, 2, repository.RunnerEngines{Tofu: true})
				require.NoError(t, err)
				var ids []string
				for _, item := range got {
					require.NotNil(t, item.Run)
					ids = append(ids, item.Run.ID)
				}
				require.Equal(t, want, ids)
			}
			release := func(r *models.Runner, ids []string) {
				t.Helper()
				for _, id := range ids {
					require.NoError(t, repository.ReleaseReservation(f.db, models.JobTypeTofuRun, id, r.ID))
				}
			}

			reserve(original, runs[:2]...)
			release(original, runs[:2])
			patch(`{"hosted-max-concurrent-jobs":0}`)
			reserve(original, runs...)
			release(original, runs)
			patch(`{"hosted-max-concurrent-jobs":1}`)
			reserve(original, runs[:1]...)
			release(original, runs[:1])
			patch(`{"hosted-max-concurrent-jobs":null}`)
			reserve(original, runs[:2]...)

			claim := func(runID string) error {
				_, _, err := repository.NewRunRepository(f.db).ClaimAttempt(t.Context(), runID, original.ID,
					runnercontract.JobStartRequest{RunnerID: original.ID.String()})
				return err
			}
			require.NoError(t, claim(runs[0]))
			patch(`{"hosted-max-concurrent-jobs":1}`)
			reserve(original)
			for _, id := range runs[:2] {
				var held models.Run
				require.NoError(t, f.db.Take(&held, "id = ?", id).Error)
				require.Equal(t, &original.ID, held.RunnerID)
			}

			patch(fmt.Sprintf(`{"hosted-placement-group":%q}`, movedGroup))
			require.ErrorIs(t, claim(runs[1]), repository.ErrClaimForbidden)
			// A refused start leaves the reservation until it is released.
			release(original, runs[1:2])
			patch(fmt.Sprintf(`{"hosted-max-concurrent-jobs":2,"hosted-placement-group":%q,"cache-size-limit":100}`, movedGroup))
			reserve(original)
			reserve(moved, runs[1:2]...)
			var running models.Run
			require.NoError(t, f.db.Take(&running, "id = ?", runs[0]).Error)
			require.Equal(t, &original.ID, running.RunnerID)
			require.Equal(t, models.RunStatusPlanning, running.Status)

			patch(`{"cache-size-limit":80}`)
			var org models.Organization
			require.NoError(t, f.db.Take(&org, "id = ?", f.orgA.ID).Error)
			require.EqualValues(t, 80, settings.EffectiveCacheSizeLimit(&org, 1000).Value)
			checkAdminOrganizationCacheSweep(t, f.db, pool)
		})
	}
}

func checkAdminOrganizationCacheSweep(t *testing.T, db *gorm.DB, pool *models.AgentPool) {
	t.Helper()
	// The production sweep scans every cache entry. A temporary table confines it to the fixture.
	tx := db.Begin()
	require.NoError(t, tx.Error)
	t.Cleanup(func() { require.NoError(t, tx.Rollback().Error) })
	require.NoError(t, tx.Exec("CREATE TEMP TABLE cache_entries (LIKE public.cache_entries INCLUDING DEFAULTS) ON COMMIT DROP").Error)
	store := storagetest.NewMemory()
	entries := make([]models.CacheEntry, 2)
	for i := range entries {
		entries[i] = models.CacheEntry{
			OrganizationID: pool.OrganizationID, AgentPoolID: &pool.ID, Kind: "collection",
			SHA256:    strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", ""),
			SizeBytes: 60, LastUsedAt: time.Now().Add(time.Duration(i) * time.Hour),
		}
		require.NoError(t, tx.Create(&entries[i]).Error)
		require.NoError(t, store.Put(t.Context(), entries[i].ObjectKey(), make([]byte, 60)))
	}
	janitor := cachejanitor.Janitor{DB: tx, Store: store, DefaultLimit: 1000}
	require.NoError(t, janitor.Sweep(t.Context()))
	var remaining []models.CacheEntry
	require.NoError(t, tx.Find(&remaining).Error)
	require.Len(t, remaining, 1)
	require.Equal(t, entries[1].ID, remaining[0].ID)
	_, err := store.Get(t.Context(), entries[0].ObjectKey())
	require.ErrorIs(t, err, storage.ErrNotFound)
}

type adminOrganizationResource struct {
	ID         string                     `json:"id"`
	Type       string                     `json:"type"`
	Attributes map[string]json.RawMessage `json:"attributes"`
}

func checkAdminOrganizationSettings(t *testing.T, resource adminOrganizationResource, name, cap, group, cache string) {
	t.Helper()
	require.Equal(t, name, resource.ID)
	require.Equal(t, "organizations", resource.Type)
	require.JSONEq(t, cap, string(resource.Attributes["hosted-max-concurrent-jobs"]))
	require.JSONEq(t, group, string(resource.Attributes["hosted-placement-group"]))
	require.JSONEq(t, cache, string(resource.Attributes["cache-size-limit"]))
}

func TestAdminOrganizationSettings_ReadBack(t *testing.T) {
	f := setupAdminOrganizationSettingsFixture(t)
	token := f.tokens["admin"]["platform"]
	readOne := func(rec *httptest.ResponseRecorder) adminOrganizationResource {
		t.Helper()
		require.Equal(t, http.StatusOK, rec.Code, "%s", rec.Body)
		var doc struct{ Data adminOrganizationResource }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
		return doc.Data
	}
	t.Run("missing hosted pool", func(t *testing.T) {
		pool := models.NewHostedPool(f.orgA.ID)
		require.NoError(t, f.db.Create(pool).Error)
		require.NoError(t, f.db.Delete(pool).Error)
		checkAdminOrganizationSettings(t, readOne(f.do(http.MethodGet, adminOrganizationsPath+"/"+f.orgA.Name, token, "")),
			f.orgA.Name, "null", `"default"`, "0")
	})
	for _, settings := range []struct {
		org               *models.Organization
		cap, group, cache string
	}{
		{f.orgA, "3", `"blue"`, "1073741824"},
		{f.orgB, "null", `"green"`, "0"},
	} {
		attrs := fmt.Sprintf(`{"hosted-max-concurrent-jobs":%s,"hosted-placement-group":%s,"cache-size-limit":%s}`,
			settings.cap, settings.group, settings.cache)
		rec := adminOrganizationPatch(t, f, settings.org.Name, token, "", attrs, http.StatusOK)
		pool, err := repository.NewAgentPoolRepository(f.db).GetHosted(settings.org.ID)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.db.Delete(pool).Error) })
		checkAdminOrganizationSettings(t, readOne(rec), settings.org.Name, settings.cap, settings.group, settings.cache)
		checkAdminOrganizationSettings(t, readOne(f.do(http.MethodGet, adminOrganizationsPath+"/"+settings.org.Name, token, "")),
			settings.org.Name, settings.cap, settings.group, settings.cache)
	}
	rec := f.do(http.MethodGet, adminOrganizationsPath+"?q="+f.orgA.Name[len(f.orgA.Name)-8:], token, "")
	require.Equal(t, http.StatusOK, rec.Code, "%s", rec.Body)
	var page struct{ Data []adminOrganizationResource }
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
	require.Len(t, page.Data, 2)
	byName := map[string]adminOrganizationResource{}
	for _, resource := range page.Data {
		byName[resource.ID] = resource
	}
	checkAdminOrganizationSettings(t, byName[f.orgA.Name], f.orgA.Name, "3", `"blue"`, "1073741824")
	checkAdminOrganizationSettings(t, byName[f.orgB.Name], f.orgB.Name, "null", `"green"`, "0")
}

func TestAdminOrganizationSettings_PartialMixedAndConcurrent(t *testing.T) {
	f := setupAdminOrganizationSettingsFixture(t)
	token := f.tokens["admin"]["platform"]
	patch := func(attrs string, want int) {
		t.Helper()
		adminOrganizationPatch(t, f, f.orgA.Name, token, "", attrs, want)
	}
	checkStored := func(cap int, group string, cache, registry int64) {
		t.Helper()
		pool, err := repository.NewAgentPoolRepository(f.db).GetHosted(f.orgA.ID)
		require.NoError(t, err)
		require.Equal(t, &cap, pool.MaxConcurrentJobs)
		require.Equal(t, group, pool.PlacementGroup)
		var org models.Organization
		require.NoError(t, f.db.Take(&org, "id = ?", f.orgA.ID).Error)
		require.Equal(t, cache, org.CacheSizeLimit)
		require.Equal(t, registry, org.RegistryStorageLimit)
	}
	pool := models.NewHostedPool(f.orgA.ID)
	seedAdminOrganizationSettingRow(t, f.db, pool)
	patch(`{"hosted-max-concurrent-jobs":2,"hosted-placement-group":"blue","cache-size-limit":256,"registry-storage-limit":512}`, 200)
	checkStored(2, "blue", 256, 512)
	patch(`{"hosted-max-concurrent-jobs":3}`, 200)
	checkStored(3, "blue", 256, 512)

	for _, tt := range []struct{ name, attr, valid string }{
		{"negative cap", `"hosted-max-concurrent-jobs":-1`, `"cache-size-limit":64`},
		{"negative cache limit", `"cache-size-limit":-1`, `"hosted-max-concurrent-jobs":1`},
		{"null cache limit", `"cache-size-limit":null`, `"hosted-max-concurrent-jobs":1`},
		{"empty group", `"hosted-placement-group":" "`, `"hosted-max-concurrent-jobs":1`},
		{"long group", fmt.Sprintf(`"hosted-placement-group":%q`, strings.Repeat("é", 101)), `"hosted-max-concurrent-jobs":1`},
		{"null group", `"hosted-placement-group":null`, `"hosted-max-concurrent-jobs":1`},
		{"NUL in group", `"hosted-placement-group":"blue\u0000green"`, `"hosted-max-concurrent-jobs":1`},
		{"unknown attribute", `"name":"refused"`, `"hosted-max-concurrent-jobs":1`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			patch("{"+tt.attr+"}", 422)
			checkStored(3, "blue", 256, 512)
			patch("{"+tt.attr+","+tt.valid+`,"registry-storage-limit":1}`, 422)
			checkStored(3, "blue", 256, 512)
		})
	}
	group := strings.Repeat("é", 100)
	patch(fmt.Sprintf(`{"hosted-placement-group":%q}`, "  "+group+"  "), 200)
	checkStored(3, group, 256, 512)

	authService := auth.NewService(repository.NewUserRepository(f.db))
	authService.SetAPIKeyService(f.keys)
	other := buildHarnessRouter(t, f.db, authService, identityFromEnv())
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	lock := f.db.WithContext(ctx).Begin()
	require.NoError(t, lock.Error)
	defer lock.Rollback()
	var pid int
	require.NoError(t, lock.Raw("SELECT pg_backend_pid()").Scan(&pid).Error)
	require.NoError(t, lock.Clauses(clause.Locking{Strength: "UPDATE"}).
		Take(&models.Organization{}, "id = ?", f.orgA.ID).Error)

	responses := make(chan *httptest.ResponseRecorder, 2)
	go func() {
		responses <- performAdminOrganizationPatch(ctx, f.router, f.orgA.Name, token, "", `{"hosted-max-concurrent-jobs":5}`)
	}()
	go func() {
		responses <- performAdminOrganizationPatch(ctx, other, f.orgA.Name, token, "", `{"hosted-placement-group":"green"}`)
	}()

	// A second waiter can be blocked by the first waiter, so follow the lock chain to its root.
	observed := false
	var waitErr error
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
wait:
	for {
		select {
		case <-ctx.Done():
			break wait
		case <-ticker.C:
			var waiting int
			waitErr = f.db.WithContext(ctx).Raw(`
				WITH RECURSIVE blocked(pid) AS (
					SELECT ?::integer
					UNION
					SELECT l.pid
					FROM pg_locks l JOIN blocked b ON b.pid = ANY(pg_blocking_pids(l.pid))
					WHERE NOT l.granted
				)
				SELECT count(*) - 1 FROM blocked`, pid).Scan(&waiting).Error
			if waitErr != nil || waiting == 2 {
				observed = waiting == 2
				break wait
			}
		}
	}
	commitErr := lock.Commit().Error
	for range 2 {
		select {
		case rec := <-responses:
			if rec.Code != http.StatusOK {
				t.Errorf("administrator PATCH returned %d %s, want 200", rec.Code, rec.Body)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("administrator PATCH did not finish after releasing the organization lock")
		}
	}
	require.NoError(t, waitErr)
	require.NoError(t, commitErr)
	require.True(t, observed, "both edits must wait for the organization row before it is released")
	checkStored(5, "green", 256, 512)
}

func TestAdminOrganizationRoutes_Callers(t *testing.T) {
	f := setupAdminOrganizationSettingsFixture(t)
	pool := &models.AgentPool{
		ID: uuid.New(), OrganizationID: f.orgA.ID, Kind: models.AgentPoolKindHosted, Name: "hosted",
		MaxConcurrentJobs: new(2), PlacementGroup: "original",
	}
	seedAdminOrganizationSettingRow(t, f.db, pool)
	project := &models.Project{OrganizationID: f.orgA.ID, Name: "admin-callers"}
	seedAdminOrganizationSettingRow(t, f.db, project)
	var team models.Team
	require.NoError(t, f.db.Take(&team, "organization_id = ? AND name = ?", f.orgA.ID, "owners").Error)
	mint := func(key *models.APIKey, token string, err error) string {
		t.Helper()
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })
		return token
	}
	seedAdminOrganizationSettingRow(t, f.db, &models.OrganizationMember{
		ID: uuid.New(), OrganizationID: f.orgA.ID, UserID: f.admin.ID,
	})
	orgScope := "org:" + f.orgA.ID.String() + ":"
	orgToken := mint(f.keys.CreateAPIKey(f.admin.ID, "admin organization key", []string{orgScope + "admin"}, nil))
	registrationToken := mint(f.keys.CreateAPIKey(f.admin.ID, "admin registration key", []string{orgScope + "runner:register"}, nil))
	teamToken := mint(f.keys.CreateTeamToken(f.admin.ID, team.ID, f.orgA.ID, nil))
	projectToken := mint(f.keys.CreateAPIKey(f.admin.ID, "admin project key", []string{"project:" + project.ID.String() + ":read"}, nil))
	launcherToken := mint(f.keys.CreateRunnerToken(f.admin.ID, uuid.New(), f.orgA.ID, f.pool.ID, "admin caller launcher"))

	path := adminOrganizationsPath + "/" + f.orgA.Name
	const body = `{"data":{"type":"organizations","attributes":{"cache-size-limit":400,"hosted-max-concurrent-jobs":5,"hosted-placement-group":"new"}}}`
	for _, caller := range []struct {
		name, token, cookie string
		want                int
		revoked             bool
	}{
		{name: "administrator session", cookie: adminOrganizationSession(t, f.db, f.admin), want: http.StatusOK},
		{name: "administrator platform token", token: f.tokens["admin"]["platform"], want: http.StatusOK},
		{name: "owner session", cookie: adminOrganizationSession(t, f.db, f.owner), want: http.StatusNotFound},
		{name: "member session", cookie: adminOrganizationSession(t, f.db, f.member), want: http.StatusNotFound},
		{name: "member platform token", token: f.tokens["member"]["platform"], want: http.StatusNotFound},
		{name: "administrator plain token", token: f.tokens["admin"]["plain"], want: http.StatusNotFound},
		{name: "administrator organization key", token: orgToken, want: http.StatusNotFound},
		{name: "administrator registration key", token: registrationToken, want: http.StatusNotFound},
		{name: "administrator team token", token: teamToken, want: http.StatusNotFound},
		{name: "administrator project key", token: projectToken, want: http.StatusNotFound},
		{name: "launcher token", token: launcherToken, want: http.StatusForbidden},
		{name: "no credential", want: http.StatusUnauthorized},
		{name: "revoked administrator platform token", token: f.tokens["admin"]["platform"], want: http.StatusNotFound, revoked: true},
	} {
		t.Run(caller.name, func(t *testing.T) {
			if caller.revoked {
				_, err := repository.NewUserRepository(f.db).SetPlatformAdmin(f.admin.ID, false, false)
				require.NoError(t, err)
			}
			require.NoError(t, f.db.Model(f.orgA).Update("cache_size_limit", 100).Error)
			require.NoError(t, f.db.Model(pool).Updates(map[string]any{
				"max_concurrent_jobs": 2, "placement_group": "original",
			}).Error)
			for _, op := range []struct{ method, path, body string }{
				{http.MethodGet, adminOrganizationsPath, ""},
				{http.MethodGet, path, ""},
				{http.MethodGet, path + "/hosted-capacity", ""},
				{http.MethodPatch, path, body},
			} {
				resp := performAdminOrganizationRequest(t.Context(), f.router, op.method, op.path, caller.token, caller.cookie, op.body)
				assert.Equal(t, caller.want, resp.Code, "%s %s: %s", op.method, op.path, resp.Body.String())
			}
			wantCache, wantCap, wantGroup := int64(100), 2, "original"
			if caller.want == http.StatusOK {
				wantCache, wantCap, wantGroup = 400, 5, "new"
			}
			var org models.Organization
			require.NoError(t, f.db.Take(&org, "id = ?", f.orgA.ID).Error)
			stored, err := repository.NewAgentPoolRepository(f.db).GetHosted(f.orgA.ID)
			require.NoError(t, err)
			require.Equal(t, wantCache, org.CacheSizeLimit)
			require.Equal(t, &wantCap, stored.MaxConcurrentJobs)
			require.Equal(t, wantGroup, stored.PlacementGroup)
		})
	}
}

func TestAdminOrganizationSettings_Audit(t *testing.T) {
	f := setupAdminOrganizationSettingsFixture(t)
	adminCookie := adminOrganizationSession(t, f.db, f.admin)
	ownerCookie := adminOrganizationSession(t, f.db, f.owner)
	adminKey, token, err := f.keys.CreateUserTokenWithScopes(f.admin.ID, "settings audit", nil, []string{"platform:admin"})
	require.NoError(t, err)

	// Audit events are append-only. Roll back the test transaction to remove its events.
	tx := f.db.Begin()
	require.NoError(t, tx.Error)
	t.Cleanup(func() { require.NoError(t, tx.Rollback().Error) })
	authService := auth.NewService(repository.NewUserRepository(tx))
	authService.SetAPIKeyService(f.keys)
	router := buildHarnessRouter(t, tx, authService, identityFromEnv())
	for _, caller := range []struct {
		name, cookie, token, method string
		tokenID                     *uuid.UUID
		org                         *models.Organization
	}{
		{name: "session", cookie: adminCookie, method: "session", org: f.orgA},
		{name: "platform token", token: token, method: "api_key", tokenID: &adminKey.ID, org: f.orgB},
	} {
		t.Run(caller.name, func(t *testing.T) {
			org := caller.org
			pool := &models.AgentPool{
				ID: uuid.New(), OrganizationID: org.ID, Kind: models.AgentPoolKindHosted, Name: "hosted", PlacementGroup: "default",
			}
			require.NoError(t, tx.Create(pool).Error)
			require.NoError(t, tx.Model(org).Update("cache_size_limit", 100).Error)
			type activity struct {
				Attributes struct {
					Action       string
					UserID       string `json:"user_id"`
					ResourceType string `json:"resource_type"`
					Details      json.RawMessage
				}
			}
			feed := func() []activity {
				t.Helper()
				resp := performAdminOrganizationRequest(t.Context(), router, http.MethodGet,
					"/api/v2/activities?organization_id="+org.ID.String(), "", ownerCookie, "")
				require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
				var doc struct{ Data []activity }
				require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &doc))
				return doc.Data
			}
			patch := func(attrs string, want int) {
				t.Helper()
				resp := performAdminOrganizationPatch(t.Context(), router, org.Name, caller.token, caller.cookie, attrs)
				require.Equal(t, want, resp.Code, resp.Body.String())
			}

			all := `{"cache-size-limit":400,"hosted-max-concurrent-jobs":5,"hosted-placement-group":"blue"}`
			patch(all, http.StatusOK)
			events := feed()
			require.Len(t, events, 1)
			event := events[0].Attributes
			require.Equal(t, "update", event.Action)
			require.Equal(t, "organization", event.ResourceType)
			require.Equal(t, f.admin.ID.String(), event.UserID)
			require.JSONEq(t, fmt.Sprintf(`{"resource_id":%q,"resource_name":%q,
				"cache-size-limit":{"old":100,"new":400},
				"hosted-max-concurrent-jobs":{"old":null,"new":5},
				"hosted-placement-group":{"old":"default","new":"blue"}}`, org.ID.String(), org.Name), string(event.Details))
			var row models.AuditLog
			require.NoError(t, tx.Take(&row, "organization_id = ?", org.ID).Error)
			require.Equal(t, &caller.method, row.AuthMethod)
			require.Equal(t, caller.tokenID, row.TokenID)

			const clear = `{"hosted-max-concurrent-jobs":null}`
			patch(clear, http.StatusOK)
			events = feed()
			require.Len(t, events, 2)
			require.JSONEq(t, fmt.Sprintf(`{"resource_id":%q,"resource_name":%q,
				"hosted-max-concurrent-jobs":{"old":5,"new":null}}`, org.ID.String(), org.Name), string(events[0].Attributes.Details))
			patch(clear, http.StatusOK)
			require.Equal(t, events, feed())

			for _, limit := range []int64{700, 0} {
				attrs := fmt.Sprintf(`{"registry-storage-limit":%d}`, limit)
				patch(attrs, http.StatusOK)
				require.Len(t, feed(), len(events)+1)
				events = feed()
				require.JSONEq(t, fmt.Sprintf(`{"resource_id":%q,"resource_name":%q,
					"registry-storage-limit":{"old":%d,"new":%d}}`, org.ID.String(), org.Name, 700-limit, limit), string(events[0].Attributes.Details))
				patch(attrs, http.StatusOK)
				require.Equal(t, events, feed())
			}

			const callback = "test:refuse_settings_audit"
			attempted := false
			require.NoError(t, tx.Callback().Raw().Before("gorm:raw").Register(callback, func(write *gorm.DB) {
				if !strings.HasPrefix(write.Statement.SQL.String(), "INSERT INTO "+(models.AuditLog{}).TableName()+" ") {
					return
				}
				attempted = true
				require.Implements(t, (*gorm.TxCommitter)(nil), write.Statement.ConnPool)
				attempt := write.Session(&gorm.Session{NewDB: true})
				var pendingOrg models.Organization
				require.NoError(t, attempt.Take(&pendingOrg, "id = ?", org.ID).Error)
				pendingPool, err := repository.NewAgentPoolRepository(attempt).GetHosted(org.ID)
				require.NoError(t, err)
				require.Equal(t, int64(900), pendingOrg.CacheSizeLimit)
				require.Equal(t, new(9), pendingPool.MaxConcurrentJobs)
				_ = write.AddError(errors.New("refusing the test audit insert"))
			}))
			t.Cleanup(func() { require.NoError(t, tx.Callback().Raw().Remove(callback)) })
			patch(`{"cache-size-limit":900,"hosted-max-concurrent-jobs":9}`, http.StatusInternalServerError)
			require.True(t, attempted)
			var storedOrg models.Organization
			require.NoError(t, tx.Take(&storedOrg, "id = ?", org.ID).Error)
			storedPool, err := repository.NewAgentPoolRepository(tx).GetHosted(org.ID)
			require.NoError(t, err)
			require.Equal(t, int64(400), storedOrg.CacheSizeLimit)
			require.Nil(t, storedPool.MaxConcurrentJobs)
			require.Equal(t, events, feed())
		})
	}
}
