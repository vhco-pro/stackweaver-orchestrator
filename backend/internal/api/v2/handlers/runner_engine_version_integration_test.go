// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

const noEngineMatch = "No enabled OpenTofu version satisfies the workspace's version setting."

func seedRunVersionCatalogue(t *testing.T, db *gorm.DB) {
	t.Helper()
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	// The catalogue belongs to this connection. The real rows are visible to other suites.
	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)
	if err := db.Exec("CREATE TEMP TABLE tofu_versions (LIKE public.tofu_versions INCLUDING ALL)").Error; err != nil {
		t.Fatal(err)
	}
	rows := []models.TofuVersion{
		{Version: "1.8.5", Enabled: true},
		{Version: "1.9.2", Enabled: true},
		{Version: "1.9.4", Enabled: true},
		{Version: "1.10.1", Enabled: true},
		{Version: "1.11.0-beta1", Enabled: true, Beta: true},
		{Version: "1.7.0", Enabled: true, Deprecated: true},
		{Version: "1.9.5"},
	}
	if err := db.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
}

func setEngineWorkspaceVersion(t *testing.T, db *gorm.DB, run *models.Run, version string) {
	t.Helper()
	if err := db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("tofu_version", version).Error; err != nil {
		t.Fatal(err)
	}
}

func setEngineCatalogueEnabled(t *testing.T, db *gorm.DB, enabled bool, versions ...string) {
	t.Helper()
	if err := db.Model(&models.TofuVersion{}).Where("version IN ?", versions).Update("enabled", enabled).Error; err != nil {
		t.Fatal(err)
	}
}

func engineVersionRun(t *testing.T, db *gorm.DB, id string) models.Run {
	t.Helper()
	var run models.Run
	if err := db.Take(&run, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return run
}

func (f *agentPrepFixture) engineRunReader(t *testing.T) *gin.Engine {
	t.Helper()
	suffix := uuid.NewString()
	reader := &models.User{ID: uuid.New(), Email: suffix + "@test.local", ZitadelSubject: suffix}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "run-readers-" + suffix[:8]}
	read := "read"
	for _, row := range []any{
		reader, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: reader.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: reader.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectA, Access: &read},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Error(err)
			}
		})
	}
	orgs := repository.NewOrganizationRepository(f.db)
	handler := terraform.NewRunHandlerV2(
		repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgs,
		auth.NewService(repository.NewUserRepository(f.db)), nil, nil, nil, nil, nil, nil,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		nil, nil, nil, repository.NewTaskStageRepository(f.db), nil, nil,
	)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", reader.ID); c.Next() })
	router.GET("/api/v2/runs/:id", handler.Get)
	return router
}

func (f *agentPrepFixture) checkEngineHandout(t *testing.T, router *gin.Engine, svc *apikey.Service, runID, key, version, digest string) runnercontract.TofuArtifacts {
	t.Helper()
	code, token := f.mintJobToken(t, router, svc, "a1", runID, key)
	if code != http.StatusOK {
		t.Fatalf("minting %s: HTTP %d", key, code)
	}
	if got := descriptorShas(token.Cache); !slices.Equal(got, []string{digest}) {
		t.Errorf("%s token cache digests = %v, want %s", key, got, digest)
	}
	artifacts, _ := artifactsAs(t, router, key, runID, "")
	if got := descriptorShas(artifacts.Cache); artifacts.TofuVersion != version || !slices.Equal(got, []string{digest}) {
		t.Errorf("%s artifacts = %q with %v, want %q with %s", key, artifacts.TofuVersion, got, version, digest)
	}
	return artifacts
}

func TestRunnerEngineVersionStaysWithThePlan(t *testing.T) {
	for _, change := range []string{"enable newer", "delete decided", "edit workspace"} {
		t.Run(change, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			seedRunVersionCatalogue(t, f.db)
			setEngineCatalogueEnabled(t, f.db, false, "1.9.4")
			router, svc := f.jobDataRouter(t)
			old := f.seedNamedCacheEntry(t, f.jobDataStore, f.orgA, "tofu", "tofu", "1.9.2", "linux_amd64", []byte("tofu 1.9.2"), time.Now())
			f.seedNamedCacheEntry(t, f.jobDataStore, f.orgA, "tofu", "tofu", "1.9.4", "linux_amd64", []byte("tofu 1.9.4"), time.Now())
			run := f.seedClaimedPlan(t)
			setEngineWorkspaceVersion(t, f.db, run, "~> 1.9.0")
			f.checkEngineHandout(t, router, svc, run.ID, "plan", old.Version, old.SHA256)
			if stored := engineVersionRun(t, f.db, run.ID).EngineVersion; stored != old.Version {
				t.Errorf("first plan token stored %q, want %q", stored, old.Version)
			}

			switch change {
			case "enable newer":
				setEngineCatalogueEnabled(t, f.db, true, "1.9.4")
			case "delete decided":
				setEngineCatalogueEnabled(t, f.db, false, "1.9.2")
				if err := f.db.Where("version = ?", "1.9.2").Delete(&models.TofuVersion{}).Error; err != nil {
					t.Fatal(err)
				}
			case "edit workspace":
				setEngineWorkspaceVersion(t, f.db, run, "1.9.4")
			}
			f.checkEngineHandout(t, router, svc, run.ID, "repeat", old.Version, old.SHA256)
			changeRun := func(values map[string]any) {
				t.Helper()
				if err := f.db.Model(run).Updates(values).Error; err != nil {
					t.Fatal(err)
				}
			}
			claim := func() {
				t.Helper()
				if _, started, err := repository.NewRunRepository(f.db).ClaimAttempt(t.Context(), run.ID, f.runnerA1.ID, runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()}); err != nil || !started {
					t.Fatalf("claiming the next attempt: started=%t, %v", started, err)
				}
			}
			loseLauncher := func() {
				t.Helper()
				runner := f.db.Model(&models.Runner{ID: f.runnerA1.ID})
				if err := runner.Update("status", models.RunnerStatusOffline).Error; err != nil {
					t.Fatal(err)
				}
				if _, err := repository.NewRunnerRepository(f.db).ApplyLostLauncherOutcomeFor([]uuid.UUID{f.runnerA1.ID}); err != nil {
					t.Fatal(err)
				}
				if err := runner.Update("status", models.RunnerStatusOnline).Error; err != nil {
					t.Fatal(err)
				}
			}
			loseLauncher()
			claim()
			f.checkEngineHandout(t, router, svc, run.ID, "reclaimed plan", old.Version, old.SHA256)
			if rec := rawPost(t, router, "reclaimed plan", "/api/v2/runner/jobs/"+run.ID+"/plan", []byte("PK\x03\x04 saved plan")); rec.Code != http.StatusOK {
				t.Fatalf("saving plan: HTTP %d %s", rec.Code, rec.Body)
			}
			changeRun(map[string]any{
				"status": models.RunStatusApplying, "operation": models.RunOperationPlanAndApply,
				"plan_completed_at": time.Now(), "runner_id": nil, "dispatched_at": nil,
			})
			claim()
			firstApply := f.checkEngineHandout(t, router, svc, run.ID, "apply", old.Version, old.SHA256)
			if firstApply.Plan == nil || firstApply.Plan.SHA256 == "" {
				t.Fatal("apply did not receive the saved plan")
			}

			loseLauncher()
			// The apply fetched its inputs, so it may still be at work and keeps the workspace. Once its time and
			// the grace after it are over, the hold ends and the apply can be re-queued.
			changeRun(map[string]any{"apply_deadline": time.Now().Add(-repository.LostApplyGrace - time.Minute)})
			if freed, err := repository.NewRunRepository(f.db).ReleaseLostHold(run.ID); err != nil || !slices.Equal(freed, []string{run.WorkspaceID}) {
				t.Fatalf("freeing the workspace of the lost apply: %v, %v", freed, err)
			}
			if ok, err := repository.NewRunRepository(f.db).RequeueLostApply(run.ID); err != nil || !ok {
				t.Fatalf("re-queuing the lost apply: %t, %v", ok, err)
			}
			claim()
			requeued := f.checkEngineHandout(t, router, svc, run.ID, "requeued apply", old.Version, old.SHA256)
			if requeued.Plan == nil || requeued.Plan.SHA256 != firstApply.Plan.SHA256 {
				t.Errorf("requeued apply received a different plan: %+v", requeued.Plan)
			}
			if got := engineVersionRun(t, f.db, run.ID).EngineVersion; got != old.Version {
				t.Errorf("after re-queuing, stored version = %q, want %q", got, old.Version)
			}
			read := runnerDo(t, f.engineRunReader(t), "", http.MethodGet, "/api/v2/runs/"+run.ID, nil)
			if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"engine-version":"1.9.2"`) {
				t.Errorf("reading the requeued run: HTTP %d, want engine-version 1.9.2", read.Code)
			}
		})
	}
}

func TestRunnerEngineVersionConcurrentPlanTokens(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	router, svc := f.cacheRouter(t, store)
	run := f.seedClaimedPlan(t)
	setEngineWorkspaceVersion(t, f.db, run, "1.9.2")
	entry := f.seedNamedCacheEntry(t, store, f.orgA, "tofu", "tofu", "1.9.2", "linux_amd64", []byte("tofu 1.9.2"), time.Now())
	f.seedNamedCacheEntry(t, store, f.orgA, "tofu", "tofu", "1.9.4", "linux_amd64", []byte("tofu 1.9.4"), time.Now())
	path := "/api/v2/runner/jobs/" + run.ID + "/token"
	hold := holdAfter(t, f.db, "update", "test:hold-engine-decision", func(stmt *gorm.Statement) bool {
		return stmt.Table == "runs" && strings.Contains(stmt.SQL.String(), `"engine_version"`)
	})
	defer hold.Release()
	responses := make(chan *httptest.ResponseRecorder, 2)
	go func() { responses <- runnerDo(t, router, "a1", http.MethodPost, path, nil) }()
	hold.Wait(t)
	setEngineWorkspaceVersion(t, f.db, run, "1.9.4")
	go func() { responses <- runnerDo(t, router, "a1", http.MethodPost, path, nil) }()
	waitForLockWait(t, f.db, "pg_advisory_xact_lock")
	hold.Release()
	for range 2 {
		rec := <-responses
		var token runnercontract.JobToken
		if err := json.Unmarshal(rec.Body.Bytes(), &token); err != nil || rec.Code != http.StatusOK {
			t.Errorf("concurrent token: HTTP %d, decoding error %v", rec.Code, err)
			continue
		}
		key, err := svc.VerifyAPIKey(token.Token)
		if err != nil {
			t.Errorf("verifying token: %v", err)
			continue
		}
		t.Cleanup(func() { f.db.Delete(key) })
		if got := descriptorShas(token.Cache); !slices.Equal(got, []string{entry.SHA256}) {
			t.Errorf("concurrent token cache = %v, want %s", got, entry.SHA256)
		}
	}
	if got := engineVersionRun(t, f.db, run.ID).EngineVersion; got != "1.9.2" {
		t.Errorf("concurrent tokens stored %q, want 1.9.2", got)
	}
}

func TestRunnerEngineVersionLegacyApply(t *testing.T) {
	f := setupAgentPrepFixture(t)
	seedRunVersionCatalogue(t, f.db)
	router, svc := f.jobDataRouter(t)
	run := f.seedApplyingRun(t)
	setEngineWorkspaceVersion(t, f.db, run, "~> 1.9.0")
	if err := f.jobDataStore.Put(t.Context(), planFileKey(run.ID), []byte("PK\x03\x04 old saved plan")); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.9.4", "1.9.2"} {
		entry := f.seedNamedCacheEntry(t, f.jobDataStore, f.orgA, "tofu", "tofu", version, "linux_amd64", []byte(version), time.Now())
		artifacts := f.checkEngineHandout(t, router, svc, run.ID, version, version, entry.SHA256)
		if artifacts.Plan == nil {
			t.Error("legacy apply did not receive the saved plan")
		}
		setEngineCatalogueEnabled(t, f.db, false, version)
	}
	if got := engineVersionRun(t, f.db, run.ID).EngineVersion; got != "" {
		t.Errorf("legacy apply stored %q, want an empty decision", got)
	}
}

func TestRunnerEngineVersionUnmatched(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	f := setupAgentPrepFixture(t)
	seedRunVersionCatalogue(t, f.db)
	router, _ := f.jobDataRouter(t)
	run := f.seedClaimedPlan(t)
	setEngineWorkspaceVersion(t, f.db, run, "~> 1.9.0")
	setEngineCatalogueEnabled(t, f.db, false, "1.9.2", "1.9.4")
	token := runnerDo(t, router, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token", nil)
	if token.Code != http.StatusForbidden || errorCode(t, token.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal {
		t.Errorf("unmatched plan token HTTP %d, want terminal refusal", token.Code)
	}
	if got := engineVersionRun(t, f.db, run.ID); got.Status != models.RunStatusErrored || got.CompletedAt == nil || got.ErrorMessage != noEngineMatch || got.EngineVersion != "" {
		t.Errorf("after refusal: status %s, completed %v, error %q, version %q", got.Status, got.CompletedAt, got.ErrorMessage, got.EngineVersion)
	}
	if got := f.jobTokenRows(t, models.JobTypeTofuRun, run.ID); got != 0 {
		t.Errorf("unmatched plan has %d live tokens, want none", got)
	}
	read := runnerDo(t, f.engineRunReader(t), "", http.MethodGet, "/api/v2/runs/"+run.ID, nil)
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), noEngineMatch) {
		t.Errorf("reading the refused run: HTTP %d, want the public reason %q", read.Code, noEngineMatch)
	}
}

func TestRunnerEngineVersionCatalogueReadError(t *testing.T) {
	f := setupAgentPrepFixture(t)
	seedRunVersionCatalogue(t, f.db)
	router, svc := f.cacheRouter(t, newSnapshotStore())
	run := f.seedClaimedPlan(t)
	setEngineWorkspaceVersion(t, f.db, run, "~> 1.9.0")
	if err := f.db.Exec("ALTER TABLE pg_temp.tofu_versions RENAME COLUMN version TO unreadable_version").Error; err != nil {
		t.Fatal(err)
	}
	code, _ := f.mintJobToken(t, router, svc, "a1", run.ID, "unreadable")
	if code != http.StatusInternalServerError {
		t.Errorf("unreadable catalogue token = HTTP %d, want 500", code)
	}
	if got := engineVersionRun(t, f.db, run.ID); got.EngineVersion != "" || got.Status != models.RunStatusPlanning || got.CompletedAt != nil {
		t.Errorf("unreadable catalogue left version %q and status %s, completed %v", got.EngineVersion, got.Status, got.CompletedAt)
	}
	if err := f.db.Exec("ALTER TABLE pg_temp.tofu_versions RENAME COLUMN unreadable_version TO version").Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, router, svc, "a1", run.ID, "retried"); code != http.StatusOK {
		t.Fatalf("retry after restoring catalogue: HTTP %d", code)
	}
	if got := engineVersionRun(t, f.db, run.ID).EngineVersion; got != "1.9.4" {
		t.Errorf("retry stored %q, want 1.9.4", got)
	}
}

func TestRunnerEngineVersionEligibleArtifacts(t *testing.T) {
	f := setupAgentPrepFixture(t)
	seedRunVersionCatalogue(t, f.db)
	router, svc := f.jobDataRouter(t)
	for _, tc := range []struct{ setting, want string }{
		{"~> 1.9.0", "1.9.4"},
		{"latest", "1.10.1"},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			run := f.seedClaimedPlan(t)
			setEngineWorkspaceVersion(t, f.db, run, tc.setting)
			if code, _ := f.mintJobToken(t, router, svc, "a1", run.ID, tc.setting); code != http.StatusOK {
				t.Fatalf("minting plan token: HTTP %d", code)
			}
			artifacts, _ := artifactsAs(t, router, tc.setting, run.ID, "")
			if artifacts.TofuVersion != tc.want {
				t.Errorf("artifacts version = %q, want %q", artifacts.TofuVersion, tc.want)
			}
		})
	}
}
