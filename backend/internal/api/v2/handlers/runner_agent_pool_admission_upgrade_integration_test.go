// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Admission of rows written under the previous release's schema (#1276, D3 Schema; AC-08): a
// throwaway database is migrated with the last core tag before agent_pool_source, claimed runs are
// written on that schema, the database is upgraded with this release's models as an upgraded API
// does at startup, and the token request through the API handler refuses them with the generic
// message, or with the exclusion remedy on an organization-wide pool.
//
// Gated behind `integration`; it needs TEST_DATABASE_URL and the repository's Git history.

//go:build integration

package handlers

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// admissionBaselineTag is the last core tag published before the agent_pool_source columns.
const admissionBaselineTag = "core/v0.637.0"

// admissionBaselineMigrateProgram is the migration program the upgrade tests copy into an extracted
// core tag, relative to this package.
const admissionBaselineMigrateProgram = "../../../../../core/services/ansible/testdata/baselinemigrate/main.go"

// admissionMigrateWithCoreTag migrates db with the models of the core module at tag, in its own
// process, as core/services/ansible's upgrade tests do.
func admissionMigrateWithCoreTag(t *testing.T, db *gorm.DB, tag string) {
	t.Helper()
	t.Logf("baseline core tag: %s", tag)
	top, err := exec.CommandContext(t.Context(), "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("locating the repository: %v", err)
	}
	dir := t.TempDir()
	archive := exec.CommandContext(t.Context(), "sh", "-c", `git -C "$1" archive "$2" core | tar -x -C "$3"`, "sh", strings.TrimSpace(string(top)), tag, dir) //nolint:gosec // G204: the test's own repository and tag
	if out, err := archive.CombinedOutput(); err != nil {
		t.Fatalf("extracting core at %s: %v: %s", tag, err, out)
	}
	core := filepath.Join(dir, "core")
	prog := filepath.Join(core, "internal", "baselinemigrate")
	if err := os.MkdirAll(prog, 0o750); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(admissionBaselineMigrateProgram)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prog, "main.go"), src, 0o600); err != nil { //nolint:gosec // G703: a temporary directory of the test
		t.Fatal(err)
	}
	var name string
	if err := db.Raw("SELECT current_database()").Scan(&name).Error; err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	run := exec.CommandContext(t.Context(), "go", "run", "./internal/baselinemigrate", u.String()) //nolint:gosec // G204: the test's own program
	run.Dir = core
	run.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("migrating with the models of %s: %v: %s", tag, err, out)
	}
}

// tableColumns lists a table's columns from information_schema.
func admissionTableColumns(t *testing.T, db *gorm.DB, table string) []string {
	t.Helper()
	var cols []string
	if err := db.Raw(`SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?`, table).
		Scan(&cols).Error; err != nil {
		t.Fatal(err)
	}
	return cols
}

// admissionCreateOnBaseline inserts row writing only the columns the previous release's schema has, so a
// field this or a later release added is never written on the previous schema.
func admissionCreateOnBaseline(t *testing.T, db *gorm.DB, row any) {
	t.Helper()
	s, err := schema.Parse(row, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatal(err)
	}
	have := admissionTableColumns(t, db, s.Table)
	var cols []string
	for _, c := range s.DBNames {
		if slices.Contains(have, c) {
			cols = append(cols, c)
		}
	}
	if err := db.Select(cols).Create(row).Error; err != nil {
		t.Fatalf("seeding %T on the previous schema: %v", row, err)
	}
}

func TestPoolAdmissionUpgrade_PreviousReleaseRowsAreRefusedWithTheGenericMessage(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db := dbtest.Throwaway(t, "admitupg", nil)
	admissionMigrateWithCoreTag(t, db, admissionBaselineTag)
	if slices.Contains(admissionTableColumns(t, db, "runs"), "agent_pool_source") {
		t.Fatalf("runs already has agent_pool_source on %s; the pinned tag is no previous release", admissionBaselineTag)
	}

	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "admitupg-" + sfx}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "admitupg-" + sfx}
	// One pool allows nothing; the other is organization-wide and excludes its workspace.
	narrow := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "narrow-" + sfx, Kind: models.AgentPoolKindCustomer}
	wide := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "wide-" + sfx, Kind: models.AgentPoolKindCustomer, OrganizationScoped: true}
	wsNarrow := &models.Workspace{ID: "ws-admitn" + sfx, ProjectID: project.ID, Name: "narrow-ws-" + sfx, ExecutionMode: "agent", AgentPoolID: &narrow.ID}
	wsWide := &models.Workspace{ID: "ws-admitw" + sfx, ProjectID: project.ID, Name: "wide-ws-" + sfx, ExecutionMode: "agent", AgentPoolID: &wide.ID}
	runnerOn := func(pool *models.AgentPool, name string) *models.Runner {
		return &models.Runner{ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: name + "-" + sfx, Status: models.RunnerStatusBusy, MaxConcurrentJobs: 1}
	}
	rNarrow, rWide := runnerOn(narrow, "admitupg-n"), runnerOn(wide, "admitupg-w")
	now := time.Now()
	claimedOn := func(ws *models.Workspace, pool *models.AgentPool, r *models.Runner, id string) *models.Run {
		return &models.Run{
			ID: id, WorkspaceID: ws.ID, Status: models.RunStatusPlanning, Operation: models.RunOperationPlanAndApply,
			AgentPoolID: &pool.ID, RunnerID: &r.ID, Attempt: 1, PhaseAttempt: 1, ClaimedPhase: "plan", ClaimedRunType: "plan", DispatchedAt: &now,
		}
	}
	runNarrow := claimedOn(wsNarrow, narrow, rNarrow, "run-admn"+sfx)
	runWide := claimedOn(wsWide, wide, rWide, "run-admw"+sfx)
	for _, row := range []any{org, project, narrow, wide, wsNarrow, wsWide, rNarrow, rWide, runNarrow, runWide} {
		admissionCreateOnBaseline(t, db, row)
	}
	if err := db.Exec("INSERT INTO agent_pool_excluded_workspaces (agent_pool_id, workspace_id) VALUES (?, ?)", wide.ID, wsWide.ID).Error; err != nil {
		t.Fatal(err)
	}

	// The upgraded API migrates at startup.
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrating with this release's models: %v", err)
	}
	for _, r := range []*models.Runner{rNarrow, rWide} {
		if err := db.Model(r).Update("capabilities", gorm.Expr("?::jsonb", `["job-token"]`)).Error; err != nil {
			t.Fatal(err)
		}
	}

	f := &agentPrepFixture{db: db, keys: map[string]*models.APIKey{"narrow": runnerTokenFor(rNarrow), "wide": runnerTokenFor(rWide)}}
	h := &RunnerAgentHandler{db: db, apiKeyService: apikey.NewService(repository.NewAPIKeyRepository(db), nil, nil, nil), runnerRepo: repository.NewRunnerRepository(db)}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
	})
	for _, tc := range []struct {
		key  string
		run  *models.Run
		want string
	}{
		{"narrow", runNarrow, `Agent pool "` + narrow.Name + `" no longer allows workspace "` + wsNarrow.Name + `". Allow it on the pool, or change the setting that selects the pool.`},
		{"wide", runWide, `Agent pool "` + wide.Name + `" no longer allows workspace "` + wsWide.Name + `". Remove the workspace from the pool's excluded workspaces, or change the setting that selects the pool.`},
	} {
		rec := runnerDo(t, r, tc.key, http.MethodPost, "/api/v2/runner/jobs/"+tc.run.ID+"/token",
			runnercontract.JobTokenRequest{Attempt: 1, Phase: "plan", RunType: "plan"})
		if code, detail := runnercontract.DecodeError(rec.Body.Bytes()); rec.Code != http.StatusForbidden || code != runnercontract.ErrorCodeJobTerminal || detail != tc.want {
			t.Errorf("token of the %s run = %d %s\nwant 403 job-terminal with %q", tc.key, rec.Code, rec.Body.String(), tc.want)
		}
		var got models.Run
		if err := db.First(&got, "id = ?", tc.run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got.Status != models.RunStatusErrored || got.ErrorMessage != tc.want || got.AgentPoolSource != nil {
			t.Errorf("%s run = %s %q source %v, want errored with the message and no source", tc.key, got.Status, got.ErrorMessage, got.AgentPoolSource)
		}
	}
}
