// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Orderings of admission against a pool revocation (#1276, D1; AC-04): GORM callbacks the test
// registers on its own handle hold the token transaction at a chosen statement, so the proof needs
// no hook in production code.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// isRunRowLock matches the token request's FOR UPDATE read of a run row.
func isRunRowLock(s *gorm.Statement) bool {
	_, locked := s.Clauses["FOR"]
	return s.Table == "runs" && locked
}

// revokeAsAnEditDoes removes project A's grant on pool A through the pool edit's own transaction:
// the reference locks, the pool row FOR UPDATE, then the set rewrite (#1261, D1).
func (f *workItemRunnerFixture) revokeAsAnEditDoes(t *testing.T) error {
	t.Helper()
	empty := []uuid.UUID{}
	return repository.NewAgentPoolRepository(f.db).Transaction(t.Context(), func(tx *repository.AgentPoolRepository) error {
		sets := repository.PoolSets{AllowedProjects: &empty}
		if err := tx.ValidateReferences(f.orgA, sets); err != nil {
			return err
		}
		locked, err := tx.LockForUpdate(f.poolA)
		if err != nil {
			return err
		}
		return tx.SaveLocked(locked, sets)
	})
}

// cancelRoute serves POST /runs/:id/actions/cancel with the real run handler, as an owner of
// organization A calls it, and returns the request's status code for a run.
func (f *workItemRunnerFixture) cancelRoute(t *testing.T) func(runID string) int {
	t.Helper()
	sfx := uuid.NewString()[:8]
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "admit-cancel-" + sfx, Email: "admit-cancel-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "owners-" + sfx}
	admin := "admin"
	for _, row := range []any{
		owner, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: owner.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectA, Access: &admin},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
		f.db.Where("user_id = ?", owner.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", owner.ID).Delete(&models.User{})
	})
	orgRepo := repository.NewOrganizationRepository(f.db)
	h := terraform.NewRunHandlerV2(
		repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgRepo, auth.NewService(repository.NewUserRepository(f.db)),
		nil, repository.NewConfigurationVersionRepository(f.db), nil, nil, nil, nil,
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)), nil, nil, nil,
		repository.NewTaskStageRepository(f.db), nil, middleware.NewDBOrgResolver(f.db),
	)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("user_id", owner.ID); c.Next() })
	r.POST("/runs/:id/actions/cancel", h.Cancel)
	return func(runID string) int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/runs/"+runID+"/actions/cancel", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code
	}
}

// Token first: a revocation that arrives while the token request holds the pool's share lock waits,
// the token is minted, and the revocation commits after it (AC-04).
func TestPoolAdmissionOrdering_TokenFirst(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	hold := holdAfter(t, f.db, "query", "test:hold-policy", func(s *gorm.Statement) bool {
		_, locked := s.Clauses["FOR"]
		return s.Table == "agent_pools" && locked
	})
	token := make(chan *httptest.ResponseRecorder, 1)
	go func() { token <- runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token", nil) }()
	hold.Wait(t)
	revoked := make(chan error, 1)
	go func() { revoked <- f.revokeAsAnEditDoes(t) }()
	waitForLockWait(t, f.db, "agent_pools")
	hold.Release()
	if rec := <-token; rec.Code != http.StatusOK {
		t.Fatalf("token = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if err := <-revoked; err != nil {
		t.Fatalf("the revocation: %v", err)
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusPlanning {
		t.Errorf("the admitted run is %s", got.Status)
	}
}

// Revocation first: a token request that arrives while a revocation holds the pool row waits, then
// reads the committed policy and is refused and settled (AC-04).
func TestPoolAdmissionOrdering_RevocationFirst(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	f.markBusy(t)
	tx := f.db.Begin()
	t.Cleanup(func() { tx.Rollback() })
	if err := tx.Exec("SELECT id FROM agent_pools WHERE id = ? FOR UPDATE", f.poolA).Error; err != nil {
		t.Fatal(err)
	}
	if err := tx.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ?", f.poolA).Error; err != nil {
		t.Fatal(err)
	}
	token := make(chan *httptest.ResponseRecorder, 1)
	go func() { token <- runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token", nil) }()
	waitForLockWait(t, f.db, "agent_pools")
	if err := tx.Commit().Error; err != nil {
		t.Fatal(err)
	}
	rec := <-token
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != "job-terminal" {
		t.Fatalf("token after the revocation = %d %s, want 403 job-terminal", rec.Code, rec.Body.String())
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusErrored {
		t.Errorf("the refused run is %s, want errored", got.Status)
	}
	f.wantRunnerFreed(t)
}

// Deadlock: a transaction that holds the pool row and then waits for the run row closes a cycle with
// the token request, which PostgreSQL aborts as the victim (40P01); the request runs again and mints
// exactly one token (AC-04).
func TestPoolAdmissionOrdering_DeadlockVictimRetries(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	var rowLocks atomic.Int32
	counter := "test:count-run-locks-" + uuid.NewString()[:6]
	if err := f.db.Callback().Query().After("gorm:query").Register(counter, func(tx *gorm.DB) {
		if isRunRowLock(tx.Statement) {
			rowLocks.Add(1)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(counter) })
	// The token transaction detects a deadlock after 50 ms, so it is the victim; it is held once it
	// holds the run row, before PolicyFor.
	hold := holdAfter(t, f.db, "query", "test:hold-run-row", func(s *gorm.Statement) bool {
		if !isRunRowLock(s) {
			return false
		}
		s.DB.Session(&gorm.Session{NewDB: true}).Exec("SET LOCAL deadlock_timeout = '50ms'")
		return true
	})
	token := make(chan *httptest.ResponseRecorder, 1)
	go func() { token <- runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token", nil) }()
	hold.Wait(t)
	tx := f.db.Begin()
	t.Cleanup(func() { tx.Rollback() })
	if err := tx.Exec("SET LOCAL deadlock_timeout = '10s'").Error; err != nil {
		t.Fatal(err)
	}
	if err := tx.Exec("SELECT id FROM agent_pools WHERE id = ? FOR UPDATE", f.poolA).Error; err != nil {
		t.Fatal(err)
	}
	locked := make(chan error, 1)
	go func() { locked <- tx.Exec("SELECT id FROM runs WHERE id = ? FOR UPDATE", run.ID).Error }()
	waitForLockWait(t, f.db, "FROM runs")
	hold.Release()
	if err := <-locked; err != nil {
		t.Fatalf("the test transaction lost the cycle: %v", err)
	}
	if err := tx.Commit().Error; err != nil {
		t.Fatal(err)
	}
	if rec := <-token; rec.Code != http.StatusOK {
		t.Fatalf("token after the retry = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if n := rowLocks.Load(); n < 2 {
		t.Errorf("the token transaction locked the run row %d times, want a retry", n)
	}
	if n := f.jobTokenRows(t, models.JobTypeTofuRun, run.ID); n != 1 {
		t.Errorf("job tokens = %d, want exactly 1", n)
	}
}

// Cancel after the refusal was decided: the cancel waits for the token request's row lock, the
// refusal settles the run errored with the message, and the cancel then finds nothing to cancel
// (AC-04).
func TestPoolAdmissionOrdering_CancelWaitsForTheRefusal(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowProject(t)
	ws := f.poolWorkspace(t, models.AgentPoolSourceWorkspace)
	run := f.claimedRun(t, ws, models.AgentPoolSourceWorkspace)
	f.revokeProject(t)
	cancel := f.cancelRoute(t)
	hold := holdAfter(t, f.db, "query", "test:hold-refusal", func(s *gorm.Statement) bool {
		_, locked := s.Clauses["FOR"]
		return s.Table == "agent_pools" && locked
	})
	token := make(chan *httptest.ResponseRecorder, 1)
	go func() { token <- runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token", nil) }()
	hold.Wait(t)
	canceled := make(chan int, 1)
	go func() { canceled <- cancel(run.ID) }()
	// The cancel waits on a lock the token request holds: the workspace or the run row.
	waitForLockWait(t, f.db, "")
	hold.Release()
	rec := <-token
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != "job-terminal" {
		t.Fatalf("token = %d %s, want 403 job-terminal", rec.Code, rec.Body.String())
	}
	if code := <-canceled; code != http.StatusConflict {
		t.Errorf("cancel after the refusal = HTTP %d, want 409", code)
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusErrored {
		t.Errorf("run is %s, want errored", got.Status)
	}
}

// A cancel that holds the run row first: the token request waits, then finds no active claim and
// settles nothing, and the run stays canceled (AC-04).
func TestPoolAdmissionOrdering_HeldCancelComesFirst(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowProject(t)
	// The cancel route alone, on a claimed run, answers 202.
	cancel := f.cancelRoute(t)
	alone := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	if code := cancel(alone.ID); code != http.StatusAccepted {
		t.Fatalf("cancel of a claimed run = HTTP %d, want 202", code)
	}
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	f.revokeProject(t)
	tx := f.db.Begin()
	t.Cleanup(func() { tx.Rollback() })
	if err := tx.Exec("UPDATE runs SET status = ? WHERE id = ?", models.RunStatusCancelled, run.ID).Error; err != nil {
		t.Fatal(err)
	}
	token := make(chan *httptest.ResponseRecorder, 1)
	go func() { token <- runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token", nil) }()
	waitForLockWait(t, f.db, "runs")
	if err := tx.Commit().Error; err != nil {
		t.Fatal(err)
	}
	rec := <-token
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "the job has no active claim") {
		t.Fatalf("token = %d %s, want 403 job-terminal with no active claim", rec.Code, rec.Body.String())
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusCancelled {
		t.Errorf("run is %s, want canceled", got.Status)
	}
}

// A pool delete raced against a token request fails on the runner that references the pool and
// changes nothing; the token request gets what the policy gives (AC-04).
func TestPoolAdmissionOrdering_PoolDeleteFailsAndChangesNothing(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	deleted := make(chan error, 1)
	go func() {
		deleted <- repository.NewAgentPoolRepository(f.db).Transaction(t.Context(), func(tx *repository.AgentPoolRepository) error {
			return tx.DeleteLocked(f.poolA)
		})
	}()
	if code, _ := f.token(t, run.ID); code != http.StatusOK {
		t.Errorf("token = %d, want 200 while the pool allows the workspace", code)
	}
	if err := <-deleted; err == nil {
		t.Fatal("deleting a pool with a registered launcher succeeded")
	}
	var grants int64
	if err := f.db.Raw("SELECT count(*) FROM agent_pool_allowed_projects WHERE agent_pool_id = ?", f.poolA).Scan(&grants).Error; err != nil {
		t.Fatal(err)
	}
	if grants != 1 {
		t.Errorf("the failed delete left %d grants, want the 1 it found", grants)
	}
}
