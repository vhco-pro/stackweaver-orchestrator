// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Nested pool waits on the handler paths (#1212): while a request holds a pooled connection,
// everything it does until that transaction ends runs on that transaction. The code under test runs
// on a pool with a fixed number of connections, so a path that asks the pool for a second connection
// while it holds one waits forever on a pool of one; a watchdog closes that pool at the deadline,
// which fails every waiting request, so the test fails instead of hanging.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Rows are created under unique
// names and removed by primary key. Run with:
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ -run TestPoolNestedWaitsHandlers

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// poolUnderTest opens a pool of n connections to the test database.
func poolUnderTest(t *testing.T, n int) *gorm.DB {
	t.Helper()
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("opening the pool under test: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(n)
	return db
}

// withinPool runs fn and waits up to d for it. At the deadline it closes pool, which fails every
// request waiting on it, waits for fn to return and fails the test. It also fails the test when any
// request waited for a connection of pool while fn ran.
func withinPool(t *testing.T, pool *gorm.DB, d time.Duration, fn func()) {
	t.Helper()
	sqlDB, err := pool.DB()
	if err != nil {
		t.Fatal(err)
	}
	before := sqlDB.Stats().WaitCount
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	select {
	case <-done:
		if waited := sqlDB.Stats().WaitCount - before; waited > 0 {
			t.Errorf("%d request(s) waited for a connection of the pool under test", waited)
		}
	case <-time.After(d):
		st := sqlDB.Stats()
		_ = sqlDB.Close()
		<-done
		t.Fatalf("still waiting after %v (pool open=%d inUse=%d waitCount=%d)", d, st.OpenConnections, st.InUse, st.WaitCount)
	}
}

func TestPoolNestedWaitsHandlers(t *testing.T) {
	// AC-02: an executor's artifact fetch for a dynamic source sync builds the sync command on the
	// transaction that reads the work item, so a pool of one connection serves it.
	t.Run("executor artifacts fetch for a dynamic source sync", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		sfx := uuid.NewString()[:8]
		cred := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.orgA, Name: "poolwaits-aws-" + sfx, Type: models.CredentialTypeAWSAccessKey}
		src := &models.AnsibleInventorySource{
			ID: uuid.New(), InventoryID: f.inventory, Name: "poolwaits-src-" + sfx, Type: models.InventorySourceTypeAWS,
			CredentialID: &cred.ID, Config: models.InventorySourceConfig{"regions": []string{"eu-west-1"}},
			Enabled: true, Status: models.InventorySourceStatusNeverSynced,
		}
		for _, row := range []any{cred, src} {
			if err := f.db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
		t.Cleanup(func() {
			f.db.Where("source_id = ?", src.ID).Delete(&models.AnsibleInventorySync{})
			f.db.Where("inventory_source_id = ?", src.ID).Delete(&models.WorkItem{})
			f.db.Where("id = ?", src.ID).Delete(&models.AnsibleInventorySource{})
			f.db.Where("id = ?", cred.ID).Delete(&models.AnsibleCredential{})
		})
		item, err := f.items.RequestSourceSync(t.Context(), src, "manual")
		if err != nil {
			t.Fatalf("requesting the sync: %v", err)
		}
		f.onPool(t, item)
		// The fixture's inventory belongs to no project, so only an organization-wide pool admits it.
		organizationWidePool(t, f.db, f.poolA)
		f.claim(t, "a1", item.ID, "poolwaits-sync")

		// The runtime that builds the command runs on a pool of one connection.
		pool := poolUnderTest(t, 1)
		cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		sources := ansible.NewInventorySourceService(
			repository.NewAnsibleInventorySourceRepository(pool), repository.NewAnsibleInventoryRepository(pool),
			repository.NewAnsibleCredentialRepository(pool), cs,
		)
		f.h.SetWorkItems(ansible.NewWorkItemRuntime(pool, ansible.NewInventoryService(repository.NewAnsibleInventoryRepository(pool), repository.NewOrganizationRepository(pool)), sources))

		var code int
		var commandFiles int
		withinPool(t, pool, 10*time.Second, func() {
			rec, art := f.artifacts(t, "poolwaits-sync", item.ID)
			code = rec.Code
			if art.Inventory != nil {
				commandFiles = len(art.Inventory.Files)
			}
		})
		if code != http.StatusOK || commandFiles == 0 {
			t.Fatalf("the artifacts fetch answered %d with %d command files, want 200 with the source's inventory command", code, commandFiles)
		}
	})
}

// poolUnderTestWith opens a pool of n connections to the test database whose connections start
// with each key=value runtime parameter.
func poolUnderTestWith(t *testing.T, n int, params ...string) *gorm.DB {
	t.Helper()
	u, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for _, p := range params {
		k, v, _ := strings.Cut(p, "=")
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	db, err := dbtest.Open(t, u.String(), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("opening the pool under test: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(n)
	return db
}

// deliver sends a pull request delivery of provider through the production handler and returns
// its status, without failing the test, so it can run off the test goroutine.
func (f *captureFixture) deliver(t *testing.T, provider string, commit string) int {
	var payload []byte
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	if provider == "github" {
		payload, _ = json.Marshal(f.githubPullRequest(commit))
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/vcs-connections/github/webhook", bytes.NewReader(payload))
		c.Request.Header.Set("X-GitHub-Event", "pull_request")
		c.Request.Header.Set("X-Hub-Signature-256", githubSign(payload, f.secret))
		f.handler.HandleInstallationWebhook(c)
	} else {
		payload, _ = json.Marshal(f.adoPullRequest(commit))
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/vcs-connections/azure-devops/webhook", bytes.NewReader(payload))
		c.Request.SetBasicAuth("stackweaver", f.adoSecret)
		f.handler.HandleAzureDevOpsWebhook(c)
	}
	c.Writer.WriteHeaderNow()
	return w.Code
}

func (f *captureFixture) workspaceOf(provider string) *models.Workspace {
	if provider == "github" {
		return f.wsApp
	}
	return f.wsADO
}

// unloadOrganizations makes the delivery's workspaces arrive without their organization, so the
// supersede callback takes its fallback lookup.
func unloadOrganizations(workspaces []models.Workspace) {
	for i := range workspaces {
		workspaces[i].Project.Organization = models.Organization{}
	}
}

func (f *captureFixture) setSpeculativePolicy(t *testing.T, on bool) {
	t.Helper()
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.org.ID).Update("speculative_plan_management_enabled", on).Error; err != nil {
		t.Fatal(err)
	}
}

// captureOnPool moves the capture transaction, and the workspace lookups, onto pool.
func (f *captureFixture) captureOnPool(pool *gorm.DB) {
	f.handler.runRepo = repository.NewRunRepository(pool)
	f.handler.configVersionRepo = repository.NewConfigurationVersionRepository(pool)
	f.handler.workspaceRepo = repository.NewWorkspaceRepository(pool)
}

// assertSuperseded checks the workspace's runs after a second delivery: two runs, the first
// canceled when cancel is set and still pending otherwise.
func (f *captureFixture) assertSuperseded(t *testing.T, ws *models.Workspace, cancel bool) {
	t.Helper()
	pairs := f.pairs(t, ws)
	if len(pairs) != 2 {
		t.Fatalf("%d runs after the second delivery, want 2", len(pairs))
	}
	first := pairs[0].run.Status
	if cancel && first == models.RunStatusPending {
		t.Errorf("the earlier speculative run is still pending, want it superseded")
	}
	if !cancel && first != models.RunStatusPending {
		t.Errorf("the earlier speculative run is %s, want it kept pending", first)
	}
}

// captureLockWaiters counts sessions waiting for the capture lock of the workspace.
func captureLockWaiters(t *testing.T, db *gorm.DB, workspaceID string) int {
	t.Helper()
	var n int
	if err := db.Raw(`
		SELECT count(*) FROM pg_locks l, (SELECT hashtextextended(?, 0) AS k) x
		WHERE l.locktype = 'advisory' AND NOT l.granted AND l.objsubid = 1
		  AND l.classid = ((x.k >> 32) & 4294967295)::oid AND l.objid = (x.k & 4294967295)::oid`,
		"capture:"+workspaceID).Scan(&n).Error; err != nil {
		t.Fatalf("reading pg_locks: %v", err)
	}
	return n
}

func TestPoolNestedWaitsHandlers_Capture(t *testing.T) {
	for _, provider := range []string{"github", "ado"} {
		for _, policy := range []bool{true, false} {
			// Red proof: the fallback lookup of a workspace without its organization runs on the
			// capture transaction, through each provider's production handler.
			t.Run(fmt.Sprintf("unloaded organization, %s, policy %v", provider, policy), func(t *testing.T) {
				f := setupCapture(t)
				ws := f.workspaceOf(provider)
				if code := f.deliver(t, provider, captureHead); code != http.StatusOK {
					t.Fatalf("the first delivery answered %d", code)
				}
				f.setSpeculativePolicy(t, policy)
				pool := poolUnderTest(t, 1)
				f.captureOnPool(pool)
				f.handler.prWorkspacesLoaded = unloadOrganizations
				var code int
				withinPool(t, pool, 10*time.Second, func() { code = f.deliver(t, provider, captureNext) })
				if code != http.StatusOK {
					t.Fatalf("the second delivery answered %d", code)
				}
				f.assertSuperseded(t, ws, policy)
			})
		}

		// Regression check: with the organization preloaded, as production loads it, the delivery
		// creates the run and supersedes the earlier one on one connection. It passes on the old
		// code too.
		t.Run(fmt.Sprintf("preloaded organization, %s", provider), func(t *testing.T) {
			f := setupCapture(t)
			ws := f.workspaceOf(provider)
			if code := f.deliver(t, provider, captureHead); code != http.StatusOK {
				t.Fatalf("the first delivery answered %d", code)
			}
			pool := poolUnderTest(t, 1)
			f.captureOnPool(pool)
			var code int
			withinPool(t, pool, 10*time.Second, func() { code = f.deliver(t, provider, captureNext) })
			if code != http.StatusOK {
				t.Fatalf("the second delivery answered %d", code)
			}
			f.assertSuperseded(t, ws, true)
		})
	}

	// Regression check: a policy change committed while a fallback capture waits for the workspace
	// lock is seen, even when sessions default to REPEATABLE READ.
	t.Run("fallback sees a policy change committed while the capture waits", func(t *testing.T) {
		f := setupCapture(t)
		ws := f.wsApp
		if code := f.deliver(t, "github", captureHead); code != http.StatusOK {
			t.Fatalf("the first delivery answered %d", code)
		}
		f.setSpeculativePolicy(t, true)
		pool := poolUnderTestWith(t, 2, "default_transaction_isolation=repeatable read")
		var isolation string
		if err := pool.Raw("SHOW default_transaction_isolation").Scan(&isolation).Error; err != nil || isolation != "repeatable read" {
			t.Fatalf("the pool under test defaults to %q (%v), want repeatable read", isolation, err)
		}
		f.captureOnPool(pool)
		f.handler.prWorkspacesLoaded = unloadOrganizations

		blocker := f.db.Begin()
		if err := blocker.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "capture:"+ws.ID).Error; err != nil {
			t.Fatal(err)
		}
		done := make(chan int, 1)
		go func() { done <- f.deliver(t, "github", captureNext) }()
		deadline := time.Now().Add(10 * time.Second)
		for captureLockWaiters(t, f.db, ws.ID) < 1 {
			if time.Now().After(deadline) {
				blocker.Rollback()
				t.Fatal("the capture never waited for the workspace lock")
			}
			time.Sleep(10 * time.Millisecond)
		}
		f.setSpeculativePolicy(t, false)
		if err := blocker.Commit().Error; err != nil {
			t.Fatal(err)
		}
		if code := <-done; code != http.StatusOK {
			t.Fatalf("the second delivery answered %d", code)
		}
		f.assertSuperseded(t, ws, false)
	})

	// A database error in the fallback lookup fails the capture: nothing is created and the earlier
	// run stays pending. The error is injected on the pool under test's reads of workspaces, after
	// the delivery has loaded them, rather than by locking the table on the shared database.
	t.Run("failed fallback rolls the capture back", func(t *testing.T) {
		f := setupCapture(t)
		ws := f.wsApp
		if code := f.deliver(t, "github", captureHead); code != http.StatusOK {
			t.Fatalf("the first delivery answered %d", code)
		}
		f.setSpeculativePolicy(t, true)
		pool := poolUnderTest(t, 2)
		f.captureOnPool(pool)
		// The first read of workspaces inside a transaction fails, once. With the fallback on the
		// capture transaction that read is the fallback, which comes before the version insert; a
		// fallback outside the transaction lets the capture reach its insert first.
		var inject, injected atomic.Bool
		var insertsAttempted atomic.Int32
		inTx := func(db *gorm.DB) bool { _, ok := db.Statement.ConnPool.(gorm.TxCommitter); return ok }
		if err := pool.Callback().Query().Before("gorm:query").Register("poolwaits:fail_workspaces", func(db *gorm.DB) {
			if inject.Load() && db.Statement.Table == "workspaces" && inTx(db) && injected.CompareAndSwap(false, true) {
				_ = db.AddError(errors.New("injected-1212 workspace read"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := pool.Callback().Create().Before("gorm:create").Register("poolwaits:count_versions", func(db *gorm.DB) {
			if inject.Load() && db.Statement.Table == "configuration_versions" {
				insertsAttempted.Add(1)
			}
		}); err != nil {
			t.Fatal(err)
		}
		f.handler.prWorkspacesLoaded = func(workspaces []models.Workspace) {
			unloadOrganizations(workspaces)
			inject.Store(true)
		}
		f.deliver(t, "github", captureNext)
		if !injected.Load() {
			t.Fatal("no read of workspaces ran inside the capture transaction")
		}
		if n := insertsAttempted.Load(); n != 0 {
			t.Errorf("the capture attempted %d configuration version insert(s) after its fallback failed, want it stopped at the fallback", n)
		}
		pairs := f.pairs(t, ws)
		if len(pairs) != 1 || pairs[0].run.Status != models.RunStatusPending {
			t.Fatalf("after a failed fallback the workspace has %d runs (first %v), want only the earlier one, still pending", len(pairs), pairs)
		}
		var versions int64
		f.db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ? AND commit_hash = ?", ws.ID, captureNext).Count(&versions)
		if versions != 0 {
			t.Errorf("a failed fallback left %d configuration versions, want none", versions)
		}
	})

	// The deprecated CreateCaptured still accepts no supersede callback.
	t.Run("CreateCaptured with no callback", func(t *testing.T) {
		f := setupCapture(t)
		cv := &models.ConfigurationVersion{
			WorkspaceID: f.wsApp.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs",
			CommitHash: captureHead, FetchRef: "refs/heads/main", SourceBranch: "main",
		}
		run := &models.Run{WorkspaceID: f.wsApp.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply}
		created, err := f.handler.runRepo.CreateCaptured(cv, run, nil)
		if err != nil || !created {
			t.Fatalf("CreateCaptured without a callback = created %v, err %v; want the pair created", created, err)
		}
	})
}
