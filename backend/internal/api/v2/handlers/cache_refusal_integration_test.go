// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the cache refusal (audit feature 1a, AC-09): a poisoned drop records
// `cache.poisoning_refused` in its own transaction and fails closed, against a throwaway database whose
// audit tables are migrated, with the handler's database opened through a connector that can lose,
// delay or fail a commit.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestCacheRefusal

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// refusalBody is the 503 a drop answers when its refusal could not be recorded (D2).
const refusalBody = `{"errors":[{"status":"503","title":"Service Unavailable","detail":"the refusal could not be recorded"}]}`

// commit modes of dropConnector.
const (
	commitNormal int32 = iota
	// commitLost commits on the server and then returns an error.
	commitLost
	// commitLate commits on the server and returns its success only after lateBy.
	commitLate
	// commitFailBefore rolls the transaction back without sending the commit and returns an error.
	commitFailBefore
)

// dropConnector wraps the pgx connector of the handler's database. arm(mode, skip) applies mode to the
// commit after the next skip commits; failInsertInto fails an INSERT into the named table locally,
// before sending it.
type dropConnector struct {
	inner          driver.Connector
	mode           atomic.Int32
	skip           atomic.Int32
	lateBy         time.Duration
	failInsertInto atomic.Value // string
}

func (c *dropConnector) arm(mode int32, skip int32) {
	c.skip.Store(skip)
	c.mode.Store(mode)
}

// take returns the mode for the commit being made, consuming an armed mode.
func (c *dropConnector) take() int32 {
	if c.mode.Load() == commitNormal {
		return commitNormal
	}
	if c.skip.Add(-1) >= 0 {
		return commitNormal
	}
	return c.mode.Swap(commitNormal)
}

func (c *dropConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &dropConn{Conn: conn, c: c}, nil
}

func (c *dropConnector) Driver() driver.Driver { return c.inner.Driver() }

type dropConn struct {
	driver.Conn
	c *dropConnector
}

var errInjected = errors.New("injected failure")

func (dc *dropConn) local(query string) error {
	table, _ := dc.c.failInsertInto.Load().(string)
	if table != "" && strings.HasPrefix(strings.TrimSpace(query), `INSERT INTO "`+table+`"`) {
		return errInjected
	}
	return nil
}

func (dc *dropConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := dc.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &dropTx{Tx: tx, c: dc.c}, nil
}

func (dc *dropConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := dc.local(query); err != nil {
		return nil, err
	}
	return dc.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (dc *dropConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := dc.local(query); err != nil {
		return nil, err
	}
	return dc.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (dc *dropConn) ResetSession(ctx context.Context) error {
	if r, ok := dc.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

type dropTx struct {
	driver.Tx
	c *dropConnector
}

func (t *dropTx) Commit() error {
	switch t.c.take() {
	case commitFailBefore:
		_ = t.Tx.Rollback()
		return fmt.Errorf("%w: the commit was never sent", errInjected)
	case commitLost:
		if err := t.Tx.Commit(); err != nil {
			return err
		}
		return fmt.Errorf("%w: the commit's acknowledgement was lost", errInjected)
	case commitLate:
		err := t.Tx.Commit()
		time.Sleep(t.c.lateBy)
		return err
	default:
		return t.Tx.Commit()
	}
}

// cacheRefusal is one drop test's throwaway database, seeded fixture and router.
type cacheRefusal struct {
	*agentPrepFixture
	af       *audittest.Fixture
	name     string
	conn     *dropConnector
	hdb      *gorm.DB
	store    *snapshotStore
	router   *gin.Engine
	svc      *apikey.Service
	deadline chan struct{} // the next drops' deadline, when a test decides when it passes (expireAt)
}

// newCacheRefusal migrates a throwaway database, seeds the agent fixture into it, records one event on
// organization A's chain so its head exists in a chain holding rows, and serves the drop and upload
// routes from a handler whose database goes through a dropConnector. repeatableRead sets the
// database's default transaction isolation to repeatable read first.
func newCacheRefusal(t *testing.T, repeatableRead bool) *cacheRefusal {
	t.Helper()
	af := audittest.New(t)
	// A copy of the package's template, migrated once per test process (audittest.Run in TestMain).
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	if repeatableRead {
		if err := db.Exec(`ALTER DATABASE "` + name + `" SET default_transaction_isolation = 'repeatable read'`).Error; err != nil {
			t.Fatal(err)
		}
	}
	f := setupAgentPrepFixtureWith(t, db)
	c := &cacheRefusal{agentPrepFixture: f, af: af, name: name, store: newSnapshotStore()}
	c.hdb, c.conn = openDropDB(t, af, name)
	if repeatableRead {
		var iso string
		if err := c.hdb.Raw(`SHOW default_transaction_isolation`).Scan(&iso).Error; err != nil || iso != "repeatable read" {
			t.Fatalf("handler session isolation default = %q (%v), want repeatable read", iso, err)
		}
	}
	c.svc = apikey.NewService(repository.NewAPIKeyRepository(db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db:             c.hdb,
		runnerRepo:     repository.NewRunnerRepository(c.hdb),
		jobExecRepo:    repository.NewRunnerJobExecutionRepository(c.hdb),
		apiKeyService:  c.svc,
		ansibleJobRepo: repository.NewAnsibleJobRepository(c.hdb),
		playbookRepo:   repository.NewAnsiblePlaybookRepository(c.hdb),
		storageClient:  c.store,
	}
	c.router = f.router(func(authed *gin.RouterGroup) {
		authed.PUT("/cache/:kind/:sha256", middleware.RequireRunnerToken(), h.PutCacheEntry)
		authed.POST("/cache/promotions/:id/drop", middleware.RequireRunnerToken(), h.DropCachePromotion)
	})
	org := f.orgA
	if err := svcaudit.New(db).Record(context.Background(), audit.Event{
		Action: "organization.update", ResourceType: "organization", Category: audit.CategoryResource,
		OrganizationID: &org, Meta: audit.Meta{ActorType: new("system")},
	}); err != nil {
		t.Fatalf("seeding organization A's chain: %v", err)
	}
	return c
}

// openDropDB opens name as the app role through a dropConnector.
func openDropDB(t *testing.T, af *audittest.Fixture, name string) (*gorm.DB, *dropConnector) {
	t.Helper()
	dsn, err := af.DSN(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dc := &dropConnector{inner: stdlib.GetConnector(*cfg)}
	pool := sql.OpenDB(dc)
	t.Cleanup(func() { _ = pool.Close() })
	db, err := dbtest.OpenDialector(t, postgres.New(postgres.Config{Conn: pool}), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	return db, dc
}

// promotion seeds a pending promotion of runner a1 for an Ansible job (with the job) or an OpenTofu run.
func (c *cacheRefusal) promotion(t *testing.T, kind models.JobType) *models.CachePromotion {
	t.Helper()
	jobID := "run-" + uuid.NewString()[:16]
	if kind == models.JobTypeAnsibleJob {
		jobID = c.seedJob(t, nil, c.runnerA1).ID.String()
	}
	pool := c.poolA
	p := &models.CachePromotion{
		OrganizationID: c.orgA, AgentPoolID: &pool, RunnerID: c.runnerA1.ID, JobKind: string(kind), JobID: jobID,
		Entry: models.JSONB{"kind": "collection", "name": "community.general", "version": "9.4.0"}, Status: models.CachePromotionPending,
	}
	if err := c.db.Create(p).Error; err != nil {
		t.Fatal(err)
	}
	return p
}

// dropTag marks a request's context so a checkpoint hook can tell concurrent drops apart.
type dropTag struct{}

// expiringContext is a request context whose deadline passes when done is closed. A test chooses the
// moment, so no work before it, such as a new database connection on a busy host, races a clock.
type expiringContext struct {
	context.Context
	done chan struct{}
}

func (c expiringContext) Done() <-chan struct{} { return c.done }

func (c expiringContext) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// expireAt makes the deadline of the next drop pass at the given checkpoint.
func (c *cacheRefusal) expireAt(t *testing.T, checkpoint string) {
	t.Helper()
	deadline := make(chan struct{})
	c.deadline = deadline
	setDropHooks(t, time.Minute, func(ctx context.Context, stage string) {
		if stage == checkpoint {
			close(deadline)
			<-ctx.Done()
			time.Sleep(10 * time.Millisecond)
		}
	})
}

func (c *cacheRefusal) drop(t *testing.T, key string, id uuid.UUID, reason string, poisoned bool, tag string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(DropCachePromotionRequest{Reason: reason, Poisoned: poisoned})
	if err != nil {
		t.Error(err)
		return httptest.NewRecorder()
	}
	ctx := context.WithValue(context.Background(), dropTag{}, tag)
	if c.deadline != nil {
		ctx = expiringContext{ctx, c.deadline}
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v2/runner/cache/promotions/"+id.String()+"/drop", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Key", key)
	rec := httptest.NewRecorder()
	c.router.ServeHTTP(rec, req)
	return rec
}

func (c *cacheRefusal) status(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var p models.CachePromotion
	if err := c.db.First(&p, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "deleted"
		}
		t.Fatal(err)
	}
	return p.Status
}

func (c *cacheRefusal) refusals(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := c.db.Raw(`SELECT count(*) FROM audit_logs WHERE action = 'cache.poisoning_refused' AND organization_id = ?`, c.orgA).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func (c *cacheRefusal) jobEvents(t *testing.T, p *models.CachePromotion) int64 {
	t.Helper()
	if p.JobKind != string(models.JobTypeAnsibleJob) {
		return 0
	}
	var n int64
	if err := c.db.Model(&models.AnsibleJobEvent{}).Where("job_id = ? AND event = ?", p.JobID, "cache_entry_dropped").Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// expect checks a drop's promotion status, refusal count and job event count.
func (c *cacheRefusal) expect(t *testing.T, label string, p *models.CachePromotion, status string, refusals, events int64) {
	t.Helper()
	if got := c.status(t, p.ID); got != status {
		t.Errorf("%s: promotion %s, want %s", label, got, status)
	}
	if got := c.refusals(t); got != refusals {
		t.Errorf("%s: %d refusals, want %d", label, got, refusals)
	}
	if got := c.jobEvents(t, p); got != events {
		t.Errorf("%s: %d job events, want %d", label, got, events)
	}
}

// headScope is organization A's chain scope.
func (c *cacheRefusal) headScope() string { return "org:" + c.orgA.String() }

func (c *cacheRefusal) headCount(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := c.db.Raw(`SELECT count(*) FROM audit_chain_heads WHERE chain_scope = ?`, c.headScope()).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// captureStdout runs fn with the logger writing to a pipe and returns what it wrote.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	logger.Init("")
	done := make(chan string)
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, r)
		done <- b.String()
	}()
	defer func() {
		os.Stdout = stdout
		logger.Init("")
	}()
	fn()
	os.Stdout = stdout
	logger.Init("")
	_ = w.Close()
	return <-done
}

// setDropHooks installs a checkpoint hook and a deadline for the test.
func setDropHooks(t *testing.T, timeout time.Duration, hook func(ctx context.Context, stage string)) {
	t.Helper()
	prevTimeout, prevHook := dropTimeout, dropCheckpoint
	dropTimeout, dropCheckpoint = timeout, hook
	t.Cleanup(func() { dropTimeout, dropCheckpoint = prevTimeout, prevHook })
}

const poisonReason = "the source's tarball hashes to aaaa, the server's artifact.sha256 is bbbb"

func TestCacheRefusalRecordsOnTheJobsPool(t *testing.T) {
	c := newCacheRefusal(t, false)

	// An Ansible job: one refusal on the pool, the reason code alone, and one event on the job.
	p := c.promotion(t, models.JobTypeAnsibleJob)
	if rec := c.drop(t, "a2", p.ID, poisonReason, true, ""); rec.Code != http.StatusForbidden {
		t.Errorf("another launcher dropping the promotion: %d, want 403", rec.Code)
	}
	if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusOK || rec.Body.String() != `{"status":"dropped"}` {
		t.Fatalf("drop: %d %s", rec.Code, rec.Body.String())
	}
	c.expect(t, "poisoned Ansible drop", p, models.CachePromotionDropped, 1, 1)
	var row struct {
		ResourceType, ActorType, AuthMethod, TokenKind, ActorDisplay, Category, Reason string
		ResourceID                                                                     *string
		UserID                                                                         *string
		Details                                                                        string
	}
	if err := c.db.Raw(`SELECT resource_type, actor_type, auth_method, token_kind, actor_display, category, reason, resource_id, user_id::text, details::text
		FROM audit_logs WHERE action = 'cache.poisoning_refused'`).Row().Scan(&row.ResourceType, &row.ActorType, &row.AuthMethod, &row.TokenKind,
		&row.ActorDisplay, &row.Category, &row.Reason, &row.ResourceID, &row.UserID, &row.Details); err != nil {
		t.Fatal(err)
	}
	if row.ResourceType != "agent_pool" || row.ResourceID == nil || *row.ResourceID != c.poolA.String() || row.ActorType != "launcher" ||
		row.AuthMethod != "runner" || row.TokenKind != "runner" || row.ActorDisplay != c.runnerA1.Name || row.Category != "system" ||
		row.Reason != "cache_poisoned" || row.UserID != nil {
		t.Errorf("refusal row = %+v", row)
	}
	var details map[string]any
	if err := json.Unmarshal([]byte(row.Details), &details); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"job_kind": "ansible_job", "job_id": p.JobID, "kind": "collection", "name": "community.general", "version": "9.4.0", "runner_id": c.runnerA1.ID.String()}
	if fmt.Sprint(details) != fmt.Sprint(want) || strings.Contains(row.Details, "tarball") {
		t.Errorf("refusal details = %s, want %v and never the launcher's text", row.Details, want)
	}

	// An OpenTofu run: one more refusal and no job event.
	tofu := c.promotion(t, models.JobTypeTofuRun)
	if rec := c.drop(t, "a1", tofu.ID, poisonReason, true, ""); rec.Code != http.StatusOK {
		t.Fatalf("tofu drop: %d %s", rec.Code, rec.Body.String())
	}
	c.expect(t, "poisoned OpenTofu drop", tofu, models.CachePromotionDropped, 2, 0)

	// A drop that is not poisoned records nothing.
	plain := c.promotion(t, models.JobTypeAnsibleJob)
	if rec := c.drop(t, "a1", plain.ID, "the source is unreachable", false, ""); rec.Code != http.StatusOK {
		t.Fatalf("plain drop: %d %s", rec.Code, rec.Body.String())
	}
	c.expect(t, "drop that is not poisoned", plain, models.CachePromotionDropped, 2, 0)

	// Two concurrent poisoned drops: both answer 200 and one refusal is recorded.
	both := c.promotion(t, models.JobTypeAnsibleJob)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Go(func() { codes[i] = c.drop(t, "a1", both.ID, poisonReason, true, "").Code })
	}
	wg.Wait()
	if codes[0] != http.StatusOK || codes[1] != http.StatusOK {
		t.Errorf("concurrent drops: %v, want both 200", codes)
	}
	c.expect(t, "two concurrent drops", both, models.CachePromotionDropped, 3, 1)

	// A drop after an upload settled the promotion answers its status and records nothing.
	settled := c.promotion(t, models.JobTypeAnsibleJob)
	body := []byte("community.general 9.4.0 tarball")
	q := url.Values{"name": {"community.general"}, "version": {"9.4.0"}, "promotion": {settled.ID.String()}}
	if rec := cacheDo(t, c.router, "a1", http.MethodPut, cachePath("collection", sha256Hex(body), q), body); rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.drop(t, "a1", settled.ID, poisonReason, true, ""); rec.Code != http.StatusOK || rec.Body.String() != `{"status":"promoted"}` {
		t.Errorf("drop after the upload: %d %s", rec.Code, rec.Body.String())
	}
	c.expect(t, "drop after an upload", settled, models.CachePromotionPromoted, 3, 0)

	// An upload under a dropped promotion is refused and stores nothing; the promotion stays dropped.
	fresh := []byte("community.general 9.4.0, another tarball")
	objects := c.objects(t)
	if rec := cacheDo(t, c.router, "a1", http.MethodPut, cachePath("collection", sha256Hex(fresh), url.Values{"name": {"community.general"}, "version": {"9.4.0"}, "promotion": {p.ID.String()}}), fresh); rec.Code != http.StatusForbidden {
		t.Errorf("upload after the drop: %d %s, want 403", rec.Code, rec.Body.String())
	}
	var entries int64
	c.db.Model(&models.CacheEntry{}).Where("organization_id = ?", c.orgA).Count(&entries)
	if entries != 1 || c.objects(t) != objects {
		t.Errorf("%d cache rows and %d new objects after the refused upload, want 1 and none", entries, c.objects(t)-objects)
	}
	if got := c.status(t, p.ID); got != models.CachePromotionDropped {
		t.Errorf("the dropped promotion is %s after the upload", got)
	}
}

func TestCacheRefusalReasonAtByteLimit(t *testing.T) {
	c := newCacheRefusal(t, false)
	p := c.promotion(t, models.JobTypeAnsibleJob)
	wantReason := strings.Repeat("a", 3998) + "é"
	if rec := c.drop(t, "a1", p.ID, wantReason+"discarded", true, ""); rec.Code != http.StatusOK || rec.Body.String() != `{"status":"dropped"}` {
		t.Fatalf("drop: %d %s, want 200 dropped", rec.Code, rec.Body.String())
	}
	var stored models.CachePromotion
	if err := c.db.First(&stored, "id = ?", p.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Reason != wantReason {
		t.Errorf("the stored reason has %d bytes, want the exact 4000-byte prefix", len(stored.Reason))
	}
	var events []models.AnsibleJobEvent
	if err := c.db.Where("job_id = ? AND event = ?", p.JobID, "cache_entry_dropped").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("the Ansible job has %d cache drop events, want 1", len(events))
	}
	wantStderr := "The verified cache refused collection community.general 9.4.0: " + wantReason + "\n"
	if events[0].Stderr != wantStderr {
		t.Errorf("the job event has %d stderr bytes, want %d with the exact 4000-byte reason prefix", len(events[0].Stderr), len(wantStderr))
	}
}

func TestCacheRefusalFailsClosed(t *testing.T) {
	c := newCacheRefusal(t, false)

	// The organization's head row is removed, so the chain trigger raises: 503, the rollback, no job
	// event and the log line.
	before := c.headCount(t)
	if err := audittest.Corrupt(c.af, c.name, `DELETE FROM public.audit_chain_heads WHERE chain_scope = '`+c.headScope()+`'`); err != nil {
		t.Fatal(err)
	}
	if removed := before - c.headCount(t); removed != 1 {
		t.Fatalf("%d head rows removed, want 1", removed)
	}
	org := c.orgA
	if err := audittest.InsertEvent(c.af, c.name, "public", audittest.App, audittest.EventRow{Action: "probe", ResourceType: "organization", Category: "resource", OrganizationID: &org}); err == nil {
		t.Fatal("a direct insert into the chain whose head is gone succeeded")
	}
	p := c.promotion(t, models.JobTypeAnsibleJob)
	var rec *httptest.ResponseRecorder
	out := captureStdout(t, func() { rec = c.drop(t, "a1", p.ID, poisonReason, true, "") })
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != refusalBody {
		t.Errorf("failed record: %d %s, want 503 %s", rec.Code, rec.Body.String(), refusalBody)
	}
	if !strings.Contains(out, "audit write failed: cache.poisoning_refused:") {
		t.Errorf("no audit write failure logged: %q", out)
	}
	c.expect(t, "failed record", p, models.CachePromotionPending, 0, 0)
}

// TestCacheRefusalDeadline passes the drop's deadline at each checkpoint, once with the stage returning
// the deadline error and once with the stage succeeding after it passed.
func TestCacheRefusalDeadline(t *testing.T) {
	c := newCacheRefusal(t, false)

	// A stage returns the deadline error when the deadline passes just before it starts, and succeeds
	// after the deadline when it passes at the stage's own checkpoint.
	cases := []struct {
		name    string
		stage   string // the stage the log line names
		waitAt  string // the checkpoint that waits out the deadline
		settled bool   // the promotion is promoted first, so the update changes no row
	}{
		{name: "lookup returns the deadline error", stage: "lookup", waitAt: "lookup:start"},
		{name: "lookup succeeds after the deadline", stage: "lookup", waitAt: "lookup"},
		{name: "begin returns the deadline error", stage: "begin", waitAt: "begin:start"},
		{name: "begin succeeds after the deadline", stage: "begin", waitAt: "begin"},
		{name: "update returns the deadline error", stage: "update", waitAt: "update:start"},
		{name: "update succeeds after the deadline", stage: "update", waitAt: "update"},
		{name: "record returns the deadline error", stage: "record", waitAt: "record:start"},
		{name: "record succeeds after the deadline", stage: "record", waitAt: "record"},
		{name: "reread returns the deadline error", stage: "reread", waitAt: "reread:start", settled: true},
		{name: "reread succeeds after the deadline", stage: "reread", waitAt: "reread", settled: true},
		{name: "the rollback after the reread crosses the deadline", stage: "rollback", waitAt: "rollback", settled: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := c.promotion(t, models.JobTypeAnsibleJob)
			status := models.CachePromotionPending
			if tc.settled {
				status = models.CachePromotionPromoted
				c.db.Model(p).Update("status", status)
			}
			c.expireAt(t, tc.waitAt)
			var rec *httptest.ResponseRecorder
			out := captureStdout(t, func() { rec = c.drop(t, "a1", p.ID, poisonReason, true, "") })
			if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != refusalBody {
				t.Errorf("%d %s, want 503 %s", rec.Code, rec.Body.String(), refusalBody)
			}
			if want := "audit write failed: cache.poisoning_refused (" + tc.stage + ")"; !strings.Contains(out, want) {
				t.Errorf("log %q does not contain %q", out, want)
			}
			c.expect(t, tc.name, p, status, 0, 0)
		})
	}

	// A reason whose 4000-byte cut splits a character is invalid UTF-8: the update fails. With the
	// deadline passed at the update checkpoint the drop answers 503, with a live context 500, and
	// nothing is recorded either way.
	invalid := strings.Repeat("a", 3999) + "é"
	p := c.promotion(t, models.JobTypeAnsibleJob)
	c.expireAt(t, "update")
	var rec *httptest.ResponseRecorder
	out := captureStdout(t, func() { rec = c.drop(t, "a1", p.ID, invalid, true, "") })
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(out, "cache.poisoning_refused (update)") {
		t.Errorf("invalid reason after the deadline: %d %s, log %q", rec.Code, rec.Body.String(), out)
	}
	// The rollback after the failed update crosses the deadline: 503, not the 500 a live request gets.
	c.expireAt(t, "rollback")
	out = captureStdout(t, func() { rec = c.drop(t, "a1", p.ID, invalid, true, "") })
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(out, "cache.poisoning_refused (rollback)") {
		t.Errorf("invalid reason whose rollback crosses the deadline: %d %s, log %q", rec.Code, rec.Body.String(), out)
	}
	setDropHooks(t, 10*time.Second, nil)
	c.deadline = nil
	if rec := c.drop(t, "a1", p.ID, invalid, true, ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("invalid reason with a live context: %d %s, want 500", rec.Code, rec.Body.String())
	}
	c.expect(t, "invalid reason", p, models.CachePromotionPending, 0, 0)
	if err := c.db.First(p, "id = ?", p.ID).Error; err != nil {
		t.Fatal(err)
	}
	if p.Reason != "" {
		t.Errorf("the split character left a stored reason of %d bytes, want empty", len(p.Reason))
	}
}

// TestCacheRefusalRowLock holds the promotion row while two drops wait on it: the first passes its
// deadline and answers 503, the second settles the promotion and alone records the refusal.
func TestCacheRefusalRowLock(t *testing.T) {
	c := newCacheRefusal(t, false)
	setDropHooks(t, 2*time.Second, nil)
	p := c.promotion(t, models.JobTypeAnsibleJob)
	lock := c.db.Begin()
	if err := lock.Exec(`SELECT id FROM cache_promotions WHERE id = ? FOR UPDATE`, p.ID).Error; err != nil {
		t.Fatal(err)
	}
	var first, second *httptest.ResponseRecorder
	out := captureStdout(t, func() {
		firstDone := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() { first = c.drop(t, "a1", p.ID, poisonReason, true, "first"); close(firstDone) })
		time.Sleep(time.Second)
		wg.Go(func() { second = c.drop(t, "a1", p.ID, poisonReason, true, "second") })
		<-firstDone
		lock.Rollback()
		wg.Wait()
	})
	if first.Code != http.StatusServiceUnavailable || first.Body.String() != refusalBody {
		t.Errorf("first drop: %d %s, want 503", first.Code, first.Body.String())
	}
	if !strings.Contains(out, "cache.poisoning_refused (update)") {
		t.Errorf("the first drop's deadline was not logged at the update: %q", out)
	}
	if second.Code != http.StatusOK || second.Body.String() != `{"status":"dropped"}` {
		t.Errorf("second drop: %d %s, want 200 dropped", second.Code, second.Body.String())
	}
	c.expect(t, "row lock", p, models.CachePromotionDropped, 1, 1)
}

// TestCacheRefusalJanitor drops a promotion the janitor deleted before the lookup, and one deleted
// between a zero-row update and the reread.
func TestCacheRefusalJanitor(t *testing.T) {
	c := newCacheRefusal(t, false)
	gone := c.promotion(t, models.JobTypeAnsibleJob)
	c.db.Delete(&models.CachePromotion{}, "id = ?", gone.ID)
	if rec := c.drop(t, "a1", gone.ID, poisonReason, true, ""); rec.Code != http.StatusNotFound {
		t.Errorf("deleted before the lookup: %d, want 404", rec.Code)
	}
	c.expect(t, "deleted before the lookup", gone, "deleted", 0, 0)

	late := c.promotion(t, models.JobTypeAnsibleJob)
	c.db.Model(late).Update("status", models.CachePromotionPromoted)
	setDropHooks(t, 10*time.Second, func(_ context.Context, stage string) {
		if stage == "update" {
			c.db.Delete(&models.CachePromotion{}, "id = ?", late.ID)
		}
	})
	if rec := c.drop(t, "a1", late.ID, poisonReason, true, ""); rec.Code != http.StatusNotFound {
		t.Errorf("deleted before the reread: %d %s, want 404", rec.Code, rec.Body.String())
	}
	c.expect(t, "deleted before the reread", late, "deleted", 0, 0)
}

// TestCacheRefusalCommit drives the drop's commit and the job event's through the connector.
func TestCacheRefusalCommit(t *testing.T) {
	c := newCacheRefusal(t, false)
	setDropHooks(t, time.Second, nil)

	t.Run("acknowledgement lost after the commit was sent", func(t *testing.T) {
		p := c.promotion(t, models.JobTypeAnsibleJob)
		base := c.refusals(t)
		c.conn.arm(commitLost, 0)
		var rec *httptest.ResponseRecorder
		out := captureStdout(t, func() { rec = c.drop(t, "a1", p.ID, poisonReason, true, "") })
		if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != refusalBody || !strings.Contains(out, "cache.poisoning_refused (commit)") {
			t.Errorf("uncertain commit: %d %s, log %q", rec.Code, rec.Body.String(), out)
		}
		c.expect(t, "uncertain commit", p, models.CachePromotionDropped, base+1, 0)
		if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusOK || rec.Body.String() != `{"status":"dropped"}` {
			t.Errorf("resend: %d %s", rec.Code, rec.Body.String())
		}
		c.expect(t, "resend after the uncertain commit", p, models.CachePromotionDropped, base+1, 0)
	})

	t.Run("success returned after the deadline", func(t *testing.T) {
		p := c.promotion(t, models.JobTypeAnsibleJob)
		base := c.refusals(t)
		c.conn.lateBy = 1200 * time.Millisecond
		c.conn.arm(commitLate, 0)
		if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusOK || rec.Body.String() != `{"status":"dropped"}` {
			t.Errorf("late commit: %d %s, want 200", rec.Code, rec.Body.String())
		}
		c.expect(t, "late commit", p, models.CachePromotionDropped, base+1, 1)
	})

	t.Run("commit failed before it was sent", func(t *testing.T) {
		p := c.promotion(t, models.JobTypeAnsibleJob)
		base := c.refusals(t)
		c.conn.arm(commitFailBefore, 0)
		if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusServiceUnavailable || rec.Body.String() != refusalBody {
			t.Errorf("failed commit: %d %s, want 503", rec.Code, rec.Body.String())
		}
		c.expect(t, "failed commit", p, models.CachePromotionPending, base, 0)
		if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusOK {
			t.Errorf("resend: %d %s", rec.Code, rec.Body.String())
		}
		c.expect(t, "resend after the failed commit", p, models.CachePromotionDropped, base+1, 1)
	})

	t.Run("job event acknowledgement lost", func(t *testing.T) {
		p := c.promotion(t, models.JobTypeAnsibleJob)
		base := c.refusals(t)
		c.conn.arm(commitLost, 1)
		var rec *httptest.ResponseRecorder
		out := captureStdout(t, func() { rec = c.drop(t, "a1", p.ID, poisonReason, true, "") })
		if rec.Code != http.StatusOK || !strings.Contains(out, "Recording the refused cache entry on job") {
			t.Errorf("job event with a lost acknowledgement: %d, log %q", rec.Code, out)
		}
		c.expect(t, "job event acknowledgement lost", p, models.CachePromotionDropped, base+1, 1)
		if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusOK {
			t.Errorf("resend: %d", rec.Code)
		}
		c.expect(t, "resend after the lost job event acknowledgement", p, models.CachePromotionDropped, base+1, 1)
	})

	t.Run("job event fails", func(t *testing.T) {
		p := c.promotion(t, models.JobTypeAnsibleJob)
		base := c.refusals(t)
		c.conn.failInsertInto.Store("ansible_job_events")
		var rec *httptest.ResponseRecorder
		out := captureStdout(t, func() { rec = c.drop(t, "a1", p.ID, poisonReason, true, "") })
		c.conn.failInsertInto.Store("")
		if rec.Code != http.StatusOK || !strings.Contains(out, "Recording the refused cache entry on job") {
			t.Errorf("failed job event: %d, log %q", rec.Code, out)
		}
		c.expect(t, "failed job event", p, models.CachePromotionDropped, base+1, 0)
		if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusOK {
			t.Errorf("resend: %d", rec.Code)
		}
		c.expect(t, "resend after the failed job event", p, models.CachePromotionDropped, base+1, 0)
	})
}

// TestCacheRefusalJobLock holds the job's advisory lock while a poisoned Ansible drop runs: the database
// stages end within 16 seconds of the transaction starting, the drop and refusal commit, the job event
// times out, and a resend adds neither a refusal nor a job event.
func TestCacheRefusalJobLock(t *testing.T) {
	c := newCacheRefusal(t, false)
	p := c.promotion(t, models.JobTypeAnsibleJob)
	jobID := uuid.MustParse(p.JobID)
	lock := c.db.Begin()
	if err := lock.Exec(`SELECT pg_advisory_xact_lock(?)`, int64(binary.BigEndian.Uint64(jobID[:8])>>1)).Error; err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	var began time.Time
	setDropHooks(t, 10*time.Second, func(_ context.Context, stage string) {
		if stage == "begin" {
			began = time.Now()
		}
	})
	var rec *httptest.ResponseRecorder
	out := captureStdout(t, func() { rec = c.drop(t, "a1", p.ID, poisonReason, true, "") })
	if elapsed := time.Since(began); elapsed > 16*time.Second {
		t.Errorf("the drop's database stages took %s after the transaction began, want at most 16s", elapsed)
	}
	if rec.Code != http.StatusOK || !strings.Contains(out, "Recording the refused cache entry on job") {
		t.Errorf("drop under the job's lock: %d %s, log %q", rec.Code, rec.Body.String(), out)
	}
	c.expect(t, "job lock", p, models.CachePromotionDropped, 1, 0)
	lock.Rollback()
	if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusOK {
		t.Errorf("resend: %d", rec.Code)
	}
	c.expect(t, "resend after the job lock", p, models.CachePromotionDropped, 1, 0)
}

// TestCacheRefusalRepeatableRead records once on a database whose default isolation is repeatable read.
func TestCacheRefusalRepeatableRead(t *testing.T) {
	c := newCacheRefusal(t, true)
	p := c.promotion(t, models.JobTypeAnsibleJob)
	if rec := c.drop(t, "a1", p.ID, poisonReason, true, ""); rec.Code != http.StatusOK {
		t.Fatalf("drop: %d %s", rec.Code, rec.Body.String())
	}
	c.expect(t, "repeatable read default", p, models.CachePromotionDropped, 1, 1)
}

func (c *cacheRefusal) objects(t *testing.T) int {
	t.Helper()
	objs, err := c.store.List(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	return len(objs)
}
