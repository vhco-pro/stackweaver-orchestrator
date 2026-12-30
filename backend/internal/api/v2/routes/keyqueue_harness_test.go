// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	apiroutes "github.com/michielvha/stackweaver/backend/internal/api/routes"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

const (
	// apiPoolSize is the size of the API's pool in the key queue tests.
	apiPoolSize = 10
	// settleTime is how long the tests give requests to reach a queue or a lock.
	settleTime = 20 * time.Second
)

// keyQueueFixture is the production router on a pool of apiPoolSize connections to a database of its
// own, and a second pool through which the test holds locks and watches the API's sessions.
type keyQueueFixture struct {
	api      *gorm.DB // route queries, for tests that synchronize at a specific read
	pool     *sql.DB  // the API's
	db       *gorm.DB // the test's
	router   *gin.Engine
	services *v2routes.AnsibleRouteServices
	keys     *apikey.Service
	org      *models.Organization
	held     []func() // releases the locks the test holds
	github   *vcs.GitHubAppManager
	store    storage.Client
	open     func(size int) (*gorm.DB, *sql.DB) // a pool of its own to the fixture's database
}

func newKeyQueueFixture(t *testing.T, queues v2routes.KeyQueues, github *vcs.GitHubAppManager, opts ...v2routes.Option) *keyQueueFixture {
	t.Helper()
	for _, name := range []string{"RATE_LIMIT", "AUTH_RATE_LIMIT", "WEBHOOK_RATE_LIMIT", "RUNNER_RATE_LIMIT", "JOB_RATE_LIMIT"} {
		t.Setenv(name+"_RPS", "100000")
		t.Setenv(name+"_BURST", "100000")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	gin.SetMode(gin.TestMode)

	af := audittest.New(t)
	name := af.CloneTemplate()
	f := &keyQueueFixture{github: github, store: acceptingStorage(t), open: func(size int) (*gorm.DB, *sql.DB) {
		db, err := af.Open(name, audittest.App)
		if err != nil {
			t.Fatal(err)
		}
		pool, err := db.DB()
		if err != nil {
			t.Fatal(err)
		}
		pool.SetMaxOpenConns(size)
		return db, pool
	}}
	f.db, _ = f.open(5)
	f.org = &models.Organization{ID: uuid.New(), Name: "keyqueue-" + uuid.NewString()[:8]}
	f.create(t, f.org)
	f.startAPI(queues, opts...)
	return f
}

// startAPI gives the fixture an API replica of its own pool and queues.
func (f *keyQueueFixture) startAPI(queues v2routes.KeyQueues, opts ...v2routes.Option) {
	var api *gorm.DB
	api, f.pool = f.open(apiPoolSize)
	f.api = api
	f.keys = apikey.NewService(repository.NewAPIKeyRepository(api), repository.NewOrganizationRepository(api), repository.NewProjectRepository(api), repository.NewTeamRepository(api))
	authService := auth.NewService(repository.NewUserRepository(api))
	authService.SetAPIKeyService(f.keys)
	f.router, f.services = apiroutes.SetupRoutes(api, f.pool, nil, queue.Prepared{}, authService, nil, nil, nil, f.keys, f.github, nil, nil, append([]v2routes.Option{v2routes.WithKeyQueues(queues), v2routes.WithStorage(f.store)}, opts...)...)
}

// anotherReplica returns the fixture on a second API replica over the same database.
func (f *keyQueueFixture) anotherReplica(queues v2routes.KeyQueues) *keyQueueFixture {
	other := *f
	other.held = nil
	other.startAPI(queues)
	return &other
}

// acceptingStorage opens an object store that accepts every write and holds nothing, which is
// all that the routes of these tests ask of it.
func acceptingStorage(t *testing.T) storage.Client {
	t.Helper()
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("ETag", `"accepted"`)
	}))
	t.Cleanup(store.Close)
	return openTestStorage(t, store.URL, "keyqueue")
}

// openTestStorage opens a bucket of the S3 server a test runs at url.
func openTestStorage(t *testing.T, url, bucket string) storage.Client {
	t.Helper()
	client, err := storage.NewS3Client(t.Context(), storage.S3Config{
		Endpoint: strings.TrimPrefix(url, "http://"), AccessKeyID: "test", SecretAccessKey: "test",
		Bucket: bucket, Region: "test", ForcePathStyle: true,
	})
	if err != nil {
		t.Fatalf("opening the test storage: %v", err)
	}
	return client
}

func (f *keyQueueFixture) create(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
}

// answer is a response and the marker of the request it belongs to.
type answer struct {
	marker string
	*httptest.ResponseRecorder
}

func (f *keyQueueFixture) request(method, path, token, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func (f *keyQueueFixture) serve(req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

// serveAll sends every request at once and returns a function that waits for their answers. The keys
// are the requests' markers.
func (f *keyQueueFixture) serveAll(t *testing.T, requests map[string]*http.Request) (wait func() []answer) {
	t.Helper()
	answers := make(chan answer, len(requests))
	var wg sync.WaitGroup
	for marker, req := range requests {
		wg.Go(func() { answers <- answer{marker, f.serve(req)} })
	}
	// A test that ends early must not leave requests on a closed database, nor waiting for its locks.
	t.Cleanup(func() {
		for _, release := range f.held {
			release()
		}
		wg.Wait()
	})
	return func() []answer {
		wg.Wait()
		close(answers)
		var all []answer
		for a := range answers {
			all = append(all, a)
		}
		return all
	}
}

// hold takes an advisory lock that lasts until the returned function runs or the test ends. lock is an
// SQL expression of the key.
func (f *keyQueueFixture) hold(t *testing.T, lock string, args ...any) (release func()) {
	t.Helper()
	tx := f.db.Begin()
	if err := tx.Exec("SELECT pg_advisory_xact_lock("+lock+")", args...).Error; err != nil {
		t.Fatalf("holding the lock: %v", err)
	}
	release = sync.OnceFunc(func() { _ = tx.Rollback() })
	f.held = append(f.held, release)
	t.Cleanup(release)
	return release
}

// advisoryWaits counts the sessions of the database that wait for an advisory lock.
func (f *keyQueueFixture) advisoryWaits(t *testing.T) int64 {
	t.Helper()
	return f.sessions(t, "wait_event_type = 'Lock' AND wait_event = 'advisory'")
}

// sessions counts the sessions of the database that match an SQL condition.
func (f *keyQueueFixture) sessions(t *testing.T, condition string) int64 {
	t.Helper()
	var n int64
	if err := f.db.Raw("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND " + condition).Scan(&n).Error; err != nil {
		t.Fatalf("reading the sessions: %v", err)
	}
	return n
}

// eventually waits for cond.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(settleTime); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("still waiting until %s", what)
		}
	}
}

// oneConnection asserts for a second that the API uses one connection, and that it waits for a lock.
func (f *keyQueueFixture) oneConnection(t *testing.T) {
	t.Helper()
	f.oneConnectionBut(t, 0)
}

// oneConnectionBut is oneConnection for requests that also make short statements of their own while they
// wait: others may be in use for less than brief at a time.
func (f *keyQueueFixture) oneConnectionBut(t *testing.T, brief time.Duration) {
	t.Helper()
	eventually(t, "one session waits for the lock", func() bool { return f.advisoryWaits(t) == 1 && f.pool.Stats().InUse == 1 })
	alone := time.Now()
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		inUse, waits := f.pool.Stats().InUse, f.advisoryWaits(t)
		if inUse == 1 {
			alone = time.Now()
		}
		if waits != 1 || time.Since(alone) > brief && inUse != 1 {
			t.Fatalf("the API has %d connections in use and %d sessions waiting for a lock, want one of each", inUse, waits)
		}
	}
}

// fillsThePool is the control: without the queue the same requests take the whole pool.
func (f *keyQueueFixture) fillsThePool(t *testing.T) {
	t.Helper()
	eventually(t, "the requests took the pool", func() bool {
		// Some wait for the lock, and in a longer transaction the others for the rows of the first.
		return f.pool.Stats().InUse >= apiPoolSize-1 && f.sessions(t, "wait_event_type = 'Lock'") >= apiPoolSize-1
	})
}
