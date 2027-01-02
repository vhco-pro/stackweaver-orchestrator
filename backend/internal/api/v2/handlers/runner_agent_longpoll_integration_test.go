// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the long-poll heartbeat (#933, D3, AC70, AC19): a heartbeat with a wait is
// held until an offer exists or the wait (capped by the API) ends, woken by a Redis publish from
// any replica, re-queries when the wait ends so a lost publish costs one interval, and holds no
// database connection while it waits.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestLongPoll

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/wakeup"
	"github.com/redis/go-redis/v9"
)

func (f *agentPrepFixture) longPollRouter(t *testing.T, maxWait time.Duration) (*gin.Engine, *redis.Client, *wakeup.Hub) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	hub := wakeup.NewHub(rdb)
	hub.Start(t.Context())
	for deadline := time.Now().Add(2 * time.Second); !hub.Subscribed(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the wakeup hub never subscribed")
		}
	}
	h := &RunnerAgentHandler{
		db: f.db, runnerRepo: repository.NewRunnerRepository(f.db), ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		apiKeyService: apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil),
	}
	h.SetWakeup(hub, rdb, maxWait)
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/heartbeat", middleware.RequireRunnerToken(), h.Heartbeat)
		authed.POST("/deregister", middleware.RequireRunnerToken(), h.Deregister)
	}), rdb, hub
}

// seedQueuedJob is a pending job of pool A that a launcher of the pool may be offered.
func (f *agentPrepFixture) seedQueuedJob(t *testing.T) *models.AnsibleJob {
	t.Helper()
	now := time.Now()
	return f.seedJobRow(t, &models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &f.poolA, QueuedAt: &now})
}

func heartbeatWithWait(t *testing.T, r *gin.Engine, key string, runner *models.Runner, wait int) (runnercontract.HeartbeatResponse, time.Duration) {
	t.Helper()
	start := time.Now()
	rec := runnerDo(t, r, key, http.MethodPost, "/api/v2/runner/heartbeat", runnercontract.HeartbeatRequest{RunnerID: runner.ID.String(), Status: "online", AvailableCapacity: 100, WaitSeconds: wait})
	took := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d (%s)", rec.Code, rec.Body.String())
	}
	var resp runnercontract.HeartbeatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp, took
}

// A publish for the pool answers a waiting heartbeat at once with the new offer (AC19).
func TestLongPoll_WokenByAPublish(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, rdb, _ := f.longPollRouter(t, 20*time.Second)

	var job *models.AnsibleJob
	go func() {
		time.Sleep(300 * time.Millisecond)
		job = f.seedQueuedJob(t)
		wakeup.Publish(t.Context(), rdb, f.poolA.String())
	}()
	resp, took := heartbeatWithWait(t, r, "a1", f.runnerA1, 15)
	if len(resp.PendingJobs) != 1 || job == nil || resp.PendingJobs[0].JobID != job.ID.String() {
		t.Fatalf("offers = %+v, want the job created while waiting", resp.PendingJobs)
	}
	if took > 3*time.Second {
		t.Errorf("the woken heartbeat took %s, want it answered on the publish", took)
	}
}

// Without a publish the heartbeat re-queries when its wait ends, so a lost wakeup costs one
// interval and the offer still arrives (AC70).
func TestLongPoll_RequeriesWhenTheWaitEnds(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _, _ := f.longPollRouter(t, 20*time.Second)

	go func() {
		time.Sleep(300 * time.Millisecond)
		f.seedQueuedJob(t) // no publish: the wakeup is lost
	}()
	resp, took := heartbeatWithWait(t, r, "a1", f.runnerA1, 2)
	if len(resp.PendingJobs) != 1 {
		t.Fatalf("offers = %+v, want the job found by the re-query at the end of the wait", resp.PendingJobs)
	}
	if took < 1500*time.Millisecond {
		t.Errorf("the heartbeat answered after %s, before its wait ended", took)
	}
}

// A drain that arrives while the launcher waits for work holds from then on: the work goes to another
// launcher of the pool, and the launcher is told.
func TestLongPoll_DrainedWhileWaiting(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, rdb, hub := f.longPollRouter(t, 20*time.Second)
	t.Cleanup(func() { f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("drain_requested_at", nil) })

	go func() {
		for deadline := time.Now().Add(5 * time.Second); hub.Waiting() != 1 && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		if err := repository.NewRunnerRepository(f.db).RequestDrain(f.runnerA1.ID); err != nil {
			t.Error(err)
		}
		f.seedQueuedJob(t)
		wakeup.Publish(t.Context(), rdb, f.poolA.String())
	}()
	if resp, _ := heartbeatWithWait(t, r, "a1", f.runnerA1, 15); len(resp.PendingJobs) != 0 || !resp.Drain {
		t.Errorf("the drained launcher got %d offers and drain %v, want none and true", len(resp.PendingJobs), resp.Drain)
	}
	if resp, _ := heartbeatWithWait(t, r, "a2", f.runnerA2, 0); len(resp.PendingJobs) != 1 {
		t.Errorf("another launcher got %d offers, want the job", len(resp.PendingJobs))
	}
}

// Work a launcher was offered and had not started goes back to the pool once it drains.
func TestHeartbeat_DrainReturnsUnstartedWork(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _, _ := f.longPollRouter(t, time.Second)
	t.Cleanup(func() { f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("drain_requested_at", nil) })
	f.seedQueuedJob(t)
	if resp, _ := heartbeatWithWait(t, r, "a1", f.runnerA1, 0); len(resp.PendingJobs) != 1 {
		t.Fatalf("offers = %+v, want the job", resp.PendingJobs)
	}
	if err := repository.NewRunnerRepository(f.db).RequestDrain(f.runnerA1.ID); err != nil {
		t.Fatal(err)
	}
	if resp, _ := heartbeatWithWait(t, r, "a1", f.runnerA1, 0); len(resp.PendingJobs) != 0 {
		t.Fatalf("offers = %+v, want none", resp.PendingJobs)
	}
	if resp, _ := heartbeatWithWait(t, r, "a2", f.runnerA2, 0); len(resp.PendingJobs) != 1 {
		t.Errorf("another launcher got %d offers, want the job", len(resp.PendingJobs))
	}
}

// Work reserved for the launcher while it waited goes back as soon as the heartbeat sees the drain.
func TestLongPoll_DrainReturnsWorkReservedDuringTheWait(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, rdb, hub := f.longPollRouter(t, 20*time.Second)
	t.Cleanup(func() { f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("drain_requested_at", nil) })

	go func() {
		for deadline := time.Now().Add(5 * time.Second); hub.Waiting() != 1 && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		job := f.seedQueuedJob(t)
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("runner_id", f.runnerA1.ID).Error; err != nil {
			t.Error(err)
		}
		if err := repository.NewRunnerRepository(f.db).RequestDrain(f.runnerA1.ID); err != nil {
			t.Error(err)
		}
		wakeup.Publish(t.Context(), rdb, f.poolA.String())
	}()
	if resp, _ := heartbeatWithWait(t, r, "a1", f.runnerA1, 15); len(resp.PendingJobs) != 0 || !resp.Drain {
		t.Fatalf("the drained launcher got %d offers and drain %v, want none and true", len(resp.PendingJobs), resp.Drain)
	}
	if resp, _ := heartbeatWithWait(t, r, "a2", f.runnerA2, 0); len(resp.PendingJobs) != 1 {
		t.Errorf("another launcher got %d offers, want the job", len(resp.PendingJobs))
	}
}

// A launcher that leaves takes no unstarted work with it.
func TestDeregister_ReturnsUnstartedWork(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _, _ := f.longPollRouter(t, time.Second)
	t.Cleanup(func() {
		f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Updates(map[string]any{"status": models.RunnerStatusOnline, "settle_after": nil})
	})
	f.seedQueuedJob(t)
	if resp, _ := heartbeatWithWait(t, r, "a1", f.runnerA1, 0); len(resp.PendingJobs) != 1 {
		t.Fatalf("offers = %+v, want the job", resp.PendingJobs)
	}
	if rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/deregister", map[string]string{"runner_id": f.runnerA1.ID.String()}); rec.Code != http.StatusOK {
		t.Fatalf("deregister: %d (%s)", rec.Code, rec.Body.String())
	}
	if resp, _ := heartbeatWithWait(t, r, "a2", f.runnerA2, 0); len(resp.PendingJobs) != 1 {
		t.Errorf("another launcher got %d offers, want the job", len(resp.PendingJobs))
	}
}

// The API caps the wait below the proxies between launcher and API (AC70).
func TestLongPoll_WaitIsCapped(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _, _ := f.longPollRouter(t, time.Second)

	resp, took := heartbeatWithWait(t, r, "a1", f.runnerA1, 600)
	if len(resp.PendingJobs) != 0 {
		t.Fatalf("offers = %+v, want none", resp.PendingJobs)
	}
	if took > 4*time.Second {
		t.Errorf("a 600 s wait was held %s, want it capped at 1 s", took)
	}
}

// A heartbeat with an offer waiting is answered at once, and one without a wait as today.
func TestLongPoll_AnOfferIsAnsweredAtOnce(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _, _ := f.longPollRouter(t, 20*time.Second)
	f.seedQueuedJob(t)
	resp, took := heartbeatWithWait(t, r, "a1", f.runnerA1, 15)
	if len(resp.PendingJobs) != 1 || took > 3*time.Second {
		t.Fatalf("offers = %+v after %s, want the waiting job at once", resp.PendingJobs, took)
	}
}

func TestLongPoll_StoresInventoryBeforeWaiting(t *testing.T) {
	f := setupAgentPrepFixture(t)
	if err := f.db.Model(f.runnerA1).Update("driver", "kubernetes").Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&models.PoolObjectReport{}, "agent_pool_id = ?", f.poolA).Error; err != nil {
			t.Errorf("cleaning up the pool's object report: %v", err)
		}
	})
	r, _, hub := f.longPollRouter(t, time.Minute)
	entry := runnercontract.InventoryEntry{Kind: "Secret", Namespace: "jobs", Name: "registry-pull", Present: true}
	body, err := json.Marshal(runnercontract.HeartbeatRequest{
		RunnerID: f.runnerA1.ID.String(), Status: "online", AvailableCapacity: 1, WaitSeconds: 60,
		Inventory: []runnercontract.InventoryEntry{entry}, InventoryAge: new(2 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v2/runner/heartbeat", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Key", "a1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.ServeHTTP(httptest.NewRecorder(), req)
	}()
	defer func() {
		cancel()
		<-done
	}()

	waitUntil(t, "the heartbeat waits for work", func() bool { return hub.Waiting() == 1 })

	var report models.PoolObjectReport
	if err := f.db.First(&report, "agent_pool_id = ?", f.poolA).Error; err != nil {
		t.Fatalf("reading the inventory snapshot while the heartbeat waits: %v", err)
	}
	if report.Kind != entry.Kind || report.Namespace != entry.Namespace || report.Name != entry.Name {
		t.Fatalf("inventory contains %s %s/%s, want %s %s/%s", report.Kind, report.Namespace, report.Name, entry.Kind, entry.Namespace, entry.Name)
	}
	var watermark models.PoolInventoryWatermark
	if err := f.db.First(&watermark, "agent_pool_id = ?", f.poolA).Error; err != nil {
		t.Fatalf("reading the inventory watermark while the heartbeat waits: %v", err)
	}
	if watermark.CollectedAt.IsZero() || !watermark.CollectedAt.Equal(report.ReportedAt) {
		t.Fatalf("watermark = %s, want the snapshot's collection time %s", watermark.CollectedAt, report.ReportedAt)
	}
	if hub.Waiting() != 1 {
		t.Fatal("the heartbeat stopped waiting before the inventory was checked")
	}
}

// A thousand held heartbeats hold no database connection: each waits on a channel, not a query
// (AC70).
//
// Every heartbeat queries the database before it registers, so on a busy host registering a
// thousand takes a while. Each waits far longer than the registration may take, and the wakeup at
// the end releases them: a short wait let the first waiters expire before the last had registered,
// and the count then never reached a thousand.
func TestLongPoll_WaitersHoldNoDatabaseConnection(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, rdb, hub := f.longPollRouter(t, 10*time.Minute)
	sqlDB, err := f.db.DB()
	if err != nil {
		t.Fatal(err)
	}

	const waiters = 1000
	var wg sync.WaitGroup
	for range waiters {
		wg.Go(func() {
			runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/heartbeat", runnercontract.HeartbeatRequest{RunnerID: f.runnerA1.ID.String(), AvailableCapacity: 100, WaitSeconds: 600})
		})
	}
	deadline := time.Now().Add(5 * time.Minute)
	for hub.Waiting() < waiters {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d heartbeats are waiting", hub.Waiting(), waiters)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A waiter registers before its second query, so give the last queries a moment to return;
	// after that a thousand held heartbeats hold no connection at all.
	inUse := sqlDB.Stats().InUse
	for settle := time.Now().Add(5 * time.Second); inUse > 0 && time.Now().Before(settle); inUse = sqlDB.Stats().InUse {
		time.Sleep(20 * time.Millisecond)
	}
	if inUse > 0 {
		t.Errorf("%d database connections in use while %d heartbeats wait, want none held by the waiters", inUse, waiters)
	}
	wakeup.Publish(t.Context(), rdb, f.poolA.String())
	wg.Wait()
}

// A held heartbeat stamps the runner again when it answers, so the monitor measures the time a
// launcher spends between requests (its claims), not that plus the wait it was held for (AC17).
// Both stamps are read back from the database, so the comparison holds in any time zone.
func TestLongPoll_TheRunnerIsSeenWhenTheWaitEnds(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _, _ := f.longPollRouter(t, 20*time.Second)
	stamp := func() time.Time {
		t.Helper()
		var runner models.Runner
		if err := f.db.First(&runner, "id = ?", f.runnerA1.ID).Error; err != nil {
			t.Fatal(err)
		}
		if runner.LastHeartbeatAt == nil {
			t.Fatal("the runner has no heartbeat")
		}
		return *runner.LastHeartbeatAt
	}

	heartbeatWithWait(t, r, "a1", f.runnerA1, 0)
	before := stamp()
	if _, took := heartbeatWithWait(t, r, "a1", f.runnerA1, 2); took < 1500*time.Millisecond {
		t.Fatalf("the heartbeat answered after %s, before its wait ended", took)
	}
	if after := stamp(); after.Sub(before) < 1500*time.Millisecond {
		t.Fatalf("last heartbeat moved %s, want it stamped when the wait ended, at least 1.5 s later", after.Sub(before))
	}
}

// A launcher that goes away during its long poll got no answer, and the metrics do not call it one: gin
// writes a 200 for the handler that returned without a status, into a connection nobody reads.
func TestLongPoll_ALostLauncherIsNotCountedAsAnswered(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _, hub := f.longPollRouter(t, 20*time.Second)
	m := metrics.New()
	srv := httptest.NewServer(m.MeasureHTTP(r))
	t.Cleanup(srv.Close)
	body, err := json.Marshal(runnercontract.HeartbeatRequest{RunnerID: f.runnerA1.ID.String(), Status: "online", AvailableCapacity: 100, WaitSeconds: 15})
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v2/runner/heartbeat", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Key", "a1")
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		if res, err := srv.Client().Do(req); err == nil {
			_ = res.Body.Close()
			t.Errorf("the heartbeat was answered %d before its launcher left", res.StatusCode)
		}
	}()
	waitUntil(t, "the heartbeat waits", func() bool { return hub.Waiting() == 1 })
	leave()
	<-gone

	var counted map[string]float64
	waitUntil(t, "the heartbeat is counted", func() bool {
		counted = map[string]float64{}
		for _, series := range metricstest.Scrape(t, m.Handler())["stackweaver_http_requests_total"].GetMetric() {
			for _, l := range series.GetLabel() {
				if l.GetName() == "code" {
					counted[l.GetValue()] += series.GetCounter().GetValue()
				}
			}
		}
		return len(counted) > 0
	})
	if want := map[string]float64{"499": 1}; !maps.Equal(counted, want) {
		t.Errorf("the requests by code are %v, want %v", counted, want)
	}
}

func waitUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not in 5s: %s", what)
		}
	}
}
