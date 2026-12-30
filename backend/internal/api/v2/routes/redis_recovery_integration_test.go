// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/wakeup"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

func TestRedisConsumersPublishAfterStartupOutage(t *testing.T) {
	mr := miniredis.RunT(t)
	addr := mr.Addr()
	t.Setenv("REDIS_HOST", mr.Host())
	t.Setenv("REDIS_PORT", mr.Port())
	t.Setenv("REDIS_TLS", "false")
	t.Setenv("REDIS_DB", "0")
	prepared, err := queue.Prepare(queue.ConfigFromEnv())
	if err != nil {
		t.Fatal(err)
	}
	attempted := make(chan struct{})
	var first sync.Once
	mr.Server().SetPreHook(func(peer *server.Peer, _ string, _ ...string) bool {
		first.Do(func() { close(attempted) })
		peer.WriteError("LOADING Redis is loading the dataset in memory")
		return true
	})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() { cancel(); repository.SetRunWaker(nil) })
	f := newCaptureRoutesFixture(t, v2routes.NewKeyQueues(), v2routes.WithRedisConfig(prepared), v2routes.WithStartupContext(ctx))
	select {
	case <-attempted:
	case <-time.After(5 * time.Second):
		t.Fatal("the API did not attempt to connect during the startup outage")
	}
	mr.SetError("")

	observer := redis.NewClient(&redis.Options{Addr: addr})
	defer func() { _ = observer.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		subscribers, err := observer.PubSubNumSub(ctx, wakeup.Channel).Result()
		if err != nil {
			t.Fatal(err)
		}
		if subscribers[wakeup.Channel] > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the API did not subscribe to launcher wakeups")
		}
		time.Sleep(20 * time.Millisecond)
	}
	checkWake := func(t *testing.T, act func()) {
		t.Helper()
		wait, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		sub := observer.Subscribe(wait, wakeup.Channel)
		defer func() { _ = sub.Close() }()
		if _, err := sub.Receive(wait); err != nil {
			t.Fatal(err)
		}
		act()
		msg, err := sub.ReceiveMessage(wait)
		if err != nil || msg.Payload != wakeup.KeyHosted {
			t.Fatalf("launcher wakeup = %v, %v, want %q", msg, err, wakeup.KeyHosted)
		}
	}
	t.Run("run wakes an authenticated heartbeat", func(t *testing.T) {
		ws := &models.Workspace{ProjectID: f.project, Name: "redis-recovery", ExecutionMode: "remote"}
		runner := &models.Runner{
			ID: uuid.New(), Kind: models.RunnerKindHosted, Name: "redis-recovery", Status: models.RunnerStatusOnline,
			Capabilities: models.RunnerLabels{runnercontract.CapabilityJobToken},
		}
		f.create(t, ws, runner)
		_, token, err := f.keys.CreateHostedRunnerToken(runner.ID, "redis-recovery")
		if err != nil {
			t.Fatal(err)
		}

		// The second offer lookup runs after the hub registers the heartbeat. Its SQL
		// snapshot must already be taken so the new run can only arrive through a wakeup.
		var lookups atomic.Int32
		waiting := make(chan struct{})
		const callback = "test:waiting-heartbeat"
		if err := f.api.Callback().Row().After("gorm:row").Register(callback, func(db *gorm.DB) {
			if strings.Contains(db.Statement.SQL.String(), "p.max_concurrent_jobs FROM agent_pools p") && lookups.Add(1) == 2 {
				close(waiting)
			}
		}); err != nil {
			t.Fatal(err)
		}

		reqCtx, cancel := context.WithCancel(ctx)
		body, err := json.Marshal(runnercontract.HeartbeatRequest{
			RunnerID: runner.ID.String(), Status: "online", AvailableCapacity: 1, WaitSeconds: 20,
		})
		if err != nil {
			t.Fatal(err)
		}
		req := f.request(http.MethodPost, "/api/v2/runner/heartbeat", token, string(body)).WithContext(reqCtx)
		result := make(chan *httptest.ResponseRecorder, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			result <- f.serve(req)
		}()
		defer func() {
			cancel()
			<-done
			_ = f.api.Callback().Row().Remove(callback)
		}()
		select {
		case <-waiting:
		case rec := <-result:
			t.Fatalf("heartbeat answered before it waited: %d %s", rec.Code, rec.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("heartbeat did not register a wait")
		}
		run := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
		checkWake(t, func() {
			if err := repository.NewRunRepository(f.db).Create(run); err != nil {
				t.Fatal(err)
			}
		})
		select {
		case rec := <-result:
			var resp runnercontract.HeartbeatResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK ||
				len(resp.PendingJobs) != 1 || resp.PendingJobs[0].JobID != run.ID {
				t.Fatalf("heartbeat after publish = %d %s, want offer %s", rec.Code, rec.Body, run.ID)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("publish did not release the authenticated heartbeat")
		}
	})
	t.Run("run log", func(t *testing.T) {
		pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "logging"}
		ws := &models.Workspace{ProjectID: f.project, Name: "logging", ExecutionMode: "agent", AgentPoolID: &pool.ID}
		runner := &models.Runner{ID: uuid.New(), OrganizationID: &f.org.ID, AgentPoolID: &pool.ID, Name: "logging", Status: models.RunnerStatusOnline}
		f.create(t, pool, ws, runner)
		run := &models.Run{WorkspaceID: ws.ID, AgentPoolID: &pool.ID, RunnerID: &runner.ID, Attempt: 1, Status: models.RunStatusPlanning}
		f.create(t, run)
		_, token, err := f.keys.CreateJobToken(f.org.ID, &pool.ID, apikey.JobPrincipal{
			Kind: models.JobTypeTofuRun, JobID: run.ID, RunnerID: runner.ID, Attempt: run.Attempt,
		}, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		req := f.request(http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", token,
			fmt.Sprintf(`{"runner_id":%q,"output":"redis recovered","stream":"plan","offset":0}`, runner.ID))
		if got := f.serve(req); got.Code != http.StatusOK {
			t.Fatalf("output answered %d %s", got.Code, got.Body)
		}
		if got, err := mr.Get("run:logs:" + run.ID + ":plan"); err != nil || got != "\x02redis recovered\n" {
			t.Fatalf("buffered log = %q, %v", got, err)
		}
	})
	t.Run("Ansible job", func(t *testing.T) {
		inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.project, Name: "static", Type: models.InventoryTypeStatic}
		f.create(t, inventory)
		checkWake(t, func() {
			if _, err := f.services.JobService.LaunchAdHoc(t.Context(), ansible.LaunchAdHocInput{
				ProjectID: f.project, InventoryID: inventory.ID, Module: "ping",
			}); err != nil {
				t.Fatal(err)
			}
		})
	})
	for _, provider := range []string{"github", "azure-devops"} {
		t.Run(provider+" inventory work item", func(t *testing.T) {
			conn := f.conns[provider]
			inventory := &models.AnsibleInventory{
				ID: uuid.New(), OrganizationID: f.org.ID, Name: provider, Type: models.InventoryTypeVCS,
				VCSConnectionID: &conn.ID, VCSRepository: "infra/inventory", VCSBranch: "main", InventoryPath: "hosts.yml",
			}
			f.create(t, inventory)
			checkWake(t, func() {
				if got := f.serve(f.push(provider, "inventory", commitID(1))); got.Code != http.StatusOK {
					t.Fatalf("push answered %d %s", got.Code, got.Body)
				}
			})
			var count int64
			if err := f.db.Model(&models.WorkItem{}).Where("inventory_id = ?", inventory.ID).Count(&count).Error; err != nil || count != 1 {
				t.Fatalf("inventory work items = %d, want 1 (%v)", count, err)
			}
		})
	}
}
