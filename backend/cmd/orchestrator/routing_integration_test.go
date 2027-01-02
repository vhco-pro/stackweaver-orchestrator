// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The orchestrator routes runs instead of enqueuing them (#933, D9, AC50): a remote workspace's
// run is stamped with its organization's hosted pool, an agent workspace's with its pool, and
// nothing is pushed on the Redis runs list.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package main

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestProcessPendingRuns_RoutesAndEnqueuesNothing(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	mr := miniredis.RunT(t)
	host, portStr, _ := strings.Cut(mr.Addr(), ":")
	port, _ := strconv.Atoi(portStr)
	q, err := queue.NewRedisQueue(host, port, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })

	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "route-" + sfx}
	hosted := models.NewHostedPool(org.ID)
	customer := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "own", OrganizationScoped: true}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "route-" + sfx}
	// A second project whose agent-mode default is the customer pool, for a workspace that inherits it.
	defaults := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "route-default-" + sfx, DefaultExecutionMode: "agent", DefaultAgentPoolID: &customer.ID}
	remote := &models.Workspace{ProjectID: proj.ID, Name: "route-remote-" + sfx, ExecutionMode: "remote"}
	agent := &models.Workspace{ProjectID: proj.ID, Name: "route-agent-" + sfx, ExecutionMode: "agent", AgentPoolID: &customer.ID}
	inherits := &models.Workspace{ProjectID: defaults.ID, Name: "route-inherit-" + sfx}
	for _, obj := range []any{org, hosted, customer, proj, defaults, remote, agent, inherits} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	runRemote := &models.Run{WorkspaceID: remote.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	runAgent := &models.Run{WorkspaceID: agent.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	runInherit := &models.Run{WorkspaceID: inherits.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	for _, r := range []*models.Run{runRemote, runAgent, runInherit} {
		if err := db.Create(r).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		db.Where("id IN ?", []string{runRemote.ID, runAgent.ID, runInherit.ID}).Delete(&models.Run{})
		db.Where("id IN ?", []string{remote.ID, agent.ID, inherits.ID}).Delete(&models.Workspace{})
		db.Where("id IN ?", []uuid.UUID{proj.ID, defaults.ID}).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})

	// The pending list is shared with whatever else the database holds; the runs of this test are
	// among the first ten only if routed directly, so route them the way processPendingRuns does.
	runRepo := repository.NewRunRepository(db)
	metrics := newOrchestratorMetrics(watchdog.New(time.Minute))
	ctx := context.WithValue(t.Context(), orchestratorMetricsKey{}, metrics)
	for _, r := range []*models.Run{runRemote, runAgent, runInherit} {
		reloaded, err := runRepo.GetByID(r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := routeRun(ctx, db, q.Client(), reloaded); err != nil {
			t.Fatal(err)
		}
	}
	checkOrchestratorMetrics(t, metrics,
		`stackweaver_orchestrator_runs_considered_total{outcome="stamped"} 3`,
		"stackweaver_orchestrator_routing_queue_duration_seconds_count 3",
	)
	// Every object here is named after sfx.
	for _, problem := range metricstest.OrchestratorLabels(orchestratorLoops, orchestratorOperations).
		Problems(metricstest.Scrape(t, metrics.handler), nil, []string{sfx, runRemote.ID, runAgent.ID, runInherit.ID}) {
		t.Error(problem)
	}
	if err := processPendingRuns(t.Context(), db, q, runRepo); err != nil {
		t.Fatal(err)
	}
	// The setting that chose a customer pool is recorded with it, none for the hosted pool (#1276, D3).
	sources := map[*models.Run]string{runRemote: "", runAgent: models.AgentPoolSourceWorkspace, runInherit: models.AgentPoolSourceProjectDefault}
	for r, want := range map[*models.Run]uuid.UUID{runRemote: hosted.ID, runAgent: customer.ID, runInherit: customer.ID} {
		var stored models.Run
		if err := db.First(&stored, "id = ?", r.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.AgentPoolID == nil || *stored.AgentPoolID != want {
			t.Errorf("run %s routed to %v, want %s", r.ID, stored.AgentPoolID, want)
		}
		got := ""
		if stored.AgentPoolSource != nil {
			got = *stored.AgentPoolSource
		}
		if got != sources[r] {
			t.Errorf("run %s source = %q, want %q", r.ID, got, sources[r])
		}
		if stored.DispatchedAt != nil {
			t.Errorf("run %s was claimed for a queue dispatch", r.ID)
		}
	}
	if n, _ := q.Client().LLen(t.Context(), "runs").Result(); n != 0 {
		t.Errorf("%d runs enqueued on the Redis list, want none", n)
	}
}

// Two orchestrators that read a run before either wrote its pool count one change: the second finds the
// pool it would write. A run a launcher took meanwhile keeps its pool.
func TestRouteRun_CountsOneChangeOnce(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := "routetwo-" + uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: sfx}
	hosted := models.NewHostedPool(org.ID)
	customer := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "own", OrganizationScoped: true}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: sfx}
	ws := &models.Workspace{ProjectID: proj.ID, Name: sfx, ExecutionMode: "agent", AgentPoolID: &customer.ID}
	runner := &models.Runner{ID: uuid.New(), Kind: models.RunnerKindHosted, HostedGroup: sfx, Name: sfx, Status: models.RunnerStatusOnline}
	for _, obj := range []any{org, hosted, customer, proj, ws, runner} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	waiting := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly, AgentPoolID: &hosted.ID}
	taken := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly, AgentPoolID: &hosted.ID}
	for _, r := range []*models.Run{waiting, taken} {
		if err := db.Create(r).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		db.Where("id IN ?", []string{waiting.ID, taken.ID}).Delete(&models.Run{})
		db.Where("id = ?", runner.ID).Delete(&models.Runner{})
		db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})
	read := func(id string) *models.Run {
		run, err := repository.NewRunRepository(db).GetByID(id)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	first, second, beforeTheClaim := read(waiting.ID), read(waiting.ID), read(taken.ID)
	if err := db.Model(taken).Update("runner_id", runner.ID).Error; err != nil {
		t.Fatal(err)
	}

	metrics := newOrchestratorMetrics(watchdog.New(time.Minute))
	ctx := context.WithValue(t.Context(), orchestratorMetricsKey{}, metrics)
	for _, run := range []*models.Run{first, second, beforeTheClaim} {
		if err := routeRun(ctx, db, nil, run); err != nil {
			t.Fatal(err)
		}
	}
	checkOrchestratorMetrics(t, metrics,
		`stackweaver_orchestrator_runs_considered_total{outcome="stamped"} 1`,
		`stackweaver_orchestrator_runs_considered_total{outcome="unchanged"} 1`,
		`stackweaver_orchestrator_runs_considered_total{outcome="not_stamped"} 1`,
		"stackweaver_orchestrator_routing_queue_duration_seconds_count 1",
	)
	if run := read(waiting.ID); run.AgentPoolID == nil || *run.AgentPoolID != customer.ID {
		t.Errorf("the waiting run is on pool %v, want %s", run.AgentPoolID, customer.ID)
	}
	if run := read(taken.ID); run.AgentPoolID == nil || *run.AgentPoolID != hosted.ID {
		t.Errorf("the run a launcher took is on pool %v, want %s", run.AgentPoolID, hosted.ID)
	}
}

// A pending run of a VCS-backed workspace without a configuration version gets one
// configuration_snapshot work item, however often it is seen; a run with one, or of a workspace
// without VCS, gets none (#933, decision 18).
func TestRequestRunConfiguration_OneSnapshotPerRun(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "routecfg-" + sfx}
	hosted := models.NewHostedPool(org.ID)
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "routecfg-" + sfx}
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitLab, AccessToken: "unused", AccountName: "routecfg-" + sfx}
	vcsWS := &models.Workspace{ProjectID: proj.ID, Name: "routecfg-vcs-" + sfx, ExecutionMode: "remote", VCSConnectionID: &conn.ID, VCSRepository: "acme/infra", VCSBranch: "main"}
	plainWS := &models.Workspace{ProjectID: proj.ID, Name: "routecfg-plain-" + sfx, ExecutionMode: "remote"}
	for _, obj := range []any{org, hosted, proj, conn, vcsWS, plainWS} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	needs := &models.Run{WorkspaceID: vcsWS.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	plain := &models.Run{WorkspaceID: plainWS.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	for _, r := range []*models.Run{needs, plain} {
		if err := db.Create(r).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.WorkItem{})
		db.Where("id IN ?", []string{needs.ID, plain.ID}).Delete(&models.Run{})
		db.Where("workspace_id IN ?", []string{vcsWS.ID, plainWS.ID}).Delete(&models.ConfigurationVersion{})
		db.Where("id IN ?", []string{vcsWS.ID, plainWS.ID}).Delete(&models.Workspace{})
		db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})

	for range 2 {
		for _, r := range []*models.Run{needs, plain} {
			if err := requestRunConfiguration(t.Context(), db, nil, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	var items []models.WorkItem
	db.Where("organization_id = ?", org.ID).Find(&items)
	if len(items) != 1 || items[0].Kind != models.WorkItemConfigurationSnapshot || items[0].RunID == nil || *items[0].RunID != needs.ID {
		t.Errorf("work items = %+v, want one configuration snapshot of run %s", items, needs.ID)
	}
	if len(items) == 1 && (items[0].AgentPoolID == nil || *items[0].AgentPoolID != hosted.ID) {
		t.Errorf("the configuration snapshot is on pool %v, want the hosted pool", items[0].AgentPoolID)
	}
}

// Runs from before #938, or written by an older API replica during a rolling deploy, can be VCS
// runs with no configuration version, with or without a capture already waiting or running. The
// orchestrator converts each: it gives the run a fetching configuration version for its branch head
// and keeps the run's existing capture, or requests one (AC-19). A run another process converted
// first is left as it is.
func TestRequestRunConfiguration_ConvertsRunsFromBeforeTheUpgrade(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "routeup-" + sfx}
	hosted := models.NewHostedPool(org.ID)
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "routeup-" + sfx}
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitLab, AccessToken: "unused", AccountName: "routeup-" + sfx}
	ws := &models.Workspace{ProjectID: proj.ID, Name: "routeup-" + sfx, ExecutionMode: "remote", VCSConnectionID: &conn.ID, VCSRepository: "acme/infra", VCSBranch: "main"}
	for _, obj := range []any{org, hosted, proj, conn, ws} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	runs := map[string]*models.Run{}
	for _, name := range []string{"none", "pending", "running"} {
		r := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
		if err := db.Create(r).Error; err != nil {
			t.Fatal(err)
		}
		runs[name] = r
	}
	existing := map[string]*models.WorkItem{}
	for name, status := range map[string]string{"pending": models.WorkItemStatusPending, "running": models.WorkItemStatusRunning} {
		runID := runs[name].ID
		item := &models.WorkItem{
			ID: "wi-up" + sfx + name[:1], OrganizationID: org.ID, ProjectID: &proj.ID, Kind: models.WorkItemConfigurationSnapshot,
			RunID: &runID, TriggeredBy: "run", Status: status, AgentPoolID: &hosted.ID,
		}
		if err := db.Create(item).Error; err != nil {
			t.Fatal(err)
		}
		existing[name] = item
	}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.WorkItem{})
		for _, r := range runs {
			db.Where("id = ?", r.ID).Delete(&models.Run{})
		}
		db.Where("workspace_id = ?", ws.ID).Delete(&models.ConfigurationVersion{})
		db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
		db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})

	for range 2 {
		for _, r := range runs {
			if err := requestRunConfiguration(t.Context(), db, nil, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, r := range runs {
		var reloaded models.Run
		db.First(&reloaded, "id = ?", r.ID)
		if reloaded.ConfigurationVersionID == nil {
			t.Errorf("run %q was not given a configuration version", name)
			continue
		}
		var cv models.ConfigurationVersion
		db.First(&cv, "id = ?", *reloaded.ConfigurationVersionID)
		if cv.Status != models.ConfigurationVersionStatusFetching || cv.CommitHash != "" || cv.Source != "tfe-vcs" {
			t.Errorf("run %q's configuration version = status %s commit %q source %s, want fetching at the branch head", name, cv.Status, cv.CommitHash, cv.Source)
		}
		var items []models.WorkItem
		db.Where("run_id = ? AND kind = ?", r.ID, models.WorkItemConfigurationSnapshot).Find(&items)
		if len(items) != 1 {
			t.Errorf("run %q has %d captures, want 1", name, len(items))
			continue
		}
		if e, ok := existing[name]; ok && items[0].ID != e.ID {
			t.Errorf("run %q's waiting capture %s was replaced by %s", name, e.ID, items[0].ID)
		}
	}
	var cvs int64
	db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ?", ws.ID).Count(&cvs)
	if cvs != 3 {
		t.Errorf("%d configuration versions for three runs seen twice, want 3", cvs)
	}
}

// A run whose workspace is deleted between the orchestrator's read of it and the request for its capture
// is told apart from a failure, with or without a configuration version, and gets nothing (#1497).
func TestRequestRunConfiguration_WorkspaceDeletedMeanwhile(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "routegone-" + sfx}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "routegone-" + sfx}
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitLab, AccessToken: "unused", AccountName: "routegone-" + sfx}
	ws := &models.Workspace{ProjectID: proj.ID, Name: "routegone-" + sfx, ExecutionMode: "remote", VCSConnectionID: &conn.ID, VCSRepository: "acme/infra", VCSBranch: "main"}
	for _, obj := range []any{org, models.NewHostedPool(org.ID), proj, conn, ws} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.WorkItem{})
		db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})
	cv := &models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs"}
	if err := db.Create(cv).Error; err != nil {
		t.Fatal(err)
	}
	runs := map[string]*models.Run{
		"with a version":    {WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly, ConfigurationVersionID: &cv.ID},
		"without a version": {WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly},
	}
	for _, r := range runs {
		if err := db.Create(r).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := repository.NewWorkspaceRepository(db).Remove(ws.ID); err != nil {
		t.Fatal(err)
	}
	for name, r := range runs {
		if err := requestRunConfiguration(t.Context(), db, nil, r); !errors.Is(err, repository.ErrWorkItemParentGone) {
			t.Errorf("the run %s returned %v, want ErrWorkItemParentGone", name, err)
		}
	}
	var n int64
	if db.Model(&models.WorkItem{}).Where("organization_id = ?", org.ID).Count(&n); n != 0 {
		t.Errorf("%d captures were stored", n)
	}
}

// One pass serves every organization, so it waits for the delete of none (#1497): a run of an organization that
// is being deleted is left for the next pass, and the run after it gets its pool and its capture.
func TestRouteAndConfigure_WaitsForNoDelete(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	seed := func(name string) (*models.Organization, *models.Run) {
		sfx := name + "-" + uuid.NewString()[:8]
		org := &models.Organization{ID: uuid.New(), Name: sfx}
		proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: sfx}
		conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitLab, AccessToken: "unused", AccountName: sfx}
		ws := &models.Workspace{ProjectID: proj.ID, Name: sfx, ExecutionMode: "remote", VCSConnectionID: &conn.ID, VCSRepository: "acme/infra", VCSBranch: "main"}
		for _, obj := range []any{org, models.NewHostedPool(org.ID), proj, conn, ws} {
			if err := db.Create(obj).Error; err != nil {
				t.Fatal(err)
			}
		}
		run := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
		if err := db.Create(run).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := repository.NewOrganizationRepository(db).Remove(org.ID); err != nil {
				t.Errorf("removing %s: %v", sfx, err)
			}
		})
		return org, run
	}
	org, late := seed("routedel")
	_, prompt := seed("routenext")
	reload := func(id string) *models.Run {
		run, err := repository.NewRunRepository(db).GetByID(id)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	pass := func() {
		for _, r := range []*models.Run{late, prompt} {
			routeAndConfigure(t.Context(), db, nil, reload(r.ID))
		}
	}

	// The delete has every lock it takes and has not committed.
	tx := db.Begin()
	t.Cleanup(func() { tx.Rollback() })
	if _, err := repository.NewOrganizationRepository(tx).Remove(org.ID); err != nil {
		t.Fatal(err)
	}
	tries := make(chan struct{}, 1000)
	dbtest.OnStatement(t, db, "pg_try_advisory_xact_lock_shared", func(*gorm.DB) { tries <- struct{}{} })
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		pass()
	}()
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		tx.Rollback()
		<-ended
		t.Fatal("the pass waited for the delete")
	}
	if n := len(tries); n > 10 {
		t.Errorf("the pass tried %d times for the locks of two runs", n)
	}
	if run := reload(prompt.ID); run.AgentPoolID == nil || run.ConfigurationVersionID == nil {
		t.Errorf("the run of the other organization has pool %v and configuration %v, want both", run.AgentPoolID, run.ConfigurationVersionID)
	}
	tx.Rollback()
	if run := reload(late.ID); run.AgentPoolID != nil || run.ConfigurationVersionID != nil {
		t.Errorf("the run of the organization being deleted got pool %v and configuration %v", run.AgentPoolID, run.ConfigurationVersionID)
	}
	pass()
	if run := reload(late.ID); run.AgentPoolID == nil || run.ConfigurationVersionID == nil {
		t.Errorf("after the delete was rolled back the run has pool %v and configuration %v, want both", run.AgentPoolID, run.ConfigurationVersionID)
	}
}
