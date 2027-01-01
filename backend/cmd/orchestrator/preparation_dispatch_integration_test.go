// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// preparationDispatch is a run that waits for its preparation, on the first of two customer pools of
// which each has one launcher that was heard from just now.
type preparationDispatch struct {
	db             *gorm.DB
	queue          *queue.RedisQueue
	runs           *repository.RunRepository
	workspace      *models.Workspace
	version        *models.ConfigurationVersion
	run            *models.Run
	preparation    *models.Preparation
	oldPool        uuid.UUID
	newPool        uuid.UUID
	oldLauncher    *models.Runner
	newLauncher    *models.Runner
	organizationID uuid.UUID
}

func setupPreparationDispatch(t *testing.T) *preparationDispatch {
	t.Helper()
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
	org := &models.Organization{ID: uuid.New(), Name: "prepdispatch-" + sfx}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "prepdispatch-" + sfx}
	pool := func(name string) *models.AgentPool {
		return &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: name + "-" + sfx, OrganizationScoped: true}
	}
	oldPool, newPool := pool("old"), pool("new")
	heartbeat := time.Now()
	launcher := func(p *models.AgentPool) *models.Runner {
		return &models.Runner{
			ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &p.ID, Name: p.Name, Status: models.RunnerStatusOnline,
			MaxConcurrentJobs: 1, LastHeartbeatAt: &heartbeat,
		}
	}
	oldLauncher, newLauncher := launcher(oldPool), launcher(newPool)
	workspace := &models.Workspace{ProjectID: project.ID, Name: "prepdispatch-" + sfx, ExecutionMode: "agent", AgentPoolID: &oldPool.ID}
	for _, row := range []any{org, project, oldPool, newPool, oldLauncher, newLauncher, workspace} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	version := &models.ConfigurationVersion{
		WorkspaceID: workspace.ID, Status: models.ConfigurationVersionStatusFetching,
		PreparationSettings: &models.PreparationSettings{Tool: "custom", Command: "true"},
	}
	if err := db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	queued := time.Now().Add(-time.Hour)
	run := &models.Run{
		WorkspaceID: workspace.ID, ConfigurationVersionID: &version.ID, Status: models.RunStatusPending,
		Operation: models.RunOperationPlanOnly, QueuedAt: &queued,
	}
	if err := db.Create(run).Error; err != nil {
		t.Fatal(err)
	}
	preparation := &models.Preparation{ConfigurationVersionID: &version.ID, Tool: "custom", Command: "true"}
	if err := db.Create(preparation).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.APIKey{})
		db.Where("organization_id = ?", org.ID).Delete(&models.WorkItem{})
		db.Where("organization_id = ?", org.ID).Delete(&models.UsageExecution{})
		db.Where("id = ?", preparation.ID).Delete(&models.Preparation{})
		db.Where("id = ?", run.ID).Delete(&models.Run{})
		db.Where("id = ?", version.ID).Delete(&models.ConfigurationVersion{})
		db.Where("id = ?", workspace.ID).Delete(&models.Workspace{})
		db.Where("organization_id = ?", org.ID).Delete(&models.Runner{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", project.ID).Delete(&models.Project{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})
	return &preparationDispatch{
		db: db, queue: q, runs: repository.NewRunRepository(db), workspace: workspace, version: version, run: run,
		preparation: preparation, oldPool: oldPool.ID, newPool: newPool.ID, oldLauncher: oldLauncher, newLauncher: newLauncher,
		organizationID: org.ID,
	}
}

// pass is one dispatch pass, and then the run's own step of it, which the page of a shared database
// need not reach.
func (f *preparationDispatch) pass(t *testing.T) {
	t.Helper()
	if err := processPendingRuns(t.Context(), f.db, f.queue, f.runs); err != nil {
		t.Fatal(err)
	}
	run, err := f.runs.GetByID(f.run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status == models.RunStatusPending {
		routeAndConfigure(t.Context(), f.db, f.queue.Client(), run)
	}
}

func (f *preparationDispatch) items(t *testing.T, kind string) []models.WorkItem {
	t.Helper()
	var items []models.WorkItem
	if err := f.db.Where("run_id = ? AND kind = ?", f.run.ID, kind).Find(&items).Error; err != nil {
		t.Fatal(err)
	}
	return items
}

func (f *preparationDispatch) item(t *testing.T) models.WorkItem {
	t.Helper()
	items := f.items(t, models.WorkItemConfigurationPrepare)
	if len(items) != 1 {
		t.Fatalf("%d prepare items, want one", len(items))
	}
	return items[0]
}

func (f *preparationDispatch) claim(t *testing.T) models.WorkItem {
	t.Helper()
	item := f.item(t)
	claimed, err := repository.NewWorkItemRepository(f.db).ClaimForRunner(item.ID, f.oldLauncher.ID)
	if err != nil || !claimed {
		t.Fatalf("claiming %s: %t, %v", item.ID, claimed, err)
	}
	return f.item(t)
}

func (f *preparationDispatch) movePool(t *testing.T, pool uuid.UUID) {
	t.Helper()
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace.ID).Update("agent_pool_id", pool).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *preparationDispatch) silence(t *testing.T, launcher *models.Runner) {
	t.Helper()
	if err := f.db.Model(&models.Runner{}).Where("id = ?", launcher.ID).
		Updates(map[string]any{"last_heartbeat_at": time.Now().Add(-time.Hour), "status": models.RunnerStatusOffline}).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *preparationDispatch) abandoned(t *testing.T) bool {
	t.Helper()
	runs, err := f.runs.FindAbandonedRuns(30 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(runs, func(r models.Run) bool { return r.ID == f.run.ID })
}

// A version with a preparation had its snapshot: the pass asks for no second one, and creates the
// prepare item that is missing (D2).
func TestDispatchPreparation_CreatesTheMissingItemAndNoSnapshot(t *testing.T) {
	f := setupPreparationDispatch(t)
	f.pass(t)
	f.pass(t)
	if snapshots := f.items(t, models.WorkItemConfigurationSnapshot); len(snapshots) != 0 {
		t.Errorf("%d snapshots were requested, want none", len(snapshots))
	}
	item := f.item(t)
	if item.PreparationID == nil || *item.PreparationID != f.preparation.ID || item.AgentPoolID == nil || *item.AgentPoolID != f.oldPool {
		t.Errorf("item of preparation %v on pool %v, want %s on %s", item.PreparationID, item.AgentPoolID, f.preparation.ID, f.oldPool)
	}
}

// A preparation that ended gets no new item.
func TestDispatchPreparation_AnEndedPreparationGetsNoItem(t *testing.T) {
	f := setupPreparationDispatch(t)
	if _, err := repository.NewPreparationRepository(f.db).Fail(t.Context(), f.preparation.ID, "failed"); err != nil {
		t.Fatal(err)
	}
	f.pass(t)
	if n := len(f.items(t, models.WorkItemConfigurationPrepare)) + len(f.items(t, models.WorkItemConfigurationSnapshot)); n != 0 {
		t.Errorf("%d items, want none", n)
	}
}

// The item of a run that no longer waits is canceled with its preparation, and the run keeps its
// status (D6).
// secondRun is another run that waits for the same configuration version, created after the first.
func (f *preparationDispatch) secondRun(t *testing.T) *models.Run {
	t.Helper()
	queued := time.Now().Add(-time.Minute)
	run := &models.Run{
		WorkspaceID: f.workspace.ID, ConfigurationVersionID: &f.version.ID, Status: models.RunStatusPending,
		Operation: models.RunOperationPlanOnly, QueuedAt: &queued,
	}
	if err := f.db.Create(run).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("run_id = ?", run.ID).Delete(&models.WorkItem{})
		f.db.Where("id = ?", run.ID).Delete(&models.Run{})
	})
	return run
}

func TestDispatchPreparation_CancelsTheItemOfAnEndedRun(t *testing.T) {
	for _, tt := range []struct{ claimed, shared bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		t.Run(fmt.Sprintf("claimed %t, shared %t", tt.claimed, tt.shared), func(t *testing.T) {
			f := setupPreparationDispatch(t)
			f.pass(t)
			var other *models.Run
			if tt.shared {
				other = f.secondRun(t)
			}
			if tt.claimed {
				f.claim(t)
				if err := f.db.Model(&models.Preparation{}).Where("id = ?", f.preparation.ID).
					Update("status", models.PreparationStatusRunning).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := f.db.Model(&models.Run{}).Where("id = ?", f.run.ID).Update("status", models.RunStatusDiscarded).Error; err != nil {
				t.Fatal(err)
			}
			f.pass(t)
			item := f.item(t)
			var p models.Preparation
			var run models.Run
			if err := f.db.Take(&p, "id = ?", f.preparation.ID).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Take(&run, "id = ?", f.run.ID).Error; err != nil {
				t.Fatal(err)
			}
			wantPreparation := models.PreparationStatusCanceled
			if tt.shared {
				wantPreparation = models.PreparationStatusPending
				if tt.claimed {
					wantPreparation = models.PreparationStatusRunning
				}
			}
			if item.Status != models.WorkItemStatusCanceled || p.Status != wantPreparation || run.Status != models.RunStatusDiscarded {
				t.Errorf("item %s, preparation %s, run %s; want preparation %s", item.Status, p.Status, run.Status, wantPreparation)
			}
			if tt.shared {
				// The preparation goes on for the run that still waits, in an item of its own.
				f.run = other
				f.pass(t)
				if next := f.item(t); next.Status != models.WorkItemStatusPending {
					t.Errorf("the item of the waiting run is %s, want pending", next.Status)
				}
			}
		})
	}
}

// A waiting item gets its run's pool on every pass, also when the run has that pool already (D6).
func TestDispatchPreparation_AWaitingItemFollowsItsRunsPool(t *testing.T) {
	f := setupPreparationDispatch(t)
	f.pass(t)
	f.movePool(t, f.newPool)
	// The run was stamped with the new pool by another writer, and the item was not.
	if err := f.db.Model(&models.Run{}).Where("id = ?", f.run.ID).
		Updates(map[string]any{"agent_pool_id": f.newPool, "agent_pool_source": models.AgentPoolSourceWorkspace}).Error; err != nil {
		t.Fatal(err)
	}
	f.pass(t)
	item := f.item(t)
	if item.AgentPoolID == nil || *item.AgentPoolID != f.newPool || item.AgentPoolSource == nil || *item.AgentPoolSource != models.AgentPoolSourceWorkspace {
		t.Errorf("item on pool %v (%v), want %s", item.AgentPoolID, item.AgentPoolSource, f.newPool)
	}
}

// A claimed item finishes where it runs. When its launcher is then lost it waits with its old pool,
// and the next pass moves it (D6, review finding F-03).
func TestDispatchPreparation_APoolChangeThenALostLauncher(t *testing.T) {
	f := setupPreparationDispatch(t)
	f.pass(t)
	f.claim(t)
	f.movePool(t, f.newPool)
	f.pass(t)
	if item := f.item(t); *item.AgentPoolID != f.oldPool || item.Status != models.WorkItemStatusRunning {
		t.Fatalf("a claimed item moved: pool %v, %s", item.AgentPoolID, item.Status)
	}
	f.silence(t, f.oldLauncher)
	if _, err := repository.NewRunnerRepository(f.db).ApplyLostLauncherOutcomeFor([]uuid.UUID{f.oldLauncher.ID}); err != nil {
		t.Fatal(err)
	}
	if item := f.item(t); item.Status != models.WorkItemStatusPending || *item.AgentPoolID != f.oldPool {
		t.Fatalf("after the launcher was lost: %s on pool %v", item.Status, item.AgentPoolID)
	}
	f.pass(t)
	if item := f.item(t); *item.AgentPoolID != f.newPool {
		t.Errorf("item on pool %v, want the run's %s", item.AgentPoolID, f.newPool)
	}
}

// While the item is active, the check that ends a run nothing will start looks for a launcher of the
// item's pool, and for no hosted capacity (D6).
func TestDispatchPreparation_TheAbandonedCheckLooksAtTheItemsPool(t *testing.T) {
	f := setupPreparationDispatch(t)
	f.pass(t)
	f.claim(t)
	f.movePool(t, f.newPool)
	f.silence(t, f.newLauncher)
	f.pass(t)
	if f.abandoned(t) {
		t.Error("a run whose item runs on its old pool is ended, because its new pool has no launcher")
	}
	f.silence(t, f.oldLauncher)
	// A launcher of the run's pool does not help: the item is not there.
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.newLauncher.ID).Update("last_heartbeat_at", time.Now()).Error; err != nil {
		t.Fatal(err)
	}
	if !f.abandoned(t) {
		t.Error("a run whose item's pool has no launcher is kept")
	}
}

// A preparation that waits on a pool that is deleted is not a sync: it moves to the run's next pool,
// and the sweep of deleted pools leaves it and its run alone.
func TestDispatchPreparation_ADeletedPoolMovesTheWaitingItem(t *testing.T) {
	f := setupPreparationDispatch(t)
	f.pass(t)
	f.movePool(t, f.newPool)
	if err := f.db.Where("id = ?", f.oldLauncher.ID).Delete(&models.Runner{}).Error; err != nil {
		t.Fatal(err)
	}
	pools := repository.NewAgentPoolRepository(f.db)
	if err := pools.Transaction(t.Context(), func(tx *repository.AgentPoolRepository) error { return tx.DeleteLocked(f.oldPool) }); err != nil {
		t.Fatal(err)
	}
	if err := sweepSyncsOfDeletedPools(t.Context(), f.db); err != nil {
		t.Fatal(err)
	}
	if item := f.item(t); item.Status != models.WorkItemStatusPending {
		t.Fatalf("the sweep ended the preparation: %s, %q", item.Status, item.ErrorMessage)
	}
	f.pass(t)
	run, err := f.runs.GetByID(f.run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if item := f.item(t); run.Status != models.RunStatusPending || item.AgentPoolID == nil || *item.AgentPoolID != f.newPool {
		t.Errorf("run %s %q, item on pool %v, want pending on %s", run.Status, run.ErrorMessage, item.AgentPoolID, f.newPool)
	}
}
