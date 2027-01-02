// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An Ansible job a release before the launchers queued carries no pool, and only the launch stamps
// one (#933, D9, AC58). The orchestrator's sweep gives such a pending job its organization's hosted
// pool, so a launcher is offered it after an upgrade instead of it waiting for ever. A job with a
// pool, and a job that is no longer pending, are left alone. A pending job whose pool was deleted
// fails, whichever setting chose the pool.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestPoollessJobSweep(t *testing.T) {
	db := setupSweepDB(t)
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "poolless-" + sfx}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "poolless-" + sfx}
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &proj.ID, Name: "poolless-" + sfx, Type: models.InventoryTypeStatic}
	customer := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "customer-" + sfx}
	for _, obj := range []any{org, proj, inv, customer} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	job := func(status models.AnsibleJobStatus, pool *uuid.UUID) *models.AnsibleJob {
		j := &models.AnsibleJob{
			ID: uuid.New(), ProjectID: proj.ID, InventoryID: inv.ID, Name: "poolless-" + uuid.NewString()[:8],
			JobType: models.AnsibleJobTypeAdHoc, Module: "ping", Status: status, AgentPoolID: pool,
		}
		if err := db.Create(j).Error; err != nil {
			t.Fatal(err)
		}
		return j
	}
	stray := job(models.AnsibleJobStatusPending, nil)
	pooled := job(models.AnsibleJobStatusPending, &customer.ID)
	done := job(models.AnsibleJobStatusSuccessful, nil)
	t.Cleanup(func() {
		db.Where("id IN ?", []uuid.UUID{stray.ID, pooled.ID, done.ID}).Delete(&models.AnsibleJob{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})

	metrics := newOrchestratorMetrics(watchdog.New(0))
	ctx := context.WithValue(t.Context(), orchestratorMetricsKey{}, metrics)
	if err := sweepPoollessJobs(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := metricstest.Scrape(t, metrics.handler).Value("stackweaver_orchestrator_work_recovered_total", "action", "poolless_job_stamped"); n < 1 {
		t.Errorf("the sweep counted %v stamped jobs, want at least the stray one", n)
	}
	hosted, _, err := repository.HostedPoolOf(db, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	pool := func(id uuid.UUID) *uuid.UUID {
		var j models.AnsibleJob
		if err := db.Select("agent_pool_id").First(&j, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return j.AgentPoolID
	}
	if p := pool(stray.ID); p == nil || *p != hosted {
		t.Errorf("the pool-less pending job has pool %v, want the hosted pool %s", p, hosted)
	}
	if p := pool(pooled.ID); p == nil || *p != customer.ID {
		t.Errorf("the job with a pool was moved to %v", p)
	}
	if p := pool(done.ID); p != nil {
		t.Errorf("the finished job was stamped with %s", *p)
	}
}

// A job that waits on a pool that is deleted fails and says to launch it again; it does not move to the
// hosted pool. That holds for each setting that chose the pool, and for a job a gate still held.
func TestPoollessJobSweep_DeletedPoolFailsItsWaitingJobs(t *testing.T) {
	db := setupSweepDB(t)
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "poolgone-" + sfx}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "poolgone-" + sfx}
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &proj.ID, Name: "poolgone-" + sfx, Type: models.InventoryTypeStatic}
	deleted := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "deleted-" + sfx}
	for _, obj := range []any{org, proj, inv, deleted} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		db.Where("project_id = ?", proj.ID).Delete(&models.AnsibleJob{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})
	now := time.Now()
	job := func(status models.AnsibleJobStatus, source models.AgentPoolSource, queued *time.Time) uuid.UUID {
		t.Helper()
		j := &models.AnsibleJob{
			ID: uuid.New(), ProjectID: proj.ID, InventoryID: inv.ID, Name: "poolgone-" + uuid.NewString()[:8], JobType: models.AnsibleJobTypeAdHoc,
			Module: "ping", Status: status, AgentPoolID: &deleted.ID, AgentPoolSource: source, QueuedAt: queued,
		}
		if err := db.Create(j).Error; err != nil {
			t.Fatal(err)
		}
		return j.ID
	}
	waiting := map[string]uuid.UUID{
		"held": job(models.AnsibleJobStatusPending, models.AgentPoolSourceJob, nil),
	}
	for _, source := range []models.AgentPoolSource{models.AgentPoolSourceJob, models.AgentPoolSourceTemplate, models.AgentPoolSourceProject, models.AgentPoolSourceOrganization} {
		waiting[string(source)] = job(models.AnsibleJobStatusPending, source, &now)
	}
	done := job(models.AnsibleJobStatusSuccessful, models.AgentPoolSourceJob, &now)
	pools := repository.NewAgentPoolRepository(db)
	if err := pools.Transaction(t.Context(), func(tx *repository.AgentPoolRepository) error { return tx.DeleteLocked(deleted.ID) }); err != nil {
		t.Fatal(err)
	}

	if err := sweepPoollessJobs(t.Context(), db, nil); err != nil {
		t.Fatal(err)
	}
	read := func(id uuid.UUID) (j models.AnsibleJob) {
		t.Helper()
		if err := db.First(&j, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return j
	}
	for name, id := range waiting {
		j := read(id)
		if j.Status != models.AnsibleJobStatusFailed || j.FinishedAt == nil || j.AgentPoolID != nil {
			t.Errorf("%s: the job is %s on pool %v, finished %v; want failed without a pool", name, j.Status, j.AgentPoolID, j.FinishedAt)
		}
		if !strings.Contains(j.ErrorMessage, "was deleted before the job started") || !strings.Contains(j.ErrorMessage, "Launch the job again") {
			t.Errorf("%s: the job says %q", name, j.ErrorMessage)
		}
	}
	if j := read(done); j.Status != models.AnsibleJobStatusSuccessful || j.ErrorMessage != "" {
		t.Errorf("the finished job is %s with %q", j.Status, j.ErrorMessage)
	}
}

// A sync that waits on a pool that is deleted fails and says to sync again, in its history and on what it
// syncs. One that a launcher holds, one of another pool and a finished one are left alone.
func TestSyncsOfDeletedPoolsSweep(t *testing.T) {
	db := setupSweepDB(t)
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "syncgone-" + sfx}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "syncgone-" + sfx}
	deleted := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "deleted-" + sfx}
	kept := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "kept-" + sfx}
	launcher := &models.Runner{ID: uuid.New(), Kind: models.RunnerKindHosted, HostedGroup: "syncgone-" + sfx, Name: "syncgone-" + sfx, Status: models.RunnerStatusOnline}
	for _, obj := range []any{org, proj, deleted, kept, launcher} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	type sync struct {
		item      *models.WorkItem
		inventory *models.AnsibleInventory
	}
	request := func(pool *models.AgentPool, status string, holder *uuid.UUID) sync {
		t.Helper()
		inv := &models.AnsibleInventory{
			ID: uuid.New(), OrganizationID: org.ID, ProjectID: &proj.ID, Name: "syncgone-" + uuid.NewString()[:8], Type: models.InventoryTypeVCS,
			LastSyncStatus: "syncing", LastSyncSequence: 1,
		}
		history := &models.AnsibleInventorySync{ID: uuid.New(), InventoryID: inv.ID, Status: models.InventorySyncStatusPending}
		item := &models.WorkItem{
			OrganizationID: org.ID, ProjectID: &proj.ID, Kind: models.WorkItemInventoryFileSync, InventoryID: &inv.ID, SyncRunID: &history.ID,
			Status: status, AgentPoolID: &pool.ID, RunnerID: holder, SyncSequence: 1,
		}
		for _, obj := range []any{inv, history, item} {
			if err := db.Create(obj).Error; err != nil {
				t.Fatalf("seeding %T: %v", obj, err)
			}
		}
		return sync{item, inv}
	}
	waiting := request(deleted, models.WorkItemStatusPending, nil)
	untouched := map[string]sync{
		"held by a launcher": request(deleted, models.WorkItemStatusRunning, &launcher.ID),
		"of another pool":    request(kept, models.WorkItemStatusPending, nil),
		"finished":           request(deleted, models.WorkItemStatusCompleted, nil),
	}
	pools := repository.NewAgentPoolRepository(db)
	if err := pools.Transaction(t.Context(), func(tx *repository.AgentPoolRepository) error { return tx.DeleteLocked(deleted.ID) }); err != nil {
		t.Fatal(err)
	}

	if err := sweepSyncsOfDeletedPools(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	read := func(s sync) (item models.WorkItem, inv models.AnsibleInventory, history models.AnsibleInventorySync) {
		t.Helper()
		if err := db.First(&item, "id = ?", s.item.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.First(&inv, "id = ?", s.inventory.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.First(&history, "id = ?", *s.item.SyncRunID).Error; err != nil {
			t.Fatal(err)
		}
		return item, inv, history
	}
	item, inv, history := read(waiting)
	if item.Status != models.WorkItemStatusFailed || item.FinishedAt == nil || !strings.Contains(item.ErrorMessage, "was deleted before the sync started") {
		t.Errorf("the waiting sync is %s, finished %v, with %q; want it failed with the reason", item.Status, item.FinishedAt, item.ErrorMessage)
	}
	if inv.LastSyncStatus != "failed" || inv.LastSyncError != item.ErrorMessage || history.Status != models.InventorySyncStatusFailed {
		t.Errorf("the inventory shows %s with %q and its history %s, want the failure", inv.LastSyncStatus, inv.LastSyncError, history.Status)
	}
	for name, s := range untouched {
		if got, inv, _ := read(s); got.Status != s.item.Status || got.ErrorMessage != "" || inv.LastSyncStatus != "syncing" {
			t.Errorf("the sync %s is %s with %q, its inventory %s; want it left alone", name, got.Status, got.ErrorMessage, inv.LastSyncStatus)
		}
	}
}
