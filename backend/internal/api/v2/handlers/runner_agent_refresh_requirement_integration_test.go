// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job its inventory's refresh requirement stopped (#1610, AC-01) is never offered to a launcher. A
// second job, launched with the requirement off, is offered by the same heartbeat, so an empty answer
// cannot be the reason.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestRequireRefresh

//go:build integration

package handlers

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

func TestRequireRefresh_FailedJobIsNeverOffered(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.setColumns(t, &models.AnsibleInventory{}, f.inventory, map[string]any{"project_id": f.projectA, "require_refresh": true})
	src := &models.AnsibleInventorySource{
		ID: uuid.New(), InventoryID: f.inventory, Name: "required-src-" + uuid.NewString()[:8], Type: models.InventorySourceTypeCustom,
		Enabled: true, UpdateOnLaunch: true, Status: models.InventorySourceStatusNeverSynced,
	}
	if err := f.db.Create(src).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		jobs := f.db.Model(&models.AnsibleJob{}).Select("id").Where("inventory_id = ?", f.inventory)
		f.db.Where("job_id IN (?)", jobs).Delete(&models.AnsibleJobEvent{})
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleJob{})
		f.db.Where("inventory_source_id = ?", src.ID).Delete(&models.WorkItem{})
		f.db.Where("id = ?", src.ID).Delete(&models.AnsibleInventorySource{})
	})
	sourceRepo := repository.NewAnsibleInventorySourceRepository(f.db)
	jobs := ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db), repository.NewProjectRepository(f.db), nil)
	jobs.SetInventorySourceRepo(sourceRepo)
	jobs.SetWorkItems(ansible.NewWorkItemService(f.db, nil))

	// afterAFailedSync is a job held for the source's sync, after that sync failed and a release pass.
	afterAFailedSync := func() models.AnsibleJob {
		t.Helper()
		pool := f.poolA
		job, err := jobs.LaunchAdHoc(t.Context(), ansible.LaunchAdHocInput{ProjectID: f.projectA, InventoryID: f.inventory, Module: "ping", AgentPoolID: &pool})
		if err != nil {
			t.Fatalf("launching: %v", err)
		}
		if job.QueuedAt != nil || job.Status != models.AnsibleJobStatusPending {
			t.Fatalf("the launch is %s, queued %v, want held", job.Status, job.QueuedAt)
		}
		if err := sourceRepo.UpdateSyncStatus(src.ID, models.InventorySourceStatusFailed, "boom", 0); err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&models.WorkItem{}).Where("inventory_source_id = ?", src.ID).
			Updates(map[string]any{"status": models.WorkItemStatusFailed, "finished_at": time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
		jobs.ReleaseHeldJobs(t.Context())
		var after models.AnsibleJob
		if err := f.db.First(&after, "id = ?", job.ID).Error; err != nil {
			t.Fatal(err)
		}
		return after
	}
	stopped := afterAFailedSync()
	if stopped.Status != models.AnsibleJobStatusFailed || stopped.QueuedAt != nil {
		t.Fatalf("the job is %s, queued %v, want failed and never queued", stopped.Status, stopped.QueuedAt)
	}
	f.setColumns(t, &models.AnsibleInventory{}, f.inventory, map[string]any{"require_refresh": false})
	runs := afterAFailedSync()

	f.runsBothEngines(t, f.runnerA1, 4)
	offered := heartbeatFor(t, f.r, "a1", f.runnerA1.ID, 0, 4)
	if slices.Contains(offered, stopped.ID.String()) {
		t.Errorf("an idle launcher was offered the stopped job: %v", offered)
	}
	if !slices.Contains(offered, runs.ID.String()) {
		t.Errorf("an idle launcher was offered %v, want the job that may run, %s", offered, runs.ID)
	}
}
