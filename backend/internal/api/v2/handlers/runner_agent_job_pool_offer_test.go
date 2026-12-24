// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job held for an update-on-launch sync is stored with its pool when the launch creates it, and
// once released it is offered only to a launcher of that pool (#1376, AC-06): a hosted launcher and
// a launcher of another pool of the same organization are not offered it, and the pool's launcher
// claims it.
//
// The release runs through JobService.ReleaseHeldJobs, the scheduler tick's own entry point. It
// releases every held job whose gate has cleared, which is what the running scheduler does to the
// same database on its next tick; it changes no other row.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is created under a
// unique name and removed by primary key (see setupAgentPrepFixture). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestJobPoolOffer

//go:build integration

package handlers

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
)

func TestJobPoolOffer_OnlyTheStoredPoolsLaunchersAreOffered(t *testing.T) {
	f := setupWorkItemRunner(t)
	sfx := uuid.NewString()[:8]

	// Project A runs its jobs on pool A by default, and its inventory has a source that syncs on
	// every launch, so a launch is held until that sync ends.
	if err := f.db.Model(&models.Project{}).Where("id = ?", f.projectA).Updates(map[string]any{
		"default_execution_mode": settings.ExecutionModeAgent, "default_agent_pool_id": f.poolA,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.inventory).Update("project_id", f.projectA).Error; err != nil {
		t.Fatal(err)
	}
	src := &models.AnsibleInventorySource{
		ID: uuid.New(), InventoryID: f.inventory, Name: "pooloffer-src-" + sfx, Type: models.InventorySourceTypeCustom,
		Enabled: true, UpdateOnLaunch: true, Status: models.InventorySourceStatusNeverSynced,
	}
	hosted := &models.Runner{
		ID: uuid.New(), Kind: models.RunnerKindHosted, HostedGroup: "pooloffer-" + sfx, Name: "pooloffer-hosted-" + sfx,
		Status: models.RunnerStatusOnline, AnsibleVersion: "2.16.0", MaxConcurrentJobs: 1,
	}
	for _, row := range []any{src, hosted} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		jobs := f.db.Model(&models.AnsibleJob{}).Select("id").Where("inventory_id = ?", f.inventory)
		f.db.Where("job_id IN (?)", jobs).Delete(&models.AnsibleJobEvent{})
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleJob{})
		f.db.Where("inventory_source_id = ?", src.ID).Delete(&models.WorkItem{})
		f.db.Where("source_id = ?", src.ID).Delete(&models.AnsibleInventorySync{})
		f.db.Where("id = ?", src.ID).Delete(&models.AnsibleInventorySource{})
		f.db.Where("id = ?", hosted.ID).Delete(&models.Runner{})
		f.db.Model(&models.Project{}).Where("id = ?", f.projectA).Updates(map[string]any{"default_execution_mode": "remote", "default_agent_pool_id": nil})
	})

	sourceRepo := repository.NewAnsibleInventorySourceRepository(f.db)
	jobs := ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db), repository.NewProjectRepository(f.db), nil)
	jobs.SetInventorySourceRepo(sourceRepo)
	jobs.SetWorkItems(ansible.NewWorkItemService(f.db, nil))

	job, err := jobs.LaunchAdHoc(t.Context(), ansible.LaunchAdHocInput{
		ProjectID: f.projectA, InventoryID: f.inventory, Module: "ping",
	})
	if err != nil {
		t.Fatalf("launching: %v", err)
	}
	if job.QueuedAt != nil {
		t.Fatal("the launch was not held for its update-on-launch sync, so the test cannot exercise the release")
	}
	if job.AgentPoolID == nil || *job.AgentPoolID != f.poolA || job.AgentPoolSource != models.AgentPoolSourceProject {
		t.Fatalf("the held job is on %v from %q, want the project's pool %s", job.AgentPoolID, job.AgentPoolSource, f.poolA)
	}

	// The sync ends the way a launcher reports it: the source's status and its work item.
	if err := sourceRepo.UpdateSyncStatus(src.ID, models.InventorySourceStatusSuccessful, "", 0); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.WorkItem{}).Where("inventory_source_id = ? AND status IN ?", src.ID,
		[]string{models.WorkItemStatusPending, models.WorkItemStatusRunning}).
		Updates(map[string]any{"status": models.WorkItemStatusCompleted, "finished_at": time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	jobs.ReleaseHeldJobs(t.Context())
	var released models.AnsibleJob
	if err := f.db.First(&released, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if released.QueuedAt == nil {
		t.Fatal("the job was not released")
	}
	if released.AgentPoolID == nil || *released.AgentPoolID != f.poolA || released.AgentPoolSource != models.AgentPoolSourceProject {
		t.Fatalf("after release the job is on %v from %q, want %s", released.AgentPoolID, released.AgentPoolSource, f.poolA)
	}

	offered := func(r *models.Runner) []string {
		ids := []string{}
		for _, o := range f.h.offers(t.Context(), r, max(r.MaxConcurrentJobs, 1)) {
			ids = append(ids, o.JobID)
		}
		return ids
	}
	if got := offered(hosted); slices.Contains(got, job.ID.String()) {
		t.Fatalf("a hosted launcher was offered the job: %v", got)
	}
	if got := offered(f.runnerA3); slices.Contains(got, job.ID.String()) {
		t.Fatalf("a launcher of another pool was offered the job: %v", got)
	}
	if got := offered(f.runnerA1); !slices.Contains(got, job.ID.String()) {
		t.Fatalf("a launcher of the job's pool was offered %v, want the job %s", got, job.ID)
	}
	if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/start",
		runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()}); rec.Code != http.StatusOK {
		t.Fatalf("the pool's launcher claiming the job: %d %s", rec.Code, rec.Body.String())
	}
	var claimed models.AnsibleJob
	if err := f.db.First(&claimed, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if claimed.RunnerID == nil || *claimed.RunnerID != f.runnerA1.ID || claimed.Status != models.AnsibleJobStatusRunning {
		t.Errorf("after the claim the job is %q on runner %v, want running on %s", claimed.Status, claimed.RunnerID, f.runnerA1.ID)
	}
}
