// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

type usageDeleteFixture struct {
	db      *gorm.DB
	org     models.Organization
	project models.Project
	runner  models.Runner
	month   time.Time
}

func newUsageDeleteFixture(t *testing.T, db *gorm.DB) *usageDeleteFixture {
	t.Helper()
	f := &usageDeleteFixture{db: db}
	f.org.Name = "usage-delete-" + uuid.NewString()
	f.create(t, &f.org)
	t.Cleanup(func() {
		if err := db.Where("organization_id = ?", f.org.ID).Delete(&models.WorkItem{}).Error; err != nil {
			t.Error(err)
		}
		if err := db.Delete(&f.org).Error; err != nil {
			t.Error(err)
		}
		if err := db.Where("name = ?", f.org.Name).Delete(&models.ReservedOrganizationName{}).Error; err != nil {
			t.Error(err)
		}
	})
	cleanupUsageExecutions(t, db, f.org.ID)
	f.project = models.Project{Name: "usage-delete", OrganizationID: f.org.ID}
	f.runner = models.Runner{Name: "usage-delete-" + uuid.NewString(), Kind: models.RunnerKindCustomer, OrganizationID: &f.org.ID}
	f.create(t, &f.project)
	f.create(t, &f.runner)
	if err := db.Raw("SELECT (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month') AT TIME ZONE 'UTC'").Row().Scan(&f.month); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *usageDeleteFixture) create(t *testing.T, row any) {
	t.Helper()
	if err := f.db.Create(row).Error; err != nil {
		t.Fatalf("creating %T: %v", row, err)
	}
}

func (f *usageDeleteFixture) record(t *testing.T, kind, workID string) {
	t.Helper()
	if err := repository.OpenUsageExecution(f.db, kind, workID, 1, f.org.ID, f.runner.ID); err != nil {
		t.Fatal(err)
	}
	if err := repository.CloseUsageExecution(f.db, []string{kind}, workID, 1); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.UsageExecution{}).
		Where("organization_id = ? AND kind = ? AND work_id = ? AND attempt = 1", f.org.ID, kind, workID).
		Updates(map[string]any{
			"started_at": gorm.Expr("CAST(? AS timestamptz) + interval '1 day'", f.month),
			"ended_at":   gorm.Expr("CAST(? AS timestamptz) + interval '1 day 65 seconds'", f.month),
		}).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *usageDeleteFixture) workspaceRun(t *testing.T) models.Run {
	t.Helper()
	workspace := models.Workspace{Name: "usage-delete", ProjectID: f.project.ID}
	f.create(t, &workspace)
	run := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPlanned, Attempt: 1}
	f.create(t, &run)
	f.record(t, models.UsageKindPlan, run.ID)
	return run
}

func (f *usageDeleteFixture) inventory(t *testing.T) models.AnsibleInventory {
	t.Helper()
	inv := models.AnsibleInventory{OrganizationID: f.org.ID, Name: "usage-delete", Type: models.InventoryTypeStatic}
	f.create(t, &inv)
	return inv
}

func (f *usageDeleteFixture) finishedJob(t *testing.T, inventory uuid.UUID, template *uuid.UUID) models.AnsibleJob {
	t.Helper()
	job := models.AnsibleJob{ProjectID: f.project.ID, InventoryID: inventory, TemplateID: template, Status: models.AnsibleJobStatusSuccessful}
	f.create(t, &job)
	return job
}

func TestUsageSummary_UnchangedByDeletes(t *testing.T) {
	db := setupAuthzTestDB(t)
	assertChanged := func(t *testing.T, removed bool, err error) {
		t.Helper()
		if err != nil || !removed {
			t.Fatalf("expected one change, got %v, %v", removed, err)
		}
	}
	assertGone := func(t *testing.T, model any, id any) {
		t.Helper()
		var count int64
		if err := db.Model(model).Where("id = ?", id).Count(&count).Error; err != nil || count != 0 {
			t.Fatalf("counting deleted %T = %d, %v", model, count, err)
		}
	}

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, f *usageDeleteFixture) func()
	}{
		{"workspace-force", func(t *testing.T, f *usageDeleteFixture) func() {
			run := f.workspaceRun(t)
			return func() {
				removed, err := repository.NewWorkspaceRepository(db).Remove(run.WorkspaceID)
				assertChanged(t, removed, err)
				assertGone(t, &models.Run{}, run.ID)
			}
		}},
		{"workspace-safe", func(t *testing.T, f *usageDeleteFixture) func() {
			run := f.workspaceRun(t)
			return func() {
				removed, err := repository.NewWorkspaceRepository(db).RemoveUnmanaged(run.WorkspaceID)
				assertChanged(t, removed, err)
				assertGone(t, &models.Run{}, run.ID)
			}
		}},
		{"project", func(t *testing.T, f *usageDeleteFixture) func() {
			item := models.WorkItem{OrganizationID: f.org.ID, ProjectID: &f.project.ID, Kind: models.WorkItemPlaybookSnapshot, Status: models.WorkItemStatusCompleted}
			f.create(t, &item)
			f.record(t, models.UsageKindSync, item.ID)
			return func() {
				removed, err := repository.NewProjectRepository(db).Remove(f.project.ID)
				assertChanged(t, removed, err)
				assertGone(t, &models.WorkItem{}, item.ID)
			}
		}},
		{"organization", func(t *testing.T, f *usageDeleteFixture) func() {
			run := f.workspaceRun(t)
			return func() {
				removed, err := repository.NewOrganizationRepository(db).Remove(f.org.ID)
				assertChanged(t, removed, err)
				assertGone(t, &models.Run{}, run.ID)
			}
		}},
		{"job-direct", func(t *testing.T, f *usageDeleteFixture) func() {
			job := f.finishedJob(t, f.inventory(t).ID, nil)
			f.record(t, models.UsageKindAnsibleJob, job.ID.String())
			return func() {
				service := ansible.NewJobService(repository.NewAnsibleJobRepository(db), nil, nil, nil, nil, nil)
				if err := service.DeleteJob(job.ID); err != nil {
					t.Fatal(err)
				}
				assertGone(t, &models.AnsibleJob{}, job.ID)
			}
		}},
		{"jobs-by-template", func(t *testing.T, f *usageDeleteFixture) func() {
			inv := f.inventory(t)
			playbook := models.AnsiblePlaybook{ProjectID: f.project.ID, Name: "usage-delete"}
			f.create(t, &playbook)
			template := models.AnsibleJobTemplate{ProjectID: f.project.ID, Name: "usage-delete", PlaybookID: playbook.ID, InventoryID: inv.ID}
			f.create(t, &template)
			job := f.finishedJob(t, inv.ID, &template.ID)
			f.record(t, models.UsageKindAnsibleJob, job.ID.String())
			return func() {
				if err := repository.NewAnsibleJobRepository(db).DeleteByTemplateID(template.ID); err != nil {
					t.Fatal(err)
				}
				assertGone(t, &models.AnsibleJob{}, job.ID)
			}
		}},
		{"job-retention", func(t *testing.T, f *usageDeleteFixture) func() {
			inv := f.inventory(t)
			job := f.finishedJob(t, inv.ID, nil)
			control := f.finishedJob(t, inv.ID, nil)
			retained := f.finishedJob(t, inv.ID, nil)
			f.record(t, models.UsageKindAnsibleJob, job.ID.String())
			if err := db.Model(&models.AnsibleJob{}).Where("id IN ?", []uuid.UUID{job.ID, control.ID}).
				Update("created_at", gorm.Expr("now() - interval '3 days'")).Error; err != nil {
				t.Fatal(err)
			}
			return func() {
				count, err := repository.NewAnsibleJobRepository(db).CleanupExpiredJobs(f.org.ID, 2)
				if err != nil || count != 2 {
					t.Fatalf("retention deleted %d jobs: %v", count, err)
				}
				assertGone(t, &models.AnsibleJob{}, job.ID)
				assertGone(t, &models.AnsibleJob{}, control.ID)
				if err := db.Take(&models.AnsibleJob{}, "id = ?", retained.ID).Error; err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"reroute-and-retry", func(t *testing.T, f *usageDeleteFixture) func() {
			oldPool := models.AgentPool{OrganizationID: f.org.ID, Name: "old-pool"}
			newPool := models.AgentPool{OrganizationID: f.org.ID, Name: "new-pool"}
			f.create(t, &oldPool)
			f.create(t, &newPool)
			run := f.workspaceRun(t)
			if err := db.Model(&run).Updates(map[string]any{
				"agent_pool_id": oldPool.ID, "status": models.RunStatusErrored,
				"claimed_phase": "apply", "attempt": 2, "error_message": repository.LostDuringApply,
			}).Error; err != nil {
				t.Fatal(err)
			}
			return func() {
				changed, err := repository.NewRunRepository(db).RequeueLostApply(run.ID)
				assertChanged(t, changed, err)
				// The orchestrator stamps the pool only while the run has no launcher.
				stamp := db.Model(&models.Run{}).Where("id = ? AND runner_id IS NULL AND status = ?", run.ID, models.RunStatusApplying).
					Update("agent_pool_id", newPool.ID)
				if stamp.Error != nil || stamp.RowsAffected != 1 {
					t.Fatalf("stamping a new pool: %d rows, %v", stamp.RowsAffected, stamp.Error)
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUsageDeleteFixture(t, db)
			change := tc.prepare(t, f)
			before, err := repository.UsageSummary(db, f.org.ID, f.month)
			if err != nil || before.Own.Seconds != 65 {
				t.Fatalf("usage before change = %+v, %v, want 65 seconds on own capacity", before, err)
			}
			beforeRows := usageExecutionsFor(t, db, f.org.ID)
			if len(beforeRows) != 1 {
				t.Fatalf("got %d usage rows before change, want 1", len(beforeRows))
			}
			change()
			after, err := repository.UsageSummary(db, f.org.ID, f.month)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(before, after); diff != "" {
				t.Errorf("usage changed (-before +after):\n%s", diff)
			}
			if diff := cmp.Diff(beforeRows, usageExecutionsFor(t, db, f.org.ID)); diff != "" {
				t.Errorf("execution record changed (-before +after):\n%s", diff)
			}
		})
	}
}
