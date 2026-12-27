// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package runner

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// A cycle does not wait for an organization that is being deleted: it settles what every other organization
// lost, leaves that one's runners, jobs and work items alone, and settles them in the first cycle after the
// organization is free.
func TestMonitor_PassesOverAnOrganizationBeingDeleted(t *testing.T) {
	held, other := newMonitorCleanupFixture(t), newMonitorCleanupFixture(t)
	db := held.db
	create := func(v any) {
		t.Helper()
		if err := db.Create(v).Error; err != nil {
			t.Fatalf("seeding %T: %v", v, err)
		}
		t.Cleanup(func() { db.Delete(v) })
	}
	sfx := uuid.NewString()[:8]
	stale := time.Now().Add(-10 * time.Minute)
	// A launcher already marked offline, whose work an earlier cycle did not reach.
	offline := &models.Runner{ID: uuid.New(), Name: "offline-" + sfx, OrganizationID: &held.org.ID, AgentPoolID: held.run.AgentPoolID, Status: models.RunnerStatusOffline, LastHeartbeatAt: &stale}
	create(offline)
	project := &models.Project{ID: uuid.New(), OrganizationID: held.org.ID, Name: "monitor-order-" + sfx}
	create(project)
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: held.org.ID, Name: "monitor-order-" + sfx, Type: models.InventoryTypeConstructed}
	create(inventory)
	job := func(status models.AnsibleJobStatus) *models.AnsibleJob {
		j := &models.AnsibleJob{ID: uuid.New(), ProjectID: project.ID, InventoryID: inventory.ID, Status: status, AgentPoolID: held.run.AgentPoolID, RunnerID: &offline.ID, Attempt: 1}
		create(j)
		return j
	}
	running, reserved := job(models.AnsibleJobStatusRunning), job(models.AnsibleJobStatusPending)
	item := func(kind, status string) *models.WorkItem {
		w := &models.WorkItem{OrganizationID: held.org.ID, Kind: kind, InventoryID: &inventory.ID, Status: status, AgentPoolID: held.run.AgentPoolID, RunnerID: &offline.ID, Attempt: 1}
		create(w)
		return w
	}
	sync := item(models.WorkItemConstructedRebuild, models.WorkItemStatusRunning)
	capture := item(models.WorkItemConfigurationSnapshot, models.WorkItemStatusRunning)
	waiting := item(models.WorkItemConfigurationSnapshot, models.WorkItemStatusPending)

	var tokens []uuid.UUID
	for _, p := range []apikey.JobPrincipal{
		{Kind: models.JobTypeTofuRun, JobID: held.run.ID, RunnerID: held.oldRunner.ID, Attempt: 1},
		{Kind: models.JobTypeAnsibleJob, JobID: running.ID.String(), RunnerID: offline.ID, Attempt: 1},
		{Kind: models.JobTypeWorkItem, JobID: sync.ID, RunnerID: offline.ID, Attempt: 1},
		{Kind: models.JobTypeWorkItem, JobID: capture.ID, RunnerID: offline.ID, Attempt: 1},
	} {
		key, _, err := held.service.CreateJobToken(held.org.ID, held.run.AgentPoolID, p, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Delete(&models.APIKey{}, "id = ?", key.ID) })
		tokens = append(tokens, key.ID)
	}
	onRunner := func(when string, want bool) {
		t.Helper()
		for table, ids := range map[string][]any{
			"runs": {held.run.ID}, "ansible_jobs": {reserved.ID}, "work_items": {sync.ID, capture.ID, waiting.ID},
		} {
			for _, id := range ids {
				var n int64
				if err := db.Table(table).Where("id = ? AND runner_id IS NOT NULL", id).Count(&n).Error; err != nil {
					t.Fatal(err)
				}
				if (n == 1) != want {
					t.Errorf("%s, %s %v still names its launcher: %v, want %v", when, table, id, n == 1, want)
				}
			}
		}
		var stored models.AnsibleJob
		if err := db.First(&stored, "id = ?", running.ID).Error; err != nil {
			t.Fatal(err)
		}
		if (stored.Status == models.AnsibleJobStatusRunning) != want {
			t.Errorf("%s, the running job is %s", when, stored.Status)
		}
		var launcher models.Runner
		if err := db.First(&launcher, "id = ?", held.oldRunner.ID).Error; err != nil {
			t.Fatal(err)
		}
		if (launcher.Status == models.RunnerStatusBusy) != want {
			t.Errorf("%s, the silent launcher is %s", when, launcher.Status)
		}
	}

	// The locks an organization delete holds when it reaches the work items.
	deleting := db.Begin()
	defer deleting.Rollback()
	if err := deleting.Exec("SELECT 1 FROM organizations WHERE id = ? FOR UPDATE", held.org.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := deleting.Exec("UPDATE api_keys SET expires_at = now() WHERE id IN ?", tokens).Error; err != nil {
		t.Fatal(err)
	}
	held.monitor.markStaleRunners(t.Context())
	if held.monitor.uncertain {
		t.Error("the cycle did not finish while an organization was being deleted")
	}
	var run models.Run
	if err := db.First(&run, "id = ?", other.run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if run.Status != models.RunStatusPending || run.RunnerID != nil {
		t.Errorf("the lost plan of another organization is %s, want pending", run.Status)
	}
	onRunner("while the organization is being deleted", true)

	if err := deleting.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	held.monitor.markStaleRunners(t.Context())
	onRunner("after the delete ended", false)
}

func TestMonitor_PassesOverALockedAnsibleJob(t *testing.T) {
	held, other := newMonitorCleanupFixture(t), newMonitorCleanupFixture(t)
	db := held.db
	inventory := &models.AnsibleInventory{OrganizationID: held.org.ID, Name: "locked-job", Type: models.InventoryTypeDynamic}
	if err := db.Create(inventory).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(inventory) })
	job := &models.AnsibleJob{
		ProjectID: uuid.New(), InventoryID: inventory.ID, Status: models.AnsibleJobStatusRunning,
		AgentPoolID: held.run.AgentPoolID, RunnerID: &held.oldRunner.ID, Attempt: 1,
	}
	project := &models.Project{ID: job.ProjectID, OrganizationID: held.org.ID, Name: "locked-job"}
	if err := db.Create(project).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(project) })
	if err := db.Create(job).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(job) })
	holder := db.Begin()
	defer holder.Rollback()
	if err := holder.Exec("SELECT 1 FROM ansible_jobs WHERE id = ? FOR UPDATE", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	checkJob := func(want models.AnsibleJobStatus) {
		t.Helper()
		var stored models.AnsibleJob
		if err := db.First(&stored, "id = ?", job.ID).Error; err != nil || stored.Status != want {
			t.Errorf("job status = %s, want %s: %v", stored.Status, want, err)
		}
	}
	held.monitor.markStaleRunners(t.Context())
	checkJob(models.AnsibleJobStatusRunning)
	var run models.Run
	if err := db.First(&run, "id = ?", other.run.ID).Error; err != nil || run.Status != models.RunStatusPending {
		t.Errorf("the other organization's plan = %s, want pending: %v", run.Status, err)
	}
	if err := holder.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	held.monitor.markStaleRunners(t.Context())
	checkJob(models.AnsibleJobStatusError)
}

func TestMonitor_PassesOverLockedRunsAndCaptures(t *testing.T) {
	for _, tc := range []struct {
		name        string
		table       string
		before      string
		after       string
		reservation bool
	}{
		{name: "plan", table: "runs", before: string(models.RunStatusPlanning), after: string(models.RunStatusPending)},
		{name: "apply", table: "runs", before: string(models.RunStatusApplying), after: string(models.RunStatusErrored)},
		{name: "reservation", table: "runs", before: string(models.RunStatusPending), after: string(models.RunStatusPending), reservation: true},
		{name: "capture", table: "work_items", before: models.WorkItemStatusRunning, after: models.WorkItemStatusPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held, other := newMonitorCleanupFixture(t), newMonitorCleanupFixture(t)
			db := held.db
			id := held.run.ID
			if tc.table == "work_items" {
				capture := &models.WorkItem{
					OrganizationID: held.org.ID, Kind: models.WorkItemConfigurationSnapshot,
					Status: tc.before, AgentPoolID: held.run.AgentPoolID, RunnerID: &held.oldRunner.ID, Attempt: 1,
				}
				if err := db.Create(capture).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Delete(capture) })
				id = capture.ID
			} else {
				columns := map[string]any{"status": tc.before}
				if tc.reservation {
					columns["dispatched_at"] = nil
				}
				if err := db.Model(held.run).UpdateColumns(columns).Error; err != nil {
					t.Fatal(err)
				}
			}
			holder := db.Begin()
			defer holder.Rollback()
			if err := holder.Exec("SELECT 1 FROM "+tc.table+" WHERE id = ? FOR UPDATE", id).Error; err != nil {
				t.Fatal(err)
			}
			checkStatus := func(want string, assigned bool) {
				t.Helper()
				var stored struct {
					Status   string
					RunnerID *uuid.UUID
				}
				err := db.Table(tc.table).Select("status", "runner_id").Where("id = ?", id).Take(&stored).Error
				if err != nil || stored.Status != want || (stored.RunnerID != nil) != assigned {
					t.Errorf("held work = %s, assigned %v, want %s, assigned %v: %v",
						stored.Status, stored.RunnerID != nil, want, assigned, err)
				}
			}
			held.monitor.markStaleRunners(t.Context())
			checkStatus(tc.before, true)
			var run models.Run
			if err := db.First(&run, "id = ?", other.run.ID).Error; err != nil || run.Status != models.RunStatusPending {
				t.Errorf("the other organization's plan = %s, want pending: %v", run.Status, err)
			}
			if err := holder.Rollback().Error; err != nil {
				t.Fatal(err)
			}
			held.monitor.markStaleRunners(t.Context())
			checkStatus(tc.after, tc.after == string(models.RunStatusErrored))
		})
	}
}

func TestMonitor_PassesOverALockedInventory(t *testing.T) {
	held, other := newMonitorCleanupFixture(t), newMonitorCleanupFixture(t)
	makeSync := func(f *monitorCleanupFixture, prefix string) *models.WorkItem {
		t.Helper()
		inv := &models.AnsibleInventory{OrganizationID: f.org.ID, Name: "locked-inventory", Type: models.InventoryTypeConstructed}
		if err := f.db.Create(inv).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(inv) })
		item := &models.WorkItem{
			ID: "work-" + prefix + uuid.NewString()[:10], OrganizationID: f.org.ID,
			InventoryID: &inv.ID, Kind: models.WorkItemConstructedRebuild, Status: models.WorkItemStatusRunning,
			AgentPoolID: f.run.AgentPoolID, RunnerID: &f.oldRunner.ID, Attempt: 1,
		}
		if err := f.db.Create(item).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(item) })
		return item
	}
	first, second := makeSync(held, "00"), makeSync(other, "99")
	holder := held.db.Begin()
	defer holder.Rollback()
	if err := repository.LockInventorySync(holder, *first.InventoryID); err != nil {
		t.Fatal(err)
	}
	checkItem := func(item *models.WorkItem, want string) {
		t.Helper()
		var stored models.WorkItem
		if err := held.db.First(&stored, "id = ?", item.ID).Error; err != nil || stored.Status != want {
			t.Errorf("work item %s status = %s, want %s: %v", item.ID, stored.Status, want, err)
		}
	}
	held.monitor.markStaleRunners(t.Context())
	checkItem(first, models.WorkItemStatusRunning)
	checkItem(second, models.WorkItemStatusPending)
	if err := holder.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	held.monitor.markStaleRunners(t.Context())
	checkItem(first, models.WorkItemStatusPending)
}
