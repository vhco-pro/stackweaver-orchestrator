// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package metrics_test

import (
	"maps"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func metricsDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := dbtest.Open(t, metricsDatabase.DSN(t), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	return db
}

// scrapeDatabase reads the gauges as they are now, past the reuse of an earlier result.
func scrapeDatabase(t *testing.T, db *gorm.DB) metricstest.Families {
	t.Helper()
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New()
	m.CollectDatabase(pool)
	return metricstest.Scrape(t, m.Handler())
}

// growth is what changed between two scrapes, without what stayed the same.
func growth(before, after map[string]float64) map[string]float64 {
	out := maps.Clone(after)
	for k, v := range before {
		out[k] -= v
	}
	maps.DeleteFunc(out, func(_ string, v float64) bool { return v == 0 })
	return out
}

// seeded is an organization with work in every state and launchers of every kind and status.
type seeded struct {
	db        *gorm.DB
	names     []string
	launchers map[string]*models.Runner
	// now is the time the ages were counted back from.
	now time.Time
}

func (s *seeded) create(t *testing.T, row any) {
	t.Helper()
	if err := s.db.Create(row).Error; err != nil {
		t.Fatalf("seeding a %T: %v", row, err)
	}
	t.Cleanup(func() { s.db.Unscoped().Delete(row) })
}

const hour = time.Hour

func seedWork(t *testing.T, db *gorm.DB) *seeded {
	t.Helper()
	s := &seeded{db: db, launchers: map[string]*models.Runner{}, now: time.Now()}
	ago := func(d time.Duration) time.Time { return s.now.Add(-d) }
	at := func(d time.Duration) *time.Time { v := ago(d); return &v }
	name := func(kind string) string {
		n := "acme-" + kind + "-" + uuid.NewString()[:8]
		s.names = append(s.names, n)
		return n
	}

	user := &models.User{ID: uuid.New(), Email: name("user") + "@example.test"}
	s.create(t, user)
	org := &models.Organization{ID: uuid.New(), Name: name("org")}
	s.create(t, org)
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: name("project")}
	s.create(t, project)
	workspace := &models.Workspace{ProjectID: project.ID, Name: name("workspace")}
	s.create(t, workspace)
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project.ID, Name: name("inventory")}
	s.create(t, inventory)
	hosted := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: name("hosted"), Kind: models.AgentPoolKindHosted}
	s.create(t, hosted)
	customer := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: name("customer"), Kind: models.AgentPoolKindCustomer}
	s.create(t, customer)

	slots := 1
	for _, kind := range []string{models.RunnerKindHosted, models.RunnerKindCustomer} {
		for _, status := range []models.RunnerStatus{models.RunnerStatusOnline, models.RunnerStatusBusy, models.RunnerStatusOffline, models.RunnerStatusError} {
			r := &models.Runner{ID: uuid.New(), Name: name("launcher"), Kind: kind, Status: status, MaxConcurrentJobs: slots}
			if kind == models.RunnerKindCustomer {
				r.OrganizationID, r.AgentPoolID = &org.ID, &customer.ID
			}
			s.create(t, r)
			s.launchers[kind+" "+string(status)] = r
			slots *= 2
		}
	}
	hostedLauncher, customerLauncher := s.launchers["hosted busy"], s.launchers["customer busy"]

	run := func(r models.Run) {
		r.WorkspaceID, r.Operation = workspace.ID, models.RunOperationPlanAndApply
		s.create(t, &r)
	}
	// Waiting: two on the hosted pool, of which the pre-plan tasks of one passed, and one that the
	// orchestrator has not routed. Its configuration is not there yet, and it waits all the same.
	run(models.Run{Status: models.RunStatusPending, AgentPoolID: &hosted.ID, CreatedAt: ago(1000 * hour)})
	run(models.Run{Status: models.RunStatusPrePlanCompleted, AgentPoolID: &hosted.ID, CreatedAt: ago(1001 * hour)})
	run(models.Run{Status: models.RunStatusPending, CreatedAt: ago(1002 * hour)})
	// Waiting for the apply: the age is that of the apply and not that of the run.
	run(models.Run{Status: models.RunStatusApplying, AgentPoolID: &customer.ID, CreatedAt: ago(3000 * hour), ApplyStartedAt: at(1003 * hour), UpdatedAt: ago(5 * hour)})
	run(models.Run{Status: models.RunStatusApplying, AgentPoolID: &customer.ID, CreatedAt: ago(3000 * hour), UpdatedAt: ago(1004 * hour)})
	// Reserved, by a launcher that has not started them.
	run(models.Run{Status: models.RunStatusPending, AgentPoolID: &hosted.ID, RunnerID: &hostedLauncher.ID, CreatedAt: ago(4000 * hour)})
	run(models.Run{Status: models.RunStatusPrePlanCompleted, AgentPoolID: &hosted.ID, RunnerID: &hostedLauncher.ID})
	run(models.Run{Status: models.RunStatusApplying, AgentPoolID: &customer.ID, RunnerID: &customerLauncher.ID, ApplyStartedAt: at(4000 * hour)})
	// Running. The capacity is the launcher's, also for a run that carries no pool.
	run(models.Run{Status: models.RunStatusPlanning, RunnerID: &customerLauncher.ID})
	run(models.Run{Status: models.RunStatusApplying, AgentPoolID: &hosted.ID, RunnerID: &hostedLauncher.ID, DispatchedAt: at(hour)})
	// None of the three: a person's turn, a task stage, and the ends.
	for _, status := range []models.RunStatus{models.RunStatusPlanned, models.RunStatusPostPlanRunning, models.RunStatusApplied, models.RunStatusErrored, models.RunStatusCancelled} {
		run(models.Run{Status: status, AgentPoolID: &hosted.ID, RunnerID: &hostedLauncher.ID, CreatedAt: ago(5000 * hour)})
	}

	job := func(j models.AnsibleJob) {
		j.ID, j.ProjectID, j.InventoryID, j.Name, j.CreatedAt = uuid.New(), project.ID, inventory.ID, name("job"), ago(6000*hour)
		s.create(t, &j)
	}
	job(models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &customer.ID, QueuedAt: at(1005 * hour)})
	job(models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &customer.ID, QueuedAt: at(2 * hour)})
	job(models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &hosted.ID, RunnerID: &hostedLauncher.ID, QueuedAt: at(4000 * hour)})
	job(models.AnsibleJob{Status: models.AnsibleJobStatusRunning, AgentPoolID: &customer.ID, RunnerID: &customerLauncher.ID, QueuedAt: at(4000 * hour)})
	// Held back by its template's own limit: not queued, so no launcher is missing for it.
	job(models.AnsibleJob{Status: models.AnsibleJobStatusPending, AgentPoolID: &customer.ID})
	job(models.AnsibleJob{Status: models.AnsibleJobStatusFailed, AgentPoolID: &customer.ID, RunnerID: &customerLauncher.ID, QueuedAt: at(4000 * hour)})

	item := func(w models.WorkItem) {
		w.OrganizationID, w.Kind, w.CreatedAt = org.ID, models.WorkItemConfigurationSnapshot, ago(6000*hour)
		s.create(t, &w)
	}
	item(models.WorkItem{Status: models.WorkItemStatusPending, QueuedAt: at(1006 * hour)})
	item(models.WorkItem{Status: models.WorkItemStatusPending, AgentPoolID: &hosted.ID, RunnerID: &hostedLauncher.ID, QueuedAt: at(4000 * hour)})
	item(models.WorkItem{Status: models.WorkItemStatusRunning, AgentPoolID: &hosted.ID, RunnerID: &hostedLauncher.ID, QueuedAt: at(4000 * hour)})
	item(models.WorkItem{Status: models.WorkItemStatusCompleted, AgentPoolID: &hosted.ID, RunnerID: &hostedLauncher.ID, QueuedAt: at(4000 * hour)})
	return s
}

// TestCollect_CountsWorkOnce: every waiting, reserved and running item is in one series, and nothing
// else is in any.
func TestCollect_CountsWorkOnce(t *testing.T) {
	db := metricsDB(t)
	before := scrapeDatabase(t, db)
	s := seedWork(t, db)
	after := scrapeDatabase(t, db)

	// The labels in the order of their names: capacity, kind, state.
	want := map[string]float64{
		"hosted tofu_run waiting": 2, "unrouted tofu_run waiting": 1, "customer tofu_run waiting": 2,
		"hosted tofu_run reserved": 2, "customer tofu_run reserved": 1,
		"customer tofu_run running": 1, "hosted tofu_run running": 1,
		"customer ansible_job waiting": 2, "hosted ansible_job reserved": 1, "customer ansible_job running": 1,
		"unrouted work_item waiting": 1, "hosted work_item reserved": 1, "hosted work_item running": 1,
	}
	if got := growth(before.Gauges("stackweaver_work"), after.Gauges("stackweaver_work")); !maps.Equal(got, want) {
		t.Errorf("stackweaver_work grew by\n%v, want\n%v", got, want)
	}

	// Older than any other waiting row, so that each is its series' own age.
	ages := map[string]time.Duration{
		"hosted tofu_run": 1001 * hour, "unrouted tofu_run": 1002 * hour, "customer tofu_run": 1004 * hour,
		"customer ansible_job": 1005 * hour, "unrouted work_item": 1006 * hour,
	}
	got := after.Gauges("stackweaver_work_oldest_waiting_age_seconds")
	passed := time.Since(s.now).Seconds()
	for key, age := range ages {
		if v, ok := got[key]; !ok || v < age.Seconds() || v > age.Seconds()+passed+1 {
			t.Errorf("the oldest waiting %s is %v seconds old (served: %t), want %v", key, v, ok, age.Seconds())
		}
	}
	for key := range got {
		if _, ok := ages[key]; !ok && before.Gauges("stackweaver_work_oldest_waiting_age_seconds")[key] == 0 {
			t.Errorf("an age for %s, of which nothing waits", key)
		}
	}
}

// TestCollect_ApplyAge: an apply that waits is as old as its confirmation, not as its run.
func TestCollect_ApplyAge(t *testing.T) {
	db := metricsDB(t)
	s := seedWork(t, db)
	if err := db.Where("status = ? AND runner_id IS NULL AND apply_started_at IS NULL", models.RunStatusApplying).Delete(&models.Run{}).Error; err != nil {
		t.Fatal(err)
	}
	v := scrapeDatabase(t, db).Gauges("stackweaver_work_oldest_waiting_age_seconds")["customer tofu_run"]
	if want := (1003 * hour).Seconds(); math.Abs(v-want) > time.Since(s.now).Seconds()+1 {
		t.Errorf("the waiting apply is %v seconds old, want %v", v, want)
	}
}

// TestCollect_Launchers: every kind and status has a series, and the slots are those of the launchers
// that are there, 0 without one.
func TestCollect_Launchers(t *testing.T) {
	db := metricsDB(t)
	before := scrapeDatabase(t, db)
	for _, key := range []string{"hosted online", "hosted busy", "hosted offline", "hosted error", "customer online", "customer busy", "customer offline", "customer error"} {
		if _, ok := before.Gauges("stackweaver_launchers")[key]; !ok {
			t.Errorf("no series for the launchers that are %s", key)
		}
	}
	s := seedWork(t, db)
	after := scrapeDatabase(t, db)
	for key, n := range growth(before.Gauges("stackweaver_launchers"), after.Gauges("stackweaver_launchers")) {
		if n != 1 {
			t.Errorf("%v more launchers are %s, want 1", n, key)
		}
	}
	if n := len(growth(before.Gauges("stackweaver_launchers"), after.Gauges("stackweaver_launchers"))); n != 8 {
		t.Errorf("%d kinds and statuses gained a launcher, want 8", n)
	}
	slots := growth(before.Gauges("stackweaver_launcher_slots_configured"), after.Gauges("stackweaver_launcher_slots_configured"))
	if want := map[string]float64{"hosted": 1 + 2, "customer": 16 + 32}; !maps.Equal(slots, want) {
		t.Errorf("the configured slots grew by %v, want %v", slots, want)
	}

	for _, status := range []string{"customer online", "customer busy"} {
		if err := db.Model(s.launchers[status]).Update("status", models.RunnerStatusOffline).Error; err != nil {
			t.Fatal(err)
		}
	}
	if v, ok := scrapeDatabase(t, db).Gauges("stackweaver_launcher_slots_configured")["customer"]; !ok || v != 0 {
		t.Errorf("without a customer launcher the slots are %v (served: %t), want 0", v, ok)
	}
}
