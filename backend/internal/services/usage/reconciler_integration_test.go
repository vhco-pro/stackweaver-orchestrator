// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package usage

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type testReporter func(kind string)

func (report testReporter) ReconcilerClosed(kind string) { report(kind) }

type reconcilerFixture struct {
	db      *gorm.DB
	dsn     string
	org     models.Organization
	runner  models.Runner
	project models.Project
}

func newReconcilerFixture(t *testing.T) *reconcilerFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("TEST_DATABASE_URL must name the isolated test database")
	}
	base, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(base); err != nil {
		t.Fatal(err)
	}

	// A pass scans every organization. Use an empty copy of just the usage table so
	// the pass cannot close or prune records from other tests in this database.
	schema := "usage_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err := base.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := base.Exec("DROP TABLE IF EXISTS " + schema + ".usage_executions").Error; err != nil {
			t.Error(err)
		}
		if err := base.Exec("DROP SCHEMA " + schema).Error; err != nil {
			t.Error(err)
		}
	})
	if err := base.Exec("CREATE TABLE " + schema + ".usage_executions (LIKE public.usage_executions INCLUDING ALL)").Error; err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	params := u.Query()
	params.Set("search_path", schema+",public")
	u.RawQuery = params.Encode()
	db, err := dbtest.Open(t, u.String(), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	f := &reconcilerFixture{db: db, dsn: u.String(), org: models.Organization{Name: "usage-reconciler-" + uuid.NewString()}}
	f.create(t, &f.org)
	t.Cleanup(func() {
		if err := db.Where("organization_id = ?", f.org.ID).Delete(&models.UsageExecution{}).Error; err != nil {
			t.Error(err)
		}
		if err := db.Where("organization_id = ?", f.org.ID).Delete(&models.WorkItem{}).Error; err != nil {
			t.Error(err)
		}
		if err := db.Delete(&f.org).Error; err != nil {
			t.Error(err)
		}
	})
	f.project = models.Project{Name: "usage-reconciler", OrganizationID: f.org.ID}
	f.runner = models.Runner{Name: "usage-reconciler-" + uuid.NewString(), Kind: models.RunnerKindCustomer, OrganizationID: &f.org.ID}
	f.create(t, &f.project)
	f.create(t, &f.runner)
	return f
}

func (f *reconcilerFixture) create(t *testing.T, row any) {
	t.Helper()
	if err := f.db.Create(row).Error; err != nil {
		t.Fatalf("creating %T: %v", row, err)
	}
}

func (f *reconcilerFixture) open(t *testing.T, kind, id string) {
	t.Helper()
	if err := repository.OpenUsageExecution(f.db, kind, id, 1, f.org.ID, f.runner.ID); err != nil {
		t.Fatal(err)
	}
}

func (f *reconcilerFixture) records(t *testing.T) map[string]models.UsageExecution {
	t.Helper()
	var rows []models.UsageExecution
	if err := f.db.Where("organization_id = ?", f.org.ID).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	records := make(map[string]models.UsageExecution, len(rows))
	for _, row := range rows {
		records[row.WorkID] = row
	}
	return records
}

func TestReconciler_ClosesRecordsThatLostTheirWork(t *testing.T) {
	f := newReconcilerFixture(t)
	item := models.WorkItem{OrganizationID: f.org.ID, Kind: models.WorkItemPlaybookSnapshot, Status: models.WorkItemStatusRunning, Attempt: 1, RunnerID: &f.runner.ID}
	f.create(t, &item)
	f.open(t, models.UsageKindSync, item.ID)
	if err := f.db.Delete(&item).Error; err != nil {
		t.Fatal(err)
	}

	ws := models.Workspace{ProjectID: f.project.ID, Name: "usage-reconciler"}
	f.create(t, &ws)
	var dispatched time.Time
	if err := f.db.Raw("SELECT now()").Row().Scan(&dispatched); err != nil {
		t.Fatal(err)
	}
	run := models.Run{WorkspaceID: ws.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusApplying, ClaimedPhase: "apply", Attempt: 1, RunnerID: &f.runner.ID, DispatchedAt: &dispatched}
	f.create(t, &run)
	f.open(t, models.UsageKindApply, run.ID)
	if err := f.db.Model(&run).Update("attempt", 2).Error; err != nil {
		t.Fatal(err)
	}

	inv := models.AnsibleInventory{OrganizationID: f.org.ID, Name: "usage-reconciler", Type: models.InventoryTypeStatic}
	f.create(t, &inv)
	job := models.AnsibleJob{ProjectID: f.project.ID, InventoryID: inv.ID, Status: models.AnsibleJobStatusRunning, Attempt: 1, RunnerID: &f.runner.ID}
	f.create(t, &job)
	f.open(t, models.UsageKindAnsibleJob, job.ID.String())
	if err := f.db.Model(&job).Update("status", models.AnsibleJobStatusSuccessful).Error; err != nil {
		t.Fatal(err)
	}

	activeRun := models.Run{WorkspaceID: ws.ID, Operation: models.RunOperationPlanOnly, Status: models.RunStatusPlanning, ClaimedPhase: "plan", Attempt: 1, RunnerID: &f.runner.ID, DispatchedAt: &dispatched}
	f.create(t, &activeRun)
	f.open(t, models.UsageKindPlan, activeRun.ID)
	activeJob := models.AnsibleJob{ProjectID: f.project.ID, InventoryID: inv.ID, Status: models.AnsibleJobStatusRunning, Attempt: 1, RunnerID: &f.runner.ID}
	f.create(t, &activeJob)
	f.open(t, models.UsageKindAnsibleJob, activeJob.ID.String())
	activeSync := models.WorkItem{OrganizationID: f.org.ID, Kind: models.WorkItemPlaybookSnapshot, Status: models.WorkItemStatusRunning, Attempt: 1, RunnerID: &f.runner.ID}
	f.create(t, &activeSync)
	f.open(t, models.UsageKindSync, activeSync.ID)

	var output bytes.Buffer
	gotCounts := map[string]int{}
	reporter := testReporter(func(kind string) { gotCounts[kind]++ })
	reconciler := NewReconciler(f.db, slog.New(slog.NewJSONHandler(&output, nil)), reporter)
	if err := reconciler.ReconcileOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows := f.records(t)
	for _, id := range []string{item.ID, run.ID, job.ID.String()} {
		row, ok := rows[id]
		if !ok || row.ClosedBy == nil || *row.ClosedBy != "reconciler" || row.EndedAt == nil || row.EndedAt.Before(row.StartedAt) {
			t.Errorf("record %s was not closed by the reconciler: %+v", id, row)
		}
		lines := 0
		for line := range strings.SplitSeq(output.String(), "\n") {
			if strings.Contains(line, `"level":"ERROR"`) && strings.Contains(line, id) && strings.Contains(line, row.Kind) {
				lines++
			}
		}
		if lines != 1 {
			t.Errorf("got %d error logs for %s, want 1", lines, id)
		}
	}
	for _, id := range []string{activeRun.ID, activeJob.ID.String(), activeSync.ID} {
		if row, ok := rows[id]; !ok || row.EndedAt != nil || row.ClosedBy != nil {
			t.Errorf("active record %s did not stay open: %+v", id, row)
		}
	}
	if err := reconciler.ReconcileOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(rows, f.records(t)); diff != "" {
		t.Errorf("records changed on replay (-first +second):\n%s", diff)
	}
	wantCounts := map[string]int{models.UsageKindSync: 1, models.UsageKindApply: 1, models.UsageKindAnsibleJob: 1}
	if diff := cmp.Diff(wantCounts, gotCounts); diff != "" {
		t.Errorf("reported kinds (-want +got):\n%s", diff)
	}
}

func TestReconciler_OneAtATime(t *testing.T) {
	f := newReconcilerFixture(t)
	f.open(t, models.UsageKindSync, "wi-"+uuid.NewString())
	expired := f.ended(t, "13 months 1 day")

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	held := make(chan struct{})
	continuePass := make(chan struct{})
	done := make(chan error, 1)
	finished := make(chan struct{})
	defer func() {
		cancel()
		<-finished
	}()
	first := NewReconciler(f.db, slog.New(slog.DiscardHandler), testReporter(func(string) {
		close(held)
		select {
		case <-continuePass:
		case <-ctx.Done():
		}
	}))
	go func() {
		defer close(finished)
		done <- first.ReconcileOnce(ctx)
	}()
	select {
	case <-held:
	case err := <-done:
		t.Fatalf("first pass returned before reporting: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// The first pass has an open connection and has yet to prune, so the second pass
	// uses a separate connection and can do nothing while the first holds the lock.
	second := NewReconciler(f.db, slog.New(slog.DiscardHandler), nil)
	secondErr := second.ReconcileOnce(ctx)
	_, expiredStillPresent := f.records(t)[expired]
	close(continuePass)
	if err := <-done; err != nil {
		t.Errorf("first pass: %v", err)
	}
	if secondErr != nil || !expiredStillPresent {
		t.Errorf("second pass should skip all work: error %v, expired row present %v", secondErr, expiredStillPresent)
	}
	if _, found := f.records(t)[expired]; found {
		t.Error("first pass did not prune the expired record")
	}

	// A lock on a pooled connection could be reacquired by the same session, so use a separate pool.
	other, err := dbtest.Open(t, f.dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	nextExpired := f.ended(t, "13 months 1 day")
	if err := NewReconciler(other, slog.New(slog.DiscardHandler), nil).ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, found := f.records(t)[nextExpired]; found {
		t.Error("the session lock was still held after the first pass returned")
	}
}

func TestReconciler_ReleasesLockWhenPassIsCanceled(t *testing.T) {
	f := newReconcilerFixture(t)
	f.open(t, models.UsageKindSync, "wi-"+uuid.NewString())
	expired := f.ended(t, "13 months 1 day")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := NewReconciler(f.db, slog.New(slog.DiscardHandler), testReporter(func(string) { cancel() }))
	if err := first.ReconcileOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted pass returned %v, want context cancellation", err)
	}

	other, err := dbtest.Open(t, f.dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := NewReconciler(other, slog.New(slog.DiscardHandler), nil).ReconcileOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found := f.records(t)[expired]; found {
		t.Error("the session lock was still held after the canceled pass returned")
	}
}

func (f *reconcilerFixture) ended(t *testing.T, age string) string {
	t.Helper()
	id := "wi-" + uuid.NewString()
	f.open(t, models.UsageKindSync, id)
	if err := repository.CloseUsageExecution(f.db, []string{models.UsageKindSync}, id, 1); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec(`
		UPDATE usage_executions
		SET ended_at = (now() AT TIME ZONE 'UTC' - CAST(? AS interval)) AT TIME ZONE 'UTC',
		    started_at = (now() AT TIME ZONE 'UTC' - CAST(? AS interval) - interval '1 minute') AT TIME ZONE 'UTC'
		WHERE organization_id = ? AND work_id = ?
	`, age, age, f.org.ID, id).Error; err != nil {
		t.Fatal(err)
	}
	return id
}

func TestReconciler_RemovesAfterThirteenMonths(t *testing.T) {
	f := newReconcilerFixture(t)
	old := f.ended(t, "13 months 1 day")
	recent := f.ended(t, "13 months -1 day")
	if err := NewReconciler(f.db, slog.New(slog.DiscardHandler), nil).ReconcileOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows := f.records(t)
	if _, found := rows[old]; found {
		t.Error("expired record is still in the table")
	}
	if _, found := rows[recent]; !found {
		t.Error("record less than 13 months old was removed")
	}
}
