// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestRunCleanupLoopSweepsEachMinute(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_run_cleanup_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "run-cleanup"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	ws := models.Workspace{ProjectID: project.ID, Name: "expired"}
	for _, row := range []any{&org, &project, &ws} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var runs [2]models.Run
		for i := range runs {
			runs[i] = models.Run{
				WorkspaceID: ws.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply,
				PlanCompletedAt: new(start.Add(-time.Hour)),
				PlanExpiresAt:   new(start.Add(time.Duration(i) * time.Minute).Add(time.Second)),
			}
			if err := db.Create(&runs[i]).Error; err != nil {
				t.Fatal(err)
			}
		}

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runEvery(ctx, cleanupInterval, func(ctx context.Context, now time.Time) {
				discardWaitingPlans(ctx, repository.NewRunRepository(db), now)
			})
		}()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()

		assertStatus := func(runID string, want models.RunStatus, completedAt time.Time) {
			t.Helper()
			var got models.Run
			if err := db.Take(&got, "id = ?", runID).Error; err != nil {
				t.Fatal(err)
			}
			if got.Status != want || completedAt.IsZero() != (got.CompletedAt == nil) ||
				(got.CompletedAt != nil && !got.CompletedAt.Equal(completedAt)) {
				t.Errorf("run = %s, completed %v, want %s at %s", got.Status, got.CompletedAt, want, completedAt)
			}
		}

		time.Sleep(59 * time.Second)
		synctest.Wait()
		assertStatus(runs[0].ID, models.RunStatusPlanned, time.Time{})
		time.Sleep(time.Second)
		synctest.Wait()
		assertStatus(runs[0].ID, models.RunStatusDiscarded, start.Add(time.Minute))
		assertStatus(runs[1].ID, models.RunStatusPlanned, time.Time{})
		time.Sleep(time.Minute)
		synctest.Wait()
		assertStatus(runs[1].ID, models.RunStatusDiscarded, start.Add(2*time.Minute))
	})
}
