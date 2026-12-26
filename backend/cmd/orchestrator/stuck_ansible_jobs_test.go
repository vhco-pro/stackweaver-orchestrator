// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// A job whose launcher never reported fails with a message that says so, and it is not marked as
// stopped by its time limit, because nothing says the play was stopped (#1618, D2, AC-04).
func TestCleanupStuckAnsibleJobs_Message(t *testing.T) {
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
	org := &models.Organization{ID: uuid.New(), Name: "stuckjob-" + sfx}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "stuckjob-" + sfx}
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, Name: "stuckjob-" + sfx, Type: models.InventoryTypeStatic}
	job := func(age time.Duration) *models.AnsibleJob {
		started := time.Now().Add(-age)
		return &models.AnsibleJob{
			ID: uuid.New(), ProjectID: project.ID, InventoryID: inventory.ID, JobType: models.AnsibleJobTypeAdHoc, Module: "ping",
			Status: models.AnsibleJobStatusRunning, StartedAt: &started, TimeoutSeconds: 5400, TimeoutLevel: "project",
		}
	}
	lost, waiting := job(106*time.Minute), job(100*time.Minute)
	t.Cleanup(func() {
		db.Where("id IN ?", []uuid.UUID{lost.ID, waiting.ID}).Delete(&models.AnsibleJob{})
		db.Where("id = ?", inventory.ID).Delete(&models.AnsibleInventory{})
		db.Where("id = ?", project.ID).Delete(&models.Project{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})
	for _, row := range []any{org, project, inventory, lost, waiting} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}

	if err := cleanupStuckAnsibleJobs(t.Context(), repository.NewAnsibleJobRepository(db)); err != nil {
		t.Fatal(err)
	}
	var got models.AnsibleJob
	if err := db.First(&got, "id = ?", lost.ID).Error; err != nil {
		t.Fatal(err)
	}
	const want = "The job did not report back within its time limit of 1 h 30 m and 15 minutes. " +
		"Its launcher is presumed lost; the play may still be running on the hosts."
	if got.Status != models.AnsibleJobStatusFailed || got.ErrorMessage != want {
		t.Errorf("the lost job is %s with %q, want failed with %q", got.Status, got.ErrorMessage, want)
	}
	if got.TimedOut || got.TimeoutPhase != "" {
		t.Errorf("the lost job has timed_out %t and phase %q, want neither", got.TimedOut, got.TimeoutPhase)
	}
	var within models.AnsibleJob
	if err := db.First(&within, "id = ?", waiting.ID).Error; err != nil {
		t.Fatal(err)
	}
	if within.Status != models.AnsibleJobStatusRunning {
		t.Errorf("a job within its limit and the grace is %s, want running", within.Status)
	}
}
