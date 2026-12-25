// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// A run a run trigger queues applies without a confirmation only when its target auto-applies and
// the configuration it plans came from the target's repository, which is what the plan's completion
// decided before it read only the run's own auto-apply. The run stores that decision when it is
// queued. The target's auto-apply-run-trigger does not take part (#1297).
func TestRunTriggerRunStoresTheTargetAutoApply(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_run_trigger_auto_apply_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "run-trigger-auto-apply"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	source := models.Workspace{ProjectID: project.ID, Name: "source"}
	for _, row := range []any{&org, &project, &source} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	type target struct {
		name                     string
		autoApply                bool
		configurationVersionFrom string
		want                     bool
	}
	targets := []target{
		{"on-vcs", true, "tfe-vcs", true},
		{"on-cli", true, "tfe-cli", false},
		{"off-vcs", false, "tfe-vcs", false},
		{"off-cli", false, "tfe-cli", false},
	}
	ids := map[string]target{}
	for _, tc := range targets {
		ws := models.Workspace{ProjectID: project.ID, Name: tc.name}
		if err := db.Create(&ws).Error; err != nil {
			t.Fatal(err)
		}
		// GORM skips a false bool on create, so the column default would decide; set both. The
		// run-trigger setting is the opposite of auto-apply, to show it changes nothing.
		if err := db.Model(&ws).Updates(map[string]any{"auto_apply": tc.autoApply, "auto_apply_run_trigger": !tc.autoApply}).Error; err != nil {
			t.Fatal(err)
		}
		cv := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, Source: tc.configurationVersionFrom}
		if err := db.Create(&cv).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&models.RunTrigger{WorkspaceID: ws.ID, SourceableID: source.ID}).Error; err != nil {
			t.Fatal(err)
		}
		ids[ws.ID] = tc
	}
	completed := time.Now()
	if err := db.Create(&models.Run{WorkspaceID: source.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply, CompletedAt: &completed}).Error; err != nil {
		t.Fatal(err)
	}

	err := processRunTriggers(t.Context(), repository.NewRunRepository(db), repository.NewRunTriggerRepository(db),
		repository.NewWorkspaceRepository(db), repository.NewConfigurationVersionRepository(db))
	if err != nil {
		t.Fatal(err)
	}
	for id, tc := range ids {
		var run models.Run
		if err := db.First(&run, "workspace_id = ?", id).Error; err != nil {
			t.Fatalf("the triggered run in %s: %v", tc.name, err)
		}
		if run.AutoApply != tc.want {
			t.Errorf("triggered run in %s stores auto-apply %v, want %v", tc.name, run.AutoApply, tc.want)
		}
		if !run.AutoApplyAfterPlan {
			t.Errorf("triggered run in %s has no apply phase", tc.name)
		}
	}
}
