// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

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

func TestDriftTickSkipsTombstonedWorkspace(t *testing.T) {
	db := dbtest.Throwaway(t, "drift_tombstone_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{Name: "drift"}
	if err := db.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OrganizationID: org.ID, Name: "drift"}
	if err := db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	workspaces := repository.NewWorkspaceRepository(db)
	for _, name := range []string{"live", "deleted"} {
		ws := models.Workspace{
			ProjectID: project.ID, Name: name, DriftDetectionEnabled: true,
			DriftDetectionSchedule: "* * * * *", NextDriftCheckAt: &now,
		}
		if err := db.Create(&ws).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded}).Error; err != nil {
			t.Fatal(err)
		}
		if name == "deleted" {
			if removed, err := workspaces.Tombstone(ws.ID, uuid.New()); !removed || err != nil {
				t.Fatalf("tombstoning workspace = %v, %v", removed, err)
			}
		}
	}
	svc := NewDriftDetectionService(workspaces, repository.NewRunRepository(db), repository.NewConfigurationVersionRepository(db))
	svc.processDueDriftChecks()
	var names []string
	if err := db.Table("runs r").Joins("JOIN workspaces w ON w.id = r.workspace_id").Pluck("w.name", &names).Error; err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "live" {
		t.Fatalf("drift tick queued runs for %v, want only the live workspace", names)
	}
}
