// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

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

func TestDriftCheck_DoesNotReuseRunOptions(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("set TEST_DATABASE_URL to the test database")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	db = db.Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	t.Cleanup(func() {
		if err := db.Rollback().Error; err != nil {
			t.Error(err)
		}
	})
	org := models.Organization{ID: uuid.New(), Name: "drift-options-" + uuid.NewString()[:8]}
	project := models.Project{ID: uuid.New(), Name: "Project", OrganizationID: org.ID}
	ws := models.Workspace{ProjectID: project.ID, Name: "drift"}
	for _, row := range []any{&org, &project, &ws} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	cv := models.ConfigurationVersion{
		WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, CreatedAt: now.Add(-time.Minute),
	}
	provisional := models.ConfigurationVersion{
		WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, Provisional: true, CreatedAt: now,
	}
	for _, row := range []*models.ConfigurationVersion{&cv, &provisional} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	runs := repository.NewRunRepository(db)
	earlier := models.Run{
		WorkspaceID: ws.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply,
		TargetAddrs: []string{"terraform_data.item"}, ReplaceAddrs: []string{"terraform_data.other"}, SkipRefresh: true,
		Variables: []models.RunVariable{{Key: "token", SealedValue: "fixture"}},
	}
	if err := runs.Create(&earlier); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&org).UpdateColumn("storage_quota", 1024).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.OrganizationStorageSnapshot{
		OrganizationID: org.ID, TotalBytes: 1024, MeasuredAt: &now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	s := NewDriftDetectionService(repository.NewWorkspaceRepository(db), runs, repository.NewConfigurationVersionRepository(db))
	if err := s.executeDriftCheck(t.Context(), &ws); err != nil {
		t.Fatal(err)
	}
	var next models.Run
	if err := db.Take(&next, "workspace_id = ? AND assessment = true", ws.ID).Error; err != nil {
		t.Fatal(err)
	}
	if next.ConfigurationVersionID == nil || *next.ConfigurationVersionID != cv.ID {
		t.Fatalf("assessment configuration = %v, want %s", next.ConfigurationVersionID, cv.ID)
	}
	keys, err := runs.RunVariableKeys(next.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.TargetAddrs) != 0 || len(next.ReplaceAddrs) != 0 || next.SkipRefresh || next.RefreshOnly || len(keys) != 0 {
		t.Fatal("assessment inherited options from a previous run")
	}
}
