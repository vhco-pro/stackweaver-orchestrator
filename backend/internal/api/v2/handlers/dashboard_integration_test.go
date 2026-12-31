// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestDashboardOperationsTruncation(t *testing.T) {
	f := setupTeamAuthzFixture(t)
	db := f.db
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	h := NewDashboardHandler(orgRepo, repository.NewDashboardRepository(db),
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, f.teamRepo, projectRepo), repository.NewWorkspaceRepository(db), projectRepo, nil)
	const path = "/api/v2/dashboard/operations"
	f.router.GET(path, h.GetOperations)

	project := models.Project{OrganizationID: f.ownersTeam.OrganizationID, Name: "live-" + uuid.NewString()[:8]}
	if err := db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Unscoped().Delete(&project).Error; err != nil {
			t.Error(err)
		}
	})
	workspace := models.Workspace{ProjectID: project.ID, Name: "live"}
	if err := db.Create(&workspace).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Unscoped().Delete(&workspace).Error; err != nil {
			t.Error(err)
		}
	})

	const shown = 25
	runs := make([]models.Run, shown+1)
	start := time.Now().Add(-time.Hour)
	for i := range runs {
		runs[i] = models.Run{
			WorkspaceID: workspace.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
			CreatedAt: start.Add(time.Duration(i) * time.Minute),
		}
	}
	insert := func(batch []models.Run) {
		t.Helper()
		if err := db.Create(&batch).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Unscoped().Delete(&batch).Error; err != nil {
				t.Error(err)
			}
		})
	}
	check := func(t *testing.T, truncated bool) {
		t.Helper()
		rec := authzRequest(t, f.router, http.MethodGet, path, f.owner.ID, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200. Body: %s", path, rec.Code, rec.Body.String())
		}
		var doc struct {
			Data DashboardOperationsDocument `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		got := doc.Data.Attributes
		if len(got.Executions) != shown || got.Truncated != truncated {
			t.Errorf("returned %d executions, truncated = %t, want %d executions and truncated = %t",
				len(got.Executions), got.Truncated, shown, truncated)
		}
		for i, execution := range got.Executions {
			if i >= shown || execution.ID != runs[i].ID {
				t.Fatalf("execution at index %d = %s, want the oldest %d runs in order", i, execution.ID, shown)
			}
		}
	}

	insert(runs[:shown])
	t.Run("exactly at the cap", func(t *testing.T) { check(t, false) })
	insert(runs[shown:])
	t.Run("above the cap", func(t *testing.T) { check(t, true) })
}
