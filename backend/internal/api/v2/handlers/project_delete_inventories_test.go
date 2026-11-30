// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A project that still has inventories is not deleted, by name or by ID.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestProjectDelete_WithInventories

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestProjectDelete_WithInventories(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "projdel-"+f.sfx)
	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, repository.NewAgentPoolRepository(f.db), repository.NewTagBindingRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), nil, rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	router := storedAsSentRouter()
	router.DELETE("/api/v2/organizations/:name/projects/:project_name", h.Delete)
	router.DELETE("/api/v2/projects/:id", h.DeleteByID)

	for name, path := range map[string]func(models.Project) string{
		"by name": func(p models.Project) string { return "/api/v2/organizations/" + org.Name + "/projects/" + p.Name },
		"by ID":   func(p models.Project) string { return "/api/v2/projects/" + p.ID.String() },
	} {
		t.Run(name, func(t *testing.T) {
			project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "projdel-" + uuid.NewString()[:8]}
			inv := models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project.ID, Name: "projdel-" + uuid.NewString()[:8], Type: models.InventoryTypeStatic}
			for _, row := range []any{&project, &inv} {
				if err := f.db.Create(row).Error; err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
				f.db.Where("id = ?", project.ID).Delete(&models.Project{})
			})
			code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, "")
			if code != http.StatusConflict || !strings.Contains(string(body), "inventories") {
				t.Errorf("deleting a project with an inventory = %d (%s), want 409 naming inventories", code, body)
			}
			var stored models.AnsibleInventory
			if err := f.db.First(&stored, "id = ?", inv.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.ProjectID == nil || *stored.ProjectID != project.ID {
				t.Errorf("the inventory is in %v, want %s", stored.ProjectID, project.ID)
			}
			if err := f.db.First(&models.Project{}, "id = ?", project.ID).Error; err != nil {
				t.Fatalf("the refused delete removed the project: %v", err)
			}

			if err := f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{}).Error; err != nil {
				t.Fatal(err)
			}
			if code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, ""); code != http.StatusNoContent {
				t.Errorf("deleting the project without inventories = %d (%s), want 204", code, body)
			}
		})
	}
}
