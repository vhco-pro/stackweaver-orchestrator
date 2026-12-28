// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func tombstoneDeleteRouter(f *orgVersionFixture) *gin.Engine {
	orgs := repository.NewOrganizationRepository(f.db)
	teams := repository.NewTeamRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	pools := repository.NewAgentPoolRepository(f.db)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	permissions := rbac.NewServiceWithTeams(orgs, teams, projects)
	project := NewProjectHandlerV2(projects, orgs, teams, pools, repository.NewTagBindingRepository(f.db), authService, nil, permissions)
	organization := NewOrganizationHandlerV2(orgs, teams, projects, pools, authService, nil, permissions, f.db)
	router := storedAsSentRouter()
	router.DELETE("/api/v2/projects/:id", project.DeleteByID)
	router.DELETE("/api/v2/organizations/:name/projects/:project_name", project.Delete)
	router.DELETE("/api/v2/organizations/:name", organization.Delete)
	return router
}

func TestDeleteRefusesExecutingWorkItem(t *testing.T) {
	f := setupOrgVersionFixture(t)
	router := tombstoneDeleteRouter(f)
	for _, kind := range []string{"project", "organization"} {
		t.Run(kind, func(t *testing.T) {
			org := f.createOrg(t, "tombstone-"+uuid.NewString()[:8])
			project := models.Project{OrganizationID: org.ID, Name: "snapshots"}
			if err := f.db.Create(&project).Error; err != nil {
				t.Fatal(err)
			}
			item := &models.WorkItem{OrganizationID: org.ID, Kind: models.WorkItemDynamicSourceSync, Status: models.WorkItemStatusRunning}
			path := "/api/v2/organizations/" + org.Name
			if kind == "project" {
				item.Kind = models.WorkItemPlaybookSnapshot
				item.ProjectID = &project.ID
				path = "/api/v2/projects/" + project.ID.String()
			}
			if err := f.db.Create(item).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(item).Error; err != nil {
					t.Errorf("cleaning up work item: %v", err)
				}
			})
			code, body := storedAsSentCall(t, router, http.MethodDelete, path, f.creator.ID, "")
			if code != http.StatusConflict || !strings.Contains(string(body), item.ID) {
				t.Errorf("delete = %d (%s), want 409 naming %s", code, body, item.ID)
			}
			var live models.Project
			var running models.WorkItem
			if err := f.db.Take(&live, "id = ?", project.ID).Error; err != nil {
				t.Errorf("refused delete changed project: %v", err)
			}
			if err := f.db.Take(&running, "id = ?", item.ID).Error; err != nil || running.Status != models.WorkItemStatusRunning {
				t.Errorf("refused delete changed the work item: %s, %v", running.Status, err)
			}
		})
	}
}

func TestProjectDeleteRefusesManagedWorkspace(t *testing.T) {
	f := setupAgentPrepFixture(t)
	member := f.orgUser(t, "manage-projects-")
	team := models.Team{OrganizationID: f.orgA, Name: "project-managers"}
	if err := f.db.Create(&team).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&team) })
	access := models.TeamOrganizationAccess{TeamID: team.ID, ManageProjects: true}
	if err := f.db.Create(&access).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&access) })
	f.join(t, team.ID, member)

	run := f.seedRun(t, f.runnerA1)
	now := time.Now().UTC()
	if err := f.db.Model(run).Updates(map[string]any{"status": models.RunStatusApplied, "operation": models.RunOperationPlanAndApply, "completed_at": now}).Error; err != nil {
		t.Fatal(err)
	}
	var org models.Organization
	var project models.Project
	var workspace models.Workspace
	for _, row := range []struct {
		model any
		id    any
	}{{&org, f.orgA}, {&project, f.projectA}, {&workspace, run.WorkspaceID}} {
		if err := f.db.Take(row.model, "id = ?", row.id).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Unscoped().Model(&workspace).UpdateColumn("deleted_at", nil)
		f.db.Unscoped().Model(&project).UpdateColumn("deleted_at", nil)
	})

	router := tombstoneDeleteRouter(&orgVersionFixture{db: f.db})
	byID := "/api/v2/projects/" + project.ID.String()
	for _, path := range []string{byID, "/api/v2/organizations/" + org.Name + "/projects/" + project.Name} {
		code, body := storedAsSentCall(t, router, http.MethodDelete, path, member, "")
		if code != http.StatusConflict || !strings.Contains(string(body), workspace.Name) {
			t.Fatalf("delete %s = %d (%s), want 409 naming %s", path, code, body, workspace.Name)
		}
	}
	if err := f.db.Take(&workspace, "id = ?", workspace.ID).Error; err != nil {
		t.Fatalf("refused delete changed workspace: %v", err)
	}

	destroy := models.Run{WorkspaceID: workspace.ID, Status: models.RunStatusApplied, Operation: models.RunOperationDestroy, CompletedAt: new(now.Add(time.Second))}
	if err := f.db.Create(&destroy).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&destroy) })
	if code, body := storedAsSentCall(t, router, http.MethodDelete, byID, member, ""); code != http.StatusNoContent {
		t.Fatalf("delete after successful destroy = %d (%s), want 204", code, body)
	}
	if err := f.db.Unscoped().Take(&workspace, "id = ?", workspace.ID).Error; err != nil || workspace.DeletedWith == nil || *workspace.DeletedWith != project.ID.String() {
		t.Fatalf("workspace was not retained with its project: %v, %v", workspace.DeletedWith, err)
	}
}
