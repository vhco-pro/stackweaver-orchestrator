// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestWorkspaceTaskPlanAccessRequiresBothPermissions(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_task_plan_grant_", &gorm.Config{})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{ID: uuid.New(), Name: "task-fixture"}
	project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "Plan access"}
	workspace := models.Workspace{ProjectID: project.ID, Name: "private-plan"}
	task := models.RunTask{
		OrganizationID: org.ID, Name: "fixture-task", URL: "https://tasks.example/policy",
		Enabled: true, GlobalEnabled: true, GlobalStages: models.StringArray{models.TaskStagePreApply}, GlobalEnforcementLevel: models.TaskEnforcementMandatory,
	}
	for _, model := range []any{&org, &project, &workspace, &task} {
		if err := db.Create(model).Error; err != nil {
			t.Fatalf("seed %T: %v", model, err)
		}
	}
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	attachments := repository.NewWorkspaceTaskRepository(db)
	h := NewWorkspaceRunTaskHandlerV2(attachments, repository.NewRunTaskRepository(db), repository.NewWorkspaceRepository(db),
		auth.NewService(repository.NewUserRepository(db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		id, _ := uuid.Parse(c.GetHeader("X-Fixture-User"))
		c.Set("user_id", id)
		c.Next()
	})
	router.GET("/api/v2/workspaces/:id/run-tasks/:task_id/plan-access", h.PlanAccess)
	router.PUT("/api/v2/workspaces/:id/run-tasks/:task_id/plan-access", h.PlanAccess)
	router.DELETE("/api/v2/workspaces/:id/run-tasks/:task_id/plan-access", h.PlanAccess)
	path := "/api/v2/workspaces/" + workspace.ID + "/run-tasks/" + task.ID + "/plan-access"
	request := func(user models.User, method, query, body string, status int) string {
		t.Helper()
		req := httptest.NewRequest(method, path+query, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Fixture-User", user.ID.String())
		reply := httptest.NewRecorder()
		router.ServeHTTP(reply, req)
		if reply.Code != status || reply.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("%s %s: got %d %s, want %d", method, query, reply.Code, reply.Body.String(), status)
		}
		return reply.Body.String()
	}
	seedUser := func(name, state string, tasks bool) models.User {
		t.Helper()
		custom := "custom"
		user := models.User{ID: uuid.New(), ZitadelSubject: name, Email: name + "@test.example"}
		team := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: name}
		rows := []any{
			&user, &team, &models.OrganizationMember{OrganizationID: org.ID, UserID: user.ID},
			&models.TeamMember{TeamID: team.ID, UserID: user.ID}, &models.TeamProjectAccess{
				TeamID: team.ID, ProjectID: project.ID,
				Access: &custom, WorkspaceRunTasks: &tasks, WorkspaceStateVersions: &state,
			},
		}
		for _, row := range rows {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
		return user
	}
	const grant = `{"data":{"type":"workspace-task-plan-access","attributes":{"full-plan-access":true}}}`
	for _, member := range []models.User{seedUser("task-manager-only", "read-outputs", true), seedUser("state-reader-only", "read", false)} {
		request(member, http.MethodGet, "", "", http.StatusForbidden)
		request(member, http.MethodPut, "", grant, http.StatusForbidden)
		request(member, http.MethodDelete, "", "", http.StatusForbidden)
	}
	both := seedUser("task-manager-with-state", "read", true)
	if body := request(both, http.MethodGet, "", "", http.StatusOK); !strings.Contains(body, `"full-plan-access":false`) {
		t.Fatalf("unapproved inherited task: %s", body)
	}
	request(both, http.MethodPut, "?inherit_organization_task=true", grant, http.StatusOK)
	attachment := models.WorkspaceTask{WorkspaceID: workspace.ID, TaskID: task.ID, Stages: models.StringArray{models.TaskStagePostPlan}, EnforcementLevel: models.TaskEnforcementAdvisory}
	if err := attachments.Create(&attachment); err != nil {
		t.Fatal(err)
	}
	request(both, http.MethodPut, "?inherit_organization_task=false", grant, http.StatusOK)
	request(both, http.MethodDelete, "?inherit_organization_task=true", "", http.StatusNotFound)
	if body := request(both, http.MethodGet, "", "", http.StatusOK); !strings.Contains(body, `"full-plan-access":true`) || !strings.Contains(body, `"inherit-organization-task":false`) {
		t.Fatalf("the inherited revoke altered an explicit grant: %s", body)
	}
	request(both, http.MethodDelete, "?inherit_organization_task=false", "", http.StatusNoContent)
	t.Run("a grant authorized in the source cannot be written in the destination", func(t *testing.T) {
		destination := models.Project{OrganizationID: org.ID, Name: "Destination"}
		if err := db.Create(&destination).Error; err != nil {
			t.Fatal(err)
		}
		holder := dbtest.HoldRow(t, db, "workspaces", workspace.ID, "project_id = ?", destination.ID)
		req := httptest.NewRequest(http.MethodPut, path+"?inherit_organization_task=false", strings.NewReader(grant))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Fixture-User", both.ID.String())
		reply := httptest.NewRecorder()
		holder.CommitBehind(t, db, func() { router.ServeHTTP(reply, req) })
		if reply.Code != http.StatusConflict || !strings.Contains(reply.Body.String(), "workspace-project-changed") {
			t.Errorf("stale plan access grant answered %d %s, want a project conflict", reply.Code, reply.Body.String())
		}
		var grants int64
		if err := db.Model(&models.TaskPlanGrant{}).Where("workspace_id = ? AND association LIKE ?", workspace.ID, "workspace:%").Count(&grants).Error; err != nil || grants != 0 {
			t.Errorf("stale grant stored %d rows: %v", grants, err)
		}
	})
}
