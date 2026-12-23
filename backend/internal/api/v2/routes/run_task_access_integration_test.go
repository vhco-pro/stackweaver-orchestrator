// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Which team access levels may attach run tasks to a workspace: in TFE, workspace admin, project
// maintain and admin, and custom access that names it.

//go:build integration

package routes_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestRunTaskManagementFollowsTheAccessLevel(t *testing.T) {
	f := setupScopedTokens(t)
	yes := true
	workspace := func(a models.TeamWorkspaceAccess) any { a.WorkspaceID = f.wsInP.ID; return &a }
	project := func(a models.TeamProjectAccess) any { a.ProjectID = f.project.ID; return &a }
	cases := []struct {
		name    string
		access  any
		allowed bool
	}{
		{"workspace read", workspace(models.TeamWorkspaceAccess{Access: new("read")}), false},
		{"workspace plan", workspace(models.TeamWorkspaceAccess{Access: new("plan")}), false},
		{"workspace write", workspace(models.TeamWorkspaceAccess{Access: new("write")}), false},
		{"workspace admin", workspace(models.TeamWorkspaceAccess{Access: new("admin")}), true},
		{"workspace custom with run tasks", workspace(models.TeamWorkspaceAccess{Runs: new("read"), RunTasks: &yes}), true},
		{"project read", project(models.TeamProjectAccess{Access: new("read")}), false},
		{"project write", project(models.TeamProjectAccess{Access: new("write")}), false},
		{"project maintain", project(models.TeamProjectAccess{Access: new("maintain")}), true},
		{"project admin", project(models.TeamProjectAccess{Access: new("admin")}), true},
		{"project custom with run tasks", project(models.TeamProjectAccess{Access: new("custom"), WorkspaceRunTasks: &yes}), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := uuid.NewString()[:8]
			user := models.User{ID: uuid.New(), Email: "tasks-" + s + "@example.com", Name: "tasks " + s, ZitadelSubject: "tasks-" + s}
			team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "tasks-" + s}
			switch a := tc.access.(type) {
			case *models.TeamWorkspaceAccess:
				a.TeamID = team.ID
			case *models.TeamProjectAccess:
				a.TeamID = team.ID
			}
			for _, row := range []any{&user, &team, &models.TeamMember{TeamID: team.ID, UserID: user.ID}, tc.access} {
				if err := f.h.db.Create(row).Error; err != nil {
					t.Fatalf("seed %T: %v", row, err)
				}
			}
			t.Cleanup(func() { f.h.db.Delete(&models.User{}, "id = ?", user.ID) })
			_, token, err := f.keys.CreateUserToken(user.ID, "tasks-"+s, nil)
			if err != nil {
				t.Fatal(err)
			}
			task := models.RunTask{OrganizationID: f.org.ID, Name: "tasks-" + s, URL: "https://tasks.example.com/" + s, Category: "task", Enabled: true}
			if err := f.h.db.Create(&task).Error; err != nil {
				t.Fatal(err)
			}
			rec := f.do(t, token, http.MethodPost, "/api/v2/workspaces/"+f.wsInP.ID+"/tasks", map[string]any{"data": map[string]any{
				"type":          "workspace-tasks",
				"attributes":    map[string]any{"enforcement-level": "advisory", "stages": []string{"post_plan"}},
				"relationships": map[string]any{"task": map[string]any{"data": map[string]any{"type": "tasks", "id": task.ID}}},
			}})
			want, wantAttached := http.StatusForbidden, int64(0)
			if tc.allowed {
				want, wantAttached = http.StatusCreated, 1
			}
			if rec.Code != want {
				t.Errorf("POST = %d, want %d: %s", rec.Code, want, rec.Body.String())
			}
			if !tc.allowed && !strings.Contains(rec.Body.String(), "run tasks") {
				t.Errorf("refused for another reason: %s", rec.Body.String())
			}
			var attached int64
			if err := f.h.db.Model(&models.WorkspaceTask{}).Where("workspace_id = ? AND task_id = ?", f.wsInP.ID, task.ID).Count(&attached).Error; err != nil {
				t.Fatal(err)
			}
			if attached != wantAttached {
				t.Errorf("attached %d times, want %d", attached, wantAttached)
			}
		})
	}
}
