// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// The organization task documents show a caller only the attachments of the workspaces the
// workspace task routes would let them read.
func TestRunTaskAttachmentsFollowWorkspaceRead(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	visibleID, _, _ := f.create(t, nil)
	sfx := uuid.NewString()[:8]

	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "taskaccess-other-" + sfx}
	hidden := &models.Workspace{ProjectID: other.ID, Name: "taskaccess-hidden-" + sfx}
	member := &models.User{ID: uuid.New(), ZitadelSubject: "taskaccess-" + sfx, Email: "taskaccess-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgID, Name: "taskaccess-" + sfx}
	read := "read"
	seed := []any{
		other, hidden, member, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgID, UserID: member.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: member.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectID, Access: &read},
		&models.TeamOrganizationAccess{TeamID: team.ID, ManageRunTasks: true},
	}
	for _, obj := range seed {
		if err := f.db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	taskRepo := repository.NewRunTaskRepository(f.db)
	attachmentRepo := repository.NewWorkspaceTaskRepository(f.db)
	task := &models.RunTask{OrganizationID: f.orgID, Name: "access-" + sfx, URL: "https://example.test/task", Enabled: true}
	t.Cleanup(func() {
		for _, step := range []*gorm.DB{
			f.db.Where("id = ?", task.ID).Delete(&models.RunTask{}),
			f.db.Where("id = ?", hidden.ID).Delete(&models.Workspace{}),
			f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{}),
			f.db.Where("team_id = ?", team.ID).Delete(&models.TeamProjectAccess{}),
			f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{}),
			f.db.Where("id = ?", team.ID).Delete(&models.Team{}),
			f.db.Where("user_id = ?", member.ID).Delete(&models.OrganizationMember{}),
			f.db.Where("id = ?", member.ID).Delete(&models.User{}),
			f.db.Where("id = ?", other.ID).Delete(&models.Project{}),
		} {
			if step.Error != nil {
				t.Errorf("cleanup: %v", step.Error)
			}
		}
	})
	if err := taskRepo.Create(task); err != nil {
		t.Fatal(err)
	}
	attach := func(workspaceID string, projectID uuid.UUID) *models.WorkspaceTask {
		wt := &models.WorkspaceTask{
			TaskID: task.ID, WorkspaceID: workspaceID,
			EnforcementLevel: models.TaskEnforcementMandatory, Stages: models.StringArray{models.TaskStagePostPlan},
		}
		if err := attachmentRepo.Create(wt, projectID); err != nil {
			t.Fatal(err)
		}
		return wt
	}
	visible := attach(visibleID, f.projectID)
	secret := attach(hidden.ID, other.ID)

	h := NewRunTaskHandlerV2(taskRepo, attachmentRepo, f.h.orgRepo, f.h.authService, f.h.rbacService, nil, nil)
	f.router.GET("/api/v2/organizations/:name/tasks", h.List)
	f.router.GET("/api/v2/tasks/:id", h.Read)
	f.router.PATCH("/api/v2/tasks/:id", h.Update)

	requests := []struct{ name, method, path, body string }{
		{"list", http.MethodGet, "/api/v2/organizations/" + f.orgName + "/tasks", ""},
		{"read", http.MethodGet, "/api/v2/tasks/" + task.ID, ""},
		{"include workspace_tasks", http.MethodGet, "/api/v2/tasks/" + task.ID + "?include=workspace_tasks", ""},
		{"include workspace", http.MethodGet, "/api/v2/tasks/" + task.ID + "?include=workspace_tasks.workspace", ""},
		{"update", http.MethodPatch, "/api/v2/tasks/" + task.ID, `{"data":{"type":"tasks","attributes":{"description":"edited"}}}`},
	}
	for _, tc := range requests {
		for _, caller := range []struct {
			name, userID string
			seesHidden   bool
		}{{"owner", "", true}, {"project member", member.ID.String(), false}} {
			t.Run(tc.name+" as "+caller.name, func(t *testing.T) {
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/vnd.api+json")
				req.Header.Set("X-Test-User", caller.userID)
				res := httptest.NewRecorder()
				f.router.ServeHTTP(res, req)
				body := res.Body.String()
				if res.Code != http.StatusOK || !strings.Contains(body, visible.ID) {
					t.Fatalf("%d, want 200 with the readable attachment: %s", res.Code, body)
				}
				for _, value := range []string{secret.ID, hidden.ID} {
					// The workspace ID appears only in included records.
					if value == hidden.ID && !strings.Contains(tc.name, "include") {
						continue
					}
					if got := strings.Contains(body, value); got != caller.seesHidden {
						t.Errorf("response names %s = %t, want %t: %s", value, got, caller.seesHidden, body)
					}
				}
			})
		}
	}
}

// An update's response lists the attachments as they are once the edit is stored.
func TestRunTaskUpdateReadsAttachmentsAfterTheEdit(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	workspaceID, _, _ := f.create(t, nil)
	other, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	taskRepo := repository.NewRunTaskRepository(f.db)
	attachmentRepo := repository.NewWorkspaceTaskRepository(f.db)
	task := &models.RunTask{OrganizationID: f.orgID, Name: "detach", URL: "https://example.test/task", Enabled: true}
	if err := taskRepo.Create(task); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := taskRepo.Delete(task.ID); err != nil {
			t.Errorf("removing run task: %v", err)
		}
	})
	attachment := &models.WorkspaceTask{
		TaskID: task.ID, WorkspaceID: workspaceID,
		EnforcementLevel: models.TaskEnforcementMandatory, Stages: models.StringArray{models.TaskStagePostPlan},
	}
	if err := attachmentRepo.Create(attachment, f.projectID); err != nil {
		t.Fatal(err)
	}
	h := NewRunTaskHandlerV2(taskRepo, attachmentRepo, f.h.orgRepo, f.h.authService, f.h.rbacService, nil, nil)
	f.router.PATCH("/api/v2/tasks/:id", h.Update)
	// Another request detaches the workspace just before the edit is written.
	detached := false
	if err := f.db.Callback().Update().Before("gorm:update").Register("fixture:detach", func(tx *gorm.DB) {
		if tx.Statement.Table == "run_tasks" && !detached {
			detached = true
			if err := repository.NewWorkspaceTaskRepository(other).Delete(attachment.ID); err != nil {
				_ = tx.AddError(err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPatch, "/api/v2/tasks/"+task.ID,
		strings.NewReader(`{"data":{"type":"tasks","attributes":{"description":"edited"}}}`))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	res := httptest.NewRecorder()
	f.router.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !detached {
		t.Fatalf("update = %d (detached %t): %s", res.Code, detached, res.Body)
	}
	if strings.Contains(res.Body.String(), attachment.ID) {
		t.Errorf("response still lists the detached attachment: %s", res.Body)
	}
}
