// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestRunTaskAttachmentReadError(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	workspaceID, _, _ := f.create(t, nil)
	taskRepo := repository.NewRunTaskRepository(f.db)
	attachmentRepo := repository.NewWorkspaceTaskRepository(f.db)
	task := &models.RunTask{OrganizationID: f.orgID, Name: "check", URL: "https://example.test/task", Enabled: true}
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
	f.router.GET("/api/v2/organizations/:name/tasks", h.List)
	f.router.GET("/api/v2/tasks/:id", h.Read)
	f.router.PATCH("/api/v2/tasks/:id", h.Update)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, req)
		return res
	}
	list := "/api/v2/organizations/" + f.orgName + "/tasks"
	read := "/api/v2/tasks/" + task.ID + "?include=workspace_tasks"
	for _, path := range []string{list, read} {
		if res := request(http.MethodGet, path, ""); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), attachment.ID) {
			t.Fatalf("before query error, GET %s = %d: %s", path, res.Code, res.Body)
		}
	}
	const privateError = "fixture attachment query failure"
	if err := f.db.Callback().Query().Before("gorm:query").Register("fixture:attachment-query", func(tx *gorm.DB) {
		if tx.Statement.Table == "workspace_tasks" {
			_ = tx.AddError(errors.New(privateError))
		}
	}); err != nil {
		t.Fatal(err)
	}
	check := func(method, path, body string) {
		t.Helper()
		res := request(method, path, body)
		if res.Code != http.StatusInternalServerError || !strings.Contains(res.Body.String(), "Reading run task attachments") || strings.Contains(res.Body.String(), privateError) {
			t.Errorf("%s %s = %d: %s", method, path, res.Code, res.Body)
		}
	}
	check(http.MethodGet, list, "")
	check(http.MethodGet, read, "")
	check(http.MethodPatch, "/api/v2/tasks/"+task.ID, `{"data":{"type":"tasks","attributes":{"description":"edited"}}}`)
	stored, err := taskRepo.GetByID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Description != "" {
		t.Errorf("stored description = %q after attachment query error, want unchanged", stored.Description)
	}
}
