// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An edit of a run task, a workspace run task or a notification configuration writes only what it
// changes, and a URL is never mixed with another edit's key (E-05 in
// docs/internal/analysis/lost-update-race-audit.md).
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/terraform/ -run 'TestEditOverlap'

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func TestEditOverlap(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(service.Close)
	f := setupWorkspaceByIDAuthzFixture(t)
	orgRepo, teamRepo, projectRepo, workspaceRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db), repository.NewWorkspaceRepository(f.db)
	authSvc := auth.NewService(repository.NewUserRepository(f.db))
	rbacSvc := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)
	cipher, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	taskRepo, attachments, notifications := repository.NewRunTaskRepository(f.db), repository.NewWorkspaceTaskRepository(f.db), repository.NewNotificationConfigurationRepository(f.db)
	f.router.PATCH("/tasks/:id", NewRunTaskHandlerV2(taskRepo, attachments, orgRepo, authSvc, rbacSvc, cipher, runtask.NewService(cipher)).Update)
	f.router.PATCH("/workspaces/:id/tasks/:tid", NewWorkspaceRunTaskHandlerV2(attachments, taskRepo, workspaceRepo, authSvc, rbacSvc).Update)
	f.router.PATCH("/notification-configurations/:id", NewNotificationConfigurationHandlerV2(notifications, workspaceRepo, projectRepo, orgRepo, teamRepo, authSvc, rbacSvc, cipher, nil).Update)

	task := &models.RunTask{OrganizationID: f.org.ID, Name: "overlap", URL: service.URL, Category: "task", Enabled: true, GlobalStages: models.StringArray{"post_plan"}, GlobalEnforcementLevel: "mandatory"}
	if err := taskRepo.Create(task); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = taskRepo.Delete(task.ID) })
	unconfiguredTask := &models.RunTask{OrganizationID: f.org.ID, Name: "unconfigured", URL: service.URL, Enabled: true}
	if err := taskRepo.Create(unconfiguredTask); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = taskRepo.Delete(unconfiguredTask.ID) })
	createTaskToEnable := func(name string, enabled bool) *models.RunTask {
		t.Helper()
		task := &models.RunTask{OrganizationID: f.org.ID, Name: name, URL: service.URL, Enabled: enabled, GlobalStages: models.StringArray{"post_plan"}}
		if err := taskRepo.Create(task); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = taskRepo.Delete(task.ID) })
		return task
	}
	disabledTask := createTaskToEnable("disabled", false)
	localTask := createTaskToEnable("local", true)
	attachment := &models.WorkspaceTask{WorkspaceID: f.workspaceID, TaskID: task.ID, EnforcementLevel: "mandatory", Stages: models.StringArray{"post_plan"}}
	if err := attachments.Create(attachment); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attachments.Delete(attachment.ID) })
	config := &models.NotificationConfiguration{WorkspaceID: &f.workspaceID, Name: "overlap", Destination: models.NotificationDestinationGeneric, URL: "https://example.test/a", Enabled: true, Triggers: models.StringArray{"run:completed", "run:errored", "run:created"}}
	if err := notifications.Create(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notifications.Delete(config.ID) })
	configToDisable := &models.NotificationConfiguration{WorkspaceID: &f.workspaceID, Name: "disable", Destination: models.NotificationDestinationGeneric, URL: "https://example.test/a", Enabled: true}
	if err := notifications.Create(configToDisable); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notifications.Delete(configToDisable.ID) })

	encrypt := func(plain string) string {
		t.Helper()
		sealed, err := cipher.Encrypt(plain)
		if err != nil {
			t.Fatal("encrypting test secret")
		}
		return sealed
	}
	rotatedKey := encrypt("overlap-test-task-key")
	currentTaskKey := encrypt("currently configured HMAC key")
	concurrentTaskKey := encrypt("concurrently edited HMAC key")
	rotatedToken := encrypt("overlap-test-notification-token")
	taskPath, configPath := "/tasks/"+task.ID, "/notification-configurations/"+config.ID
	for _, tc := range []struct {
		name, table, id, meanwhile, path, typ, attributes, want string
		conflict                                                bool
	}{
		{
			"run task", "run_tasks", task.ID, "enabled = false, hmac_key = '" + currentTaskKey + "', association_revision = association_revision + 1", taskPath, "tasks",
			`{"description":"edited","enabled":true}`,
			"NOT enabled AND hmac_key = '" + currentTaskKey + "' AND description = 'edited' AND association_revision = 2 AND destination_revision = 1", false,
		},
		{
			"run task URL and key", "run_tasks", task.ID, "hmac_key = '" + concurrentTaskKey + "'", taskPath, "tasks",
			`{"description":"again","url":"` + service.URL + `/other"}`,
			"hmac_key = '" + concurrentTaskKey + "' AND url = '" + service.URL + "' AND description = 'edited' AND destination_revision = 1", true,
		},
		{
			"workspace run task", "workspace_tasks", attachment.ID, `stages = '["pre_apply"]'`, "/workspaces/" + f.workspaceID + "/tasks/" + attachment.ID, "workspace-tasks",
			`{"stages":["post_plan"],"enforcement-level":"advisory"}`,
			`enforcement_level = 'mandatory' AND stages = '["pre_apply"]'`, true,
		},
		{
			"global run task stages and enforcement", "run_tasks", task.ID, `global_stages = '["pre_apply"]'`, taskPath, "tasks",
			`{"global-configuration":{"stages":["post_plan"],"enforcement-level":"advisory"}}`,
			`global_enforcement_level = 'mandatory' AND global_stages = '["pre_apply"]'`, true,
		},
		{
			"global run task enabling and stages", "run_tasks", task.ID, "global_enabled = true", taskPath, "tasks",
			`{"global-configuration":{"enabled":false,"stages":["pre_plan"]}}`,
			`global_enabled AND global_stages = '["post_plan"]'`, true,
		},
		{
			"run task description while global settings are configured", "run_tasks", unconfiguredTask.ID, `global_enabled = true, global_stages = '["pre_apply"]', global_enforcement_level = 'mandatory'`, "/tasks/" + unconfiguredTask.ID, "tasks",
			`{"description":"edited"}`,
			`description = 'edited' AND global_enabled AND global_stages = '["pre_apply"]' AND global_enforcement_level = 'mandatory'`, false,
		},
		{
			"run task same key rotation", "run_tasks", task.ID, "hmac_key = '" + rotatedKey + "'", taskPath, "tasks",
			`{"hmac-key":"overlap-test-task-key"}`,
			"hmac_key = '" + rotatedKey + "'", false,
		},
		{
			"run task key echo", "run_tasks", task.ID, "url = '" + service.URL + "/moved'", taskPath, "tasks",
			`{"description":"echoed","hmac-key":"overlap-test-task-key"}`,
			"url = '" + service.URL + "/moved' AND hmac_key = '" + rotatedKey + "' AND description = 'echoed'", false,
		},
		{
			"run task enabling and URL", "run_tasks", disabledTask.ID, "url = '" + service.URL + "/moved', destination_revision = destination_revision + 1", "/tasks/" + disabledTask.ID, "tasks",
			`{"enabled":true}`,
			"NOT enabled AND url = '" + service.URL + "/moved' AND association_revision = 1 AND destination_revision = 2", true,
		},
		{
			"global run task enabling and URL", "run_tasks", localTask.ID, "url = '" + service.URL + "/moved', destination_revision = destination_revision + 1", "/tasks/" + localTask.ID, "tasks",
			`{"global-configuration":{"enabled":true,"stages":["post_plan"]}}`,
			"NOT global_enabled AND url = '" + service.URL + "/moved' AND association_revision = 1 AND destination_revision = 2", true,
		},
		{
			"notification configuration", "notification_configurations", config.ID, "enabled = false, url = 'https://example.test/b', token = 'rotated'", configPath, "notification-configurations",
			`{"name":"renamed","enabled":true}`,
			"NOT enabled AND url = 'https://example.test/b' AND token = 'rotated' AND name = 'renamed'", false,
		},
		{
			"notification URL and token", "notification_configurations", config.ID, "url = 'https://example.test/c'", configPath, "notification-configurations",
			`{"name":"again","token":"new"}`,
			"url = 'https://example.test/c' AND token = 'rotated' AND name = 'renamed'", true,
		},
		{
			"notification enabling and URL", "notification_configurations", config.ID, "url = 'https://example.test/d'", configPath, "notification-configurations",
			`{"enabled":true}`,
			"NOT enabled AND url = 'https://example.test/d'", true,
		},
		{
			"notification reordered trigger echo", "notification_configurations", config.ID, "url = 'https://example.test/reordered'", configPath, "notification-configurations",
			`{"name":"reordered","triggers":["run:created","run:completed","run:errored"]}`,
			`name = 'reordered' AND url = 'https://example.test/reordered' AND triggers = '["run:completed","run:errored","run:created"]'`, false,
		},
		{
			"notification triggers and URL", "notification_configurations", config.ID, `triggers = '["run:created"]'`, configPath, "notification-configurations",
			`{"url":"https://example.test/e"}`,
			`triggers = '["run:created"]' AND url = 'https://example.test/reordered'`, true,
		},
		{
			"notification same token rotation", "notification_configurations", config.ID, "token = '" + rotatedToken + "'", configPath, "notification-configurations",
			`{"token":"overlap-test-notification-token"}`,
			"token = '" + rotatedToken + "'", false,
		},
		{
			"notification disabling and URL", "notification_configurations", configToDisable.ID, "url = 'https://example.test/disable'", "/notification-configurations/" + configToDisable.ID, "notification-configurations",
			`{"enabled":false}`,
			"enabled AND url = 'https://example.test/disable'", true,
		},
		{
			"notification token echo", "notification_configurations", config.ID, "enabled = false", configPath, "notification-configurations",
			`{"name":"echoed","token":"overlap-test-notification-token","enabled":true}`,
			"NOT enabled AND token = '" + rotatedToken + "' AND name = 'echoed'", false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patch := func() *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, tc.path, strings.NewReader(`{"data":{"type":"`+tc.typ+`","attributes":`+tc.attributes+`}}`))
				req.Header.Set("Content-Type", "application/vnd.api+json")
				req.Header.Set("X-Test-User", f.owner.ID.String())
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				return rec
			}
			var rec *httptest.ResponseRecorder
			dbtest.HoldRow(t, f.db, tc.table, tc.id, tc.meanwhile).CommitBehind(t, f.db, func() { rec = patch() })
			if tc.conflict {
				if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"edit_conflict"`) {
					t.Errorf("PATCH = %d (%s), want 409 edit_conflict", rec.Code, rec.Body)
				}
			} else if rec.Code != http.StatusOK {
				t.Fatalf("PATCH = %d (%s)", rec.Code, rec.Body)
			}
			var n int64
			if err := f.db.Raw("SELECT count(*) FROM "+tc.table+" WHERE id = ? AND "+tc.want, tc.id).Scan(&n).Error; err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("the stored row is not: %s", tc.want)
			}
			if tc.conflict {
				if rec := patch(); rec.Code != http.StatusOK {
					t.Errorf("the repeated PATCH = %d (%s)", rec.Code, rec.Body)
				}
			}
		})
	}
}

func TestRunTaskURLChangeRefusesUnreadableHMACKey(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the receiver got a handshake without the configured signature")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	f := setupWorkspaceByIDAuthzFixture(t)
	tasks := repository.NewRunTaskRepository(f.db)
	orgs := repository.NewOrganizationRepository(f.db)
	cipher, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	h := NewRunTaskHandlerV2(tasks, repository.NewWorkspaceTaskRepository(f.db), orgs,
		auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		cipher, runtask.NewService(cipher))
	f.router.PATCH("/tasks/:id", h.Update)
	task := &models.RunTask{OrganizationID: f.org.ID, Name: "unreadable", URL: receiver.URL, HMACKey: "sw1:12345678:unreadable"}
	if err := tasks.Create(task); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := tasks.Delete(task.ID); err != nil {
			t.Error(err)
		}
	})
	rec := wsAuthzRecord(t, f, http.MethodPatch, "/tasks/"+task.ID, `{"data":{"type":"tasks","attributes":{"url":"`+receiver.URL+`/new"}}}`, f.owner.ID)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), task.HMACKey) {
		t.Errorf("changing the task URL returned %d, want 500 without the stored key", rec.Code)
	}
	var reloaded models.RunTask
	if err := f.db.First(&reloaded, "id = ?", task.ID).Error; err != nil || reloaded.URL != task.URL {
		t.Fatal("the URL changed even though the configured credential could not be opened")
	}
}
