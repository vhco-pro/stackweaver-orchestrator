// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"crypto/hmac"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/outbound"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/stretchr/testify/require"
)

func TestRegistryLegacySensitiveOutput(t *testing.T) {
	value := legacy.Values(t)["state_version_outputs.value"]
	keyring := legacy.Keyring(t)
	output := models.StateVersionOutput{Value: value.Ciphertext, Sensitive: true, ValueEncrypted: true}
	if err := decryptOutput(&output, keyring); err != nil || output.Value != value.Plaintext {
		t.Fatal("the output reader did not recover the legacy sensitive output")
	}
}

func TestRegistryNotificationTokenWriterUsesEnvelope(t *testing.T) {
	value := legacy.Values(t)["notification_configurations.token"]
	keyring := legacy.Keyring(t)
	handler := &NotificationConfigurationHandlerV2{cryptoService: keyring}
	var configuration models.NotificationConfiguration
	var data notificationConfigurationData
	data.Attributes.Token = &value.Plaintext
	if err := handler.applyAttributes(&configuration, &data); err != nil {
		t.Fatal("the notification configuration writer rejected the fixture")
	}
	legacy.CheckSealed(t, keyring, configuration.Token)
}

func TestRegistryLegacyRunTaskSecrets(t *testing.T) {
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	fixtures := legacy.Values(t)
	taskKey := fixtures["run_tasks.hmac_key"]
	resultKey := fixtures["task_results.hmac_key_encrypted"]
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		secret := taskKey.Plaintext
		if r.URL.Path == "/result" {
			secret = resultKey.Plaintext
		}
		if err != nil || !hmac.Equal([]byte(r.Header.Get(runtask.SignatureHeader)), []byte(outbound.Sign(body, secret))) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(receiver.Close)

	f := setupStateVersionContract(t)
	var project models.Project
	require.NoError(t, f.db.Preload("Organization").Take(&project, "id = ?", f.workspace.ProjectID).Error)
	keyring := legacy.Keyring(t)
	service := runtask.NewService(keyring)
	orgs := repository.NewOrganizationRepository(f.db)
	tasks := repository.NewRunTaskRepository(f.db)
	handler := NewRunTaskHandlerV2(tasks, repository.NewWorkspaceTaskRepository(f.db), orgs, auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)), keyring, service)
	f.router.POST("/organizations/:name/tasks", handler.Create)
	f.router.PATCH("/tasks/:id", handler.Update)
	body, err := json.Marshal(map[string]any{"data": map[string]any{"type": "tasks", "attributes": map[string]any{
		"name": "legacy-fixture", "url": receiver.URL + "/create", "hmac-key": taskKey.Plaintext,
		"global-configuration": map[string]any{"enabled": true, "stages": []string{models.TaskStagePrePlan}},
	}}})
	require.NoError(t, err)
	status, _ := f.call(t, f.owner.ID, http.MethodPost, "/organizations/"+project.Organization.Name+"/tasks", string(body))
	if status != http.StatusCreated {
		t.Fatalf("creating the run task returned %d", status)
	}
	var task models.RunTask
	require.NoError(t, f.db.Take(&task, "organization_id = ? AND name = ?", project.OrganizationID, "legacy-fixture").Error)
	t.Cleanup(func() { require.NoError(t, tasks.Delete(task.ID)) })
	legacy.CheckSealed(t, keyring, task.HMACKey)

	models.SetPlanOutputSealer(keyring)
	t.Cleanup(func() { models.SetPlanOutputSealer(nil) })
	run := &models.Run{WorkspaceID: f.workspace.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	require.NoError(t, repository.NewRunRepository(f.db).Create(run))
	t.Cleanup(func() {
		stages := f.db.Model(&models.TaskStage{}).Select("id").Where("run_id = ?", run.ID)
		require.NoError(t, f.db.Where("task_stage_id IN (?)", stages).Delete(&models.TaskResult{}).Error)
		require.NoError(t, f.db.Where("run_id = ?", run.ID).Delete(&models.TaskStage{}).Error)
		require.NoError(t, f.db.Delete(run).Error)
	})
	var result models.TaskResult
	require.NoError(t, f.db.Take(&result, "task_id = ?", task.ID).Error)
	legacy.CheckSealed(t, keyring, result.HMACKeyEncrypted)
	if result.HMACKeyEncrypted == task.HMACKey {
		t.Fatal("materialization copied the task ciphertext")
	}

	require.NoError(t, f.db.Model(&task).Update("hmac_key", taskKey.Ciphertext).Error)
	body, err = json.Marshal(map[string]any{"data": map[string]any{"type": "tasks", "attributes": map[string]string{
		"url": receiver.URL + "/update",
	}}})
	require.NoError(t, err)
	status, _ = f.call(t, f.owner.ID, http.MethodPatch, "/tasks/"+task.ID, string(body))
	if status != http.StatusOK {
		t.Fatalf("the receiver did not authenticate the retry with the legacy run task key, status %d", status)
	}

	require.NoError(t, f.db.Model(&result).Update("hmac_key_encrypted", resultKey.Ciphertext).Error)
	require.NoError(t, f.db.Take(&result, "id = ?", result.ID).Error)
	if err := service.Deliver(t.Context(), receiver.URL+"/result", result.HMACKeyEncrypted, runtask.Request{TaskResultID: result.ID}); err != nil {
		t.Fatal("the receiver did not authenticate the delivery with the legacy task result key")
	}
}
