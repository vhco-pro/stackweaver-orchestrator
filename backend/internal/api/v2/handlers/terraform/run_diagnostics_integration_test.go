// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

func TestPrivateRunDiagnosticsRequireCurrentFullStateRead(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	f := setupStateVersionContract(t)
	var project models.Project
	if err := f.db.Take(&project, "id = ?", f.workspace.ProjectID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Where("user_id = ?", f.other.ID).Delete(&models.TeamMember{}).Error; err != nil {
		t.Fatal(err)
	}
	team := &models.Team{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "diagnostic-readers"}
	membership := &models.TeamMember{TeamID: team.ID, UserID: f.other.ID}
	custom, outputs, runs := "custom", "read-outputs", "read"
	access := &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: f.workspace.ID, Access: &custom, StateVersions: &outputs, Runs: &runs}
	for _, row := range []any{team, membership, access} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.db.Delete(row).Error })
	}
	now := time.Now().UTC()
	if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).Updates(map[string]any{
		"attempt": 1, "apply_started_at": now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	cryptoSvc, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	const private = "retained private canary\n"
	sealed, err := cryptoSvc.EncryptAtRest([]byte(private))
	if err != nil {
		t.Fatal(err)
	}
	key := runnercontract.PrivateDiagnosticExcerptKey(f.runID, "apply", 1)
	if err := f.store.Put(t.Context(), key, sealed); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Put(t.Context(), models.RunLogKey(f.runID, "apply"), []byte("older mixed text canary")); err != nil {
		t.Fatal(err)
	}
	orgs := repository.NewOrganizationRepository(f.db)
	h := &RunHandlerV2{
		runRepo: repository.NewRunRepository(f.db), workspaceRepo: repository.NewWorkspaceRepository(f.db),
		authService: auth.NewService(repository.NewUserRepository(f.db)),
		rbacService: rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		orgRepo:     orgs, storageClient: f.store, cryptoSvc: cryptoSvc,
		taskStageRepo: repository.NewTaskStageRepository(f.db),
	}
	f.router.GET("/runs/:id", h.Get)
	f.router.GET("/runs/:id/placement", h.GetPlacement)
	f.router.GET("/runs/:id/logs/apply", h.GetApplyLogs)
	f.router.GET("/runs/:id/diagnostics/:phase", h.GetPrivateDiagnostics)
	request := func(user *models.User, path string, status int, body string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/runs/"+f.runID+path, nil)
		req.Header.Set("X-Test-User", user.ID.String())
		resp := httptest.NewRecorder()
		f.router.ServeHTTP(resp, req)
		if resp.Code != status || resp.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("diagnostics %s: got status %d and %q", path, resp.Code, resp.Body.String())
		}
		if status == http.StatusOK && resp.Body.String() != body {
			t.Fatalf("diagnostics %s returned %q, want %q", path, resp.Body.String(), body)
		}
		if status != http.StatusOK && (!strings.Contains(resp.Body.String(), `"errors"`) || strings.Contains(resp.Body.String(), "canary")) {
			t.Fatalf("diagnostics error has the wrong envelope: %q", resp.Body.String())
		}
	}
	request(f.other, "/logs/apply", http.StatusOK, "\x02OpenTofu apply started.\nProtected plan delivery\n\n")
	request(f.other, "/diagnostics/apply", http.StatusForbidden, "")
	request(f.owner, "/diagnostics/apply?offset=9&limit=7", http.StatusOK, "private")
	if err := f.db.Model(access).UpdateColumn("state_versions", "read").Error; err != nil {
		t.Fatal(err)
	}
	request(f.other, "/diagnostics/apply", http.StatusOK, private)
	if err := f.db.Model(access).UpdateColumn("state_versions", "read-outputs").Error; err != nil {
		t.Fatal(err)
	}
	request(f.other, "/diagnostics/apply", http.StatusForbidden, "")
	h.cryptoSvc = nil
	request(f.owner, "/diagnostics/apply", http.StatusServiceUnavailable, "")
	if err := f.store.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	request(f.owner, "/diagnostics/apply", http.StatusOK, "older mixed text canary")
	if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).Updates(map[string]any{
		"status": models.RunStatusErrored, "completed_at": now, "error_message": "private failure canary",
	}).Error; err != nil {
		t.Fatal(err)
	}
	request(f.owner, "/diagnostics/apply?failure=true", http.StatusOK, "private failure canary")
	request(f.owner, "/diagnostics/apply?failure=true&offset=8&limit=7", http.StatusOK, "failure")
	request(f.owner, "/diagnostics/plan?failure=true", http.StatusOK, "")
	request(f.other, "/diagnostics/apply?failure=true", http.StatusForbidden, "")
	request(f.other, "/logs/apply", http.StatusOK, "\x02OpenTofu apply started.\nProtected plan delivery\n\nExecution failed. Private diagnostics are available to authorized readers.\n\x03")
	// Completion text that resembles a pull diagnostic still requires full-state access.
	const privateImage = "private-completion-canary.example/team/image:1"
	if err := f.db.Model(&models.Run{}).Where("id = ?", f.runID).
		UpdateColumn("error_message", "Pulling image "+privateImage+": not found").Error; err != nil {
		t.Fatal(err)
	}
	readRun := func(path string) string {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/runs/"+f.runID+path, nil)
		req.Header.Set("X-Test-User", f.other.ID.String())
		resp := httptest.NewRecorder()
		f.router.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("run%s returned HTTP %d: %s", path, resp.Code, resp.Body)
		}
		return resp.Body.String()
	}
	for _, path := range []string{"", "/placement"} {
		if body := readRun(path); strings.Contains(body, privateImage) || strings.Contains(body, `"image-pull"`) {
			t.Errorf("run%s published private completion text: %s", path, body)
		}
	}

	// A configuration capture publishes its own placement diagnostic without modifying the TFE response.
	runRow := f.db.Model(&models.Run{}).Where("id = ?", f.runID)
	if err := runRow.Updates(map[string]any{"status": models.RunStatusPending, "error_message": ""}).Error; err != nil {
		t.Fatal(err)
	}
	pull := &models.PlacementImagePull{ImagePull: models.ImagePull{Image: "registry.example.test/platform/runner:1", Reason: "not found"}}
	capture := &models.WorkItem{
		OrganizationID: project.OrganizationID, RunID: &f.runID, Kind: models.WorkItemConfigurationSnapshot,
		Status:    models.WorkItemStatusPending,
		Placement: models.JobPlacement{Identity: &models.PlacementIdentity{ImagePull: pull}},
	}
	if err := f.db.Create(capture).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Delete(capture).Error })
	if body := readRun("/placement"); !strings.Contains(body, pull.Message(false)) {
		t.Fatalf("configuration capture wait is absent: %s", body)
	}
	pull.Failed = true
	if err := f.db.Model(capture).UpdateColumn("placement_identity", repository.PlacementImagePullColumn(pull)).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := ansible.NewWorkItemRuntime(f.db, nil, nil).FinishedStatus(t.Context(), capture, models.WorkItemStatusFailed, pull.Message(true), nil); err != nil {
		t.Fatal(err)
	}
	if body := readRun("/placement"); !strings.Contains(body, pull.Message(true)) {
		t.Errorf("configuration capture failure is absent: %s", body)
	}
	if body := readRun(""); strings.Contains(body, pull.Image) || strings.Contains(body, `"image-pull"`) {
		t.Errorf("TFE run published a placement diagnostic: %s", body)
	}
}
