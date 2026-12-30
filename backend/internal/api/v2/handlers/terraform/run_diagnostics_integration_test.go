// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/redis/go-redis/v9"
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
		"attempt": 1, "started_at": now, "apply_started_at": now, "dispatched_at": now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	cryptoSvc := legacy.Keyring(t)
	value := legacy.Values(t)["private apply diagnostics"]
	private := value.Plaintext
	sealed := []byte(value.Ciphertext)
	key := runnercontract.PrivateDiagnosticExcerptKey(f.runID, "apply", 1)
	if err := f.store.Put(t.Context(), models.RunLogKey(f.runID, "apply"), []byte("older mixed text canary")); err != nil {
		t.Fatal(err)
	}
	orgs := repository.NewOrganizationRepository(f.db)
	h := &RunHandlerV2{
		runRepo: repository.NewRunRepository(f.db), workspaceRepo: repository.NewWorkspaceRepository(f.db),
		authService: auth.NewService(repository.NewUserRepository(f.db)),
		rbacService: rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		orgRepo:     orgs, storageClient: f.store, cryptoSvc: cryptoSvc,
		phaseStateRepo: repository.NewRunPhaseStateRepository(f.db),
		taskStageRepo:  repository.NewTaskStageRepository(f.db),
	}
	f.router.GET("/runs/:id", h.Get)
	f.router.GET("/runs/:id/placement", h.GetPlacement)
	f.router.GET("/runs/:id/logs/apply", h.GetApplyLogs)
	f.router.GET("/runs/:id/logs/plan", h.GetPlanLogs)
	f.router.GET("/runs/:id/logs", h.GetLogs)
	f.router.GET("/applies/:id", h.GetApply)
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
			t.Errorf("diagnostics %s returned %q, want %q", path, resp.Body.String(), body)
		}
		if status != http.StatusOK && (!strings.Contains(resp.Body.String(), `"errors"`) || strings.Contains(resp.Body.String(), "canary")) {
			t.Fatalf("diagnostics error has the wrong envelope: %q", resp.Body.String())
		}
	}
	const opening = "\x02OpenTofu apply started.\nProtected plan delivery\n\n"
	live := miniredis.RunT(t)
	redisClient := redis.NewClient(&redis.Options{Addr: live.Addr()})
	t.Cleanup(func() { _ = redisClient.Close() })
	h.logBufferService = logbuffer.NewRedisLogBuffer(redisClient)
	preflight := "\x02OpenTofu\nStackweaver apply\n\nLimits: " + strings.Repeat("memory limit notice ", 8) + "\n"
	if err := live.Set("run:logs:"+f.runID+":apply", preflight); err != nil {
		t.Fatal(err)
	}
	applyOffset := strconv.Itoa(len(opening))
	request(f.owner, "/logs/apply", http.StatusOK, preflight)
	h.SetGuardedApplies(true)
	request(f.owner, "/logs/apply", http.StatusOK, opening)
	request(f.owner, "/logs?phase=apply&offset="+applyOffset, http.StatusOK, "")
	request(f.other, "/logs/apply", http.StatusOK, opening)

	runRow := f.db.Model(&models.Run{}).Where("id = ?", f.runID)
	// A canceled apply remains open for its final diagnostic excerpt.
	{
		canceled, err := h.runRepo.Cancel(f.runID, []models.RunStatus{models.RunStatusApplying})
		if err != nil || !canceled {
			t.Fatalf("canceling the apply: canceled = %v, error = %v", canceled, err)
		}
		applyStatus := func(user *models.User, want string) {
			t.Helper()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/applies/"+f.runID, nil)
			req.Header.Set("X-Test-User", user.ID.String())
			resp := httptest.NewRecorder()
			f.router.ServeHTTP(resp, req)
			var body struct {
				Data struct {
					Attributes ApplyAttributes
				}
			}
			if err := json.Unmarshal(resp.Body.Bytes(), &body); err != nil || resp.Code != http.StatusOK {
				t.Fatalf("GET apply: %d %s", resp.Code, resp.Body)
			}
			if got := body.Data.Attributes.Status; got != want {
				t.Errorf("apply status = %q, want %q", got, want)
			}
		}
		tail := "/logs/apply?offset=" + applyOffset
		request(f.owner, tail, http.StatusOK, "")
		applyStatus(f.owner, "running")
		request(f.other, tail, http.StatusOK, "Execution canceled.\n\x03")
		applyStatus(f.other, "canceled")

		if err := f.store.Put(t.Context(), key, sealed); err != nil {
			t.Fatal(err)
		}
		request(f.owner, tail, http.StatusOK, private+"\x03")
		applyStatus(f.owner, "canceled")
		if err := f.store.Delete(t.Context(), key); err != nil {
			t.Fatal(err)
		}

		if err := runRow.UpdateColumn("dispatched_at", nil).Error; err != nil {
			t.Fatal(err)
		}
		request(f.owner, tail, http.StatusOK, "Execution canceled.\n\x03")
		if err := runRow.Updates(map[string]any{"dispatched_at": now, "completed_at": now.Add(-time.Hour)}).Error; err != nil {
			t.Fatal(err)
		}
		request(f.owner, tail, http.StatusOK, "Execution canceled.\n\x03")
		applyStatus(f.owner, "canceled")
	}
	if err := runRow.Updates(map[string]any{"status": models.RunStatusApplying, "completed_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.store.Put(t.Context(), key, sealed); err != nil {
		t.Fatal(err)
	}
	request(f.owner, "/logs/apply?offset="+applyOffset, http.StatusOK, private+"\x03")
	live.FlushAll()
	if err := f.store.Put(t.Context(), models.RunLogKey(f.runID, "plan"), []byte("\x02private plan canary\x03")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/logs/plan", "\x02private plan canary\x03"},
		{"/logs?phase=plan&offset=1&limit=7", "private"},
		{"/logs/apply", "\x02OpenTofu apply started.\nProtected plan delivery\n\n" + private + "\x03"},
		{"/logs?phase=apply&limit=1", "\x02"},
	} {
		request(f.owner, tc.path, http.StatusOK, tc.want)
	}
	request(f.other, "/logs/plan", http.StatusOK, "\x02OpenTofu plan started.\n")
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "false")
	for path, want := range map[string]string{
		"/logs/plan":        "\x02private plan canary\x03",
		"/logs/apply":       "older mixed text canary",
		"/logs?phase=apply": "older mixed text canary",
	} {
		off := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/runs/"+f.runID+path, nil)
		off.Header.Set("X-Test-User", f.other.ID.String())
		offReply := httptest.NewRecorder()
		f.router.ServeHTTP(offReply, off)
		if offReply.Code != http.StatusOK || offReply.Body.String() != want {
			t.Errorf("%s with delivery off: %d %q, want %q", path, offReply.Code, offReply.Body, want)
		}
	}
	request(f.other, "/diagnostics/apply", http.StatusForbidden, "")
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	request(f.other, "/diagnostics/apply", http.StatusForbidden, "")
	request(f.owner, "/diagnostics/apply?offset=9&limit=7", http.StatusOK, "private")
	if err := f.db.Model(access).UpdateColumn("state_versions", "read").Error; err != nil {
		t.Fatal(err)
	}
	request(f.other, "/diagnostics/apply", http.StatusOK, private)
	request(f.other, "/logs/apply", http.StatusOK, "\x02OpenTofu apply started.\nProtected plan delivery\n\n"+private+"\x03")
	if err := f.db.Model(access).UpdateColumn("state_versions", "read-outputs").Error; err != nil {
		t.Fatal(err)
	}
	request(f.other, "/diagnostics/apply", http.StatusForbidden, "")
	request(f.other, "/logs/apply", http.StatusOK, "\x02OpenTofu apply started.\nProtected plan delivery\n\n")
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
	request(f.owner, "/logs/apply?offset="+applyOffset, http.StatusOK, "Execution failed. private failure canary\n\x03")
	request(f.other, "/logs/apply", http.StatusOK, "\x02OpenTofu apply started.\nProtected plan delivery\n\nExecution failed. Private diagnostics are available to authorized readers.\n\x03")
	progress := models.RunPhaseState{RunID: f.runID, Phase: "apply", ParsedAt: now, Resources: models.ResourceStates{
		{Address: "terraform_data.fixture", Action: "create", Status: "failed", ErrorMessage: "resource failure canary"},
	}}
	if err := f.db.Create(&progress).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Delete(&progress).Error })
	for _, tc := range []struct {
		path, canary string
	}{
		{"/runs/" + f.runID, "private failure canary"},
		{"/applies/" + f.runID, "resource failure canary"},
	} {
		for _, user := range []*models.User{f.owner, f.other} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil)
			r.Header.Set("X-Test-User", user.ID.String())
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, r)
			want := user == f.owner
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), tc.canary) != want || rec.Header().Get("Cache-Control") != "private, no-store" {
				t.Errorf("GET %s (full state %v): status %d, cache %q, contains %q = %v", tc.path, want, rec.Code, rec.Header().Get("Cache-Control"), tc.canary, strings.Contains(rec.Body.String(), tc.canary))
			}
		}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil)
		r.Header.Set("X-Test-User", f.other.ID.String())
		t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "false")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.canary) {
			t.Errorf("GET %s with delivery off: %d, missing %q in %s", tc.path, rec.Code, tc.canary, rec.Body)
		}
		t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	}

	second := &models.Workspace{ProjectID: project.ID, Name: "diagnostics-" + uuid.NewString()[:8]}
	if err := f.db.Create(second).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Delete(second).Error })
	read := "read"
	grant := &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: second.ID, Access: &read}
	if err := f.db.Create(grant).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Delete(grant).Error })
	firstRun := models.Run{ID: f.runID, WorkspaceID: f.workspace.ID, Status: models.RunStatusErrored, ErrorMessage: "private failure canary"}
	secondRun := models.Run{WorkspaceID: second.ID, Status: models.RunStatusErrored, ErrorMessage: "second workspace canary"}
	if err := f.db.Create(&secondRun).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Delete(&secondRun).Error })
	for _, batch := range [][]models.Run{{firstRun, secondRun}, {secondRun, firstRun}} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/runs", nil)
		c.Set("user_id", f.other.ID)
		rows, err := h.runCollection(c, batch)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			want := "Execution failed. Private diagnostics are available to authorized readers."
			if row.ID == secondRun.ID {
				want = secondRun.ErrorMessage
			}
			if got := row.Attributes.ErrorMessage; got != want {
				t.Errorf("run list error for %s = %q, want %q", row.ID, got, want)
			}
		}
	}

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
