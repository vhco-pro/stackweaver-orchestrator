// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/auth/authtest"
	"github.com/michielvha/stackweaver/backend/internal/services/logtoken"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunLogsRemainReadableAfterSwitchToLocalExecution(t *testing.T) {
	for _, delivery := range []struct {
		name               string
		protected, guarded bool
	}{
		{name: "unprotected"},
		{name: "protected archive", protected: true},
		{name: "protected excerpt", protected: true, guarded: true},
	} {
		t.Run(delivery.name, func(t *testing.T) {
			t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", strconv.FormatBool(delivery.protected))
			testRunLogsAfterSwitchToLocal(t, delivery.protected, delivery.guarded)
		})
	}
}

func testRunLogsAfterSwitchToLocal(t *testing.T, protected, guarded bool) {
	t.Helper()
	f := setupForceUnlockFixture(t)
	workspace, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
	require.NoError(t, err)
	require.Equal(t, "remote", workspace.ExecutionMode)
	completed := time.Now()
	started, planned, applying := completed.Add(-3*time.Minute), completed.Add(-2*time.Minute), completed.Add(-time.Minute)
	run := models.Run{
		WorkspaceID: f.workspaceID, Status: models.RunStatusApplied,
		Operation: models.RunOperationPlanAndApply, CompletedAt: &completed,
		StartedAt: &started, PlanCompletedAt: &planned, ApplyStartedAt: &applying, Attempt: 1,
	}
	require.NoError(t, f.db.Create(&run).Error)
	t.Cleanup(func() {
		if err := f.db.Delete(&run).Error; err != nil {
			t.Errorf("deleting run %s: %v", run.ID, err)
		}
	})
	store := storagetest.NewMemory()
	const planLog, applyLog = "plan: 1 to add\n", "apply: 1 added\n"
	require.NoError(t, store.Put(t.Context(), models.RunLogKey(run.ID, "plan"), []byte(planLog)))
	require.NoError(t, store.Put(t.Context(), models.RunLogKey(run.ID, "apply"), []byte(applyLog)))

	cryptoSvc := legacy.Keyring(t)
	wantApply := applyLog
	if guarded {
		excerpt := legacy.Values(t)["private apply diagnostics"]
		key := runnercontract.PrivateDiagnosticExcerptKey(run.ID, "apply", run.Attempt)
		require.NoError(t, store.Put(t.Context(), key, []byte(excerpt.Ciphertext)))
		wantApply = "\x02OpenTofu apply started.\nProtected plan delivery\n\n" + excerpt.Plaintext + "\x03"
	}

	authService := f.handler.authService
	sessions := auth.NewSessions(authtest.NewMemSessions(), auth.DefaultSessionLimits, time.Now)
	authService.SetBrowserSessions(sessions)
	authService.SetSessionRequestCheck(func(*http.Request) error { return nil })
	logtoken.SetSecret([]byte("test-run-log-signing-key"))
	t.Cleanup(func() { logtoken.SetSecret(nil) })
	owner, _, err := sessions.Start(&models.BrowserSession{UserID: f.users["owner"]})
	require.NoError(t, err)

	runs := NewRunHandlerV2(f.handler.runRepo, f.handler.workspaceRepo, f.orgRepo, f.handler.authService, store,
		repository.NewConfigurationVersionRepository(f.db), f.handler.vcsConnectionRepo, nil, nil,
		repository.NewRunPhaseStateRepository(f.db), f.rbac, nil, nil, cryptoSvc, repository.NewTaskStageRepository(f.db), nil,
		middleware.NewDBOrgResolver(f.db))
	runs.SetGuardedApplies(guarded)
	routes := f.router.Group("/api/v2", authService.AuthenticateMiddleware())
	routes.GET("/plans/:id", runs.GetPlan)
	routes.GET("/applies/:id", runs.GetApply)
	routes.GET("/runs/:id/logs", runs.GetLogs)
	routes.GET("/runs/:id/logs/plan/:token", runs.GetPlanLogs)
	routes.GET("/runs/:id/logs/apply/:token", runs.GetApplyLogs)

	get := func(path, session string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		if session != "" {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: session})
		}
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, req)
		return res
	}
	logURL := func(path, phase, session string) string {
		t.Helper()
		var doc struct {
			Data struct {
				Attributes struct {
					LogReadURL string `json:"log-read-url"`
				}
			}
		}
		res := get(path, session)
		require.Equal(t, http.StatusOK, res.Code, "reading %s resource: %s", phase, res.Body)
		require.NoError(t, json.Unmarshal(res.Body.Bytes(), &doc))
		u, err := url.Parse(doc.Data.Attributes.LogReadURL)
		require.NoError(t, err)
		prefix := "/api/v2/runs/" + run.ID + "/logs/" + phase + "/"
		token, ok := strings.CutPrefix(u.Path, prefix)
		require.True(t, ok && token != "", "%s log link must carry a token", phase)
		return u.RequestURI()
	}
	type logRead struct{ name, url, session, want string }
	clientLogs := func(name, session, plan, apply string) []logRead {
		t.Helper()
		return []logRead{
			{name + " plan link", logURL("/api/v2/plans/"+run.ID, "plan", session), "", plan},
			{name + " apply link", logURL("/api/v2/applies/"+run.ID, "apply", session), "", apply},
			{name + " generic route", "/api/v2/runs/" + run.ID + "/logs?offset=1&limit=2", session, apply[1:3]},
		}
	}
	logs := clientLogs("owner", owner, planLog, wantApply)
	if protected {
		var member models.TeamMember
		require.NoError(t, f.db.Take(&member, "user_id = ?", f.users["project-read"]).Error)
		update := f.db.Model(&models.TeamProjectAccess{}).Where("team_id = ? AND project_id = ?", member.TeamID, f.projectID).
			Updates(map[string]any{"access": "custom", "workspace_runs": "read", "workspace_state_versions": "read-outputs"})
		require.NoError(t, update.Error)
		require.EqualValues(t, 1, update.RowsAffected)
		reader, _, err := sessions.Start(&models.BrowserSession{UserID: f.users["project-read"]})
		require.NoError(t, err)
		logs = append(logs, clientLogs("reader", reader,
			"\x02OpenTofu plan started.\nPlan completed.\n\x03",
			"\x02OpenTofu apply started.\nProtected plan delivery\n\nExecution finished.\n\x03")...)
	}
	for _, log := range logs {
		res := get(log.url, log.session)
		require.Equal(t, http.StatusOK, res.Code, "%s before switching", log.name)
		require.Equal(t, log.want, res.Body.String(), "%s before switching", log.name)
	}
	if !protected {
		runs.storageClient = nil
		for _, log := range logs {
			require.Equal(t, http.StatusServiceUnavailable, get(log.url, log.session).Code, "%s before switching without storage", log.name)
		}
		runs.storageClient = store
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/api/v2/workspaces/"+f.workspaceID,
		strings.NewReader(`{"data":{"type":"workspaces","attributes":{"execution-mode":"local"}}}`))
	req.Header.Set("X-Test-User", f.users["owner"].String())
	req.Header.Set("Content-Type", "application/vnd.api+json")
	res := httptest.NewRecorder()
	f.router.ServeHTTP(res, req)
	require.Equal(t, http.StatusOK, res.Code, "switching to local: %s", res.Body)
	workspace, err = f.handler.workspaceRepo.GetByID(f.workspaceID)
	require.NoError(t, err)
	require.Equal(t, "local", workspace.ExecutionMode)
	for _, log := range logs {
		res := get(log.url, log.session)
		assert.Equal(t, http.StatusOK, res.Code, "%s after switching to local", log.name)
		assert.Equal(t, log.want, res.Body.String(), "%s after switching to local", log.name)
	}
	if !protected {
		runs.storageClient = nil
		for _, log := range logs {
			assert.Equal(t, http.StatusServiceUnavailable, get(log.url, log.session).Code, "%s after switching to local without storage", log.name)
		}
	}
}
