// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The job token of a prepare item reaches what the item needs and no other runner route (D4, AC-03).
// The routes come from the router, so a new one is covered.
func TestPreparationJobToken_EveryRunnerRoute(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STORAGE_BACKEND", "unconfigured-for-route-wiring")
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))

	sfx := uuid.NewString()[:8]
	create := func(rows ...any) {
		for _, row := range rows {
			require.NoError(t, db.Create(row).Error)
			t.Cleanup(func() { require.NoError(t, db.Unscoped().Delete(row).Error) })
		}
	}
	org := &models.Organization{ID: uuid.New(), Name: "preptoken-" + sfx}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "preptoken-" + sfx}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "preptoken-" + sfx}
	heartbeat := time.Now().Add(24 * time.Hour)
	runner := &models.Runner{
		ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: "preptoken-" + sfx,
		Status: models.RunnerStatusOnline, MaxConcurrentJobs: 1, LastHeartbeatAt: &heartbeat,
	}
	workspace := &models.Workspace{ProjectID: project.ID, Name: "preptoken-" + sfx}
	create(org, project, pool, runner, workspace)
	version := &models.ConfigurationVersion{WorkspaceID: workspace.ID, Status: "fetching"}
	create(version)
	run := &models.Run{WorkspaceID: workspace.ID, ConfigurationVersionID: &version.ID, Status: models.RunStatusPending, AgentPoolID: &pool.ID}
	create(run)
	preparation := &models.Preparation{ConfigurationVersionID: &version.ID, Tool: "custom", Command: "true", Status: models.PreparationStatusRunning}
	create(preparation)
	claimed := func(id string) *models.WorkItem {
		item := &models.WorkItem{
			ID: id, OrganizationID: org.ID, ProjectID: &project.ID, Kind: models.WorkItemConfigurationPrepare,
			RunID: &run.ID, Status: models.WorkItemStatusRunning, AgentPoolID: &pool.ID, RunnerID: &runner.ID, Attempt: 1,
		}
		create(item)
		return item
	}
	item := claimed("wi-own" + sfx)
	require.NoError(t, db.Model(item).Update("preparation_id", preparation.ID).Error)
	other := claimed("wi-other" + sfx)

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), nil, nil, nil)
	key, token, err := keys.CreateJobToken(org.ID, &pool.ID, apikey.JobPrincipal{
		Kind: models.JobTypeWorkItem, JobID: item.ID, RunnerID: runner.ID, Attempt: 1,
	}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Unscoped().Delete(&models.APIKey{}, "id = ?", key.ID).Error) })

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	// The routes that stream a response set a write deadline, which a recorder lacks.
	engine.Use(func(c *gin.Context) {
		c.Writer = &runnerReadDeadlineRecorder{ResponseWriter: c.Writer}
		c.Next()
	})
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	v2routes.SetupV2Routes(engine, db, authService, nil)

	// Bodies these routes accept, so that what refuses them is the token and not the body.
	bodies := map[string]string{
		"/api/v2/runner/register": fmt.Sprintf(`{"agent_pool_id":%q,"name":"preptoken"}`, pool.ID),
		"/git-credential":         `{"protocol":"https","host":"git.example.test","path":"acme/infra.git"}`,
	}
	call := func(method, path string) (int, string) {
		payload := "{}"
		for suffix, body := range bodies {
			if strings.HasSuffix(path, suffix) {
				payload = body
			}
		}
		request := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(payload))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, request)
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		return response.Code, string(body)
	}
	path := func(route, jobID, name string) string {
		return strings.NewReplacer(
			"/jobs/:id", "/jobs/"+jobID, "/work-items/:id", "/work-items/"+jobID,
			":kind", "provider", ":sha256", strings.Repeat("a", 64), ":id", uuid.NewString(), "*name", name,
		).Replace(route)
	}

	code, body := call(http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/status")
	require.Equal(t, http.StatusOK, code, "the token does not work, so no refusal proves anything: %s", body)

	// What the executor of a prepare item calls. Its handlers have their own tests.
	const jobs = "/api/v2/runner/jobs/:id/"
	needed := map[string]bool{
		"GET " + jobs + "artifacts": true, "GET " + jobs + "blob/*name": true, "GET " + jobs + "status": true,
		"POST " + jobs + "output": true, "POST " + jobs + "snapshot": true, "POST " + jobs + "complete": true,
	}
	seen := 0
	for _, route := range engine.Routes() {
		if !strings.HasPrefix(route.Path, "/api/v2/runner/") {
			continue
		}
		name := route.Method + " " + route.Path
		if needed[name] {
			seen++
			code, body := call(route.Method, path(route.Path, other.ID, "source.tar.gz"))
			require.Equal(t, http.StatusForbidden, code, "%s of another item: %s", name, body)
			continue
		}
		code, body := call(route.Method, path(route.Path, item.ID, "source.tar.gz"))
		switch {
		case code == http.StatusUnauthorized, code == http.StatusForbidden, code == http.StatusNotFound:
		// These name a run or an Ansible job by the shape of its ID, which a work item's never has.
		case code == http.StatusBadRequest && (strings.Contains(body, "Invalid job ID") || strings.Contains(body, "valid run ID required")):
		default:
			t.Errorf("%s answers the prepare item's token %d: %s", name, code, body)
		}
	}
	require.Equal(t, len(needed), seen, "a route the executor needs is gone")

	// Everywhere else the token is nothing: a route either refuses it or answers it as it answers a
	// caller with no credential at all (D4).
	anonymous := func(method, path string) int {
		request := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader("{}"))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, request)
		return response.Code
	}
	walked := 0
	for _, route := range engine.Routes() {
		if strings.HasPrefix(route.Path, "/api/v2/runner/") {
			continue
		}
		walked++
		at := path(route.Path, item.ID, "source.tar.gz")
		code, body := call(route.Method, at)
		if code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound || code == anonymous(route.Method, at) {
			continue
		}
		t.Errorf("%s %s answers the prepare item's token %d: %s", route.Method, route.Path, code, body)
	}
	require.Greater(t, walked, 300, "the walk does not cover the routes")

	// Nor does it say what exists: a name or ID of another organization answers as one of none.
	elsewhere := &models.Organization{ID: uuid.New(), Name: "elsewhere-" + sfx}
	theirProject := &models.Project{ID: uuid.New(), OrganizationID: elsewhere.ID, Name: "elsewhere-" + sfx}
	theirs := &models.Workspace{ProjectID: theirProject.ID, Name: "elsewhere-" + sfx}
	create(elsewhere, theirProject, theirs)
	for route, names := range map[string][2]string{
		"/api/v2/organizations/": {elsewhere.Name, "nowhere-" + sfx},
		"/api/v2/projects/":      {theirProject.ID.String(), uuid.NewString()},
		"/api/v2/workspaces/":    {theirs.ID, "ws-nowhere" + sfx},
		"/api/v2/runs/":          {run.ID, "run-nowhere" + sfx},
	} {
		existing, _ := call(http.MethodGet, route+names[0])
		missing, _ := call(http.MethodGet, route+names[1])
		assert.Equal(t, http.StatusForbidden, existing, "%s of an existing one", route)
		assert.Equal(t, http.StatusForbidden, missing, "%s of a missing one", route)
	}

	// The blob route serves the source archive and nothing else, not even the organization's cache.
	for _, blob := range []string{"config", "state", "cache/provider/" + strings.Repeat("a", 64)} {
		code, body := call(http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/blob/"+blob)
		require.Equal(t, http.StatusNotFound, code, "blob %s: %s", blob, body)
	}
}
