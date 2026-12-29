// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestRunTaskStageScopeAndBatching(t *testing.T) {
	t.Setenv("DEV_INSECURE_KEY", "1")
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), nil)
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	seed := func(row any) { seedTFEReadRow(t, db, row) }

	owner := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	seed(owner)
	org := &models.Organization{Name: "stage-scope-" + uuid.NewString()[:8]}
	seed(org)
	owners := &models.Team{Name: "owners", OrganizationID: org.ID}
	seed(owners)
	seed(&models.OrganizationMember{UserID: owner.ID, OrganizationID: org.ID})
	seed(&models.TeamMember{UserID: owner.ID, TeamID: owners.ID})

	workspace := func(name string) *models.Workspace {
		project := &models.Project{OrganizationID: org.ID, Name: name}
		seed(project)
		ws := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: project.ID, Name: name}
		seed(ws)
		return ws
	}
	accessible, private := workspace("accessible"), workspace("private")
	stage := func(ws *models.Workspace) *models.TaskStage {
		run := &models.Run{WorkspaceID: ws.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPending}
		seed(run)
		s := &models.TaskStage{RunID: run.ID, Stage: models.TaskStagePostPlan}
		seed(s)
		return s
	}
	visible, hidden := stage(accessible), stage(private)

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	key, token, err := keys.CreateAPIKey(owner.ID, "run-stage-scope", []string{"project:" + accessible.ProjectID.String() + ":read"}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Delete(key).Error) })
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	router := buildHarnessRouter(t, db, authService, harnessIdentity{Issuer: "http://127.0.0.1:1"})
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2"+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	for _, path := range []string{
		"/runs/" + hidden.RunID + "?include=task_stages",
		"/runs/" + hidden.RunID + "/task-stages",
		"/task-stages/" + hidden.ID,
		"/workspaces/" + private.ID + "/runs",
	} {
		rec := get(path)
		require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, rec.Code, rec.Body.String())
		require.NotContains(t, rec.Body.String(), hidden.ID)
	}
	for _, path := range []string{
		"/runs/" + visible.RunID + "?include=task_stages",
		"/workspaces/" + accessible.ID + "/runs",
		"/organizations/" + org.Name + "/runs",
		"/organizations/" + org.Name + "/runs/queue",
	} {
		rec := get(path)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), visible.ID)
		require.NotContains(t, rec.Body.String(), hidden.ID)
	}
	rec := get("/organizations/" + org.Name + "/workspaces")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), visible.RunID)
	require.NotContains(t, rec.Body.String(), "task-stages")
	require.NotContains(t, rec.Body.String(), hidden.ID)

	for range 19 {
		stage(accessible)
	}
	var queries int
	require.NoError(t, db.Callback().Query().After("gorm:query").Register("test:count_task_stage_queries", func(tx *gorm.DB) {
		if tx.Statement.Table == "task_stages" && strings.HasPrefix(tx.Statement.SQL.String(), "SELECT") {
			queries++
		}
	}))
	rec = get("/workspaces/" + accessible.ID + "/runs")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var doc struct{ Data []json.RawMessage }
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
	require.Len(t, doc.Data, 20)
	require.Equal(t, 1, queries)
}
