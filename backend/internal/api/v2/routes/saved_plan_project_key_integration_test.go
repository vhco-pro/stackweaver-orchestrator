// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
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
)

// A project key acts on a saved plan run of its own project only, although its owner may act on both
// projects.
func TestSavedPlanWithAProjectKey(t *testing.T) {
	t.Setenv("DEV_INSECURE_KEY", "1")
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), nil)
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	seed := func(row any) { seedTFEReadRow(t, db, row) }

	owner := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	seed(owner)
	org := &models.Organization{Name: "saved-plan-key-" + uuid.NewString()[:8]}
	seed(org)
	owners := &models.Team{Name: "owners", OrganizationID: org.ID}
	seed(owners)
	seed(&models.OrganizationMember{UserID: owner.ID, OrganizationID: org.ID})
	seed(&models.TeamMember{UserID: owner.ID, TeamID: owners.ID})
	own, other := &models.Project{OrganizationID: org.ID, Name: "own"}, &models.Project{OrganizationID: org.ID, Name: "other"}
	seed(own)
	seed(other)
	ws := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: own.ID, Name: "saved"}
	seed(ws)

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	router := buildHarnessRouter(t, db, authService, harnessIdentity{Issuer: "http://127.0.0.1:1"})
	token := func(project *models.Project, level string) string {
		key, secret, err := keys.CreateAPIKey(owner.ID, "saved-plan-"+project.Name+level, []string{"project:" + project.ID.String() + ":" + level}, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Delete(key).Error) })
		return secret
	}
	ownKey, readKey, otherKey := token(own, "write"), token(own, "read"), token(other, "admin")

	for _, tc := range []struct {
		name, method, path string
		allowed            int
		after              models.RunStatus
		change             bool
	}{
		{"plan read", http.MethodGet, "/plans/%s", http.StatusOK, models.RunStatusPlannedAndSaved, false},
		{"plan of the run", http.MethodGet, "/runs/%s/plan", http.StatusOK, models.RunStatusPlannedAndSaved, false},
		{"discard", http.MethodPost, "/runs/%s/actions/discard", http.StatusAccepted, models.RunStatusDiscarded, true},
		{"confirm", http.MethodPost, "/runs/%s/actions/apply", http.StatusAccepted, models.RunStatusApplying, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := &models.Run{
				WorkspaceID: ws.ID, Operation: models.RunOperationPlanAndApply, SavePlan: true,
				Status: models.RunStatusPlannedAndSaved, PlanOutput: models.PlanOutput{"AddCount": 1},
			}
			seedTFEReadRow(t, db, run)
			ask := func(secret string) *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(t.Context(), tc.method, "/api/v2"+fmt.Sprintf(tc.path, run.ID), nil)
				req.Header.Set("Authorization", "Bearer "+secret)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				return rec
			}
			status := func() models.RunStatus {
				var got models.Run
				require.NoError(t, db.Take(&got, "id = ?", run.ID).Error)
				return got.Status
			}
			refused := ask(otherKey)
			require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
			require.NotContains(t, refused.Body.String(), "AddCount")
			if tc.change {
				rec := ask(readKey)
				require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			}
			require.Equal(t, models.RunStatusPlannedAndSaved, status(), "a refused request changes nothing")

			rec := ask(ownKey)
			require.Equal(t, tc.allowed, rec.Code, rec.Body.String())
			require.Equal(t, tc.after, status())
		})
	}
}
