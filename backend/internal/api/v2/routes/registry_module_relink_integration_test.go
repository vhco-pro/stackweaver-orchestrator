// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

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

const moduleRelinkRoute = "/api/v2/organizations/:name/registry/modules/:module_name/:provider"

func TestRegistryModuleRelinkAuthorization(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	require.NotEmpty(t, dbURL)
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))

	t.Setenv("DEV_INSECURE_KEY", "1")
	gin.SetMode(gin.TestMode)
	sfx := uuid.NewString()[:8]
	org := models.Organization{ID: uuid.New(), Name: "relink-" + sfx}
	other := models.Organization{ID: uuid.New(), Name: "relink-other-" + sfx}
	owner := models.User{ID: uuid.New(), ZitadelSubject: "relink-owner-" + sfx, Email: "relink-owner-" + sfx + "@test.local"}
	member := models.User{ID: uuid.New(), ZitadelSubject: "relink-member-" + sfx, Email: "relink-member-" + sfx + "@test.local"}
	team := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	ownConnection := models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGit, AccountName: "git"}
	foreignConnection := models.VCSConnection{ID: uuid.New(), OrganizationID: other.ID, Provider: models.VCSProviderGit, AccountName: "git"}
	module := models.Module{ID: uuid.New(), OrganizationID: org.ID, PublishedBy: owner.ID, Name: "relink", Provider: "aws"}
	for _, row := range []any{
		&org, &other, &owner, &member, &team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: member.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: owner.ID},
		&ownConnection, &foreignConnection, &module,
	} {
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	mint := func(orgID uuid.UUID) string {
		key, token, err := keys.CreateOrganizationToken(owner.ID, orgID, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Delete(key).Error) })
		return token
	}
	ownerToken, otherToken := mint(org.ID), mint(other.ID)
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	router := buildHarnessRouter(t, db, authService, identityFromEnv())
	sessions := auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now)
	cookie, session, err := sessions.Start(&models.BrowserSession{UserID: member.ID, ZitadelSubject: member.ZitadelSubject, ZitadelSID: "relink-" + sfx, Email: member.Email})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Delete(session).Error) })

	path := "/api/v2/organizations/" + org.Name + "/registry/modules/relink/aws"
	for _, tc := range []struct {
		name, token string
		connection  uuid.UUID
		status      int
	}{
		{"another organization's token", otherToken, ownConnection.ID, http.StatusNotFound},
		{"session without manage modules", "", ownConnection.ID, http.StatusForbidden},
		{"another organization's connection", ownerToken, foreignConnection.ID, http.StatusUnprocessableEntity},
		{"organization token relinks", ownerToken, ownConnection.ID, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"data":{"type":"registry-modules","attributes":{"vcs_connection_id":"` + tc.connection.String() + `","vcs_repository":"infra/modules"}}}`
			req := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/vnd.api+json")
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			} else {
				req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
				browserHeaders(req)
			}
			code, raw := captureGoldenHTTP(t, router, req)
			require.Equal(t, tc.status, code, "%s", raw)
			var stored models.Module
			require.NoError(t, db.Take(&stored, "id = ?", module.ID).Error)
			if tc.status == http.StatusOK {
				require.Equal(t, &ownConnection.ID, stored.VCSConnectionID)
				require.Equal(t, "infra/modules", stored.VCSRepository)
			} else {
				require.Nil(t, stored.VCSConnectionID)
				require.Empty(t, stored.VCSRepository)
			}
		})
	}
}
