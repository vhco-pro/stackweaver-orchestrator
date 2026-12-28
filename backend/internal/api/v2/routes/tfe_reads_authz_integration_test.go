// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestTFEReadsAuthorization(t *testing.T) {
	require.NotEmpty(t, os.Getenv("TEST_DATABASE_URL"))
	t.Setenv("DEV_INSECURE_KEY", "1")
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	seed := func(row any) { seedTFEReadRow(t, db, row) }
	newUser := func() *models.User {
		user := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
		seed(user)
		return user
	}
	owner, member, teammate := newUser(), newUser(), newUser()
	fixture := seedTFEReadTarget(t, db, owner.ID)
	org, target, ws := fixture.org, fixture.project, fixture.workspace
	global, projectSet := fixture.global, fixture.projectSet

	foreign := &models.Organization{Name: "tfe-foreign-" + uuid.NewString()[:8]}
	seed(foreign)
	for _, user := range []*models.User{member, teammate} {
		seed(&models.OrganizationMember{UserID: user.ID, OrganizationID: org.ID})
	}
	seed(&models.OrganizationMember{UserID: owner.ID, OrganizationID: foreign.ID})
	foreignOwners := &models.Team{OrganizationID: foreign.ID, Name: "owners"}
	readers := &models.Team{OrganizationID: org.ID, Name: "readers"}
	seed(foreignOwners)
	seed(readers)
	seed(&models.TeamMember{TeamID: foreignOwners.ID, UserID: owner.ID})
	seed(&models.TeamMember{TeamID: readers.ID, UserID: teammate.ID})

	sibling := &models.Project{OrganizationID: org.ID, Name: "search-sibling"}
	seed(sibling)
	otherWS := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: sibling.ID, Name: "sibling"}
	seed(otherWS)
	read := "read"
	seed(&models.TeamProjectAccess{TeamID: readers.ID, ProjectID: target.ID, Access: &read})

	orgRepo := repository.NewOrganizationRepository(db)
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), orgRepo, repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	registerKey := func(k *models.APIKey, token string, err error) string {
		t.Helper()
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Delete(k).Error) })
		return token
	}
	ownerToken := registerKey(keys.CreateUserToken(owner.ID, "owner", nil))
	memberToken := registerKey(keys.CreateUserToken(member.ID, "member", nil))
	teamToken := registerKey(keys.CreateTeamToken(teammate.ID, readers.ID, org.ID, nil))
	targetToken := registerKey(keys.CreateAPIKey(owner.ID, "target", []string{"project:" + target.ID.String() + ":read"}, nil))
	siblingToken := registerKey(keys.CreateAPIKey(owner.ID, "sibling", []string{"project:" + sibling.ID.String() + ":read"}, nil))
	foreignToken := registerKey(keys.CreateAPIKey(owner.ID, "foreign", []string{"org:" + foreign.ID.String() + ":read"}, nil))

	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	router := buildHarnessRouter(t, db, authService, identityFromEnv())
	get := func(token, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	ids := func(token, path string, want ...string) {
		t.Helper()
		resp := get(token, path)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var doc struct {
			Data []struct{ ID string }
			Meta struct {
				Pagination struct {
					Total int `json:"total-count"`
				}
			}
		}
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &doc))
		require.Len(t, doc.Data, len(want))
		require.Equal(t, len(want), doc.Meta.Pagination.Total)
		for i, id := range want {
			require.Equal(t, id, doc.Data[i].ID)
		}
	}

	for _, rt := range []struct {
		name, parent, target, sibling, missing string
	}{
		{"varsets", "projects", target.ID.String(), sibling.ID.String(), uuid.NewString()},
		{"varsets", "workspaces", ws.ID, otherWS.ID, "ws-" + uuid.NewString()[:16]},
		{"all-vars", "workspaces", ws.ID, otherWS.ID, "ws-" + uuid.NewString()[:16]},
	} {
		t.Run(rt.parent+"/"+rt.name, func(t *testing.T) {
			path := func(id string) string { return "/api/v2/" + rt.parent + "/" + id + "/" + rt.name }
			for _, token := range []string{ownerToken, teamToken, targetToken} {
				resp := get(token, path(rt.target))
				require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
				require.NotContains(t, resp.Body.String(), "private-value")
			}
			for _, token := range []string{memberToken, siblingToken, foreignToken} {
				notFound := get(token, path(rt.missing))
				denied := get(token, path(rt.target))
				require.Equal(t, http.StatusNotFound, notFound.Code, notFound.Body.String())
				require.Equal(t, notFound.Code, denied.Code, denied.Body.String())
				require.Equal(t, notFound.Body.String(), denied.Body.String())
			}
			denied := get(teamToken, path(rt.sibling))
			require.Equal(t, http.StatusNotFound, denied.Code, denied.Body.String())
			require.Equal(t, get(teamToken, path(rt.missing)).Body.String(), denied.Body.String())

			route := "/api/v2/" + rt.parent + "/:id/" + rt.name
			harness := goldenHarness{token: ownerToken}
			recordGoldenRead(t, fixture.capture(t, &harness, router, route), nil)

			if rt.name == "varsets" {
				ids(ownerToken, path(rt.target), global.ID, projectSet.ID)
				ids(targetToken, path(rt.target), projectSet.ID)
				ids(targetToken, path(rt.target)+"?q=global-hidden")
			} else {
				body := get(targetToken, path(rt.target)).Body.String()
				require.Contains(t, body, "workspace-input")
				require.Contains(t, body, `"value":null`)
				require.NotContains(t, body, global.ID)
			}
		})
	}
	projects := "/api/v2/organizations/" + org.Name + "/projects"
	ids(teamToken, projects+"?q=search", target.ID.String())
	ids(siblingToken, projects+"?q=search", sibling.ID.String())
	ids(teamToken, projects+"?filter%5Bnames%5D="+url.QueryEscape(sibling.Name))
	// The user-token policy must also keep a present parent indistinguishable from an absent one.
	require.NoError(t, db.Model(org).Update("user_tokens_enabled", false).Error)
	for _, paths := range [][2]string{
		{"/api/v2/projects/" + target.ID.String() + "/varsets", "/api/v2/projects/" + uuid.NewString() + "/varsets"},
		{"/api/v2/workspaces/" + ws.ID + "/varsets", "/api/v2/workspaces/ws-missing/varsets"},
		{"/api/v2/workspaces/" + ws.ID + "/all-vars", "/api/v2/workspaces/ws-missing/all-vars"},
	} {
		got, missing := get(memberToken, paths[0]), get(memberToken, paths[1])
		require.Equal(t, http.StatusNotFound, got.Code, got.Body.String())
		require.Equal(t, missing.Body.String(), got.Body.String())
	}
}

func seedTFEReadRow(t *testing.T, db *gorm.DB, row any) {
	t.Helper()
	require.NoError(t, db.Create(row).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
}

type tfeReadTarget struct {
	org        *models.Organization
	project    *models.Project
	workspace  *models.Workspace
	global     *models.VariableSet
	projectSet *models.VariableSet
}

// seedTFEReadTarget gives the recorder applying sets and both visible and sensitive inputs,
// without depending on which organization, project or workspace the demo fixture selects.
func seedTFEReadTarget(t *testing.T, db *gorm.DB, ownerID uuid.UUID) tfeReadTarget {
	t.Helper()
	org := &models.Organization{Name: "tfereads-" + uuid.NewString()[:8] + uuid.NewString()[:8]}
	seedTFEReadRow(t, db, org)
	owners := &models.Team{OrganizationID: org.ID, Name: "owners"}
	project := &models.Project{OrganizationID: org.ID, Name: "search-target"}
	for _, row := range []any{
		&models.OrganizationMember{UserID: ownerID, OrganizationID: org.ID}, owners, project,
	} {
		seedTFEReadRow(t, db, row)
	}
	ws := &models.Workspace{ID: "ws-" + uuid.NewString()[:8] + uuid.NewString()[:8], ProjectID: project.ID, Name: "workspace"}
	global := &models.VariableSet{OrganizationID: org.ID, Name: "global-hidden-by-project-scope", Scope: "organization", Global: true, CreatedBy: ownerID}
	projectSet := &models.VariableSet{OrganizationID: org.ID, ProjectID: &project.ID, Name: "project-inputs", Scope: "workspace", CreatedBy: ownerID}
	for _, row := range []any{
		&models.TeamMember{TeamID: owners.ID, UserID: ownerID}, ws, global, projectSet,
	} {
		seedTFEReadRow(t, db, row)
	}
	for _, row := range []any{
		&models.VariableSetVariable{VariableSetID: global.ID, Key: "inherited", Value: "workspace-input"},
		&models.VariableSetVariable{VariableSetID: global.ID, Key: "sensitive", Value: "private-value", Sensitive: true},
		&models.VariableSetProject{VariableSetID: projectSet.ID, ProjectID: project.ID},
	} {
		seedTFEReadRow(t, db, row)
	}
	return tfeReadTarget{org: org, project: project, workspace: ws, global: global, projectSet: projectSet}
}

func (f tfeReadTarget) capture(t *testing.T, h *goldenHarness, router http.Handler, path string) goldenFixture {
	t.Helper()
	parent := f.workspace.ID
	if strings.HasPrefix(path, "/api/v2/projects/") {
		parent = f.project.ID.String()
	}
	capture := goldenHarness{token: h.token, named: map[string]string{"tfe-read-parent": parent}}
	return capture.captureWith(t, router, http.MethodGet, path, map[string]string{"id": "tfe-read-parent"})
}
