// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestWorkspaceProjectMoveAuthorization(t *testing.T) {
	f := setupForceUnlockFixture(t)
	clean := func(row any) {
		t.Helper()
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	create := func(row any) {
		t.Helper()
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		clean(row)
	}

	var ws models.Workspace
	if err := f.db.First(&ws, "id = ?", f.workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	stillInSource := func(t *testing.T) {
		t.Helper()
		var stored models.Workspace
		if err := f.db.First(&stored, "id = ?", ws.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.ProjectID != ws.ProjectID {
			t.Errorf("workspace project = %s, want source %s", stored.ProjectID, ws.ProjectID)
		}
	}
	destination := &models.Project{OrganizationID: f.org.ID, Name: "destination"}
	readable := &models.Project{OrganizationID: f.org.ID, Name: "readable"}
	foreignOrg := &models.Organization{Name: "move-foreign-" + uuid.NewString()[:8]}
	create(destination)
	create(readable)
	create(foreignOrg)
	foreign := &models.Project{OrganizationID: foreignOrg.ID, Name: "foreign"}
	create(foreign)
	addMember := func(role string) (*models.User, *models.Team) {
		t.Helper()
		name := role + "-" + uuid.NewString()[:8]
		user := &models.User{ZitadelSubject: name, Email: name + "@test.local"}
		team := &models.Team{OrganizationID: f.org.ID, Name: name}
		create(user)
		create(team)
		create(&models.OrganizationMember{OrganizationID: f.org.ID, UserID: user.ID})
		create(&models.TeamMember{TeamID: team.ID, UserID: user.ID})
		return user, team
	}
	dual, dualTeam := addMember("dual")
	destOnly, destTeam := addMember("destination-only")
	var sourceTeam models.Team
	if err := f.db.Joins("JOIN team_members ON teams.id = team_members.team_id").
		First(&sourceTeam, "team_members.user_id = ?", f.users["project-admin"]).Error; err != nil {
		t.Fatal(err)
	}
	admin, read := "admin", "read"
	create(&models.TeamProjectAccess{TeamID: dualTeam.ID, ProjectID: ws.ProjectID, Access: &admin})
	create(&models.TeamProjectAccess{TeamID: dualTeam.ID, ProjectID: destination.ID, Access: &admin})
	create(&models.TeamProjectAccess{TeamID: dualTeam.ID, ProjectID: readable.ID, Access: &read})
	create(&models.TeamProjectAccess{TeamID: destTeam.ID, ProjectID: destination.ID, Access: &admin})

	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), f.orgRepo, f.handler.projectRepo, f.handler.teamRepo)
	token := func(key *models.APIKey, raw string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		clean(key)
		return raw
	}
	sessions := auth.NewSessions(repository.NewBrowserSessionRepository(f.db), auth.DefaultSessionLimits, time.Now)
	f.handler.authService.SetAPIKeyService(keys)
	f.handler.authService.SetBrowserSessions(sessions)
	f.handler.authService.SetSessionRequestCheck(middleware.NewOriginPolicy(false, "https://app.example.test").CheckBrowserRequest)
	rawSession, session, err := sessions.Start(&models.BrowserSession{
		UserID: dual.ID, ZitadelSubject: dual.ZitadelSubject, ZitadelSID: "sid-" + dual.ID.String(), Email: dual.Email,
	})
	if err != nil {
		t.Fatal(err)
	}
	clean(session)

	outsider := &models.User{ZitadelSubject: "outsider-" + foreignOrg.Name, Email: foreignOrg.Name + "@test.local"}
	create(outsider)
	create(&models.OrganizationMember{OrganizationID: foreignOrg.ID, UserID: outsider.ID})
	outsiderToken, outsiderSession, err := sessions.Start(&models.BrowserSession{
		UserID: outsider.ID, ZitadelSubject: outsider.ZitadelSubject, ZitadelSID: "sid-" + outsider.ID.String(), Email: outsider.Email,
	})
	if err != nil {
		t.Fatal(err)
	}
	clean(outsiderSession)

	router := gin.New()
	v2 := router.Group("/api/v2", middleware.AuthMiddleware(f.handler.authService), middleware.RBACLookupMemo(),
		middleware.OrgResolutionWall(middleware.NewDBOrgResolver(f.db)))
	v2.PATCH("/workspaces/:id", f.handler.UpdateByID)
	v2.PATCH("/organizations/:name/workspaces/:workspace_name", f.handler.Update)
	v2.GET("/workspaces/:id/project-move", f.handler.PreviewProjectMove)

	t.Run("outsider cannot distinguish existing and missing workspaces", func(t *testing.T) {
		namePath := "/api/v2/organizations/" + f.org.Name + "/workspaces/"
		idPath := "/api/v2/workspaces/"
		missingName, missingID := "missing-"+uuid.NewString()[:8], "ws-"+uuid.NewString()[:12]
		moveBody := fmt.Sprintf(`{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, destination.ID)
		previewQuery := "/project-move?filter[project]=" + destination.ID.String()
		for _, route := range []struct{ name, method, existing, missing, body string }{
			{"by name", http.MethodPatch, namePath + ws.Name, namePath + missingName, moveBody},
			{"by name with invalid body", http.MethodPatch, namePath + ws.Name, namePath + missingName, "{"},
			{"by ID", http.MethodPatch, idPath + ws.ID, idPath + missingID, moveBody},
			{"by ID with invalid body", http.MethodPatch, idPath + ws.ID, idPath + missingID, "{"},
			{"preview", http.MethodGet, idPath + ws.ID + previewQuery, idPath + missingID + previewQuery, ""},
		} {
			t.Run(route.name, func(t *testing.T) {
				request := func(path string) *httptest.ResponseRecorder {
					req := httptest.NewRequest(route.method, path, strings.NewReader(route.body))
					req.Header.Set("Content-Type", "application/vnd.api+json")
					req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: outsiderToken})
					req.Header.Set(middleware.CSRFHeader, "1")
					req.Header.Set("Origin", "https://app.example.test")
					res := httptest.NewRecorder()
					router.ServeHTTP(res, req)
					return res
				}
				existing, missing := request(route.existing), request(route.missing)
				if existing.Code != http.StatusNotFound || missing.Code != http.StatusNotFound || existing.Body.String() != missing.Body.String() {
					t.Errorf("existing = %d %s, missing = %d %s, want identical 404 replies", existing.Code, existing.Body, missing.Code, missing.Body)
				}
				stillInSource(t)
			})
		}
	})

	type credential struct {
		name, token string
		session     bool
	}
	dualUser := credential{name: "dual admin user token", token: token(keys.CreateUserToken(dual.ID, "dual", nil))}
	dualSession := credential{name: "dual admin browser session", session: true}
	pool := &models.AgentPool{OrganizationID: f.org.ID, Name: "move-authz"}
	create(pool)
	denied := []credential{
		{name: "source only", token: token(keys.CreateUserToken(f.users["project-admin"], "source", nil))},
		{name: "destination only", token: token(keys.CreateUserToken(destOnly.ID, "destination", nil))},
		{name: "neither", token: token(keys.CreateUserToken(f.users["workspace-admin"], "neither", nil))},
		{name: "read-only organization key", token: token(keys.CreateAPIKey(dual.ID, "organization read", []string{"org:" + f.org.ID.String() + ":read"}, nil))},
		{name: "project key", token: token(keys.CreateAPIKey(dual.ID, "project admin", []string{"project:" + ws.ProjectID.String() + ":admin"}, nil))},
		{name: "team token", token: token(keys.CreateTeamToken(f.users["owner"], sourceTeam.ID, f.org.ID, nil))},
		{name: "launcher token", token: token(keys.CreateRunnerToken(f.users["owner"], uuid.New(), f.org.ID, pool.ID, "launcher"))},
		{name: "job token", token: token(keys.CreateJobToken(f.org.ID, &pool.ID,
			apikey.JobPrincipal{Kind: models.JobTypeTofuRun, JobID: "run-" + uuid.NewString()[:12], Attempt: 1}, time.Now().Add(time.Hour)))},
	}

	for _, route := range []struct{ name, method, path string }{
		{"preview", http.MethodGet, "/api/v2/workspaces/" + ws.ID + "/project-move"},
		{"update by ID", http.MethodPatch, "/api/v2/workspaces/" + ws.ID},
		{"update by name", http.MethodPatch, "/api/v2/organizations/" + f.org.Name + "/workspaces/" + ws.Name},
	} {
		t.Run(route.name, func(t *testing.T) {
			request := func(dest uuid.UUID, as credential) *httptest.ResponseRecorder {
				path, body := route.path, ""
				if route.method == http.MethodGet {
					path += "?filter[project]=" + dest.String()
				} else {
					body = fmt.Sprintf(`{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, dest)
				}
				req := httptest.NewRequest(route.method, path, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/vnd.api+json")
				if as.session {
					req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: rawSession})
					req.Header.Set(middleware.CSRFHeader, "1")
					req.Header.Set("Origin", "https://app.example.test")
				} else {
					req.Header.Set("Authorization", "Bearer "+as.token)
				}
				res := httptest.NewRecorder()
				router.ServeHTTP(res, req)
				return res
			}
			for _, as := range denied {
				t.Run(as.name, func(t *testing.T) {
					res := request(destination.ID, as)
					if res.Code != http.StatusForbidden {
						t.Errorf("status = %d, want 403: %s", res.Code, res.Body)
					}
					stillInSource(t)
				})
			}
			for _, as := range []credential{dualUser, dualSession} {
				t.Run(as.name, func(t *testing.T) {
					var refusal string
					for i, dest := range []uuid.UUID{readable.ID, foreign.ID, uuid.New()} {
						res := request(dest, as)
						if res.Code != http.StatusForbidden {
							t.Errorf("destination %d status = %d, want 403: %s", i, res.Code, res.Body)
						}
						if i == 0 {
							refusal = res.Body.String()
						} else if refusal != res.Body.String() {
							t.Errorf("destination %d refusal differs from the readable destination: %s", i, res.Body)
						}
						stillInSource(t)
					}
					if route.method == http.MethodGet {
						if res := request(destination.ID, as); res.Code != http.StatusOK {
							t.Errorf("preview of administered destination = %d, want 200: %s", res.Code, res.Body)
						}
						stillInSource(t)
					}
				})
			}
		})
	}
}
