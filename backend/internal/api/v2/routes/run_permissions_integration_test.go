// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"crypto/md5" //nolint:gosec // TFE's integrity check of a pushed state is an MD5
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	tfhandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type runPermissionsFixture struct {
	db       *gorm.DB
	router   *gin.Engine
	keys     *apikey.Service
	sessions *auth.Sessions
}

// newRunPermissionsFixture builds the router on store, or without storage when store is nil.
func newRunPermissionsFixture(t *testing.T, store storage.Client) *runPermissionsFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	if redisDB := os.Getenv("TEST_REDIS_DB"); redisDB != "" {
		t.Setenv("REDIS_DB", redisDB)
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	service := auth.NewService(repository.NewUserRepository(db))
	service.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	return &runPermissionsFixture{
		db: db, keys: keys,
		router:   buildHarnessRouterWithGitHub(t, db, service, harnessIdentity{Issuer: "http://127.0.0.1:1"}, nil, v2routes.WithStorage(store)),
		sessions: auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now),
	}
}

func (f *runPermissionsFixture) seed(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		seedTFEReadRow(t, f.db, row)
	}
}

func (f *runPermissionsFixture) removeAfter(t *testing.T, row any) {
	t.Helper()
	t.Cleanup(func() {
		if err := f.db.Delete(row).Error; err != nil {
			t.Errorf("deleting fixture %T: %v", row, err)
		}
	})
}

type runPermissionsOrg struct {
	org       models.Organization
	owner     models.User
	workspace models.Workspace
	sibling   models.Project
}

func (f *runPermissionsFixture) organization(t *testing.T) *runPermissionsOrg {
	t.Helper()
	name := "run-rights-" + uuid.NewString()[:8]
	o := &runPermissionsOrg{
		org:       models.Organization{Name: name, Email: name + "@test.local"},
		owner:     models.User{ZitadelSubject: name, Email: name + "@test.local"},
		workspace: models.Workspace{Name: name, AllowDestroyPlan: true},
		sibling:   models.Project{Name: "sibling"},
	}
	f.seed(t, &o.org, &o.owner)
	project := models.Project{OrganizationID: o.org.ID, Name: "primary"}
	owners := models.Team{OrganizationID: o.org.ID, Name: models.TeamNameOwners}
	o.sibling.OrganizationID = o.org.ID
	f.seed(t, &project, &o.sibling, &owners)
	f.seed(t, &models.OrganizationMember{OrganizationID: o.org.ID, UserID: o.owner.ID},
		&models.TeamMember{TeamID: owners.ID, UserID: o.owner.ID})
	o.workspace.ProjectID = project.ID
	f.seed(t, &o.workspace)
	return o
}

func (f *runPermissionsFixture) workspaceTeam(t *testing.T, o *runPermissionsOrg, level string) (*models.Team, *models.User) {
	t.Helper()
	name := "run-rights-" + level + "-" + uuid.NewString()[:8]
	team := &models.Team{OrganizationID: o.org.ID, Name: name}
	user := &models.User{ZitadelSubject: name, Email: name + "@test.local"}
	f.seed(t, team, user)
	f.seed(t, &models.OrganizationMember{OrganizationID: o.org.ID, UserID: user.ID},
		&models.TeamMember{TeamID: team.ID, UserID: user.ID},
		&models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: o.workspace.ID, Access: &level})
	return team, user
}

type runPermissionsCaller struct {
	name              string
	token             string
	session           string
	plan              bool
	apply             bool
	admin             bool
	read              int
	wallRefusal       bool
	organizationToken bool
	custom            bool
}

func (f *runPermissionsFixture) browser(t *testing.T, name string, user *models.User, apply, admin bool) runPermissionsCaller {
	t.Helper()
	raw, row, err := f.sessions.Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "sid-" + user.ID.String(), Email: user.Email})
	if err != nil {
		t.Fatal(err)
	}
	f.removeAfter(t, row)
	return runPermissionsCaller{name: name, session: raw, apply: apply, admin: admin, read: http.StatusOK}
}

func (f *runPermissionsFixture) credential(t *testing.T, caller runPermissionsCaller, mint func() (*models.APIKey, string, error)) runPermissionsCaller {
	t.Helper()
	key, raw, err := mint()
	if err != nil {
		t.Fatalf("minting %s: %v", caller.name, err)
	}
	f.removeAfter(t, key)
	caller.token = raw
	return caller
}

func (f *runPermissionsFixture) request(t *testing.T, caller runPermissionsCaller, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	return f.requestWithBody(t, caller, method, path, nil, "")
}

func (f *runPermissionsFixture) requestWithBody(t *testing.T, caller runPermissionsCaller, method, path string, body io.Reader, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if caller.session != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: caller.session})
		browserHeaders(req)
	} else if caller.token != "" {
		req.Header.Set("Authorization", "Bearer "+caller.token)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

const (
	runApplyRefusal       = "You need permission to apply runs in this workspace."
	runForceCancelRefusal = "You need admin access to this workspace to force-cancel a run."
	runOrgTokenRefusal    = " An organization token cannot queue or act on runs; use a team token."
	runWallRefusal        = "this token's scope does not permit this action"
)

func (f *runPermissionsFixture) callers(t *testing.T, o *runPermissionsOrg) []runPermissionsCaller {
	t.Helper()
	plan, planner := f.workspaceTeam(t, o, "plan")
	write, writer := f.workspaceTeam(t, o, "write")
	f.seed(t, &models.TeamMember{TeamID: write.ID, UserID: o.owner.ID})
	admin, administrator := f.workspaceTeam(t, o, "admin")
	read, reader := f.workspaceTeam(t, o, "read")
	plannerSession := f.browser(t, "Plan browser", planner, false, false)
	plannerSession.plan = true
	callers := []runPermissionsCaller{
		plannerSession,
		f.browser(t, "Write browser", writer, true, false),
		f.browser(t, "Admin browser", administrator, true, true),
		f.browser(t, "Read browser", reader, false, false),
	}
	for _, tc := range []struct {
		name         string
		team         *models.Team
		user         *models.User
		apply, admin bool
	}{
		{"Plan", plan, planner, false, false},
		{"Write", write, writer, true, false},
		{"Admin", admin, administrator, true, true},
		{"Read", read, reader, false, false},
	} {
		callers = append(callers,
			f.credential(t, runPermissionsCaller{name: tc.name + " personal token", read: http.StatusOK, plan: tc.name == "Plan", apply: tc.apply, admin: tc.admin}, func() (*models.APIKey, string, error) {
				return f.keys.CreateUserToken(tc.user.ID, "run-rights", nil)
			}),
			f.credential(t, runPermissionsCaller{name: tc.name + " team token", read: http.StatusOK, plan: tc.name == "Plan", apply: tc.apply, admin: tc.admin}, func() (*models.APIKey, string, error) {
				return f.keys.CreateTeamToken(o.owner.ID, tc.team.ID, o.org.ID, nil)
			}))
	}
	callers = append(callers, f.credential(t, runPermissionsCaller{name: "organization token", read: http.StatusOK, organizationToken: true}, func() (*models.APIKey, string, error) {
		return f.keys.CreateOrganizationToken(o.owner.ID, o.org.ID, nil)
	}))
	for _, scope := range []struct {
		name, prefix string
		owner        *models.User
		forceWrite   bool
		forceAdmin   bool
	}{
		{"organization", "org:" + o.org.ID.String(), &o.owner, true, true},
		{"team", "team:" + write.ID.String(), &o.owner, false, false},
		{"project", "project:" + o.workspace.ProjectID.String(), &o.owner, false, true},
	} {
		for _, level := range []string{"read", "write", "admin"} {
			caller := runPermissionsCaller{
				name: scope.name + " " + level + " key", read: http.StatusOK,
				apply: level != "read", admin: level == "write" && scope.forceWrite || level == "admin" && scope.forceAdmin,
			}
			if level == "read" {
				caller.wallRefusal = true
			}
			callers = append(callers, f.credential(t, caller, func() (*models.APIKey, string, error) {
				return f.keys.CreateAPIKey(scope.owner.ID, "run-rights-"+uuid.NewString()[:8], []string{scope.prefix + ":" + level}, nil)
			}))
		}
	}
	callers = append(callers,
		f.credential(t, runPermissionsCaller{name: "sibling project key", read: http.StatusForbidden}, func() (*models.APIKey, string, error) {
			return f.keys.CreateAPIKey(o.owner.ID, "run-rights-sibling", []string{"project:" + o.sibling.ID.String() + ":admin"}, nil)
		}),
		f.credential(t, runPermissionsCaller{name: "launcher registration key", read: http.StatusForbidden, wallRefusal: true}, func() (*models.APIKey, string, error) {
			return f.keys.CreateAPIKey(o.owner.ID, "run-rights-launcher", []string{"org:" + o.org.ID.String() + ":runner:register"}, nil)
		}))
	for _, scope := range []string{"workspace", "project"} {
		for _, level := range []string{"read", "plan", "apply"} {
			team, member := f.customRunTeam(t, o, scope, level)
			name := "custom " + scope + " " + level
			browser := f.browser(t, name+" browser", member, level == "apply", false)
			browser.plan, browser.custom = level != "read", true
			token := runPermissionsCaller{name: name + " team token", read: http.StatusOK, plan: browser.plan, apply: browser.apply, custom: true}
			callers = append(callers, browser, f.credential(t, token, func() (*models.APIKey, string, error) {
				return f.keys.CreateTeamToken(o.owner.ID, team.ID, o.org.ID, nil)
			}))
			token.name = name + " personal token"
			callers = append(callers, f.credential(t, token, func() (*models.APIKey, string, error) {
				return f.keys.CreateUserToken(member.ID, "run-rights", nil)
			}))
		}
	}
	return callers
}

func (f *runPermissionsFixture) customRunTeam(t *testing.T, o *runPermissionsOrg, scope, level string) (*models.Team, *models.User) {
	t.Helper()
	name := "run-rights-" + scope + "-" + level + "-" + uuid.NewString()[:8]
	team := &models.Team{OrganizationID: o.org.ID, Name: name}
	user := &models.User{ZitadelSubject: name, Email: name + "@test.local"}
	f.seed(t, team, user)
	f.seed(t, &models.OrganizationMember{OrganizationID: o.org.ID, UserID: user.ID},
		&models.TeamMember{TeamID: team.ID, UserID: user.ID})
	custom := "custom"
	if scope == "project" {
		f.seed(t, &models.TeamProjectAccess{TeamID: team.ID, ProjectID: o.workspace.ProjectID, Access: &custom, WorkspaceRuns: &level})
	} else {
		f.seed(t, &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: o.workspace.ID, Access: &custom, Runs: &level})
	}
	return team, user
}

func runPermissionsCrossesOrg(caller runPermissionsCaller) bool {
	if caller.custom {
		return true
	}
	switch caller.name {
	case "Admin browser", "Admin personal token", "Admin team token", "organization token",
		"organization admin key", "team admin key", "project admin key":
		return true
	}
	return false
}

func TestRunPermissions_CustomReads(t *testing.T) {
	const historicalLog = "historical plan output\n"
	const planValue = "private-plan-value"
	objects := http.NewServeMux()
	objects.HandleFunc("HEAD /run-rights", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	objects.HandleFunc("PUT /run-rights/configuration-versions/{version}/config.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil || n == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	store := httptest.NewServer(objects)
	t.Cleanup(store.Close)

	f := newRunPermissionsFixture(t, openTestStorage(t, store.URL, "run-rights"))
	o := f.organization(t)
	ws := "/api/v2/workspaces/" + o.workspace.ID
	require.NoError(t, f.db.Model(&o.workspace).Updates(map[string]any{
		"tag_names": `["legacy-tag"]`, "execution_mode": "remote",
	}).Error)
	f.seed(t, &models.TagBinding{WorkspaceID: &o.workspace.ID, Key: "workspace-tag", Value: "workspace-value"},
		&models.TagBinding{ProjectID: &o.workspace.ProjectID, Key: "project-tag", Value: "project-value"})
	version := &models.ConfigurationVersion{WorkspaceID: o.workspace.ID, Status: models.ConfigurationVersionStatusUploaded}
	now := time.Now()
	run := &models.Run{
		WorkspaceID: o.workspace.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply,
		StartedAt: &now, PlanCompletedAt: &now,
		PlanOutput: models.PlanOutput{"planned_values": map[string]any{"outputs": map[string]any{
			"example": map[string]any{"value": planValue, "sensitive": false},
		}}},
	}
	f.seed(t, version, run)
	objects.HandleFunc("GET /run-rights/"+models.RunLogKey(run.ID, "plan"), func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, historicalLog)
	})
	config := "/api/v2/configuration-versions/" + version.ID
	plan := "/api/v2/plans/" + run.ID
	byName := "/api/v2/organizations/" + o.org.Name + "/workspaces/" + o.workspace.Name
	const tags = "?include=effective_tag_bindings"

	_, reader := f.workspaceTeam(t, o, "read")
	fullReader := f.browser(t, "fixed Read", reader, false, false)
	full := f.request(t, fullReader, http.MethodGet, ws+tags)
	require.Equal(t, http.StatusOK, full.Code)
	require.Contains(t, full.Body.String(), "legacy-tag")
	require.Contains(t, full.Body.String(), "workspace-value")
	require.Contains(t, full.Body.String(), "project-value")

	// A caller who may read state learns that there is none, one of another organization that there is
	// no such workspace.
	outsider := f.browser(t, "other organization", &f.organization(t).owner, true, true)
	for detail, caller := range map[string]runPermissionsCaller{
		"No state version for this workspace": fullReader, "Workspace not found": outsider,
	} {
		w := f.request(t, caller, http.MethodGet, ws+"/current-state-version")
		assert.Equal(t, http.StatusNotFound, w.Code, "%s: %s", caller.name, w.Body)
		assert.Contains(t, w.Body.String(), `"`+detail+`"`, caller.name)
	}
	pushed := []byte(`{"version":4,"terraform_version":"1.13.12","serial":1,"lineage":"run-rights","outputs":{},"resources":[]}`)

	permissions := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db),
		repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	for _, scope := range []string{"workspace", "project"} {
		for _, level := range []string{"read", "plan", "apply"} {
			t.Run(scope+"/"+level, func(t *testing.T) {
				team, _ := f.customRunTeam(t, o, scope, level)
				caller := f.credential(t, runPermissionsCaller{name: team.Name}, func() (*models.APIKey, string, error) {
					return f.keys.CreateTeamToken(o.owner.ID, team.ID, o.org.ID, nil)
				})
				levels, err := permissions.WorkspaceAccessLevels(t.Context(), o.org.ID, o.workspace.ProjectID, o.workspace.ID)
				require.NoError(t, err)
				var runLevels map[string]string
				for _, row := range levels {
					if row.TeamID == team.ID {
						runLevels = row.Levels
					}
				}
				assert.Equal(t, map[string]string{"runs": level}, runLevels)
				wantLookup, wantState := http.StatusOK, http.StatusNotFound
				if level == "read" {
					wantLookup, wantState = http.StatusForbidden, http.StatusForbidden
				}
				for _, path := range []string{ws, ws + tags, byName, byName + tags, config} {
					w := f.request(t, caller, http.MethodGet, path)
					assert.Equal(t, wantLookup, w.Code, "%s: %s", path, w.Body)
					for _, private := range []string{"legacy-tag", "workspace-tag", "project-tag", "tag-bindings"} {
						assert.NotContains(t, w.Body.String(), private, path)
					}
					if w.Code == http.StatusOK && path != config {
						var lookup struct {
							Data struct {
								Attributes struct {
									TagNames []string `json:"tag-names"`
								}
							}
						}
						require.NoError(t, json.Unmarshal(w.Body.Bytes(), &lookup))
						assert.Equal(t, []string{}, lookup.Data.Attributes.TagNames, path)
						assert.Contains(t, w.Body.String(), `"current-run":{"data":{"id":"`+run.ID+`","type":"runs"}}`, path)
					}
				}
				if level != "read" {
					w := f.postDocument(t, caller, ws+"/configuration-versions", document("configuration-versions", nil))
					created := checkRunCreateResponse(t, w, http.StatusCreated, "")
					uploadURL, err := url.Parse(created.Data.Attributes.UploadURL)
					require.NoError(t, err)
					require.NotEmpty(t, uploadURL.Query().Get("token"))
					w = f.requestWithBody(t, runPermissionsCaller{}, http.MethodPut, uploadURL.RequestURI(), bytes.NewReader(tinyConfigArchive(t)), "application/octet-stream")
					require.Equal(t, http.StatusOK, w.Code, "%s", w.Body)
					w = f.request(t, caller, http.MethodGet, "/api/v2/configuration-versions/"+created.Data.ID)
					assert.Equal(t, http.StatusOK, w.Code, "%s", w.Body)
					assert.Contains(t, w.Body.String(), `"status":"uploaded"`)
				}
				for _, path := range []string{
					ws + "/vars", ws + "/state-versions", ws + "?include=outputs",
					ws + "/tag-bindings", ws + "/effective-tag-bindings", ws + "/notification-configurations",
					ws + "/configuration-versions", config + "/download",
				} {
					w := f.request(t, caller, http.MethodGet, path)
					assert.Equal(t, http.StatusForbidden, w.Code, "%s: %s", path, w.Body)
				}
				// The CLI reads the state at init and goes on without it only after a 404. A local run
				// would then plan from an empty state, so a local workspace keeps the refusal.
				for mode, want := range map[string]int{"remote": wantState, "local": http.StatusForbidden} {
					require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", o.workspace.ID).Update("execution_mode", mode).Error)
					w := f.request(t, caller, http.MethodGet, ws+"/current-state-version")
					assert.Equal(t, want, w.Code, "current state of a %s workspace: %s", mode, w.Body)
					if want == http.StatusNotFound {
						assert.Contains(t, w.Body.String(), "or you do not have permission to read it")
					}
					// Not having read a state gives no right to write one.
					w = f.postDocument(t, caller, ws+"/state-versions", document("state-versions", map[string]any{
						"serial": 1, "lineage": "run-rights", "md5": fmt.Sprintf("%x", md5.Sum(pushed)), //nolint:gosec // TFE's integrity check of a pushed state is an MD5
						"state": base64.StdEncoding.EncodeToString(pushed), "force": true,
					}))
					assert.Equal(t, http.StatusForbidden, w.Code, "writing state to a %s workspace: %s", mode, w.Body)
					assert.Contains(t, w.Body.String(), "Insufficient permissions to create state versions")
					assert.Zero(t, f.workspaceRows(t, o.workspace.ID, &models.StateVersion{}), "state versions of a %s workspace", mode)
				}
				require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", o.workspace.ID).Update("execution_mode", "remote").Error)
				payload, err := json.Marshal(document("workspaces", map[string]any{"description": "changed"}))
				require.NoError(t, err)
				w := f.requestWithBody(t, caller, http.MethodPatch, ws, bytes.NewReader(payload), "application/vnd.api+json")
				assert.Equal(t, http.StatusForbidden, w.Code, "%s", w.Body)
				var workspace models.Workspace
				require.NoError(t, f.db.Take(&workspace, "id = ?", o.workspace.ID).Error)
				assert.Empty(t, workspace.Description)
				for _, protected := range []string{"false", "true"} {
					t.Run("protected="+protected, func(t *testing.T) {
						t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", protected)
						unrestricted := f.request(t, fullReader, http.MethodGet, plan)
						require.Equal(t, http.StatusOK, unrestricted.Code, "%s", unrestricted.Body)
						if protected == "false" {
							require.Contains(t, unrestricted.Body.String(), planValue)
						}
						for _, path := range []string{plan, "/api/v2/runs/" + run.ID + "/plan"} {
							w := f.request(t, caller, http.MethodGet, path)
							assert.Equal(t, http.StatusOK, w.Code, "%s: %s", path, w.Body)
							assert.NotContains(t, w.Body.String(), planValue)
						}
						w := f.request(t, caller, http.MethodGet, plan+"/json-output")
						assert.Equal(t, http.StatusForbidden, w.Code, "%s", w.Body)
						assert.Contains(t, w.Body.String(), "Full-state access to this workspace is required")
						w = f.request(t, caller, http.MethodGet, "/api/v2/runs/"+run.ID+"/logs/plan")
						assert.Equal(t, http.StatusOK, w.Code, "%s", w.Body)
						if protected == "false" {
							assert.Equal(t, historicalLog, w.Body.String())
						} else {
							assert.Contains(t, w.Body.String(), "Plan completed.")
							assert.NotContains(t, w.Body.String(), historicalLog)
						}
					})
				}
				if level == "read" {
					return
				}
				if scope == "project" {
					require.NoError(t, f.db.Model(&models.TeamProjectAccess{}).
						Where("team_id = ? AND project_id = ?", team.ID, o.workspace.ProjectID).
						Update("workspace_state_versions", "read-outputs").Error)
				} else {
					require.NoError(t, f.db.Model(&models.TeamWorkspaceAccess{}).
						Where("team_id = ? AND workspace_id = ?", team.ID, o.workspace.ID).
						Update("state_versions", "read-outputs").Error)
				}
				for _, path := range []string{ws, ws + "?include=outputs", byName, byName + "?include=outputs"} {
					w := f.request(t, caller, http.MethodGet, path)
					assert.Equal(t, http.StatusOK, w.Code, "%s: %s", path, w.Body)
					assert.Contains(t, w.Body.String(), `"current-run":{"data":{"id":"`+run.ID+`","type":"runs"}}`, path)
					if strings.HasSuffix(path, "?include=outputs") {
						assert.Contains(t, w.Body.String(), `"outputs":{"data":[]}`, path)
						assert.NotContains(t, w.Body.String(), `"execution-mode"`, path)
					}
				}
			})
		}
	}
}

func TestRunPermissions_ActionsAndFlags(t *testing.T) {
	f := newRunPermissionsFixture(t, nil)
	first := f.organization(t)
	second := f.organization(t)
	firstCallers, secondCallers := f.callers(t, first), f.callers(t, second)
	for _, tc := range []struct {
		name      string
		target    *runPermissionsOrg
		local     []runPermissionsCaller
		neighbors []runPermissionsCaller
	}{
		{"A", first, firstCallers, secondCallers},
		{"B", second, nil, firstCallers},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, caller := range tc.local {
				t.Run(caller.name, func(t *testing.T) {
					f.checkRunActions(t, tc.target, caller)
				})
			}
			for _, caller := range tc.neighbors {
				if runPermissionsCrossesOrg(caller) {
					t.Run("foreign "+caller.name, func(t *testing.T) {
						f.checkRunActions(t, tc.target, runPermissionsCaller{
							token: caller.token, session: caller.session, read: http.StatusNotFound,
						})
					})
				}
			}
		})
	}
}

func (f *runPermissionsFixture) workspaceQueueFlags(t *testing.T, caller runPermissionsCaller, workspaceID string, wantStatus int) map[string]bool {
	t.Helper()
	w := f.request(t, caller, http.MethodGet, "/api/v2/workspaces/"+workspaceID)
	require.Equal(t, wantStatus, w.Code, "workspace read: %s", w.Body)
	if wantStatus != http.StatusOK {
		return nil
	}
	var doc struct {
		Data struct {
			Attributes struct {
				Permissions map[string]bool
			}
		}
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &doc))
	require.NotNil(t, doc.Data.Attributes.Permissions)
	return doc.Data.Attributes.Permissions
}

func assertRunPermissionFlag(t *testing.T, flags map[string]bool, flag string, want bool) {
	t.Helper()
	got, present := flags[flag]
	assert.True(t, present, "%s is missing", flag)
	assert.Equal(t, want, got, flag)
}

func (c runPermissionsCaller) workspaceReadStatus() int {
	if c.custom && !c.plan && !c.apply {
		return http.StatusForbidden
	}
	return c.read
}

func (f *runPermissionsFixture) checkRunActions(t *testing.T, o *runPermissionsOrg, caller runPermissionsCaller) {
	t.Helper()
	for _, action := range []struct {
		name, flag    string
		start, finish models.RunStatus
		code          int
		allowed       bool
		refusal       string
	}{
		{"apply", "can-apply", models.RunStatusPlanned, models.RunStatusApplying, http.StatusAccepted, caller.apply, runApplyRefusal},
		{"cancel", "can-cancel", models.RunStatusPlanning, models.RunStatusCancelled, http.StatusAccepted, caller.apply, runApplyRefusal},
		{"discard", "can-discard", models.RunStatusPlanned, models.RunStatusDiscarded, http.StatusAccepted, caller.apply, runApplyRefusal},
		{"force-cancel", "can-force-cancel", models.RunStatusPlanning, models.RunStatusCancelled, http.StatusAccepted, caller.admin, runForceCancelRefusal},
		{"force-execute", "can-force-execute", models.RunStatusPending, models.RunStatusPending, http.StatusAccepted, caller.apply, runApplyRefusal},
		{"override", "can-override", models.RunStatusPostPlanRunning, models.RunStatusPostPlanCompleted, http.StatusOK, caller.apply, runApplyRefusal},
	} {
		t.Run(action.name, func(t *testing.T) {
			run := models.Run{WorkspaceID: o.workspace.ID, Status: action.start, Operation: models.RunOperationPlanAndApply, PlanOutput: models.PlanOutput{"AddCount": 1}}
			f.seed(t, &run)
			if err := f.db.Take(&run, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			path := "/api/v2/runs/" + run.ID
			var stage *models.TaskStage
			if action.name == "override" {
				stage = &models.TaskStage{RunID: run.ID, Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusAwaitingOverride}
				f.seed(t, stage)
				path = "/api/v2/task-stages/" + stage.ID
			}
			var predecessor *models.Run
			if action.name == "force-execute" && caller.custom {
				// Apply alone can advance the queue when there is no person-lock to remove.
				predecessor = &models.Run{
					WorkspaceID: o.workspace.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply,
				}
				f.seed(t, predecessor)
			} else if action.name == "force-execute" {
				// Force-execute removes the lock, so without admin access it takes the caller's own lock.
				if action.allowed && !caller.admin {
					if locked := f.request(t, caller, http.MethodPost, "/api/v2/workspaces/"+o.workspace.ID+"/actions/lock"); locked.Code != http.StatusOK {
						t.Fatalf("locking as the caller: %d %s", locked.Code, locked.Body)
					}
				} else if locked, err := repository.NewWorkspaceRepository(f.db).Lock(o.workspace.ID, repository.LockHolder{UserID: o.owner.ID}, "test lock", time.Now()); err != nil || !locked {
					t.Fatalf("locking fixture workspace: %t, %v", locked, err)
				}
				t.Cleanup(func() {
					if _, err := repository.NewWorkspaceRepository(f.db).Unlock(o.workspace.ID, nil); err != nil {
						t.Errorf("unlocking fixture workspace: %v", err)
					}
				})
			}
			w := f.request(t, caller, http.MethodGet, path)
			if w.Code != caller.read {
				t.Errorf("GET returned %d, want %d: %s", w.Code, caller.read, w.Body)
			}
			if w.Code == http.StatusOK {
				var doc struct {
					Data struct {
						Attributes struct {
							Permissions map[string]bool
						}
					}
				}
				if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				if got, present := doc.Data.Attributes.Permissions[action.flag]; !present || got != action.allowed {
					t.Errorf("%s = %t (present: %t), want %t", action.flag, got, present, action.allowed)
				}
			}

			wantCode, wantStatus, wantDetail := action.code, action.finish, ""
			if !action.allowed {
				wantCode, wantStatus, wantDetail = http.StatusForbidden, action.start, action.refusal
				switch {
				case caller.read == http.StatusNotFound:
					wantCode, wantDetail = http.StatusNotFound, ""
				case caller.organizationToken:
					wantDetail += runOrgTokenRefusal
				case caller.wallRefusal:
					wantDetail = runWallRefusal
				}
			}
			w = f.request(t, caller, http.MethodPost, path+"/actions/"+action.name)
			if w.Code != wantCode {
				t.Errorf("POST returned %d, want %d: %s", w.Code, wantCode, w.Body)
			}
			if action.name == "apply" {
				flags := f.workspaceQueueFlags(t, caller, o.workspace.ID, caller.workspaceReadStatus())
				if flags != nil {
					assertRunPermissionFlag(t, flags, "can-queue-apply", w.Code == http.StatusAccepted)
				}
			}
			if wantDetail != "" {
				var doc struct{ Errors []struct{ Detail string } }
				if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || len(doc.Errors) != 1 || doc.Errors[0].Detail != wantDetail {
					t.Errorf("POST refusal = %s, want %q", w.Body, wantDetail)
				}
			}
			var stored models.Run
			if err := f.db.Take(&stored, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.Status != wantStatus || !action.allowed && !stored.UpdatedAt.Equal(run.UpdatedAt) {
				t.Errorf("run status = %s, want %s, updated = %t", stored.Status, wantStatus, !stored.UpdatedAt.Equal(run.UpdatedAt))
			}
			if stage != nil {
				want := models.TaskStageStatusAwaitingOverride
				if action.allowed {
					want = models.TaskStageStatusPassed
				}
				var storedStage models.TaskStage
				if err := f.db.Take(&storedStage, "id = ?", stage.ID).Error; err != nil {
					t.Fatal(err)
				}
				if storedStage.Status != want || !action.allowed && storedStage.OverriddenBy != nil {
					t.Errorf("task stage = %s, want %s", storedStage.Status, want)
				}
			}
			if action.name == "force-execute" {
				var ws models.Workspace
				if err := f.db.Take(&ws, "id = ?", o.workspace.ID).Error; err != nil {
					t.Fatal(err)
				}
				wantLocked := !caller.custom && !action.allowed
				if ws.Locked != wantLocked {
					t.Errorf("workspace locked = %t, want %t", ws.Locked, wantLocked)
				}
				if predecessor != nil {
					want := models.RunStatusPlanned
					if action.allowed {
						want = models.RunStatusDiscarded
					}
					if err := f.db.Take(predecessor, "id = ?", predecessor.ID).Error; err != nil || predecessor.Status != want {
						t.Errorf("force-execute predecessor = %s, %v, want %s", predecessor.Status, err, want)
					}
				}
			}
			if caller.name == "Write team token" && action.name == "force-cancel" && w.Code == http.StatusForbidden {
				if w := f.request(t, caller, http.MethodPost, path+"/actions/cancel"); w.Code != http.StatusAccepted {
					t.Errorf("cancel after refused force-cancel returned %d: %s", w.Code, w.Body)
				}
			}
		})
	}
}

const (
	runPlanRefusal    = "You need permission to queue plans in this workspace."
	runDestroyRefusal = "You need permission to apply runs to queue a destroy run."
)

type runCreateResponse struct {
	Data struct {
		ID         string
		Attributes struct {
			AutoApply       *bool  `json:"auto-apply"`
			AllowEmptyApply *bool  `json:"allow-empty-apply"`
			PlanOnly        bool   `json:"plan-only"`
			UploadURL       string `json:"upload-url"`
		}
	}
}

func (f *runPermissionsFixture) postDocument(t *testing.T, caller runPermissionsCaller, path string, document map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(document)
	require.NoError(t, err)
	return f.requestWithBody(t, caller, http.MethodPost, path, bytes.NewReader(payload), "application/vnd.api+json")
}

func runCreateDocument(workspaceID, versionID string, attrs map[string]any) map[string]any {
	body := related(document("runs", attrs), "workspace", "workspaces", workspaceID)
	if versionID != "" {
		related(body, "configuration-version", "configuration-versions", versionID)
	}
	return body
}

func checkRunCreateResponse(t *testing.T, w *httptest.ResponseRecorder, status int, detail string) runCreateResponse {
	t.Helper()
	var response runCreateResponse
	if !assert.Equal(t, status, w.Code, "response: %s", w.Body) {
		return response
	}
	if status == http.StatusCreated {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		require.NotEmpty(t, response.Data.ID)
	}
	if detail != "" {
		var doc struct{ Errors []struct{ Detail string } }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &doc))
		require.Len(t, doc.Errors, 1)
		assert.Equal(t, detail, doc.Errors[0].Detail)
	}
	return response
}

func (f *runPermissionsFixture) workspaceRows(t *testing.T, ws string, table any) int64 {
	t.Helper()
	var n int64
	require.NoError(t, f.db.Model(table).Where("workspace_id = ?", ws).Count(&n).Error)
	return n
}

func TestRunPermissions_CreateMatrix(t *testing.T) {
	f := newRunPermissionsFixture(t, nil)
	a, b := f.organization(t), f.organization(t)
	aCallers, bCallers := f.callers(t, a), f.callers(t, b)
	for _, target := range []struct {
		name           string
		org            *runPermissionsOrg
		local, foreign []runPermissionsCaller
	}{
		{"A", a, aCallers, bCallers},
		{"B", b, bCallers, aCallers},
	} {
		t.Run(target.name, func(t *testing.T) {
			workspaceID := target.org.workspace.ID
			ordinary := &models.ConfigurationVersion{WorkspaceID: workspaceID, Status: models.ConfigurationVersionStatusUploaded}
			speculative := &models.ConfigurationVersion{WorkspaceID: workspaceID, Status: models.ConfigurationVersionStatusUploaded, Speculative: true}
			f.seed(t, ordinary, speculative)
			for _, caller := range target.local {
				t.Run(caller.name, func(t *testing.T) {
					f.checkCreates(t, caller, workspaceID, ordinary.ID, speculative.ID, false)
				})
			}
			for _, caller := range target.foreign {
				if runPermissionsCrossesOrg(caller) {
					t.Run("foreign "+caller.name, func(t *testing.T) {
						f.checkCreates(t, caller, workspaceID, ordinary.ID, speculative.ID, true)
					})
				}
			}
		})
	}
}

func (f *runPermissionsFixture) checkCreates(t *testing.T, caller runPermissionsCaller, workspaceID, current, speculative string, foreign bool) {
	t.Helper()
	readStatus := caller.workspaceReadStatus()
	if foreign {
		readStatus = http.StatusNotFound
	}
	flags := f.workspaceQueueFlags(t, caller, workspaceID, readStatus)
	for _, tc := range []struct {
		name      string
		path      string
		body      map[string]any
		table     any
		needApply bool
	}{
		{"configuration version", "/api/v2/workspaces/" + workspaceID + "/configuration-versions", document("configuration-versions", nil), &models.ConfigurationVersion{}, false},
		{"plan-only run", "/api/v2/runs", runCreateDocument(workspaceID, current, map[string]any{"plan-only": true}), &models.Run{}, false},
		{"regular run", "/api/v2/runs", runCreateDocument(workspaceID, "", map[string]any{}), &models.Run{}, false},
		{"destroy with configuration", "/api/v2/runs", runCreateDocument(workspaceID, current, map[string]any{"is-destroy": true}), &models.Run{}, true},
		{"destroy without configuration", "/api/v2/runs", runCreateDocument(workspaceID, "", map[string]any{"is-destroy": true}), &models.Run{}, true},
		{"speculative destroy", "/api/v2/runs", runCreateDocument(workspaceID, speculative, map[string]any{"is-destroy": true}), &models.Run{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, detail := http.StatusCreated, ""
			switch {
			case foreign:
				want = http.StatusNotFound
			case caller.organizationToken:
				want, detail = http.StatusForbidden, runPlanRefusal+runOrgTokenRefusal
			case caller.wallRefusal:
				want, detail = http.StatusForbidden, runWallRefusal
			case !caller.plan && !caller.apply:
				want, detail = http.StatusForbidden, runPlanRefusal
			case tc.needApply && !caller.apply:
				want, detail = http.StatusForbidden, runDestroyRefusal
			}
			before := f.workspaceRows(t, workspaceID, tc.table)
			w := f.postDocument(t, caller, tc.path, tc.body)
			checkRunCreateResponse(t, w, want, detail)
			if flags != nil {
				switch tc.name {
				case "configuration version", "plan-only run", "regular run":
					assertRunPermissionFlag(t, flags, "can-queue-run", w.Code == http.StatusCreated)
				case "destroy with configuration", "destroy without configuration":
					assertRunPermissionFlag(t, flags, "can-queue-destroy", w.Code == http.StatusCreated)
				}
			}
			if want != http.StatusCreated {
				assert.Equal(t, before, f.workspaceRows(t, workspaceID, tc.table), "refused request wrote a row")
			}
		})
	}
}

func TestRunPermissions_FlagsWithUnsuitableStatusAndSettings(t *testing.T) {
	f := newRunPermissionsFixture(t, nil)
	o := f.organization(t)
	writer, _ := f.workspaceTeam(t, o, "write")
	caller := f.credential(t, runPermissionsCaller{name: "Write team token"}, func() (*models.APIKey, string, error) {
		return f.keys.CreateTeamToken(o.owner.ID, writer.ID, o.org.ID, nil)
	})
	run := &models.Run{
		WorkspaceID: o.workspace.ID, Status: models.RunStatusPlanning, Operation: models.RunOperationPlanAndApply,
	}
	f.seed(t, run)
	runPath := "/api/v2/runs/" + run.ID
	w := f.request(t, caller, http.MethodGet, runPath)
	require.Equal(t, http.StatusOK, w.Code, "run read: %s", w.Body)
	var doc struct {
		Data struct {
			Attributes struct {
				Permissions map[string]bool
			}
		}
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &doc))
	assertRunPermissionFlag(t, doc.Data.Attributes.Permissions, "can-apply", true)
	w = f.request(t, caller, http.MethodPost, runPath+"/actions/apply")
	require.Equal(t, http.StatusConflict, w.Code, "confirming a planning run: %s", w.Body)

	listPath := "/api/v2/organizations/" + o.org.Name + "/workspaces"
	for _, allowDestroy := range []bool{true, false} {
		require.NoError(t, f.db.Model(&o.workspace).Update("allow_destroy_plan", allowDestroy).Error)
		flags := f.workspaceQueueFlags(t, caller, o.workspace.ID, http.StatusOK)
		assertRunPermissionFlag(t, flags, "can-queue-run", true)
		assertRunPermissionFlag(t, flags, "can-queue-apply", true)
		assertRunPermissionFlag(t, flags, "can-queue-destroy", allowDestroy)

		w := f.request(t, caller, http.MethodGet, listPath)
		require.Equal(t, http.StatusOK, w.Code, "workspace list: %s", w.Body)
		items, err := tfejsonapi.UnmarshalManyPayload(w.Body, reflect.TypeOf(new(tfe.Workspace)))
		require.NoError(t, err)
		require.Len(t, items, 1)
		workspace := items[0].(*tfe.Workspace)
		require.Equal(t, o.workspace.ID, workspace.ID)
		require.NotNil(t, workspace.Permissions)
		assert.True(t, workspace.Permissions.CanQueueRun)
		assert.True(t, workspace.Permissions.CanQueueApply)
		assert.Equal(t, allowDestroy, workspace.Permissions.CanQueueDestroy)
	}
	before := f.workspaceRows(t, o.workspace.ID, &models.Run{})
	w = f.postDocument(t, caller, "/api/v2/runs", runCreateDocument(o.workspace.ID, "", map[string]any{"is-destroy": true}))
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "destroy on a workspace that disallows it: %s", w.Body)
	assert.Contains(t, w.Body.String(), "allow-destroy-plan")
	assert.Equal(t, before, f.workspaceRows(t, o.workspace.ID, &models.Run{}))
}

func TestRunPermissions_PlanUploadAndDestroy(t *testing.T) {
	var uploads atomic.Int32
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/run-rights":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/run-rights/configuration-versions/") &&
			strings.HasSuffix(r.URL.Path, "/config.tar.gz"):
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil || n == 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			uploads.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(store.Close)

	f := newRunPermissionsFixture(t, openTestStorage(t, store.URL, "run-rights"))
	o := f.organization(t)
	_, planner := f.workspaceTeam(t, o, "plan")
	plan := f.browser(t, "Plan browser", planner, false, false)
	admin := f.browser(t, "Owner browser", &o.owner, true, true)
	ws := o.workspace.ID
	require.NoError(t, f.db.Model(&o.workspace).Update("auto_apply", true).Error)

	createPath := "/api/v2/workspaces/" + ws + "/configuration-versions"
	upload := func(speculative bool) models.ConfigurationVersion {
		t.Helper()
		w := f.postDocument(t, plan, createPath, document("configuration-versions", map[string]any{
			"auto-queue-runs": true, "speculative": speculative,
		}))
		created := checkRunCreateResponse(t, w, http.StatusCreated, "")
		require.NotEmpty(t, created.Data.ID)
		uploadURL, err := url.Parse(created.Data.Attributes.UploadURL)
		require.NoError(t, err)
		require.NotEmpty(t, uploadURL.Query().Get("token"))
		w = f.requestWithBody(t, runPermissionsCaller{}, http.MethodPut, uploadURL.RequestURI(), bytes.NewReader(tinyConfigArchive(t)), "application/octet-stream")
		require.Equal(t, http.StatusOK, w.Code, "response: %s", w.Body)
		var version models.ConfigurationVersion
		require.NoError(t, f.db.Take(&version, "id = ?", created.Data.ID).Error)
		require.Equal(t, models.ConfigurationVersionStatusUploaded, version.Status)
		require.True(t, version.AutoQueueRuns)
		require.Equal(t, speculative, version.Speculative)
		require.Zero(t, f.workspaceRows(t, ws, &models.Run{}), "upload queued a run")
		return version
	}
	regularVersion := upload(false)
	version := upload(true)
	require.EqualValues(t, 2, uploads.Load())

	post := func(t *testing.T, attrs map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		return f.postDocument(t, plan, "/api/v2/runs", runCreateDocument(ws, version.ID, attrs))
	}
	t.Run("speculative destroy finishes without confirmation", func(t *testing.T) {
		rec := post(t, map[string]any{"is-destroy": true, "auto-apply": true})
		run := checkRunCreateResponse(t, rec, http.StatusCreated, "")
		require.NotEmpty(t, run.Data.ID)
		require.True(t, run.Data.Attributes.PlanOnly)
		require.Equal(t, new(false), run.Data.Attributes.AutoApply)
		// Put the run at its post-plan status to test the confirmation route.
		row := models.Run{ID: run.Data.ID}
		require.NoError(t, f.db.Model(&row).Update("status", models.RunStatusPlannedAndFinished).Error)
		rec = f.request(t, admin, http.MethodPost, "/api/v2/runs/"+run.Data.ID+"/actions/apply")
		require.Equal(t, http.StatusConflict, rec.Code, "response: %s", rec.Body)
		require.NoError(t, f.db.Take(&row, "id = ?", run.Data.ID).Error)
		require.Equal(t, models.RunStatusPlannedAndFinished, row.Status)
	})
	for _, tc := range []struct {
		name   string
		attrs  map[string]any
		status int
		text   string
	}{
		{"speculative with plan-only false", map[string]any{"is-destroy": true, "plan-only": false}, http.StatusUnprocessableEntity, "A speculative configuration version"},
		{"destroy with plan-only true", map[string]any{"is-destroy": true, "plan-only": true}, http.StatusUnprocessableEntity, "A destroy run cannot be plan-only"},
		{"variables require write", map[string]any{"variables": []map[string]string{{"key": "size", "value": "1"}}}, http.StatusForbidden, "Setting run variables requires permission"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.workspaceRows(t, ws, &models.Run{})
			w := post(t, tc.attrs)
			assert.Equal(t, tc.status, w.Code, "response: %s", w.Body)
			assert.Contains(t, w.Body.String(), tc.text)
			assert.Equal(t, before, f.workspaceRows(t, ws, &models.Run{}))
		})
	}
	t.Run("workspace disallows a speculative destroy", func(t *testing.T) {
		require.NoError(t, f.db.Model(&o.workspace).Update("allow_destroy_plan", false).Error)
		before := f.workspaceRows(t, ws, &models.Run{})
		for _, versionID := range []string{version.ID, regularVersion.ID, ""} {
			w := f.postDocument(t, plan, "/api/v2/runs", runCreateDocument(ws, versionID, map[string]any{"is-destroy": true}))
			assert.Equal(t, http.StatusUnprocessableEntity, w.Code, "response: %s", w.Body)
			assert.Contains(t, w.Body.String(), "allow-destroy-plan")
		}
		assert.Equal(t, before, f.workspaceRows(t, ws, &models.Run{}))
	})
}

// The options of a run need no more than the run itself, and run variables need the variables
// permission on top of it.
func TestRunPermissions_RunOptions(t *testing.T) {
	f := newRunPermissionsFixture(t, nil)
	o := f.organization(t)
	ws := o.workspace.ID
	version := &models.ConfigurationVersion{WorkspaceID: ws, Status: models.ConfigurationVersionStatusUploaded}
	f.seed(t, version)
	for _, caller := range f.callers(t, o) {
		t.Run(caller.name, func(t *testing.T) {
			create := func(attrs map[string]any) *httptest.ResponseRecorder {
				return f.postDocument(t, caller, "/api/v2/runs", runCreateDocument(ws, version.ID, attrs))
			}
			without := create(map[string]any{})
			assert.Equal(t, caller.plan || caller.apply, without.Code == http.StatusCreated, "run without options: %s", without.Body)
			for _, option := range []map[string]any{
				{"target-addrs": []string{"terraform_data.one"}},
				{"replace-addrs": []string{"terraform_data.one"}},
				{"refresh-only": true},
				{"refresh": false},
			} {
				w := create(option)
				assert.Equal(t, without.Code, w.Code, "%v: %s", option, w.Body)
			}

			want := without.Code
			if want == http.StatusCreated && (!caller.apply || caller.custom) {
				want = http.StatusForbidden
			}
			before := f.workspaceRows(t, ws, &models.Run{})
			w := create(map[string]any{"variables": []map[string]string{{"key": "size", "value": "1"}}})
			assert.Equal(t, want, w.Code, "variables: %s", w.Body)
			if want != http.StatusCreated {
				assert.Equal(t, before, f.workspaceRows(t, ws, &models.Run{}), "refused request wrote a run")
			}
		})
	}
}

func TestRunPermissions_PlanCreationKeepsOtherRuns(t *testing.T) {
	f := newRunPermissionsFixture(t, nil)
	for _, tc := range []struct {
		name string
		vcs  bool
	}{
		{"upload backed", false},
		{"repository backed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := f.organization(t)
			_, planner := f.workspaceTeam(t, o, "plan")
			_, writer := f.workspaceTeam(t, o, "write")
			plan := f.browser(t, "Plan browser", planner, false, false)
			ws := o.workspace.ID
			require.NoError(t, f.db.Model(&o.workspace).Update("auto_apply", true).Error)
			version := &models.ConfigurationVersion{WorkspaceID: ws, Status: models.ConfigurationVersionStatusUploaded}
			f.seed(t, version)
			versionID := version.ID
			if tc.vcs {
				connection := &models.VCSConnection{OrganizationID: o.org.ID, Provider: models.VCSProviderGitLab, AccessToken: "fixture", AccountName: "run-rights"}
				f.seed(t, connection)
				require.NoError(t, f.db.Model(&o.workspace).Updates(map[string]any{
					"vcs_connection_id": connection.ID, "vcs_repository": "acme/infra", "vcs_branch": "main",
				}).Error)
				t.Cleanup(func() { require.NoError(t, f.db.Model(&o.workspace).Update("vcs_connection_id", nil).Error) })
				versionID = ""
			}
			pending := &models.Run{
				WorkspaceID: ws, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
				ConfigurationVersionID: &version.ID, CreatedBy: &writer.ID, AutoApplyAfterPlan: true, AutoApply: true,
			}
			planned := &models.Run{
				WorkspaceID: ws, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply,
				ConfigurationVersionID: &version.ID, CreatedBy: &writer.ID, AutoApplyAfterPlan: true, AutoApply: true,
			}
			f.seed(t, planned, pending)
			for _, attrs := range []map[string]any{
				{},
				{"auto-apply": true, "allow-empty-apply": true},
			} {
				resp := f.postDocument(t, plan, "/api/v2/runs", runCreateDocument(ws, versionID, attrs))
				created := checkRunCreateResponse(t, resp, http.StatusCreated, "")
				if created.Data.ID == "" {
					continue
				}
				assert.NotEqual(t, pending.ID, created.Data.ID)
				assert.Equal(t, new(false), created.Data.Attributes.AutoApply)
				assert.Equal(t, new(false), created.Data.Attributes.AllowEmptyApply)
				var run models.Run
				require.NoError(t, f.db.Take(&run, "id = ?", created.Data.ID).Error)
				assert.Equal(t, &planner.ID, run.CreatedBy)
				assert.Equal(t, models.RunOperationPlanAndApply, run.Operation)
				assert.True(t, run.AutoApplyAfterPlan, "run must remain confirmable")
				assert.False(t, run.AutoApply)
				assert.False(t, run.AutoApplyExplicit)
				assert.False(t, run.AllowEmptyApply)
			}
			for _, original := range []*models.Run{pending, planned} {
				var stored models.Run
				require.NoError(t, f.db.Take(&stored, "id = ?", original.ID).Error)
				assert.Equal(t, original.Status, stored.Status)
				assert.True(t, stored.AutoApply)
			}
		})
	}
}

func TestRunPermissions_CreateThroughPlanCompletion(t *testing.T) {
	objects, store := runPermissionsObjectStore(t)
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	f := newRunPermissionsFixture(t, store)
	// Runner reads install real HTTP write deadlines.
	api := httptest.NewServer(f.router)
	t.Cleanup(api.Close)
	changes, err := os.ReadFile("../../../services/autoapply/testdata/create.json")
	require.NoError(t, err)
	empty, err := os.ReadFile("../../../services/autoapply/testdata/no-op.json")
	require.NoError(t, err)

	for _, tc := range []struct {
		name          string
		canApply      bool
		workspaceAuto bool
		requestAuto   *bool
		allowEmpty    bool
		noChanges     bool
		postPlan      bool
		savedPlan     bool
		changeGrant   bool
		speculative   bool
		want          models.RunStatus
	}{
		{name: "Plan explicit", requestAuto: new(true), want: models.RunStatusPlanned},
		{name: "Plan inherited", workspaceAuto: true, want: models.RunStatusPlanned},
		{name: "Plan post-plan with saved plan", workspaceAuto: true, postPlan: true, savedPlan: true, want: models.RunStatusPostPlanCompleted},
		{name: "Plan promoted after queueing", workspaceAuto: true, changeGrant: true, want: models.RunStatusPlanned},
		{name: "Plan empty apply", allowEmpty: true, noChanges: true, want: models.RunStatusPlannedAndFinished},
		{name: "Plan speculative destroy", speculative: true, workspaceAuto: true, want: models.RunStatusPlannedAndFinished},
		{name: "Apply explicit", canApply: true, requestAuto: new(true), want: models.RunStatusApplying},
		{name: "Apply inherited after demotion", canApply: true, workspaceAuto: true, changeGrant: true, want: models.RunStatusApplying},
		{name: "Apply inherited post-plan", canApply: true, workspaceAuto: true, postPlan: true, want: models.RunStatusApplying},
		{name: "Apply without intent", canApply: true, want: models.RunStatusPlanned},
		{name: "Apply without intent post-plan", canApply: true, postPlan: true, want: models.RunStatusPostPlanCompleted},
		{name: "Apply explicit hold on auto-apply workspace", canApply: true, workspaceAuto: true, requestAuto: new(false), postPlan: true, want: models.RunStatusPostPlanCompleted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := f.organization(t)
			pool := &models.AgentPool{OrganizationID: o.org.ID, OrganizationScoped: true, Name: "plan-completion"}
			f.seed(t, pool)
			t.Cleanup(func() {
				require.NoError(t, f.db.Model(&o.workspace).Update("agent_pool_id", nil).Error)
			})
			require.NoError(t, f.db.Model(&o.workspace).Updates(map[string]any{
				"execution_mode": "agent", "agent_pool_id": pool.ID,
				"auto_apply": tc.workspaceAuto, "auto_apply_policy": "creates-only",
			}).Error)
			runner := &models.Runner{
				OrganizationID: &o.org.ID, AgentPoolID: &pool.ID, Name: "plan-completion", Status: models.RunnerStatusOnline,
				Capabilities: models.RunnerLabels{runnercontract.CapabilityJobToken},
			}
			f.seed(t, runner)
			launcher := f.credential(t, runPermissionsCaller{name: "launcher"}, func() (*models.APIKey, string, error) {
				return f.keys.CreateRunnerToken(o.owner.ID, runner.ID, o.org.ID, pool.ID, "plan-completion")
			})
			level := "plan"
			if tc.canApply {
				level = "write"
			}
			team, member := f.workspaceTeam(t, o, level)
			creator := f.browser(t, "creator", member, tc.canApply, false)
			_, approver := f.customRunTeam(t, o, "project", "apply")
			apply := f.browser(t, "Apply approver", approver, true, false)
			version := &models.ConfigurationVersion{
				WorkspaceID: o.workspace.ID, Status: models.ConfigurationVersionStatusUploaded, Speculative: tc.speculative,
			}
			f.seed(t, version)
			if tc.savedPlan {
				objects.Store("/run-rights/"+version.TarballKey(), tinyConfigArchive(t))
			}
			if tc.postPlan {
				task := &models.RunTask{
					OrganizationID: o.org.ID, Name: "gate", URL: "https://gate.example.test", Enabled: true,
					PlanData: models.TaskPlanStructure,
				}
				f.seed(t, task)
				f.seed(t, &models.WorkspaceTask{
					WorkspaceID: o.workspace.ID, TaskID: task.ID, Stages: models.StringArray{models.TaskStagePostPlan},
					EnforcementLevel: models.TaskEnforcementMandatory,
				})
			}

			attrs := map[string]any{"allow-empty-apply": tc.allowEmpty}
			if tc.requestAuto != nil {
				attrs["auto-apply"] = *tc.requestAuto
			}
			if tc.speculative {
				attrs["is-destroy"] = true
			}
			resp := f.postDocument(t, creator, "/api/v2/runs", runCreateDocument(o.workspace.ID, version.ID, attrs))
			created := checkRunCreateResponse(t, resp, http.StatusCreated, "")
			runID := created.Data.ID
			require.NotEmpty(t, runID)
			f.removeAfter(t, &models.Run{ID: runID})
			t.Cleanup(func() {
				require.NoError(t, repository.NewRunRepository(f.db).ReleaseStateLock(o.workspace.ID, runID))
				require.NoError(t, f.db.Where("work_id = ?", runID).Delete(&models.UsageExecution{}).Error)
				require.NoError(t, repository.NewAPIKeyRepository(f.db).DeleteByScope(
					repository.JobScope(models.JobTypeTofuRun, runID), repository.JobRegistryScope(models.JobTypeTofuRun, runID),
				))
			})
			if tc.changeGrant {
				next := "write"
				if tc.canApply {
					next = "plan"
				}
				updated := f.db.Model(&models.TeamWorkspaceAccess{}).
					Where("team_id = ? AND workspace_id = ?", team.ID, o.workspace.ID).Update("access", next)
				require.NoError(t, updated.Error)
				require.EqualValues(t, 1, updated.RowsAffected)
			}

			runPath := "/api/v2/runs/" + runID
			jobPath := "/api/v2/runner/jobs/" + runID
			start := runnercontract.JobStartRequest{RunnerID: runner.ID.String(), Attempt: 1, Phase: "plan", RunType: "plan"}
			if tc.speculative {
				start.RunType = "plan-destroy"
			}
			started := runPermissionsJSON(t, f, launcher, http.MethodPost, jobPath+"/start", start)
			require.Equal(t, http.StatusOK, started.Code, started.Body.String())
			job := f.completionJobToken(t, launcher, jobPath, start)
			saved := []byte("PK\x03\x04 saved plan fixture")
			if tc.savedPlan {
				runnerPlanRead(t, api, job, jobPath+"/artifacts", "", http.StatusOK)
				uploaded := f.requestWithBody(t, job, http.MethodPost, jobPath+"/plan", bytes.NewReader(saved), "application/octet-stream")
				require.Equal(t, http.StatusOK, uploaded.Code, uploaded.Body.String())
				runnerPlanRead(t, api, job, jobPath+"/plan", "", http.StatusForbidden)
			}
			report := runnercontract.JobCompleteRequest{
				RunnerID: runner.ID.String(), Status: "completed", Attempt: 1, Phase: "plan",
				PlanJSON: string(changes), HasChanges: true, ResourceAdditions: 1,
			}
			if tc.noChanges {
				report.PlanJSON, report.HasChanges, report.ResourceAdditions = string(empty), false, 0
			}
			// A live executor token can report its plan, but cannot take user actions.
			f.assertNonUserRunCredential(t, job, runPath, o.workspace.ID, version.ID)
			completed := runPermissionsJSON(t, f, job, http.MethodPost, jobPath+"/complete", report)
			require.Equal(t, http.StatusOK, completed.Code, completed.Body.String())

			var run models.Run
			reload := func() {
				t.Helper()
				require.NoError(t, f.db.Take(&run, "id = ?", runID).Error)
				require.NotNil(t, run.PlanCompletedAt)
			}
			reload()
			if tc.postPlan {
				require.Equal(t, models.RunStatusPostPlanRunning, run.Status)
				f.passRunPermissionsPostPlan(t, &run, version.ID)
				reload()
			}
			require.Equal(t, tc.want, run.Status, "status after plan completion and any post-plan callback")
			applyStart := runnercontract.JobStartRequest{RunnerID: runner.ID.String(), Attempt: 2, Phase: "apply", RunType: "apply"}
			if tc.want == models.RunStatusApplying {
				claimed := runPermissionsJSON(t, f, launcher, http.MethodPost, jobPath+"/start", applyStart)
				require.Equal(t, http.StatusOK, claimed.Code, claimed.Body.String())
				return
			}
			require.Nil(t, run.ApplyStartedAt)
			held := runPermissionsJSON(t, f, launcher, http.MethodPost, jobPath+"/start", applyStart)
			require.Equal(t, http.StatusConflict, held.Code, held.Body.String())
			if tc.want == models.RunStatusPlannedAndFinished {
				finished := f.request(t, apply, http.MethodPost, runPath+"/actions/apply")
				require.Equal(t, http.StatusConflict, finished.Code, finished.Body.String())
				return
			}
			if !tc.canApply && !tc.changeGrant {
				refused := f.request(t, creator, http.MethodPost, runPath+"/actions/apply")
				require.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
				require.Contains(t, refused.Body.String(), runApplyRefusal)
			}
			confirmed := f.request(t, apply, http.MethodPost, runPath+"/actions/apply")
			require.Equal(t, http.StatusAccepted, confirmed.Code, confirmed.Body.String())
			reload()
			require.Equal(t, models.RunStatusApplying, run.Status)
			if tc.savedPlan {
				claimed := runPermissionsJSON(t, f, launcher, http.MethodPost, jobPath+"/start", applyStart)
				require.Equal(t, http.StatusOK, claimed.Code, claimed.Body.String())
				applyJob := f.completionJobToken(t, launcher, jobPath, applyStart)
				artifacts := runnerPlanRead(t, api, applyJob, jobPath+"/artifacts", "", http.StatusOK)
				var inputs runnercontract.TofuArtifacts
				require.NoError(t, json.Unmarshal(artifacts, &inputs))
				require.NotNil(t, inputs.Plan)
				require.Equal(t, jobPath+"/plan", inputs.Plan.Path)
				download := runnerPlanRead(t, api, applyJob, inputs.Plan.Path, inputs.Plan.SHA256, http.StatusOK)
				require.Equal(t, saved, download)
			}
		})
	}
}

func runnerPlanRead(t *testing.T, api *httptest.Server, caller runPermissionsCaller, path, digest string, status int) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, api.URL+path, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+caller.token)
	if strings.HasSuffix(path, "/artifacts") {
		req.Header.Set(runnercontract.ArtifactSequenceHeader, "1")
	}
	if digest != "" {
		req.Header.Set("If-Match", "\""+digest+"\"")
	}
	resp, err := api.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, status, resp.StatusCode, "%s", body)
	return body
}

func runPermissionsJSON(t *testing.T, f *runPermissionsFixture, caller runPermissionsCaller, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	return f.requestWithBody(t, caller, method, path, bytes.NewReader(raw), "application/json")
}

func (f *runPermissionsFixture) completionJobToken(t *testing.T, launcher runPermissionsCaller, path string, claim runnercontract.JobStartRequest) runPermissionsCaller {
	t.Helper()
	resp := runPermissionsJSON(t, f, launcher, http.MethodPost, path+"/token", runnercontract.JobTokenRequest{
		Attempt: claim.Attempt, Phase: claim.Phase, RunType: claim.RunType,
	})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var job runnercontract.JobToken
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &job))
	require.NotEmpty(t, job.Token)
	return runPermissionsCaller{name: claim.Phase + " job token", token: job.Token}
}

func (f *runPermissionsFixture) passRunPermissionsPostPlan(t *testing.T, run *models.Run, versionID string) {
	t.Helper()
	var stage models.TaskStage
	require.NoError(t, f.db.Take(&stage, "run_id = ? AND stage = ?", run.ID, models.TaskStagePostPlan).Error)
	// The orchestrator starts the stage before sending the external task its scoped callback token.
	require.NoError(t, f.db.Model(&stage).Update("status", models.TaskStageStatusRunning).Error)
	var result models.TaskResult
	require.NoError(t, f.db.Take(&result, "task_stage_id = ?", stage.ID).Error)
	raw := tfhandlers.MintTaskPlanToken(tfhandlers.TaskPlanTokenClaims{
		ResultID: result.ID, RunID: run.ID, StageID: stage.ID, WorkspaceID: run.WorkspaceID,
		Purpose: models.TaskPlanStructure, PlanSHA256: run.PlanJSONDigest,
	})
	require.NotEmpty(t, raw)
	task := runPermissionsCaller{name: "task token", token: raw}
	f.assertNonUserRunCredential(t, task, "/api/v2/runs/"+run.ID, run.WorkspaceID, versionID)
	override := f.request(t, task, http.MethodPost, "/api/v2/task-stages/"+stage.ID+"/actions/override")
	require.Equal(t, http.StatusUnauthorized, override.Code, override.Body.String())
	passed := runPermissionsJSON(t, f, task, http.MethodPatch, "/api/v2/task-results/"+result.ID+"/callback",
		document("task-results", map[string]any{"status": "passed"}))
	require.Equal(t, http.StatusOK, passed.Code, passed.Body.String())
	require.NoError(t, f.db.Take(&stage, "id = ?", stage.ID).Error)
	require.Equal(t, models.TaskStageStatusPassed, stage.Status)
}

func (f *runPermissionsFixture) assertNonUserRunCredential(t *testing.T, caller runPermissionsCaller, runPath, workspaceID, versionID string) {
	t.Helper()
	created := f.postDocument(t, caller, "/api/v2/runs", runCreateDocument(workspaceID, versionID, nil))
	require.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, created.Code, "%s: %s", caller.name, created.Body)
	for _, action := range []string{"apply", "cancel", "discard", "force-cancel", "force-execute"} {
		resp := f.request(t, caller, http.MethodPost, runPath+"/actions/"+action)
		require.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, resp.Code, "%s %s: %s", caller.name, action, resp.Body)
	}
}

func runPermissionsObjectStore(t *testing.T) (*sync.Map, storage.Client) {
	t.Helper()
	objects := &sync.Map{}
	mux := http.NewServeMux()
	mux.HandleFunc("HEAD /run-rights", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("PUT /run-rights/{key...}", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		objects.Store(r.URL.Path, body)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /run-rights/{key...}", func(w http.ResponseWriter, r *http.Request) {
		body, ok := objects.Load(r.URL.Path)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(body.([]byte))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return objects, openTestStorage(t, server.URL, "run-rights")
}
