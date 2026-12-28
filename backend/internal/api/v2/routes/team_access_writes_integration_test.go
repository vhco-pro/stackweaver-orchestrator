// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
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
	"gorm.io/gorm/logger"
)

type teamAccessRoutes struct {
	db        *gorm.DB
	org       *models.Organization
	project   *models.Project
	workspace *models.Workspace
	owner     *models.User
	keys      *apikey.Service
	harness   scopedTokensFixture
	token     string
}

func setupTeamAccessRoutes(t *testing.T) *teamAccessRoutes {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STORAGE_BACKEND", "disabled")
	dsn := os.Getenv("TEST_DATABASE_URL")
	require.NotEmpty(t, dsn)
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))

	suffix := uuid.NewString()[:8]
	owner := &models.User{ZitadelSubject: uuid.NewString(), Email: suffix + "@test.local"}
	org := &models.Organization{Name: "team-access-" + suffix}
	seedTFEReadRow(t, db, owner)
	seedTFEReadRow(t, db, org)
	seedTFEReadRow(t, db, &models.OrganizationMember{UserID: owner.ID, OrganizationID: org.ID})
	owners := &models.Team{OrganizationID: org.ID, Name: "owners", Visibility: "organization"}
	seedTFEReadRow(t, db, owners)
	seedTFEReadRow(t, db, &models.TeamMember{TeamID: owners.ID, UserID: owner.ID})
	project := &models.Project{OrganizationID: org.ID, Name: "team-access-project"}
	seedTFEReadRow(t, db, project)
	workspace := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: project.ID, Name: "team-access-workspace"}
	seedTFEReadRow(t, db, workspace)

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	key, token, err := keys.CreateUserToken(owner.ID, "team-access-owner", nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Delete(key).Error) })
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	h := &goldenHarness{db: db, token: token, router: buildHarnessRouter(t, db, authService, harnessIdentity{Issuer: "http://127.0.0.1:1"})}
	return &teamAccessRoutes{
		db: db, org: org, project: project, workspace: workspace, owner: owner,
		keys: keys, token: token, harness: scopedTokensFixture{h: h},
	}
}

type teamAccessTarget struct {
	kind         string
	relationship string
	targetID     string
	table        string
	// repeated and detail are the answer to a second grant of the same team.
	repeated int
	detail   string
}

func (f *teamAccessRoutes) targets() []teamAccessTarget {
	return []teamAccessTarget{
		{"team-workspaces", "workspace", f.workspace.ID, "team_workspace_accesses", http.StatusUnprocessableEntity, "Team has already been assigned to this workspace"},
		{"team-projects", "project", f.project.ID.String(), "team_project_accesses", http.StatusConflict, "Team already has access to this project"},
	}
}

func (target teamAccessTarget) createBody(teamID uuid.UUID) map[string]any {
	return map[string]any{"data": map[string]any{
		"type":       target.kind,
		"attributes": map[string]any{"access": "read"},
		"relationships": map[string]any{
			"team": map[string]any{"data": map[string]string{"type": "teams", "id": teamID.String()}},
			target.relationship: map[string]any{
				"data": map[string]string{"type": target.relationship + "s", "id": target.targetID},
			},
		},
	}}
}

func TestTeamAccess_ConcurrentCreates(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	for _, target := range f.targets() {
		t.Run(target.kind, func(t *testing.T) {
			// Pause both requests at their inserts so both have passed the duplicate check.
			arrived := make(chan struct{})
			insert := make(chan struct{}, 2)
			stop := make(chan struct{})
			var requests sync.WaitGroup
			callback := f.db.Callback().Create()
			const hook = "test:overlapping-team-access-insert"
			require.NoError(t, callback.Before("gorm:create").Register(hook, func(tx *gorm.DB) {
				if tx.Statement.Table == target.table {
					select {
					case arrived <- struct{}{}:
						<-insert
					case <-stop:
					}
				}
			}))
			defer func() {
				close(stop)
				close(insert)
				requests.Wait()
				require.NoError(t, callback.Remove(hook))
			}()

			for i := range 50 {
				team := &models.Team{OrganizationID: f.org.ID, Name: "duplicate-" + uuid.NewString()[:8], Visibility: "organization"}
				seedTFEReadRow(t, f.db, team)
				t.Cleanup(func() {
					require.NoError(t, f.db.Table(target.table).Where("team_id = ?", team.ID).Delete(nil).Error)
				})

				type answer struct {
					code int
					body string
				}
				answers := make(chan answer, 2)
				for range 2 {
					requests.Go(func() {
						rec := f.harness.do(t, f.token, http.MethodPost, "/api/v2/"+target.kind, target.createBody(team.ID))
						answers <- answer{rec.Code, rec.Body.String()}
					})
				}

				for range 2 {
					select {
					case <-arrived:
					case early := <-answers:
						t.Fatalf("iteration %d, request ended before both inserts: %d %s", i, early.code, early.body)
					case <-time.After(5 * time.Second):
						t.Fatalf("iteration %d, both requests did not reach the insert", i)
					}
				}
				insert <- struct{}{}
				insert <- struct{}{}
				first, second := <-answers, <-answers
				require.ElementsMatch(t, []int{http.StatusCreated, target.repeated}, []int{first.code, second.code},
					"iteration %d: %s %s", i, first.body, second.body)
				require.Contains(t, first.body+second.body, target.detail)
				var count int64
				require.NoError(t, f.db.Table(target.table).Where("team_id = ?", team.ID).Count(&count).Error)
				require.Equal(t, int64(1), count)
			}
		})
	}
}

func (f *teamAccessRoutes) createGrant(t *testing.T, target teamAccessTarget) string {
	t.Helper()
	team := &models.Team{OrganizationID: f.org.ID, Name: "grant-" + uuid.NewString()[:8], Visibility: "organization"}
	seedTFEReadRow(t, f.db, team)
	t.Cleanup(func() {
		require.NoError(t, f.db.Table(target.table).Where("team_id = ?", team.ID).Delete(nil).Error)
	})
	rec := f.harness.do(t, f.token, http.MethodPost, "/api/v2/"+target.kind, target.createBody(team.ID))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created struct{ Data struct{ ID string } }
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	require.NotEmpty(t, created.Data.ID)
	return created.Data.ID
}

func (target teamAccessTarget) patch(attrs map[string]any) map[string]any {
	return map[string]any{"data": map[string]any{"type": target.kind, "attributes": attrs}}
}

func TestTeamAccess_EditAfterDelete(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	for _, target := range f.targets() {
		t.Run(target.kind, func(t *testing.T) {
			id := f.createGrant(t, target)
			path := "/api/v2/" + target.kind + "/" + id
			query := f.db.Callback().Query()
			const hook = "test:delete-before-locking-team-access"
			var deleted *httptest.ResponseRecorder
			require.NoError(t, query.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
				if _, locking := tx.Statement.Clauses["FOR"]; locking && tx.Statement.Table == target.table {
					deleted = f.harness.do(t, f.token, http.MethodDelete, path, nil)
				}
			}))
			t.Cleanup(func() { require.NoError(t, query.Remove(hook)) })

			patch := target.patch(map[string]any{"access": "write"})
			rec := f.harness.do(t, f.token, http.MethodPatch, path, patch)
			require.NotNil(t, deleted, "edit never reached the row lock")
			require.Equal(t, http.StatusNoContent, deleted.Code, deleted.Body.String())

			missing := f.harness.do(t, f.token, http.MethodPatch, path, patch)
			require.Equal(t, http.StatusNotFound, missing.Code, missing.Body.String())
			require.Equal(t, missing.Code, rec.Code, rec.Body.String())
			require.JSONEq(t, missing.Body.String(), rec.Body.String())
			var count int64
			require.NoError(t, f.db.Table(target.table).Where("id = ?", id).Count(&count).Error)
			require.Zero(t, count)
		})
	}
}

func TestTeamAccess_EditsUseCurrentGrant(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	manager := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	managers := &models.Team{OrganizationID: f.org.ID, Name: "delegated-managers", Visibility: "organization"}
	seedTFEReadRow(t, f.db, manager)
	seedTFEReadRow(t, f.db, managers)
	seedTFEReadRow(t, f.db, &models.OrganizationMember{UserID: manager.ID, OrganizationID: f.org.ID})
	seedTFEReadRow(t, f.db, &models.TeamMember{TeamID: managers.ID, UserID: manager.ID})
	seedTFEReadRow(t, f.db, &models.TeamOrganizationAccess{TeamID: managers.ID, ManageTeams: true})
	seedTFEReadRow(t, f.db, &models.TeamProjectAccess{
		TeamID: managers.ID, ProjectID: f.project.ID, Access: new("custom"),
		ProjectSettings: new("read"), ProjectTeams: new("manage"), WorkspaceRuns: new("read"), WorkspaceLocking: new(true),
	})
	key, managerToken, err := f.keys.CreateUserToken(manager.ID, "delegated-manager", nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })

	for _, target := range f.targets() {
		t.Run(target.kind, func(t *testing.T) {
			id := f.createGrant(t, target)
			path := "/api/v2/" + target.kind + "/" + id
			token := f.token
			seed := map[string]any{"access": "custom", "runs": "apply", "workspace-locking": false}
			lower := map[string]any{"runs": "read"}
			edit := map[string]any{"workspace-locking": true}
			runsColumn, lockingColumn := "runs", "workspace_locking"
			if target.kind == "team-projects" {
				token = managerToken
				runsColumn = "workspace_runs"
				seed = map[string]any{
					"access":           "custom",
					"project-access":   map[string]any{"settings": "read"},
					"workspace-access": map[string]any{"runs": "apply", "locking": false},
				}
				lower = map[string]any{"project-access": map[string]any{"settings": "read"}, "workspace-access": map[string]any{"runs": "read"}}
				edit = map[string]any{"project-access": map[string]any{"settings": "read"}, "workspace-access": map[string]any{"locking": true}}
			}
			custom := f.harness.do(t, f.token, http.MethodPatch, path, target.patch(seed))
			require.Equal(t, http.StatusOK, custom.Code, custom.Body.String())

			rec := f.patchAcrossRevocation(t, target, path, token, lower, edit)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			var stored struct {
				Runs    string
				Locking bool
			}
			require.NoError(t, f.db.Table(target.table).Select(runsColumn+" AS runs, "+lockingColumn+" AS locking").
				Where("id = ?", id).Take(&stored).Error)
			require.Equal(t, "read", stored.Runs)
			require.True(t, stored.Locking)

			if target.kind == "team-projects" {
				partial := target.patch(map[string]any{"workspace-access": map[string]any{"locking": false}})
				rec := f.harness.do(t, token, http.MethodPatch, path, partial)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

				restore := map[string]any{"workspace-access": map[string]any{"runs": "apply"}}
				original := f.harness.do(t, f.token, http.MethodPatch, path, target.patch(restore))
				require.Equal(t, http.StatusOK, original.Code, original.Body.String())
				rec = f.patchAcrossRevocation(t, target, path, token, lower, restore)
				require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
				require.Contains(t, rec.Body.String(), "You can give a team only the access you have on this project yourself")
				require.NoError(t, f.db.Table(target.table).Where("id = ?", id).Pluck(runsColumn, &stored.Runs).Error)
				require.Equal(t, "read", stored.Runs)
			}

			partialEdits := map[string]map[string]any{"workspace permissions": edit}
			if target.kind == "team-projects" {
				partialEdits["workspace permissions"] = map[string]any{"workspace-access": map[string]any{"locking": true}}
				partialEdits["both permission groups"] = map[string]any{
					"project-access":   map[string]any{"settings": "update"},
					"workspace-access": map[string]any{"locking": true},
				}
			}
			for name, partial := range partialEdits {
				t.Run(name, func(t *testing.T) {
					custom := f.harness.do(t, f.token, http.MethodPatch, path, target.patch(seed))
					require.Equal(t, http.StatusOK, custom.Code, custom.Body.String())
					rec := f.patchAcrossRevocation(t, target, path, f.token, map[string]any{"access": "write"}, partial)
					require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
					var grant struct {
						Access  *string
						Runs    *string
						Locking *bool
					}
					require.NoError(t, f.db.Table(target.table).Select("access, "+runsColumn+" AS runs, "+lockingColumn+" AS locking").
						Where("id = ?", id).Take(&grant).Error)
					require.Equal(t, new("write"), grant.Access)
					require.Nil(t, grant.Runs)
					require.Nil(t, grant.Locking)
				})
			}
		})
	}
}

func TestTeamAccess_ExplicitWorkspaceCustomTransitionStoresDefaults(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	target := f.targets()[0]
	id := f.createGrant(t, target)
	path := "/api/v2/" + target.kind + "/" + id

	rec := f.harness.do(t, f.token, http.MethodPatch, path, target.patch(map[string]any{
		"access": "custom", "workspace-locking": true,
	}))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var stored models.TeamWorkspaceAccess
	require.NoError(t, f.db.Where("id = ?", id).Take(&stored).Error)
	require.Nil(t, stored.Access)
	require.Equal(t, new("read"), stored.Runs)
	require.Equal(t, new("none"), stored.Variables)
	require.Equal(t, new("none"), stored.StateVersions)
	require.Equal(t, new("none"), stored.SentinelMocks)
	require.Equal(t, new(true), stored.WorkspaceLocking)
	require.Equal(t, new(false), stored.RunTasks)
}

func TestTeamAccess_ExplicitProjectCustomTransitionStoresDefaults(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	target := f.targets()[1]
	id := f.createGrant(t, target)
	path := "/api/v2/" + target.kind + "/" + id

	rec := f.harness.do(t, f.token, http.MethodPatch, path, target.patch(map[string]any{"access": "write"}))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = f.harness.do(t, f.token, http.MethodPatch, path, target.patch(map[string]any{
		"access":           "custom",
		"project-access":   map[string]any{"settings": "read"},
		"workspace-access": map[string]any{"locking": true},
	}))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var stored models.TeamProjectAccess
	require.NoError(t, f.db.Where("id = ?", id).Take(&stored).Error)
	require.Equal(t, new("custom"), stored.Access)
	require.Equal(t, new("read"), stored.WorkspaceRuns, "the displayed run permission must be stored")
	require.Equal(t, new("read"), stored.ProjectSettings)
	require.Equal(t, new("none"), stored.ProjectTeams)
	require.Equal(t, new("none"), stored.ProjectVariableSets)
	require.Equal(t, new("none"), stored.WorkspaceSentinelMocks)
	require.Equal(t, new("none"), stored.WorkspaceStateVersions)
	require.Equal(t, new("none"), stored.WorkspaceVariables)
	require.Equal(t, new(false), stored.WorkspaceCreate)
	require.Equal(t, new(true), stored.WorkspaceLocking)
	require.Equal(t, new(false), stored.WorkspaceMove)
	require.Equal(t, new(false), stored.WorkspaceDelete)
	require.Equal(t, new(false), stored.WorkspaceRunTasks)
}

// patchAcrossRevocation commits the owner's patch after the other edit begins and before it locks
// the grant, so the test does not depend on how the database schedules simultaneous requests.
func (f *teamAccessRoutes) patchAcrossRevocation(t *testing.T, target teamAccessTarget, path, token string, lower, edit map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	query := f.db.Callback().Query()
	const hook = "test:lower-team-access-before-lock"
	var lowering *httptest.ResponseRecorder
	loweringStarted := false
	require.NoError(t, query.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
		if _, locking := tx.Statement.Clauses["FOR"]; locking && tx.Statement.Table == target.table && !loweringStarted {
			loweringStarted = true
			lowering = f.harness.do(t, f.token, http.MethodPatch, path, target.patch(lower))
		}
	}))
	defer func() { require.NoError(t, query.Remove(hook)) }()

	rec := f.harness.do(t, token, http.MethodPatch, path, target.patch(edit))
	require.NotNil(t, lowering)
	require.Equal(t, http.StatusOK, lowering.Code, lowering.Body.String())
	return rec
}

func TestTeamAccess_TeamNameSearchPaginatesVisibleMatches(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	for i := range 150 {
		name, visibility := fmt.Sprintf("team-%03d", i), "organization"
		if i >= 145 {
			name = fmt.Sprintf("z-picker-match-%03d", i)
		}
		if i == 149 {
			visibility = "secret"
		}
		seedTFEReadRow(t, f.db, &models.Team{OrganizationID: f.org.ID, Name: name, Visibility: visibility})
	}
	reader := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	seedTFEReadRow(t, f.db, reader)
	seedTFEReadRow(t, f.db, &models.OrganizationMember{UserID: reader.ID, OrganizationID: f.org.ID})
	key, readerToken, err := f.keys.CreateUserToken(reader.ID, "team-picker-reader", nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })

	path := "/api/v2/organizations/" + f.org.Name + "/teams"
	list := func(token, query string) ([]string, int) {
		t.Helper()
		rec := f.harness.do(t, token, http.MethodGet, path+"?"+query, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var doc struct {
			Data []struct{ Attributes struct{ Name string } }
			Meta struct {
				Pagination struct {
					Total int `json:"total-count"`
				}
			}
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
		names := make([]string, 0, len(doc.Data))
		for _, row := range doc.Data {
			names = append(names, row.Attributes.Name)
		}
		return names, doc.Meta.Pagination.Total
	}

	first, total := list(f.token, "page[size]=100")
	require.Len(t, first, 100)
	require.Equal(t, 151, total)
	require.NotContains(t, first, "z-picker-match-149")

	page, total := list(f.token, "q=PICKER-MATCH&page[size]=2&page[number]=3")
	require.Equal(t, []string{"z-picker-match-149"}, page)
	require.Equal(t, 5, total)

	page, total = list(readerToken, "q=picker-match&page[size]=2&page[number]=2")
	require.Equal(t, []string{"z-picker-match-147", "z-picker-match-148"}, page)
	require.Equal(t, 4, total)
}

func TestTeamAccess_CreateAfterTeamDelete(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	for _, target := range f.targets() {
		t.Run(target.kind, func(t *testing.T) {
			team := &models.Team{OrganizationID: f.org.ID, Name: "deleted-" + uuid.NewString()[:8], Visibility: "organization"}
			seedTFEReadRow(t, f.db, team)
			t.Cleanup(func() {
				require.NoError(t, f.db.Table(target.table).Where("team_id = ?", team.ID).Delete(nil).Error)
			})

			query := f.db.Callback().Query()
			const hook = "test:delete-team-before-creating-its-grant"
			var deleted *httptest.ResponseRecorder
			deleting := false
			require.NoError(t, query.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
				if tx.Statement.Table == target.table && !deleting {
					deleting = true
					deleted = f.harness.do(t, f.token, http.MethodDelete, "/api/v2/teams/"+team.ID.String(), nil)
				}
			}))
			t.Cleanup(func() { require.NoError(t, query.Remove(hook)) })

			rec := f.harness.do(t, f.token, http.MethodPost, "/api/v2/"+target.kind, target.createBody(team.ID))
			require.NotNil(t, deleted)
			require.Equal(t, http.StatusNoContent, deleted.Code, deleted.Body.String())
			require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			var count int64
			require.NoError(t, f.db.Table(target.table).Where("team_id = ?", team.ID).Count(&count).Error)
			require.Zero(t, count)
		})
	}
}
