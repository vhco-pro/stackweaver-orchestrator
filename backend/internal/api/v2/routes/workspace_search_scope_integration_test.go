// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestWorkspaceSearch_Scope(t *testing.T) {
	db := openWorkspaceSearchDB(t)

	suffix := uuid.NewString()[:8]
	org := &models.Organization{Name: "fleet-" + suffix}
	foreign := &models.Organization{Name: "fleet-foreign-" + suffix}
	createWorkspaceSearchRow(t, db, org)
	createWorkspaceSearchRow(t, db, foreign)
	var projects [3]models.Project
	for i := range projects {
		projects[i] = models.Project{OrganizationID: org.ID, Name: fmt.Sprintf("project-%d", i)}
		createWorkspaceSearchRow(t, db, &projects[i])
	}
	createWorkspaceSearchRow(t, db, &models.TagBinding{ProjectID: &projects[1].ID, Key: "inherited", Value: "yes"})
	createWorkspaceSearchRow(t, db, &models.TagBinding{ProjectID: &projects[2].ID, Key: "project-only", Value: "yes"})
	foreignProject := &models.Project{OrganizationID: foreign.ID, Name: projects[0].Name}
	createWorkspaceSearchRow(t, db, foreignProject)

	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var all, inProject, inOtherProject []string
	index := make(map[string]int)
	names := make(map[string]string)
	held := make(map[string]bool)
	for i := range 130 {
		ws := &models.Workspace{
			ID: fmt.Sprintf("ws-%s%08d", suffix, i), ProjectID: projects[i%len(projects)].ID,
			Name: fmt.Sprintf("fleet-%03d", i), CreatedAt: start.Add(time.Duration(i) * time.Second),
		}
		if i >= 105 {
			ws.Name += "-tail"
			ws.Description = "search description"
			ws.VCSRepository = "org/search-repository"
		}
		createWorkspaceSearchRow(t, db, ws)
		index[ws.ID], names[ws.ID] = i, ws.Name
		if i >= 105 {
			status := models.RunStatusPending
			held[ws.ID] = i%2 == 0
			if !held[ws.ID] {
				status = models.RunStatusErrored
			}
			createWorkspaceSearchRow(t, db, &models.Run{
				WorkspaceID: ws.ID, Status: status, Operation: models.RunOperationPlanAndApply, CreatedAt: ws.CreatedAt,
			})
			createWorkspaceSearchRow(t, db, &models.TagBinding{WorkspaceID: &ws.ID, Key: "tail", Value: "yes"})
		}
		all = append(all, ws.ID)
		switch i % len(projects) {
		case 0:
			inProject = append(inProject, ws.ID)
		case 1:
			inOtherProject = append(inOtherProject, ws.ID)
		}
	}
	foreignWS := &models.Workspace{ProjectID: foreignProject.ID, Name: "fleet-106-tail", CreatedAt: start, Description: "search description", VCSRepository: "org/search-repository"}
	createWorkspaceSearchRow(t, db, foreignWS)
	createWorkspaceSearchRow(t, db, &models.TagBinding{WorkspaceID: &foreignWS.ID, Key: "tail", Value: "yes"})
	createWorkspaceSearchRow(t, db, &models.TagBinding{WorkspaceID: &foreignWS.ID, Key: "foreign-only", Value: "yes"})
	createWorkspaceSearchRow(t, db, &models.Run{
		WorkspaceID: foreignWS.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
	})

	makeTeam := func(orgID uuid.UUID, name string) *models.Team {
		team := &models.Team{OrganizationID: orgID, Name: name}
		createWorkspaceSearchRow(t, db, team)
		return team
	}
	owners := makeTeam(org.ID, "owners")
	projectTeam := makeTeam(org.ID, "fleet-project")
	directTeam := makeTeam(org.ID, "fleet-direct")
	foreignOwners := makeTeam(foreign.ID, "owners")

	makeUser := func(orgID uuid.UUID, role string, team *models.Team) *models.User {
		name := "fleet-" + role + "-" + suffix
		user := &models.User{ZitadelSubject: name, Email: name + "@test.local"}
		createWorkspaceSearchRow(t, db, user)
		createWorkspaceSearchRow(t, db, &models.OrganizationMember{OrganizationID: orgID, UserID: user.ID})
		if team != nil {
			createWorkspaceSearchRow(t, db, &models.TeamMember{TeamID: team.ID, UserID: user.ID})
		}
		return user
	}
	owner := makeUser(org.ID, "owner", owners)
	createWorkspaceSearchRow(t, db, &models.TeamMember{TeamID: directTeam.ID, UserID: owner.ID})
	projectMember := makeUser(org.ID, "project", projectTeam)
	directMember := makeUser(org.ID, "direct", directTeam)
	noGrant := makeUser(org.ID, "ungranted", nil)
	foreignUser := makeUser(foreign.ID, "foreign", foreignOwners)

	read := "read"
	createWorkspaceSearchRow(t, db, &models.TeamProjectAccess{TeamID: projectTeam.ID, ProjectID: projects[0].ID, Access: &read})
	directIDs := []string{all[106], all[109]}
	for _, id := range directIDs {
		createWorkspaceSearchRow(t, db, &models.TeamWorkspaceAccess{TeamID: directTeam.ID, WorkspaceID: id, Access: &read})
	}

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	userToken := func(user *models.User) string {
		key, secret, err := keys.CreateUserToken(user.ID, "fleet-search", nil)
		return workspaceSearchToken(t, db, key, secret, err)
	}
	key, secret, err := keys.CreateAPIKey(owner.ID, "fleet-search-project", []string{"project:" + projects[1].ID.String() + ":read"}, nil)
	projectKey := workspaceSearchToken(t, db, key, secret, err)
	key, secret, err = keys.CreateTeamToken(owner.ID, projectTeam.ID, org.ID, nil)
	teamToken := workspaceSearchToken(t, db, key, secret, err)
	key, secret, err = keys.CreateAPIKey(owner.ID, "fleet-search-team", []string{"team:" + directTeam.ID.String() + ":read"}, nil)
	teamKey := workspaceSearchToken(t, db, key, secret, err)

	router := workspaceSearchRouter(t, db, keys)
	get := func(t *testing.T, path, token string) *httptest.ResponseRecorder {
		return workspaceSearchGet(t, router, path, token)
	}

	path := "/api/v2/organizations/" + org.Name + "/workspaces"
	for _, caller := range []struct {
		name, token string
		want        []string
		projectIDs  []uuid.UUID
		foreign     bool
	}{
		{name: "owner", token: userToken(owner), want: all, projectIDs: []uuid.UUID{projects[0].ID, projects[1].ID, projects[2].ID}},
		{name: "project member", token: userToken(projectMember), want: inProject, projectIDs: []uuid.UUID{projects[0].ID}},
		{name: "direct grants", token: userToken(directMember), want: directIDs},
		{name: "project key of owner", token: projectKey, want: inOtherProject, projectIDs: []uuid.UUID{projects[1].ID}},
		{name: "team token", token: teamToken, want: inProject, projectIDs: []uuid.UUID{projects[0].ID}},
		{name: "team key", token: teamKey, want: directIDs},
		{name: "no grants", token: userToken(noGrant)},
		{name: "foreign member", token: userToken(foreignUser), want: []string{foreignWS.ID}, foreign: true},
	} {
		t.Run(caller.name, func(t *testing.T) {
			var readable []string
			for _, id := range append(slices.Clone(all), foreignWS.ID) {
				rec := get(t, "/api/v2/workspaces/"+id, caller.token)
				switch rec.Code {
				case http.StatusOK:
					readable = append(readable, id)
				case http.StatusForbidden, http.StatusNotFound:
				default:
					t.Fatalf("single read of %s returned %d: %s", id, rec.Code, rec.Body)
				}
			}
			if !slices.Equal(readable, caller.want) {
				t.Fatalf("single reads returned %v, want %v", readable, caller.want)
			}
			t.Run("tag values", func(t *testing.T) {
				rec := get(t, "/api/v2/organizations/"+org.Name+"/workspace-tag-values", caller.token)
				if caller.foreign {
					if rec.Code != http.StatusNotFound {
						t.Fatalf("foreign tag values returned %d, want 404: %s", rec.Code, rec.Body)
					}
					return
				}
				want := make(map[string]int)
				for _, id := range readable {
					i := index[id]
					if i >= 105 {
						want["tail"]++
					}
					if i%3 == 1 {
						want["inherited"]++
					}
					if i%3 == 2 {
						want["project-only"]++
					}
				}
				items, total, next := readEffectiveTagValues(t, rec)
				if total != len(want) || len(items) != len(want) || next != nil {
					t.Fatalf("tag value total = %d, returned %d pairs, want %d", total, len(items), len(want))
				}
				for _, item := range items {
					if item.Attributes.Value != "yes" || want[item.Attributes.Key] != item.Attributes.Count {
						t.Errorf("unexpected tag value %+v, want counts %v", item, want)
					}
					delete(want, item.Attributes.Key)
				}
				if len(want) != 0 {
					t.Errorf("missing tag values: %v", want)
				}
			})
			if caller.foreign {
				if rec := get(t, path+"?q=tail&status-group-counts=true", caller.token); rec.Code != http.StatusNotFound {
					t.Fatalf("foreign list returned %d, want 404: %s", rec.Code, rec.Body)
				}
				return
			}
			tail := func(id string) bool { return index[id] >= 105 }
			allRows := func(string) bool { return true }
			for _, tc := range []struct {
				query string
				match func(string) bool
			}{
				{"", allRows},
				{"search[name]=TAIL", tail},
				{"q=search+description", tail},
				{"q=search-repository", tail},
				{"search[wildcard-name]=*tail", tail},
				{"search[wildcard-name]=fleet-10*", func(id string) bool { return strings.HasPrefix(names[id], "fleet-10") }},
				{"search[wildcard-name]=*106*", func(id string) bool { return strings.Contains(names[id], "106") }},
				{"search[wildcard-name]=fleet-106-tail", func(id string) bool { return names[id] == "fleet-106-tail" }},
				{"filter[project][id]=" + projects[1].ID.String(), func(id string) bool {
					return index[id]%3 == 1 && slices.Contains(caller.projectIDs, projects[1].ID)
				}},
				{"filter[project][id]=" + foreignProject.ID.String(), func(string) bool { return false }},
				{"filter[current-run][status]=errored,pending", tail},
				{"filter[status-group]=on_hold", allRows},
				{"search[tags]=tail", tail},
				{"search[exclude-tags]=tail", func(id string) bool { return !tail(id) }},
				{"filter[tagged][0][key]=tail", tail},
				{"filter[tagged][0][key]=tail&filter[tagged][0][value]=yes", tail},
				{"sort=name", allRows},
				{"sort=-name", allRows},
				{"sort=current-run.created-at", allRows},
				{"sort=-current-run.created-at", allRows},
				{"sort=latest-change-at", allRows},
				{"sort=-latest-change-at", allRows},
			} {
				label := tc.query
				if label == "" {
					label = "unfiltered"
				}
				t.Run(label, func(t *testing.T) {
					query, err := url.ParseQuery(tc.query)
					if err != nil {
						t.Fatal(err)
					}
					query.Set("include", "project")
					query.Set("status-group-counts", "true")
					want := repository.WorkspaceSearchCounts{}
					var listed []string
					for _, id := range readable {
						if !tc.match(id) {
							continue
						}
						want.All++
						if held[id] {
							want.OnHold++
						} else if tail(id) {
							want.Errored++
						}
						if query.Get("filter[status-group]") == "" || held[id] {
							listed = append(listed, id)
						}
					}
					switch query.Get("sort") {
					case "-name", "-latest-change-at":
						slices.Reverse(listed)
					case "current-run.created-at", "-current-run.created-at":
						slices.SortStableFunc(listed, func(a, b string) int {
							switch {
							case !tail(a) && !tail(b):
								return strings.Compare(a, b)
							case !tail(a):
								return 1
							case !tail(b):
								return -1
							case query.Get("sort")[0] == '-':
								return index[b] - index[a]
							default:
								return index[a] - index[b]
							}
						})
					}
					workspaceSearchPages(t, func(values string) *httptest.ResponseRecorder {
						return get(t, path+"?"+values, caller.token)
					}, query, 20, listed, func(doc workspaceSearchResponse) {
						if !doc.Meta.FleetSearch || doc.Meta.Counts == nil || *doc.Meta.Counts != want {
							t.Errorf("counts = %+v, want %+v", doc.Meta.Counts, want)
						}
						wantProjects := make(map[string]string)
						for _, row := range doc.Data {
							p := projects[index[row.ID]%len(projects)]
							if slices.Contains(caller.projectIDs, p.ID) {
								wantProjects[p.ID.String()] = p.Name
							}
						}
						for _, item := range doc.Included {
							if item.Type != "projects" {
								continue
							}
							if wantProjects[item.ID] != item.Attributes.Name {
								t.Errorf("unexpected project %s (%q)", item.ID, item.Attributes.Name)
							}
							delete(wantProjects, item.ID)
						}
						if len(wantProjects) != 0 {
							t.Errorf("missing readable projects: %v", wantProjects)
						}
					})
				})
			}
		})
	}
}

func createWorkspaceSearchRow(t *testing.T, db *gorm.DB, row any) {
	t.Helper()
	if err := db.Create(row).Error; err != nil {
		t.Fatalf("creating %T: %v", row, err)
	}
	t.Cleanup(func() {
		if err := db.Delete(row).Error; err != nil {
			t.Errorf("removing %T: %v", row, err)
		}
	})
}

func workspaceSearchToken(t *testing.T, db *gorm.DB, key *models.APIKey, secret string, err error) string {
	t.Helper()
	if err != nil {
		t.Fatalf("minting a workspace search token: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Delete(key).Error; err != nil {
			t.Errorf("removing the workspace search token: %v", err)
		}
	})
	return secret
}

func openWorkspaceSearchDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}

	return db
}

func workspaceSearchRouter(t *testing.T, db *gorm.DB, keys *apikey.Service) *gin.Engine {
	t.Helper()
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STORAGE_BACKEND", "disabled")
	redis := miniredis.RunT(t)
	t.Setenv("REDIS_HOST", redis.Host())
	t.Setenv("REDIS_PORT", redis.Port())
	t.Setenv("REDIS_PASSWORD", "")
	gin.SetMode(gin.TestMode)
	return buildHarnessRouter(t, db, authService, harnessIdentity{Issuer: "http://127.0.0.1:1"})
}

func workspaceSearchGet(t *testing.T, router http.Handler, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}
