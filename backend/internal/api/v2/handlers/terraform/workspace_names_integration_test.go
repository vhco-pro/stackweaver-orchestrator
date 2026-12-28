// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A workspace name is unique in its organization, whichever project holds the workspace (#1461).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestWorkspaceName_

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const workspaceNameTaken = "Workspace with this name already exists"

type workspaceNamesFixture struct {
	router *gin.Engine
	h      *WorkspaceHandlerV2
	db     *gorm.DB
	org    *models.Organization
	other  *models.Organization
	// p1 and p2 belong to org, p3 to other.
	p1, p2, p3 uuid.UUID
	// owner owns both organizations; member belongs to org and has no access to its workspaces.
	owner, member uuid.UUID
}

func setupWorkspaceNames(t *testing.T) *workspaceNamesFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	f := &workspaceNamesFixture{
		db:  db,
		org: &models.Organization{ID: uuid.New(), Name: "wsname-a-" + sfx}, other: &models.Organization{ID: uuid.New(), Name: "wsname-b-" + sfx},
		p1: uuid.New(), p2: uuid.New(), p3: uuid.New(), owner: uuid.New(), member: uuid.New(),
	}
	teamA, teamB := uuid.New(), uuid.New()
	orgs, projects := []uuid.UUID{f.org.ID, f.other.ID}, []uuid.UUID{f.p1, f.p2, f.p3}
	t.Cleanup(func() {
		db.Where("project_id IN ?", projects).Delete(&models.Workspace{})
		db.Where("team_id IN ?", []uuid.UUID{teamA, teamB}).Delete(&models.TeamMember{})
		db.Where("id IN ?", []uuid.UUID{teamA, teamB}).Delete(&models.Team{})
		db.Where("id IN ?", projects).Delete(&models.Project{})
		db.Where("organization_id IN ?", orgs).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", orgs).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{f.owner, f.member}).Delete(&models.User{})
	})
	for _, obj := range []any{
		f.org, f.other,
		&models.User{ID: f.owner, ZitadelSubject: "wsname-o-" + sfx, Email: "wsname-o-" + sfx + "@test.local"},
		&models.User{ID: f.member, ZitadelSubject: "wsname-m-" + sfx, Email: "wsname-m-" + sfx + "@test.local"},
		&models.Team{ID: teamA, OrganizationID: f.org.ID, Name: "owners"},
		&models.Team{ID: teamB, OrganizationID: f.other.ID, Name: "owners"},
		&models.TeamMember{ID: uuid.New(), TeamID: teamA, UserID: f.owner},
		&models.TeamMember{ID: uuid.New(), TeamID: teamB, UserID: f.owner},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: f.owner},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.other.ID, UserID: f.owner},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: f.member},
		&models.Project{ID: f.p1, OrganizationID: f.org.ID, Name: "p1"},
		&models.Project{ID: f.p2, OrganizationID: f.org.ID, Name: "p2"},
		&models.Project{ID: f.p3, OrganizationID: f.other.ID, Name: "p3"},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}

	orgRepo, projectRepo, teamRepo := repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db)
	f.h = NewWorkspaceHandlerV2(repository.NewWorkspaceRepository(db), projectRepo, orgRepo, repository.NewVCSConnectionRepository(db), teamRepo,
		nil, repository.NewRunRepository(db), auth.NewService(repository.NewUserRepository(db)), nil,
		rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo), nil, db)
	gin.SetMode(gin.TestMode)
	f.router = gin.New()
	f.router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
	})
	f.router.POST("/organizations/:name/workspaces", f.h.Create)
	f.router.PATCH("/organizations/:name/workspaces/:workspace_name", f.h.Update)
	f.router.PATCH("/workspaces/:id", f.h.UpdateByID)
	return f
}

func (f *workspaceNamesFixture) do(user uuid.UUID, method, path string, attributes map[string]any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{"data": map[string]any{"type": "workspaces", "attributes": attributes}})
	req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", user.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *workspaceNamesFixture) create(user uuid.UUID, org *models.Organization, project uuid.UUID, name string) *httptest.ResponseRecorder {
	return f.do(user, http.MethodPost, "/organizations/"+org.Name+"/workspaces", map[string]any{"name": name, "project-id": project})
}

// seed creates a workspace as the owner and returns its ID.
func (f *workspaceNamesFixture) seed(t *testing.T, org *models.Organization, project uuid.UUID, name string) string {
	t.Helper()
	rec := f.create(f.owner, org, project, name)
	var doc struct{ Data struct{ ID string } }
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusCreated {
		t.Fatalf("creating %s: %d %s", name, rec.Code, rec.Body.String())
	}
	return doc.Data.ID
}

// names maps the ID of each workspace of the fixture to its project and name.
func (f *workspaceNamesFixture) names(t *testing.T) map[string]string {
	t.Helper()
	var rows []models.Workspace
	if err := f.db.Where("project_id IN ?", []uuid.UUID{f.p1, f.p2, f.p3}).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, ws := range rows {
		names[ws.ID] = ws.ProjectID.String() + "/" + ws.Name
	}
	return names
}

func wantNameTaken(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), workspaceNameTaken) {
		t.Errorf("%s: %d %s, want 409 %q", what, rec.Code, rec.Body.String(), workspaceNameTaken)
	}
}

func TestWorkspaceName_UniqueInOrganization(t *testing.T) {
	f := setupWorkspaceNames(t)
	first := f.seed(t, f.org, f.p1, "network")
	second := f.seed(t, f.org, f.p2, "compute")
	f.seed(t, f.other, f.p3, "network")
	before := f.names(t)

	byName, byID := "/organizations/"+f.org.Name+"/workspaces/compute", "/workspaces/"+second
	rename := map[string]any{"name": "network", "description": "renamed"}
	wantNameTaken(t, "creating in another project", f.create(f.owner, f.org, f.p2, "network"))
	wantNameTaken(t, "creating in the same project", f.create(f.owner, f.org, f.p1, "network"))
	wantNameTaken(t, "renaming by name", f.do(f.owner, http.MethodPatch, byName, rename))
	wantNameTaken(t, "renaming by ID", f.do(f.owner, http.MethodPatch, byID, rename))
	after := f.names(t)
	if len(after) != len(before) {
		t.Errorf("%d workspaces after the refusals, want %d", len(after), len(before))
	}
	for id, name := range before {
		if after[id] != name {
			t.Errorf("%s became %q, want %q", id, after[id], name)
		}
	}
	var stored models.Workspace
	if err := f.db.First(&stored, "id = ?", second).Error; err != nil || stored.Description != "" {
		t.Errorf("a refused rename stored the description %q (%v)", stored.Description, err)
	}

	// Its own name, sent or not, and a free one are accepted.
	for _, tc := range []struct {
		path       string
		attributes map[string]any
	}{
		{byName, map[string]any{"name": "compute", "description": "a"}},
		{byName, map[string]any{"description": "b"}},
		{byID, map[string]any{"name": "compute", "description": "c"}},
		{byID, map[string]any{"description": "d"}},
		{byID, map[string]any{"name": "storage"}},
		{"/organizations/" + f.org.Name + "/workspaces/storage", map[string]any{"name": "compute"}},
	} {
		if rec := f.do(f.owner, http.MethodPatch, tc.path, tc.attributes); rec.Code != http.StatusOK {
			t.Errorf("PATCH %s %v: %d %s, want 200", tc.path, tc.attributes, rec.Code, rec.Body.String())
		}
	}
	if got := f.names(t); got[second] != f.p2.String()+"/compute" || got[first] != before[first] {
		t.Errorf("the names after the accepted updates are %v", got)
	}
}

// A caller who may not create or change a workspace gets the same answer whether or not the name is
// taken.
func TestWorkspaceName_AnswersAfterAuthorization(t *testing.T) {
	f := setupWorkspaceNames(t)
	f.seed(t, f.org, f.p1, "network")
	second := f.seed(t, f.org, f.p2, "compute")
	before := f.names(t)
	for what, request := range map[string]func(name string) *httptest.ResponseRecorder{
		"create": func(name string) *httptest.ResponseRecorder { return f.create(f.member, f.org, f.p2, name) },
		"update by name": func(name string) *httptest.ResponseRecorder {
			return f.do(f.member, http.MethodPatch, "/organizations/"+f.org.Name+"/workspaces/compute", map[string]any{"name": name})
		},
		"update by ID": func(name string) *httptest.ResponseRecorder {
			return f.do(f.member, http.MethodPatch, "/workspaces/"+second, map[string]any{"name": name})
		},
	} {
		taken, free := request("network"), request("free")
		if taken.Code != http.StatusForbidden || free.Code != http.StatusForbidden || taken.Body.String() != free.Body.String() {
			t.Errorf("%s: a taken name answers %d %s and a free one %d %s, want the same 403", what, taken.Code, taken.Body.String(), free.Code, free.Body.String())
		}
	}
	after := f.names(t)
	if len(after) != len(before) || after[second] != before[second] {
		t.Errorf("the refused requests changed %v to %v", before, after)
	}
}

// race runs both requests at once, holding each after its name check until the other has passed it
// too, and requires that exactly one succeeds with want and the other answers 409.
func (f *workspaceNamesFixture) race(t *testing.T, want int, requests [2]func() *httptest.ResponseRecorder) {
	t.Helper()
	var checked, answered sync.WaitGroup
	checked.Add(2)
	f.h.nameChecked = func() {
		checked.Done()
		checked.Wait()
	}
	defer func() { f.h.nameChecked = nil }()
	var answers [2]*httptest.ResponseRecorder
	for i, request := range requests {
		answered.Go(func() { answers[i] = request() })
	}
	answered.Wait()
	winner, loser := answers[0], answers[1]
	if winner.Code != want {
		winner, loser = loser, winner
	}
	if winner.Code != want {
		t.Errorf("neither request succeeded: %d %s and %d %s", winner.Code, winner.Body.String(), loser.Code, loser.Body.String())
	}
	wantNameTaken(t, "the losing request", loser)
}

func (f *workspaceNamesFixture) holders(t *testing.T, name string) (n int) {
	t.Helper()
	for _, have := range f.names(t) {
		if strings.HasSuffix(have, "/"+name) {
			n++
		}
	}
	return n
}

func TestWorkspaceCreate_ProjectDeletedAfterLookup(t *testing.T) {
	f := setupWorkspaceNames(t)
	f.h.nameChecked = func() {
		removed, err := repository.NewProjectRepository(f.db).Tombstone(f.p1, f.owner)
		if err != nil || !removed {
			t.Fatalf("deleting project: removed = %t, error = %v", removed, err)
		}
	}

	rec := f.create(f.owner, f.org, f.p1, "late")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "Project not found") {
		t.Errorf("creating workspace after project delete: %d %s, want 404 Project not found", rec.Code, rec.Body.String())
	}
}

func TestWorkspaceCreate_ProjectDeletedBeforeSave(t *testing.T) {
	for _, executionMode := range []string{"remote", "agent"} {
		t.Run(executionMode, func(t *testing.T) {
			f := setupWorkspaceNames(t)
			const hook = "test:delete-project-after-identity-lookup"
			var deleted bool
			t.Cleanup(func() {
				if deleted {
					if _, err := repository.NewProjectRepository(f.db).Purge(f.p1, true); err != nil {
						t.Errorf("purging test project: %v", err)
					}
				}
			})
			if err := f.db.Callback().Query().After("gorm:after_query").Register(hook, func(tx *gorm.DB) {
				project, ok := tx.Statement.Dest.(*models.Project)
				_, loadsOrg := tx.Statement.Preloads["Organization"]
				if deleted || !ok || project.ID != f.p1 || !loadsOrg || len(tx.Statement.Preloads) != 1 || tx.Error != nil {
					return
				}
				// The identity check already loaded the project and has no binding to validate.
				deleted = true
				removed, err := repository.NewProjectRepository(f.db).Tombstone(f.p1, f.owner)
				if err != nil || !removed {
					t.Fatalf("deleting project: removed = %t, error = %v", removed, err)
				}
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Callback().Query().Remove(hook); err != nil {
					t.Errorf("removing query callback: %v", err)
				}
			})
			attrs := map[string]any{"name": "late", "project-id": f.p1, "execution-mode": executionMode}
			if executionMode == "agent" {
				attrs["agent-pool-id"] = uuid.NewString()
			}
			rec := f.do(f.owner, http.MethodPost, "/organizations/"+f.org.Name+"/workspaces", attrs)
			if !deleted {
				t.Fatal("the project was never deleted")
			}
			if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "Project not found") {
				t.Errorf("saving workspace with a deleted project: %d %s, want 404 Project not found", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestWorkspaceName_ConcurrentCreate(t *testing.T) {
	f := setupWorkspaceNames(t)
	for what, projects := range map[string][2]uuid.UUID{"two-projects": {f.p1, f.p2}, "one-project": {f.p1, f.p1}} {
		t.Run(what, func(t *testing.T) {
			f.race(t, http.StatusCreated, [2]func() *httptest.ResponseRecorder{
				func() *httptest.ResponseRecorder { return f.create(f.owner, f.org, projects[0], what) },
				func() *httptest.ResponseRecorder { return f.create(f.owner, f.org, projects[1], what) },
			})
			if n := f.holders(t, what); n != 1 {
				t.Errorf("%d workspaces have the name, want 1", n)
			}
		})
	}
}

func TestWorkspaceName_ConcurrentRename(t *testing.T) {
	f := setupWorkspaceNames(t)
	for what, projects := range map[string][2]uuid.UUID{"two-projects": {f.p1, f.p2}, "one-project": {f.p1, f.p1}} {
		t.Run(what, func(t *testing.T) {
			f.seed(t, f.org, projects[0], what+"-a")
			second := f.seed(t, f.org, projects[1], what+"-b")
			rename := map[string]any{"name": what}
			f.race(t, http.StatusOK, [2]func() *httptest.ResponseRecorder{
				func() *httptest.ResponseRecorder {
					return f.do(f.owner, http.MethodPatch, "/organizations/"+f.org.Name+"/workspaces/"+what+"-a", rename)
				},
				func() *httptest.ResponseRecorder {
					return f.do(f.owner, http.MethodPatch, "/workspaces/"+second, rename)
				},
			})
			if n := f.holders(t, what); n != 1 {
				t.Errorf("%d workspaces have the name, want 1", n)
			}
		})
	}
}

// The three writes of a workspace take a workspaces document and nothing else.
func TestWorkspaceWritesCheckTheDocumentType(t *testing.T) {
	f := setupWorkspaceNames(t)
	id := f.seed(t, f.org, f.p1, "typed")
	for _, write := range []struct{ name, method, path, attributes string }{
		{"create", http.MethodPost, "/organizations/" + f.org.Name + "/workspaces", `{"name":"other"}`},
		{"update by name", http.MethodPatch, "/organizations/" + f.org.Name + "/workspaces/typed", `{"description":"changed"}`},
		{"update by ID", http.MethodPatch, "/workspaces/" + id, `{"description":"changed"}`},
	} {
		for typ, member := range map[string]string{"projects": `"type":"projects",`, "": ""} {
			req := httptest.NewRequestWithContext(t.Context(), write.method, write.path, strings.NewReader(`{"data":{`+member+`"attributes":`+write.attributes+`}}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Test-User", f.owner.String())
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if want := `data.type must be \"workspaces\" (got \"` + typ + `\")`; rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), want) {
				t.Errorf("%s with type %q = %d %s, want 400 %s", write.name, typ, rec.Code, rec.Body.String(), want)
			}
		}
	}
	var workspaces []models.Workspace
	if err := f.db.Find(&workspaces, "project_id = ?", f.p1).Error; err != nil {
		t.Fatal(err)
	}
	if len(workspaces) != 1 || workspaces[0].Description != "" {
		t.Errorf("a refused write changed the workspaces: %+v", workspaces)
	}
}
