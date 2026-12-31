// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// AUD-101 variable-set authorization matrix. Every variable_sets.go handler fetched
// the user and then discarded it (`_ = user`) under a TODO - the struct had no
// rbacService - so any authenticated JWT identity could read, create, modify, delete
// and re-assign variable sets (including sensitive values) in any organization, by
// org name or varset- ID. These tests drive the real handler + real rbac.Service +
// real Postgres and assert the TFE model (see docs: managing-variables / go-tfe
// ProjectVariableSetsPermissionType):
//
//   - org-owned sets: any org member reads; "Manage all workspaces"/"projects" writes;
//   - project-owned sets: the project's team access governs read/write;
//   - owners always manage everything; cross-tenant and anonymous callers are denied.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is
// strictly row-scoped (the DB may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestVarsetAuthz

//go:build integration
// +build integration

package handlers

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	varsvc "github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

type varsetAuthzFixture struct {
	db         *gorm.DB
	router     *gin.Engine
	projA      *models.Project
	orgName    string
	owner      *models.User // orgA owners team
	projAdmin  *models.User // orgA, project admin on projA, no org-manage
	outsider   *models.User // orgB only
	orgVarset  string       // organization-owned (ProjectID nil)
	projVarset string       // project-owned (ProjectID = projA)
}

func setupVarsetAuthz(t *testing.T) *varsetAuthzFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sfx := uuid.NewString()[:8]

	orgA := &models.Organization{ID: uuid.New(), Name: "vsauthz-a-" + sfx}
	orgB := &models.Organization{ID: uuid.New(), Name: "vsauthz-b-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "vs-own-" + sfx, Email: "vs-own-" + sfx + "@test.local"}
	projAdmin := &models.User{ID: uuid.New(), ZitadelSubject: "vs-padm-" + sfx, Email: "vs-padm-" + sfx + "@test.local"}
	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "vs-out-" + sfx, Email: "vs-out-" + sfx + "@test.local"}
	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "owners"}
	devsTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "devs-" + sfx}
	projA := &models.Project{ID: uuid.New(), OrganizationID: orgA.ID, Name: "projA-" + sfx}
	orgVarset := &models.VariableSet{ID: "varset-org" + sfx + "0000", OrganizationID: orgA.ID, Name: "orgvs-" + sfx, Scope: "organization", CreatedBy: owner.ID}
	projVarset := &models.VariableSet{ID: "varset-prj" + sfx + "0000", OrganizationID: orgA.ID, ProjectID: &projA.ID, Name: "prjvs-" + sfx, Scope: "workspace", CreatedBy: owner.ID}

	adminAccess := "admin" // grants project-owned varset write to devs team
	seed := []interface{}{
		orgA, orgB, owner, projAdmin, outsider, ownersTeam, devsTeam, projA, orgVarset, projVarset,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgB.ID, UserID: outsider.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: devsTeam.ID, UserID: projAdmin.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: devsTeam.ID, ProjectID: projA.ID, Access: &adminAccess},
	}
	for _, obj := range seed {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	t.Cleanup(func() {
		// Children before parents (FK order). Also sweep any varsets the create test made.
		db.Where("variable_set_id IN (SELECT id FROM variable_sets WHERE organization_id IN ?)", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.VariableSetVariable{})
		db.Where("organization_id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.VariableSet{})
		db.Where("team_id = ?", devsTeam.ID).Delete(&models.TeamProjectAccess{})
		db.Where("team_id IN ?", []uuid.UUID{ownersTeam.ID, devsTeam.ID}).Delete(&models.TeamMember{})
		db.Where("id IN ?", []uuid.UUID{ownersTeam.ID, devsTeam.ID}).Delete(&models.Team{})
		db.Where("id = ?", projA.ID).Delete(&models.Project{})
		db.Where("organization_id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{owner.ID, projAdmin.ID, outsider.ID}).Delete(&models.User{})
	})

	orgRepo := repository.NewOrganizationRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	varsetRepo := repository.NewVariableSetRepository(db)
	workspaceRepo := repository.NewWorkspaceRepository(db)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	h := NewVariableSetHandlerV2(
		varsetRepo,
		repository.NewVariableSetVariableRepository(db),
		orgRepo,
		repository.NewProjectRepository(db),
		workspaceRepo,
		nil, // jobTemplateRepo - unused on the tested paths
		authService,
		rbacService,
		varsvc.NewServiceWithVariableSetsAndWorkspace(nil, varsetRepo, workspaceRepo, key),
	)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if v := c.GetHeader("X-Test-User"); v != "" {
			if id, err := uuid.Parse(v); err == nil {
				c.Set("user_id", id)
			}
		}
		c.Next()
	})
	router.GET("/organizations/:name/varsets", h.ListVariableSets)
	router.POST("/organizations/:name/varsets", h.CreateVariableSet)
	projects := NewProjectHandlerV2(repository.NewProjectRepository(db), orgRepo, repository.NewTeamRepository(db), nil, nil, authService, nil, rbacService)
	router.GET("/organizations/:name/projects", projects.List)
	router.GET("/organizations/:name/varsets/:id", h.GetVariableSet)
	router.GET("/varsets/:id", h.GetVariableSet)
	router.PATCH("/varsets/:id", h.UpdateVariableSet)
	router.DELETE("/varsets/:id", h.DeleteVariableSet)
	router.POST("/varsets/:id/relationships/workspaces", h.AssignWorkspace)
	router.DELETE("/varsets/:id/relationships/workspaces", h.UnassignWorkspace)
	router.POST("/varsets/:id/relationships/projects", h.AssignProject)
	router.DELETE("/varsets/:id/relationships/projects", h.UnassignProject)
	router.GET("/varsets/:id/relationships/vars", h.ListVariableSetVariables)
	router.POST("/varsets/:id/relationships/vars", h.CreateVariableSetVariable)
	router.GET("/varsets/:id/relationships/vars/:variable_id", h.GetVariableSetVariable)
	router.PATCH("/varsets/:id/relationships/vars/:variable_id", h.UpdateVariableSetVariable)
	router.DELETE("/varsets/:id/relationships/vars/:variable_id", h.DeleteVariableSetVariable)

	router.GET("/api/v2/projects/:id/varsets", h.ListProjectVariableSets)
	router.GET("/api/v2/workspaces/:id/varsets", h.ListWorkspaceVariableSets)

	return &varsetAuthzFixture{
		db:         db,
		router:     router,
		projA:      projA,
		orgName:    orgA.Name,
		owner:      owner,
		projAdmin:  projAdmin,
		outsider:   outsider,
		orgVarset:  orgVarset.ID,
		projVarset: projVarset.ID,
	}
}

func varsetReq(t *testing.T, f *varsetAuthzFixture, method, path, body string, asUser uuid.UUID) int {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	if asUser != uuid.Nil {
		req.Header.Set("X-Test-User", asUser.String())
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec.Code
}

func TestVarsetCreate_ReturnsStoredVariables(t *testing.T) {
	f := setupVarsetAuthz(t)
	code, body := varsetAnswer(t, f, http.MethodPost, "/organizations/"+f.orgName+"/varsets", `{
		"data": {
			"type": "varsets",
			"attributes": {"name": "with-inline-variables"},
			"relationships": {"vars": {"data": [
				{"type": "vars", "attributes": {"key": "region", "value": "eu-west-1"}},
				{"type": "vars", "attributes": {"key": "service_token", "value": "private-fixture", "sensitive": true}}
			]}}
		}
	}`, f.owner.ID)
	if code != http.StatusCreated {
		t.Fatalf("creating variable set: got %d: %s", code, body)
	}

	var created struct {
		Data struct {
			ID            string
			Attributes    VarsetAttributes
			Relationships struct {
				Vars VarsetVarsRelationship
			}
		}
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	var stored []models.VariableSetVariable
	if err := f.db.Where("variable_set_id = ?", created.Data.ID).Order("key").Find(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 || created.Data.Attributes.VarCount != len(stored) {
		t.Fatalf("got %d stored variables and var-count %d, want 2 of each", len(stored), created.Data.Attributes.VarCount)
	}
	vars := created.Data.Relationships.Vars.Data
	if len(vars) != len(stored) {
		t.Fatalf("create returned %d variables, want %d stored variables", len(vars), len(stored))
	}
	if vars[0].ID != stored[0].ID || vars[0].Type != "vars" || vars[0].Attributes.Key != "region" || vars[0].Attributes.Value != "eu-west-1" {
		t.Error("create did not return the stored region variable")
	}
	if vars[1].ID != stored[1].ID || vars[1].Type != "vars" || vars[1].Attributes.Key != "service_token" ||
		!vars[1].Attributes.Sensitive || vars[1].Attributes.Value != maskedValue {
		t.Error("create did not return the stored sensitive variable with its value masked")
	}
}

func TestVarsetCreate_ProjectOwnerLookupFollowsCreatePermission(t *testing.T) {
	f := setupVarsetAuthz(t)
	other := models.Project{OrganizationID: f.projA.OrganizationID, Name: "other"}
	if err := f.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&other).Error; err != nil {
			t.Error(err)
		}
	})
	var grant models.TeamProjectAccess
	if err := f.db.Where("project_id = ?", f.projA.ID).First(&grant).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&grant).Updates(map[string]any{"access": "custom", "project_variable_sets": "write"}).Error; err != nil {
		t.Fatal(err)
	}

	org := "/organizations/" + f.orgName
	projectID := f.projA.ID.String()
	body := `{"data":{"type":"varsets","attributes":{"name":"owned"},"relationships":{"parent":{"data":{"type":"projects","id":"` + projectID + `"}}}}}`
	if code, answer := varsetAnswer(t, f, http.MethodPost, org+"/varsets", body, f.projAdmin.ID); code != http.StatusCreated {
		t.Fatalf("creating with variable-set write alone = %d %s", code, answer)
	}
	filter := "?filter[permissions][create-variable-sets]=true"
	for _, tc := range []struct {
		name, query string
		user        uuid.UUID
		want        []string
	}{
		{"ordinary list", "", f.projAdmin.ID, nil},
		{"owner lookup", filter, f.projAdmin.ID, []string{projectID}},
		{"owner lookup for an outsider", filter, f.outsider.ID, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := varsetAnswer(t, f, http.MethodGet, org+"/projects"+tc.query, "", tc.user)
			if code != http.StatusOK {
				t.Fatalf("listing projects = %d %s", code, body)
			}
			var doc struct {
				Data []struct {
					ID         string
					Attributes map[string]any
				}
			}
			if err := json.Unmarshal([]byte(body), &doc); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, project := range doc.Data {
				got = append(got, project.ID)
				if len(project.Attributes) != 1 || project.Attributes["name"] != f.projA.Name {
					t.Errorf("owner choice attributes = %v, want only the project name", project.Attributes)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("project IDs = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestVarsetAuthz_CrossTenantDenied is the core AUD-101 assertion: an org-B outsider
// must not reach any org-A variable-set endpoint, and anonymous callers get 401. A set they may not
// read answers like one that does not exist.
func TestVarsetAuthz_CrossTenantDenied(t *testing.T) {
	f := setupVarsetAuthz(t)
	patch := `{"data":{"type":"varsets","attributes":{"description":"pwn"}}}`
	newVar := `{"data":{"type":"vars","attributes":{"key":"k","value":"v"}}}`

	cases := []struct{ m, p, b string }{
		{http.MethodGet, "/organizations/" + f.orgName + "/varsets", ""},
		{http.MethodPost, "/organizations/" + f.orgName + "/varsets", `{"data":{"type":"varsets","attributes":{"name":"x"}}}`},
		{http.MethodGet, "/varsets/" + f.orgVarset, ""},
		{http.MethodGet, "/varsets/" + f.projVarset, ""},
		{http.MethodPatch, "/varsets/" + f.orgVarset, patch},
		{http.MethodDelete, "/varsets/" + f.orgVarset, ""},
		{http.MethodGet, "/varsets/" + f.orgVarset + "/relationships/vars", ""},
		{http.MethodPost, "/varsets/" + f.orgVarset + "/relationships/vars", newVar},
	}
	for _, e := range cases {
		t.Run("outsider "+e.m+" "+e.p, func(t *testing.T) {
			want := http.StatusNotFound
			if strings.HasPrefix(e.p, "/organizations/") {
				want = http.StatusForbidden
			}
			if code := varsetReq(t, f, e.m, e.p, e.b, f.outsider.ID); code != want {
				t.Fatalf("outsider %s %s = %d, want %d", e.m, e.p, code, want)
			}
		})
		t.Run("anon "+e.m+" "+e.p, func(t *testing.T) {
			if code := varsetReq(t, f, e.m, e.p, e.b, uuid.Nil); code != http.StatusUnauthorized {
				t.Fatalf("anon %s %s = %d, want 401", e.m, e.p, code)
			}
		})
	}
}

// The organization's list holds the sets its single reads return: a project-owned set is listed to
// those who can read it in its project.
func TestVarsetAuthz_ListHoldsReadableSets(t *testing.T) {
	f := setupVarsetAuthz(t)
	member := &models.User{ID: uuid.New(), ZitadelSubject: "vs-mem-" + f.orgName, Email: "vs-mem-" + f.orgName + "@test.local"}
	membership := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.projA.OrganizationID, UserID: member.ID}
	for _, row := range []any{member, membership} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", membership.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", member.ID).Delete(&models.User{})
	})
	for _, tc := range []struct {
		name string
		as   uuid.UUID
		want bool // the project-owned set is listed
	}{
		{"a member without access to the project", member.ID, false},
		{"a project admin", f.projAdmin.ID, true},
		{"an owner", f.owner.ID, true},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/organizations/"+f.orgName+"/varsets", nil)
		req.Header.Set("X-Test-User", tc.as.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, f.orgVarset) {
			t.Errorf("%s: list = %d %s, want the organization's set", tc.name, rec.Code, body)
		}
		if got := strings.Contains(body, f.projVarset); got != tc.want {
			t.Errorf("%s: project-owned set listed = %v, want %v", tc.name, got, tc.want)
		}
	}

	// A key scoped to the project lists the project's set and not the organization's.
	key := &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &f.projA.OrganizationID, UserID: &f.owner.ID, Scopes: models.StringArray{"project:" + f.projA.ID.String() + ":read"}}
	req := httptest.NewRequestWithContext(scopedContext(t, key), http.MethodGet, "/organizations/"+f.orgName+"/varsets", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, f.projVarset) || strings.Contains(body, f.orgVarset) {
		t.Errorf("a project key's list = %d %s, want the project's set alone", rec.Code, body)
	}
}

// scopedContext is the test's context judged as key, as the authentication that accepts key sets it.
func scopedContext(t *testing.T, key *models.APIKey) context.Context {
	t.Helper()
	subj, scoped, err := rbac.SubjectForAPIKey(key, func(uuid.UUID, uuid.UUID) (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	if !scoped {
		return t.Context()
	}
	return rbac.WithSubject(t.Context(), subj)
}

// TestVarsetAuthz_OwnerAllowed confirms an owner reads their org's variable sets.
func TestVarsetAuthz_OwnerAllowed(t *testing.T) {
	f := setupVarsetAuthz(t)
	reads := []string{
		"/organizations/" + f.orgName + "/varsets",
		"/varsets/" + f.orgVarset,
		"/varsets/" + f.projVarset,
		"/varsets/" + f.orgVarset + "/relationships/vars",
	}
	for _, p := range reads {
		if code := varsetReq(t, f, http.MethodGet, p, "", f.owner.ID); code != http.StatusOK {
			t.Fatalf("owner GET %s = %d, want 200", p, code)
		}
	}
}

// TestVarsetAuthz_TwoTierModel proves the TFE-faithful split: a project admin (no
// org-level manage) can write the project-owned set but NOT the org-owned set, while
// still reading both as an org member.
func TestVarsetAuthz_TwoTierModel(t *testing.T) {
	f := setupVarsetAuthz(t)
	patch := `{"data":{"type":"varsets","attributes":{"description":"edited"}}}`

	if code := varsetReq(t, f, http.MethodPatch, "/varsets/"+f.projVarset, patch, f.projAdmin.ID); code != http.StatusOK {
		t.Fatalf("projAdmin PATCH project-owned varset = %d, want 200", code)
	}
	if code := varsetReq(t, f, http.MethodPatch, "/varsets/"+f.orgVarset, patch, f.projAdmin.ID); code != http.StatusForbidden {
		t.Fatalf("projAdmin PATCH org-owned varset = %d, want 403", code)
	}
	if code := varsetReq(t, f, http.MethodGet, "/varsets/"+f.orgVarset, "", f.projAdmin.ID); code != http.StatusOK {
		t.Fatalf("projAdmin GET org-owned varset = %d, want 200 (org member reads)", code)
	}
	if code := varsetReq(t, f, http.MethodGet, "/varsets/"+f.projVarset, "", f.projAdmin.ID); code != http.StatusOK {
		t.Fatalf("projAdmin GET project-owned varset = %d, want 200", code)
	}
}

// A set keeps the owner it was created with, as in TFE: an update naming another one answers 422 and
// changes nothing, whoever sends it, and naming the owner it has is no change.
func TestVarsetAuthz_OwnerCannotChange(t *testing.T) {
	f := setupVarsetAuthz(t)
	sfx := uuid.NewString()[:8]
	other := &models.Project{ID: uuid.New(), OrganizationID: f.projA.OrganizationID, Name: "projB-" + sfx}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	reset := func(t *testing.T) {
		t.Helper()
		for id, owner := range map[string]any{f.projVarset: f.projA.ID, f.orgVarset: nil} {
			scope := "project"
			if owner == nil {
				scope = "organization"
			}
			if err := f.db.Model(&models.VariableSet{}).Where("id = ?", id).Updates(map[string]any{"project_id": owner, "scope": scope, "global": false, "description": "stays"}).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() {
		reset(t)
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})
	body := func(attributes, typ, id string) string {
		return `{"data":{"type":"varsets","attributes":{"description":"changed"` + attributes + `},"relationships":{"parent":{"data":{"type":"` + typ + `","id":"` + id + `"}}}}}`
	}
	const global = `,"global":true`
	for _, tc := range []struct {
		name, set, body string
		users           []uuid.UUID
	}{
		{"project to organization", f.projVarset, body("", "organizations", f.orgName), []uuid.UUID{f.projAdmin.ID, f.owner.ID}},
		{"project to organization and global", f.projVarset, body(global, "organizations", f.orgName), []uuid.UUID{f.projAdmin.ID, f.owner.ID}},
		{"project to another project", f.projVarset, body("", "projects", other.ID.String()), []uuid.UUID{f.projAdmin.ID, f.owner.ID}},
		{"project to a project that does not exist", f.projVarset, body("", "projects", uuid.NewString()), []uuid.UUID{f.owner.ID}},
		{"project to an unknown owner type", f.projVarset, body("", "workspaces", f.projA.ID.String()), []uuid.UUID{f.owner.ID}},
		{"organization to project", f.orgVarset, body("", "projects", f.projA.ID.String()), []uuid.UUID{f.owner.ID}},
		{"organization to another organization", f.orgVarset, body("", "organizations", "elsewhere-"+sfx), []uuid.UUID{f.owner.ID}},
	} {
		for _, user := range tc.users {
			t.Run("refused: "+tc.name, func(t *testing.T) {
				reset(t)
				if code := varsetReq(t, f, http.MethodPatch, "/varsets/"+tc.set, tc.body, user); code != http.StatusUnprocessableEntity {
					t.Errorf("PATCH = %d, want 422", code)
				}
				var vs models.VariableSet
				if err := f.db.First(&vs, "id = ?", tc.set).Error; err != nil {
					t.Fatal(err)
				}
				inProject := vs.ProjectID != nil && *vs.ProjectID == f.projA.ID
				if inProject != (tc.set == f.projVarset) || vs.Global || vs.Description != "stays" {
					t.Errorf("a refused update wrote project %v, global %t, description %q", vs.ProjectID, vs.Global, vs.Description)
				}
			})
		}
	}
	for _, tc := range []struct{ name, set, body string }{
		{"its project", f.projVarset, body("", "projects", f.projA.ID.String())},
		{"its organization", f.orgVarset, body(global, "organizations", f.orgName)},
	} {
		t.Run("allowed: "+tc.name, func(t *testing.T) {
			reset(t)
			if code := varsetReq(t, f, http.MethodPatch, "/varsets/"+tc.set, tc.body, f.owner.ID); code != http.StatusOK {
				t.Errorf("PATCH naming the current owner = %d, want 200", code)
			}
		})
	}
}

// addMember adds a member of the organization without any team, who may read organization-owned sets
// and no project.
func (f *varsetAuthzFixture) addMember(t *testing.T) *models.User {
	t.Helper()
	sfx := uuid.NewString()[:8]
	member := &models.User{ID: uuid.New(), ZitadelSubject: "vs-mem-" + sfx, Email: "vs-mem-" + sfx + "@test.local"}
	if err := f.db.Create(member).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.projA.OrganizationID, UserID: member.ID}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("user_id = ?", member.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", member.ID).Delete(&models.User{})
	})
	return member
}

func varsetAnswer(t *testing.T, f *varsetAuthzFixture, method, path, body string, asUser uuid.UUID) (int, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("X-Test-User", asUser.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// The organization's list holds the sets the caller may read, the same ones that answer by ID.
func TestVarsetList_HoldsTheSetsTheCallerMayRead(t *testing.T) {
	f := setupVarsetAuthz(t)
	member := f.addMember(t)
	if err := f.db.Create(&models.VariableSetVariable{ID: "var-" + uuid.NewString()[:12], VariableSetID: f.projVarset, Key: "region", Value: "eu-west-1", Category: "terraform"}).Error; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		user uuid.UUID
		want []string
	}{
		{"owner", f.owner.ID, []string{f.orgVarset, f.projVarset}},
		{"admin of the project", f.projAdmin.ID, []string{f.orgVarset, f.projVarset}},
		{"member without the project", member.ID, []string{f.orgVarset}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := varsetAnswer(t, f, http.MethodGet, "/organizations/"+f.orgName+"/varsets", "", tc.user)
			if code != http.StatusOK {
				t.Fatalf("GET = %d %s", code, body)
			}
			var doc struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
				Meta struct {
					Pagination struct {
						Total int `json:"total-count"`
					} `json:"pagination"`
				} `json:"meta"`
			}
			if err := json.Unmarshal([]byte(body), &doc); err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for _, d := range doc.Data {
				got = append(got, d.ID)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) || doc.Meta.Pagination.Total != len(tc.want) {
				t.Errorf("the list holds %v with total %d, want %v", got, doc.Meta.Pagination.Total, tc.want)
			}
			if seen := strings.Contains(body, "region"); seen != slices.Contains(tc.want, f.projVarset) {
				t.Errorf("the project's variable is in the list: %t", seen)
			}
		})
	}
}

// Whatever a caller asks of a set they may not read, the answer is the one for a set that does not
// exist. A set they may read and not write answers 403.
func TestVarsetAuthz_UnreadableAnswersAsMissing(t *testing.T) {
	f := setupVarsetAuthz(t)
	member := f.addMember(t)
	variable := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:12], VariableSetID: f.projVarset, Key: "region", Value: "eu-west-1", Category: "terraform"}
	orgVariable := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:12], VariableSetID: f.orgVarset, Key: "region", Value: "eu-west-1", Category: "terraform"}
	for _, v := range []*models.VariableSetVariable{variable, orgVariable} {
		if err := f.db.Create(v).Error; err != nil {
			t.Fatal(err)
		}
	}
	workspaces, projects := `{"data":[{"type":"workspaces","id":"ws-none"}]}`, `{"data":[{"type":"projects","id":"`+uuid.NewString()+`"}]}`
	newVar := `{"data":{"type":"vars","attributes":{"key":"k","value":"v"}}}`
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "", ""},
		{http.MethodPatch, "", `{"data":{"type":"varsets","attributes":{"description":"x"}}}`},
		{http.MethodDelete, "", ""},
		{http.MethodPost, "/relationships/workspaces", workspaces},
		{http.MethodDelete, "/relationships/workspaces", workspaces},
		{http.MethodPost, "/relationships/projects", projects},
		{http.MethodDelete, "/relationships/projects", projects},
		{http.MethodGet, "/relationships/vars", ""},
		{http.MethodPost, "/relationships/vars", newVar},
		{http.MethodGet, "/relationships/vars/VAR", ""},
		{http.MethodPatch, "/relationships/vars/VAR", newVar},
		{http.MethodDelete, "/relationships/vars/VAR", ""},
		{http.MethodGet, "/relationships/vars/var-none", ""},
		{http.MethodPatch, "/relationships/vars/var-none", newVar},
		{http.MethodDelete, "/relationships/vars/var-none", ""},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			path := strings.Replace(tc.path, "VAR", variable.ID, 1)
			missing, missingBody := varsetAnswer(t, f, tc.method, "/varsets/varset-none"+path, tc.body, member.ID)
			if missing != http.StatusNotFound {
				t.Fatalf("a missing set = %d %s, want 404", missing, missingBody)
			}
			if code, body := varsetAnswer(t, f, tc.method, "/varsets/"+f.projVarset+path, tc.body, member.ID); code != missing || body != missingBody {
				t.Errorf("a set the caller may not read = %d %s, want %d %s", code, body, missing, missingBody)
			}
			if tc.method == http.MethodGet {
				return
			}
			orgPath := strings.Replace(tc.path, "VAR", orgVariable.ID, 1)
			if code, body := varsetAnswer(t, f, tc.method, "/varsets/"+f.orgVarset+orgPath, tc.body, member.ID); code != http.StatusForbidden {
				t.Errorf("a set the caller may only read = %d %s, want 403", code, body)
			}
		})
	}
}

// An update that cannot be answered is not stored: a caller told that it failed would not expect the next
// run to use it.
func TestVarsetUpdate_FailedLookupStoresNothing(t *testing.T) {
	f := setupVarsetAuthz(t)
	ws := &models.Workspace{ID: "ws-" + uuid.NewString()[:12], ProjectID: f.projA.ID, Name: "ws-" + uuid.NewString()[:8]}
	link := &models.VariableSetWorkspace{VariableSetID: f.orgVarset, WorkspaceID: ws.ID}
	t.Cleanup(func() {
		if err := f.db.Where("workspace_id = ?", ws.ID).Delete(&models.VariableSetWorkspace{}).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Where("id = ?", ws.ID).Delete(&models.Workspace{}).Error; err != nil {
			t.Error(err)
		}
	})
	for _, row := range []any{ws, link} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	failed := false
	if err := f.db.Callback().Query().Before("gorm:query").Register("test:fail_project_ids", func(tx *gorm.DB) {
		if _, ids := tx.Statement.Dest.(*[]uuid.UUID); ids && tx.Statement.Table == "projects" {
			failed = true
			_ = tx.AddError(errors.New("canceling statement due to statement timeout"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	code, body := varsetAnswer(t, f, http.MethodPatch, "/varsets/"+f.orgVarset, `{"data":{"type":"varsets","attributes":{"priority":true}}}`, f.owner.ID)
	if err := f.db.Callback().Query().Remove("test:fail_project_ids"); err != nil {
		t.Fatal(err)
	}
	var stored models.VariableSet
	if err := f.db.First(&stored, "id = ?", f.orgVarset).Error; err != nil {
		t.Fatal(err)
	}
	if !failed || code != http.StatusInternalServerError || stored.Priority {
		t.Errorf("PATCH = %d %s, lookup failed: %t, stored priority %t; want 500 and nothing stored", code, body, failed, stored.Priority)
	}
}

// The path that names the organization answers as the one that does not, and an unknown organization
// holds no set.
func TestVarsetAuthz_UnreadableByOrganizationName(t *testing.T) {
	f := setupVarsetAuthz(t)
	member := f.addMember(t)
	for _, org := range []string{f.orgName, "no-such-org-" + uuid.NewString()[:8]} {
		base := "/organizations/" + org + "/varsets/"
		missing, missingBody := varsetAnswer(t, f, http.MethodGet, base+"varset-none", "", member.ID)
		code, body := varsetAnswer(t, f, http.MethodGet, base+f.projVarset, "", member.ID)
		if missing != http.StatusNotFound || code != missing || body != missingBody {
			t.Errorf("%s: a hidden set = %d %s, a missing one = %d %s", org, code, body, missing, missingBody)
		}
	}
}

// A set gets the owner its request names, and the answer names that owner. A request whose owner
// cannot be used is refused: creating an organization-owned set instead would let the set reach
// further than the caller asked.
func TestVarsetCreate_OwnerIsTheOneNamed(t *testing.T) {
	f := setupVarsetAuthz(t)
	var orgB models.Organization
	if err := f.db.Joins("JOIN organization_members m ON m.organization_id = organizations.id AND m.user_id = ?", f.outsider.ID).First(&orgB).Error; err != nil {
		t.Fatal(err)
	}
	projB := &models.Project{ID: uuid.New(), OrganizationID: orgB.ID, Name: "projB-" + uuid.NewString()[:8]}
	if err := f.db.Create(projB).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", projB.ID).Delete(&models.Project{}) })

	projA, unknown := f.projA.ID.String(), uuid.NewString()
	parent := func(typ, id string) string {
		return `"parent":{"data":{"type":"` + typ + `","id":"` + id + `"}}`
	}
	for _, tc := range []struct {
		name, relationships string
		code                int
		detail              string
		owner               *uuid.UUID
		parentType, id      string
		as                  uuid.UUID
	}{
		{name: "malformed project", relationships: parent("projects", "nope"), code: http.StatusBadRequest, detail: "Invalid project ID: nope"},
		{name: "unknown project", relationships: parent("projects", unknown), code: http.StatusNotFound, detail: "Project not found: " + unknown},
		{name: "project of another organization", relationships: parent("projects", projB.ID.String()), code: http.StatusNotFound, detail: "Project not found: " + projB.ID.String()},
		{name: "unknown project, asked by an outsider", relationships: parent("projects", unknown), code: http.StatusNotFound, detail: "Project not found: " + unknown, as: f.outsider.ID},
		{name: "unknown owner type", relationships: parent("teams", projA), code: http.StatusBadRequest, detail: "Parent must be an organization or a project"},
		{name: "project", relationships: parent("projects", projA), code: http.StatusCreated, owner: &f.projA.ID, parentType: "projects", id: projA},
		{name: "organization", relationships: parent("organizations", f.orgName), code: http.StatusCreated, parentType: "organizations", id: f.orgName},
		{name: "none", code: http.StatusCreated, parentType: "organizations", id: f.orgName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := "vso-" + uuid.NewString()[:8]
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/organizations/"+f.orgName+"/varsets",
				strings.NewReader(`{"data":{"type":"varsets","attributes":{"name":"`+name+`"},"relationships":{`+tc.relationships+`}}}`))
			req.Header.Set("Content-Type", "application/vnd.api+json")
			caller := f.owner.ID
			if tc.as != uuid.Nil {
				caller = tc.as
			}
			req.Header.Set("X-Test-User", caller.String())
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.detail) {
				t.Errorf("POST = %d %s, want %d with %q", rec.Code, rec.Body.String(), tc.code, tc.detail)
			}
			var stored []models.VariableSet
			if err := f.db.Where("name = ?", name).Find(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if tc.code != http.StatusCreated {
				if len(stored) != 0 {
					t.Errorf("a refused request stored %d set(s), owner %v", len(stored), stored[0].ProjectID)
				}
				return
			}
			if len(stored) != 1 || (tc.owner == nil) != (stored[0].ProjectID == nil) || (tc.owner != nil && *stored[0].ProjectID != *tc.owner) {
				t.Fatalf("stored %+v, want one set owned by project %v", stored, tc.owner)
			}
			var body struct {
				Data struct {
					Relationships struct {
						Parent struct {
							Data struct{ Type, ID string }
						}
					}
				}
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if got := body.Data.Relationships.Parent.Data; got.Type != tc.parentType || got.ID != tc.id {
				t.Errorf("the answer names parent %+v, want %s %s", got, tc.parentType, tc.id)
			}
		})
	}
}

// Creating a set with attachments answers as attaching them afterwards does: a project-owned set takes
// only its project and the workspaces in it, and an organization-owned one takes the workspaces and
// projects of its organization.
func TestVarsetAttachments_StayWithTheOwner(t *testing.T) {
	f := setupVarsetAuthz(t)
	sfx := uuid.NewString()[:8]
	var orgB models.Organization
	if err := f.db.Joins("JOIN organization_members m ON m.organization_id = organizations.id AND m.user_id = ?", f.outsider.ID).First(&orgB).Error; err != nil {
		t.Fatal(err)
	}
	projB := &models.Project{ID: uuid.New(), OrganizationID: orgB.ID, Name: "projB-" + sfx}
	sibling := &models.Project{ID: uuid.New(), OrganizationID: f.projA.OrganizationID, Name: "projS-" + sfx}
	wsA := &models.Workspace{ID: "ws-vsca" + sfx + "000", ProjectID: f.projA.ID, Name: "vsca-" + sfx}
	wsB := &models.Workspace{ID: "ws-vscb" + sfx + "000", ProjectID: projB.ID, Name: "vscb-" + sfx}
	wsS := &models.Workspace{ID: "ws-vscs" + sfx + "000", ProjectID: sibling.ID, Name: "vscs-" + sfx}
	for _, row := range []any{projB, sibling, wsA, wsB, wsS} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		sets := f.db.Model(&models.VariableSet{}).Select("id").Where("organization_id = ?", f.projA.OrganizationID)
		f.db.Where("variable_set_id IN (?)", sets).Delete(&models.VariableSetWorkspace{})
		f.db.Where("variable_set_id IN (?)", sets).Delete(&models.VariableSetProject{})
		f.db.Where("id IN ?", []string{wsA.ID, wsB.ID, wsS.ID}).Delete(&models.Workspace{})
		f.db.Where("id IN ?", []uuid.UUID{projB.ID, sibling.ID}).Delete(&models.Project{})
	})

	const project, organization = true, false
	for _, tc := range []struct {
		name    string
		owned   bool
		typ, id string
		code    int
		detail  string
	}{
		{"a project's set to a workspace of the project", project, "workspaces", wsA.ID, http.StatusNoContent, ""},
		{"a project's set to the project", project, "projects", f.projA.ID.String(), http.StatusNoContent, ""},
		{"a project's set to a workspace of another project", project, "workspaces", wsS.ID, http.StatusUnprocessableEntity, "Workspace " + wsS.ID + " is not in the project that owns this variable set"},
		{"a project's set to a workspace of another organization", project, "workspaces", wsB.ID, http.StatusUnprocessableEntity, "Workspace " + wsB.ID + " is not in the project that owns this variable set"},
		{"a project's set to a workspace that does not exist", project, "workspaces", "ws-none", http.StatusUnprocessableEntity, "Workspace ws-none is not in the project that owns this variable set"},
		{"a project's set to another project", project, "projects", sibling.ID.String(), http.StatusUnprocessableEntity, "Project " + sibling.ID.String() + " does not own this variable set"},
		{"a project's set to a project ID that is not one", project, "projects", "nope", http.StatusBadRequest, "Invalid project ID: nope"},
		{"an organization's set to a workspace", organization, "workspaces", wsA.ID, http.StatusNoContent, ""},
		{"an organization's set to a project", organization, "projects", f.projA.ID.String(), http.StatusNoContent, ""},
		{"an organization's set to a workspace of another organization", organization, "workspaces", wsB.ID, http.StatusNotFound, "Workspace not found: " + wsB.ID},
		{"an organization's set to a project of another organization", organization, "projects", projB.ID.String(), http.StatusNotFound, "Project not found: " + projB.ID.String()},
		{"an organization's set to a workspace that does not exist", organization, "workspaces", "ws-none", http.StatusNotFound, "Workspace not found: ws-none"},
		{"an organization's set to a project ID that is not one", organization, "projects", "nope", http.StatusBadRequest, "Invalid project ID: nope"},
	} {
		data := `{"data":[{"type":"` + tc.typ + `","id":"` + tc.id + `"}]}`
		post := func(path, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/vnd.api+json")
			req.Header.Set("X-Test-User", f.owner.ID.String())
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			return rec
		}
		attached := func(t *testing.T, name string) bool {
			t.Helper()
			var vs models.VariableSet
			if err := f.db.Preload("Workspaces").Preload("Projects").Where("name = ?", name).Limit(1).Find(&vs).Error; err != nil {
				t.Fatal(err)
			}
			return len(vs.Workspaces)+len(vs.Projects) == 1
		}
		accepted := tc.code == http.StatusNoContent

		t.Run("create: "+tc.name, func(t *testing.T) {
			name, parent, code := "vsc-"+uuid.NewString()[:8], "", tc.code
			if tc.owned {
				parent = `"parent":{"data":{"type":"projects","id":"` + f.projA.ID.String() + `"}},`
			}
			if accepted {
				code = http.StatusCreated
			}
			rec := post("/organizations/"+f.orgName+"/varsets", `{"data":{"type":"varsets","attributes":{"name":"`+name+`"},"relationships":{`+parent+`"`+tc.typ+`":`+data+`}}}`)
			if rec.Code != code || !strings.Contains(rec.Body.String(), tc.detail) {
				t.Errorf("POST = %d %s, want %d with %q", rec.Code, rec.Body.String(), code, tc.detail)
			}
			var stored int64
			if err := f.db.Model(&models.VariableSet{}).Where("name = ?", name).Count(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if (stored == 1) != accepted || attached(t, name) != accepted {
				t.Errorf("%d set(s) stored after a %d answer, attached %t", stored, rec.Code, attached(t, name))
			}
		})
		t.Run("assign: "+tc.name, func(t *testing.T) {
			vs := &models.VariableSet{OrganizationID: f.projA.OrganizationID, Name: "vsa-" + uuid.NewString()[:8], Scope: "organization", CreatedBy: f.owner.ID}
			if tc.owned {
				vs.ProjectID, vs.Scope = &f.projA.ID, "project"
			}
			if err := f.db.Create(vs).Error; err != nil {
				t.Fatal(err)
			}
			rec := post("/varsets/"+vs.ID+"/relationships/"+tc.typ, data)
			if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.detail) {
				t.Errorf("POST = %d %s, want %d with %q", rec.Code, rec.Body.String(), tc.code, tc.detail)
			}
			if attached(t, vs.Name) != accepted {
				t.Errorf("attached = %t after a %d answer", !accepted, rec.Code)
			}
		})
	}
}

// A request that attaches a set to several targets attaches all of them or none, and repeating a target
// is no error. A caller without write access is refused before anything is said about the targets.
func TestVarsetAttachments_AllOrNone(t *testing.T) {
	f := setupVarsetAuthz(t)
	wsA := &models.Workspace{ID: "ws-vsn" + uuid.NewString()[:12], ProjectID: f.projA.ID, Name: "vsn-" + uuid.NewString()[:8]}
	if err := f.db.Create(wsA).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("workspace_id = ?", wsA.ID).Delete(&models.VariableSetWorkspace{})
		f.db.Where("id = ?", wsA.ID).Delete(&models.Workspace{})
	})
	ref := func(typ, id string) string { return `{"type":"` + typ + `","id":"` + id + `"}` }
	ws, project := ref("workspaces", wsA.ID), ref("projects", f.projA.ID.String())
	for _, tc := range []struct {
		name, typ, refs string
		code            int
		stored          int64
	}{
		{"a valid workspace, then an unknown one", "workspaces", ws + "," + ref("workspaces", "ws-none"), http.StatusNotFound, 0},
		{"a valid project, then an unknown one", "projects", project + "," + ref("projects", uuid.NewString()), http.StatusNotFound, 0},
		{"a workspace called something else", "workspaces", ref("projects", wsA.ID), http.StatusBadRequest, 0},
		{"a project called something else", "projects", ref("workspaces", f.projA.ID.String()), http.StatusBadRequest, 0},
		{"a workspace twice", "workspaces", ws + "," + ws, http.StatusNoContent, 1},
		{"a project twice", "projects", project + "," + project, http.StatusNoContent, 1},
	} {
		data := `{"data":[` + tc.refs + `]}`
		check := func(t *testing.T, name string, got, want int) {
			t.Helper()
			if got != want {
				t.Errorf("POST = %d, want %d", got, want)
			}
			var stored int64
			if err := f.db.Table("variable_set_"+tc.typ+" a").Joins("JOIN variable_sets s ON s.id = a.variable_set_id").Where("s.name = ?", name).Count(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if stored != tc.stored {
				t.Errorf("%d attachment(s) stored, want %d", stored, tc.stored)
			}
		}
		t.Run("assign: "+tc.name, func(t *testing.T) {
			vs := &models.VariableSet{OrganizationID: f.projA.OrganizationID, Name: "vsn-" + uuid.NewString()[:8], Scope: "organization", CreatedBy: f.owner.ID}
			if err := f.db.Create(vs).Error; err != nil {
				t.Fatal(err)
			}
			check(t, vs.Name, varsetReq(t, f, http.MethodPost, "/varsets/"+vs.ID+"/relationships/"+tc.typ, data, f.owner.ID), tc.code)
		})
		t.Run("create: "+tc.name, func(t *testing.T) {
			name, want := "vsn-"+uuid.NewString()[:8], tc.code
			if want == http.StatusNoContent {
				want = http.StatusCreated
			}
			code, body := varsetAnswer(t, f, http.MethodPost, "/organizations/"+f.orgName+"/varsets", `{"data":{"type":"varsets","attributes":{"name":"`+name+`"},"relationships":{"`+tc.typ+`":`+data+`}}}`, f.owner.ID)
			check(t, name, code, want)
			var sets int64
			if err := f.db.Model(&models.VariableSet{}).Where("name = ?", name).Count(&sets).Error; err != nil {
				t.Fatal(err)
			}
			if want != http.StatusCreated {
				if sets != 0 {
					t.Error("the refused request left a set without attachments")
				}
				return
			}
			if count := `"` + strings.TrimSuffix(tc.typ, "s") + `-count":1`; !strings.Contains(body, count) {
				t.Errorf("the answer does not report %s: %s", count, body)
			}
		})
	}
	for _, set := range []string{f.orgVarset, f.projVarset} {
		if code := varsetReq(t, f, http.MethodPost, "/varsets/"+set+"/relationships/workspaces", `{"data":[`+ref("workspaces", "ws-none")+`]}`, f.outsider.ID); code != http.StatusNotFound {
			t.Errorf("an outsider attaching %s = %d, want 404", set, code)
		}
	}
}

// Detaching removes all of the references a request names or none.
func TestVarsetDetach_AllOrNone(t *testing.T) {
	f := setupVarsetAuthz(t)
	workspaces := []string{"ws-vsd" + uuid.NewString()[:12], "ws-vsd" + uuid.NewString()[:12]}
	projB := &models.Project{ID: uuid.New(), OrganizationID: f.projA.OrganizationID, Name: "vsd-" + uuid.NewString()[:8]}
	if err := f.db.Create(projB).Error; err != nil {
		t.Fatal(err)
	}
	for _, id := range workspaces {
		if err := f.db.Create(&models.Workspace{ID: id, ProjectID: f.projA.ID, Name: id}).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("variable_set_id = ?", f.orgVarset).Delete(&models.VariableSetWorkspace{})
		f.db.Where("variable_set_id = ?", f.orgVarset).Delete(&models.VariableSetProject{})
		f.db.Where("id IN ?", workspaces).Delete(&models.Workspace{})
		f.db.Where("id = ?", projB.ID).Delete(&models.Project{})
	})
	for typ, ids := range map[string][]string{"workspaces": workspaces, "projects": {f.projA.ID.String(), projB.ID.String()}} {
		ref := func(typ, id string) string { return `{"type":"` + typ + `","id":"` + id + `"}` }
		both := ref(typ, ids[0]) + "," + ref(typ, ids[1])
		path := "/varsets/" + f.orgVarset + "/relationships/" + typ
		if code := varsetReq(t, f, http.MethodPost, path, `{"data":[`+both+`]}`, f.owner.ID); code != http.StatusNoContent {
			t.Fatalf("attaching %s = %d", typ, code)
		}
		for _, tc := range []struct {
			name, refs string
			code       int
			left       int64
		}{
			{"a valid one, then one without an ID", ref(typ, ids[0]) + "," + ref(typ, ""), http.StatusBadRequest, 2},
			{"a valid one, then another type", ref(typ, ids[0]) + "," + ref("teams", ids[1]), http.StatusBadRequest, 2},
			{"both", both, http.StatusNoContent, 0},
			{"both again", both, http.StatusNoContent, 0},
		} {
			t.Run(typ+": "+tc.name, func(t *testing.T) {
				if code := varsetReq(t, f, http.MethodDelete, path, `{"data":[`+tc.refs+`]}`, f.owner.ID); code != tc.code {
					t.Errorf("DELETE = %d, want %d", code, tc.code)
				}
				var left int64
				if err := f.db.Table("variable_set_"+typ).Where("variable_set_id = ?", f.orgVarset).Count(&left).Error; err != nil {
					t.Fatal(err)
				}
				if left != tc.left {
					t.Errorf("%d attachment(s) left, want %d", left, tc.left)
				}
			})
		}
	}
}

func TestVarsetUpdate_StaleAttachmentListConflicts(t *testing.T) {
	f := setupVarsetAuthz(t)
	workspaces := []string{"ws-" + uuid.NewString()[:16], "ws-" + uuid.NewString()[:16]}
	project := &models.Project{ID: uuid.New(), OrganizationID: f.projA.OrganizationID, Name: "conflict-" + uuid.NewString()[:8]}
	if err := f.db.Create(project).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("variable_set_id = ?", f.orgVarset).Delete(&models.VariableSetWorkspace{})
		f.db.Where("variable_set_id = ?", f.orgVarset).Delete(&models.VariableSetProject{})
		f.db.Where("id IN ?", workspaces).Delete(&models.Workspace{})
		f.db.Where("id = ?", project.ID).Delete(&models.Project{})
	})
	for _, id := range workspaces {
		if err := f.db.Create(&models.Workspace{ID: id, ProjectID: f.projA.ID, Name: id}).Error; err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		relationship, expectedKey string
		ids                       []string
	}{
		{"workspaces", "expected-workspace-ids", workspaces},
		{"projects", "expected-project-ids", []string{f.projA.ID.String(), project.ID.String()}},
	} {
		t.Run(tc.relationship, func(t *testing.T) {
			path := "/varsets/" + f.orgVarset
			refs := func(ids ...string) string {
				var refs []string
				for _, id := range ids {
					refs = append(refs, `{"type":"`+tc.relationship+`","id":"`+id+`"}`)
				}
				return `[` + strings.Join(refs, ",") + `]`
			}
			send := func(method, path, body string, want int) {
				t.Helper()
				if got, answer := varsetAnswer(t, f, method, path, body, f.owner.ID); got != want {
					t.Errorf("%s %s = %d, want %d: %s", method, path, got, want, answer)
				}
			}
			patch := func(name, original string, ids ...string) string {
				return `{"data":{"type":"varsets","attributes":{"description":"` + name + `"},"meta":{"` +
					tc.expectedKey + `":` + original + `},"relationships":{"` + tc.relationship + `":{"data":` + refs(ids...) + `}}}}`
			}
			relationship := path + "/relationships/" + tc.relationship
			send(http.MethodPost, relationship, `{"data":`+refs(tc.ids[0])+`}`, http.StatusNoContent)
			original := `["` + tc.ids[0] + `"]`

			// Both editors saw the first target. One removes it while the other adds a target.
			if tc.relationship == "workspaces" {
				send(http.MethodDelete, relationship, `{"data":`+refs(tc.ids[0])+`}`, http.StatusNoContent)
			} else {
				send(http.MethodPatch, path, patch("first editor", original), http.StatusOK)
			}
			send(http.MethodPatch, path, patch("stale editor", original, tc.ids...), http.StatusConflict)
			var set models.VariableSet
			if err := f.db.First(&set, "id = ?", f.orgVarset).Error; err != nil {
				t.Fatal(err)
			}
			if set.Description == "stale editor" {
				t.Error("the conflicting request changed the description")
			}
			var left int64
			if err := f.db.Table("variable_set_"+tc.relationship).Where("variable_set_id = ?", f.orgVarset).Count(&left).Error; err != nil {
				t.Fatal(err)
			}
			if left != 0 {
				t.Errorf("conflicting request left %d attachments, want 0", left)
			}
			send(http.MethodPatch, path, patch("after reload", `[]`, tc.ids[1]), http.StatusOK)
		})
	}
}

// A workspace edit carries whether the set reached its whole project, without writing that list, so it
// cannot succeed quietly after another editor attached the project.
func TestVarsetUpdate_WorkspaceEditAfterTheSetBecameProjectWideConflicts(t *testing.T) {
	f := setupVarsetAuthz(t)
	path := "/varsets/" + f.projVarset
	workspaces := varsetTestWorkspaces(t, f, f.projVarset, 2)
	if code := varsetReq(t, f, http.MethodPost, path+"/relationships/workspaces",
		`{"data":[{"type":"workspaces","id":"`+workspaces[0]+`"}]}`, f.projAdmin.ID); code != http.StatusNoContent {
		t.Fatalf("attaching the workspace = %d, want 204", code)
	}
	if code := varsetReq(t, f, http.MethodPost, path+"/relationships/projects",
		`{"data":[{"type":"projects","id":"`+f.projA.ID.String()+`"}]}`, f.projAdmin.ID); code != http.StatusNoContent {
		t.Fatalf("attaching the project = %d, want 204", code)
	}
	body := `{"data":{"type":"varsets","meta":{"expected-project-ids":[],"expected-workspace-ids":["` + workspaces[0] +
		`"]},"relationships":{"workspaces":{"data":[{"type":"workspaces","id":"` + workspaces[1] + `"}]}}}}`
	if code, answer := varsetAnswer(t, f, http.MethodPatch, path, body, f.projAdmin.ID); code != http.StatusConflict {
		t.Errorf("PATCH = %d, want 409: %s", code, answer)
	}
}

// A target deleted since the editor read the list makes the list stale, which the editor recovers from
// by reloading. A target the set never had is refused as before.
func TestVarsetUpdate_DeletedOriginalTargetConflicts(t *testing.T) {
	f := setupVarsetAuthz(t)
	path := "/varsets/" + f.projVarset
	workspaces := varsetTestWorkspaces(t, f, f.projVarset, 2)
	if code := varsetReq(t, f, http.MethodPost, path+"/relationships/workspaces",
		`{"data":[{"type":"workspaces","id":"`+workspaces[0]+`"}]}`, f.projAdmin.ID); code != http.StatusNoContent {
		t.Fatalf("attaching the workspace = %d, want 204", code)
	}
	if err := f.db.Where("id = ?", workspaces[0]).Delete(&models.Workspace{}).Error; err != nil {
		t.Fatal(err)
	}
	patch := func(original string, ids ...string) string {
		refs := make([]string, len(ids))
		for i, id := range ids {
			refs[i] = `{"type":"workspaces","id":"` + id + `"}`
		}
		return `{"data":{"type":"varsets","meta":{"expected-workspace-ids":` + original +
			`},"relationships":{"workspaces":{"data":[` + strings.Join(refs, ",") + `]}}}}`
	}
	if code, answer := varsetAnswer(t, f, http.MethodPatch, path, patch(`["`+workspaces[0]+`"]`, workspaces...), f.projAdmin.ID); code != http.StatusConflict {
		t.Errorf("PATCH naming the deleted original target = %d, want 409: %s", code, answer)
	}
	if code, answer := varsetAnswer(t, f, http.MethodPatch, path, patch(`[]`, "ws-missing"), f.projAdmin.ID); code != http.StatusUnprocessableEntity {
		t.Errorf("PATCH naming an invalid new target = %d, want 422: %s", code, answer)
	}
}

// varsetTestWorkspaces creates workspaces in project A and removes them and the set's attachments after.
func varsetTestWorkspaces(t *testing.T, f *varsetAuthzFixture, varsetID string, n int) []string {
	t.Helper()
	ids := make([]string, n)
	for i := range ids {
		ids[i] = "ws-" + uuid.NewString()[:16]
	}
	t.Cleanup(func() {
		f.db.Where("variable_set_id = ?", varsetID).Delete(&models.VariableSetWorkspace{})
		f.db.Where("variable_set_id = ?", varsetID).Delete(&models.VariableSetProject{})
		f.db.Where("id IN ?", ids).Delete(&models.Workspace{})
	})
	for _, id := range ids {
		if err := f.db.Create(&models.Workspace{ID: id, ProjectID: f.projA.ID, Name: id}).Error; err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

// A project's set can never be made global: it would then reach past the workspaces it is attached to.
func TestVarsetUpdate_ProjectOwnedStaysScoped(t *testing.T) {
	f := setupVarsetAuthz(t)
	body := `{"data":{"type":"varsets","attributes":{"global":true}}}`
	if code := varsetReq(t, f, http.MethodPatch, "/varsets/"+f.projVarset, body, f.projAdmin.ID); code != http.StatusBadRequest {
		t.Errorf("PATCH global on a project-owned set = %d, want 400", code)
	}
	var vs models.VariableSet
	if err := f.db.First(&vs, "id = ?", f.projVarset).Error; err != nil {
		t.Fatal(err)
	}
	if vs.Global {
		t.Error("the project-owned set became global")
	}
}
