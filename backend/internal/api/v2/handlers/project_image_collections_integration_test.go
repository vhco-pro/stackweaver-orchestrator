// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The image collections of a project (#1600, D1, AC-01) on every route that carries the project
// document: the create, the update and read by organization and name, which the project dialog uses,
// and the update and read by ID, which the providers use.

//go:build integration
// +build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const imageCollectionsKey = "ansible-image-collections"

type projectRoutesFixture struct {
	handler         *ProjectHandlerV2
	router          *gin.Engine
	db              *gorm.DB
	org             *models.Organization
	manager, reader *models.User
}

func newProjectRoutesFixture(t *testing.T) *projectRoutesFixture {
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
	f := &projectRoutesFixture{
		db:      db,
		org:     &models.Organization{ID: uuid.New(), Name: "imgcol-" + sfx},
		manager: &models.User{ID: uuid.New(), ZitadelSubject: "ic-mgr-" + sfx, Email: "ic-mgr-" + sfx + "@test.local"},
		reader:  &models.User{ID: uuid.New(), ZitadelSubject: "ic-rd-" + sfx, Email: "ic-rd-" + sfx + "@test.local"},
	}
	owners := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "owners"}
	readers := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "ic-readers-" + sfx}
	for _, obj := range []any{
		f.org, f.manager, f.reader, owners, readers,
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: readers.ID, ReadProjects: true},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: f.manager.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: readers.ID, UserID: f.reader.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: f.manager.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: f.reader.ID},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	t.Cleanup(func() {
		teams := []uuid.UUID{owners.ID, readers.ID}
		db.Where("team_id IN ?", teams).Delete(&models.TeamProjectAccess{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamOrganizationAccess{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Where("project_id IN (?)", db.Model(&models.Project{}).Select("id").Where("organization_id = ?", f.org.ID)).Delete(&models.TagBinding{})
		db.Where("organization_id = ?", f.org.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", f.org.ID).Delete(&models.OrganizationMember{})
		db.Where("id = ?", f.org.ID).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{f.manager.ID, f.reader.ID}).Delete(&models.User{})
	})

	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, nil, repository.NewTagBindingRepository(db),
		auth.NewService(repository.NewUserRepository(db)), nil, rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	h.SetLevelRefs(levelrefs.New(db))
	f.handler = h
	gin.SetMode(gin.TestMode)
	f.router = gin.New()
	f.router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
	})
	f.router.GET("/organizations/:name/projects", h.List)
	f.router.POST("/organizations/:name/projects", h.Create)
	f.router.GET("/organizations/:name/projects/:project_name", h.Get)
	f.router.PATCH("/organizations/:name/projects/:project_name", h.Update)
	f.router.GET("/projects/:id", h.GetByID)
	f.router.PATCH("/projects/:id", h.UpdateByID)
	f.router.DELETE("/projects/:id", h.DeleteByID)
	return f
}

func (f *projectRoutesFixture) do(t *testing.T, as *models.User, method, path string, attrs map[string]any) (int, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	if attrs != nil {
		if err := json.NewEncoder(&body).Encode(map[string]any{"data": map[string]any{"type": "projects", "attributes": attrs}}); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &body)
	req.Header.Set("X-Test-User", as.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%s %s: %v in %s", method, path, err, rec.Body.String())
	}
	return rec.Code, doc
}

func projectAttributes(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	data, _ := doc["data"].(map[string]any)
	attrs, ok := data["attributes"].(map[string]any)
	if !ok {
		t.Fatalf("no project attributes in %v", doc)
	}
	return attrs
}

func wantImageCollections(t *testing.T, where string, doc map[string]any, want ...string) {
	t.Helper()
	got, ok := projectAttributes(t, doc)[imageCollectionsKey].([]any)
	if !ok {
		t.Fatalf("%s: %s is %v, want an array", where, imageCollectionsKey, projectAttributes(t, doc)[imageCollectionsKey])
	}
	names := make([]string, len(got))
	for i, v := range got {
		names[i], _ = v.(string)
	}
	if !reflect.DeepEqual(names, append([]string{}, want...)) {
		t.Errorf("%s: %s = %v, want %v", where, imageCollectionsKey, names, want)
	}
}

// errorPointer is the source pointer of a document's first error, or "" without one.
func errorPointer(doc map[string]any) string {
	list, _ := doc["errors"].([]any)
	if len(list) == 0 {
		return ""
	}
	first, _ := list[0].(map[string]any)
	source, _ := first["source"].(map[string]any)
	pointer, _ := source["pointer"].(string)
	return pointer
}

func TestProjectImageCollections(t *testing.T) {
	f := newProjectRoutesFixture(t)
	collection := "/organizations/" + f.org.Name + "/projects"

	code, created := f.do(t, f.manager, http.MethodPost, collection, map[string]any{
		"name": "with-list", imageCollectionsKey: []string{"community.general", "azure.azcollection", "community.general"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create = %d: %v", code, created)
	}
	wantImageCollections(t, "create", created, "azure.azcollection", "community.general")
	data, _ := created["data"].(map[string]any)
	id, _ := data["id"].(string)
	byName, byID := collection+"/with-list", "/projects/"+id

	// read asserts that every read of the project returns want.
	read := func(when string, want ...string) {
		t.Helper()
		for _, path := range []string{byName, byID} {
			code, doc := f.do(t, f.manager, http.MethodGet, path, nil)
			if code != http.StatusOK {
				t.Fatalf("%s: GET %s = %d", when, path, code)
			}
			wantImageCollections(t, when+": GET "+path, doc, want...)
		}
		_, doc := f.do(t, f.manager, http.MethodGet, collection, nil)
		rows, _ := doc["data"].([]any)
		if len(rows) != 1 {
			t.Fatalf("%s: the list holds %d projects, want 1", when, len(rows))
		}
		wantImageCollections(t, when+": list", map[string]any{"data": rows[0]}, want...)
	}
	read("after the create", "azure.azcollection", "community.general")

	// Each update route writes what the other one's read returns.
	for _, step := range []struct {
		name, path string
		set, want  []string
	}{
		{"by name", byName, []string{"kubernetes.core", "amazon.aws"}, []string{"amazon.aws", "kubernetes.core"}},
		{"by ID", byID, []string{"azure.azcollection", "azure.azcollection"}, []string{"azure.azcollection"}},
		{"cleared by ID", byID, []string{}, nil},
		{"set again by name", byName, []string{"azure.azcollection"}, []string{"azure.azcollection"}},
	} {
		code, doc := f.do(t, f.manager, http.MethodPatch, step.path, map[string]any{imageCollectionsKey: step.set})
		if code != http.StatusOK {
			t.Fatalf("%s: PATCH = %d: %v", step.name, code, doc)
		}
		wantImageCollections(t, step.name, doc, step.want...)
		read(step.name, step.want...)
	}

	// An update that does not name the list keeps it.
	if code, doc := f.do(t, f.manager, http.MethodPatch, byID, map[string]any{"description": "kept"}); code != http.StatusOK {
		t.Fatalf("PATCH of the description = %d: %v", code, doc)
	}
	read("after another attribute's update", "azure.azcollection")
	// Neither does one that names it as null.
	if code, doc := f.do(t, f.manager, http.MethodPatch, byID, map[string]any{imageCollectionsKey: nil}); code != http.StatusOK {
		t.Fatalf("PATCH with null = %d: %v", code, doc)
	}
	read("after a null", "azure.azcollection")

	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprintf("ns.name%02d", i)
	}
	for _, bad := range []struct {
		name, entry string
		index       int
		set         []string
	}{
		{"no namespace", "azcollection", 1, []string{"community.general", "azcollection"}},
		{"three parts", "azure.azcollection.azure_rm", 0, []string{"azure.azcollection.azure_rm"}},
		{"a character Ansible refuses", "azure.az-collection", 0, []string{"azure.az-collection"}},
		{"a leading digit", "azure.2collection", 0, []string{"azure.2collection"}},
		{"empty", `""`, 0, []string{""}},
		{"51 names", "ns.name50", 50, many},
	} {
		for _, w := range []struct{ method, path, name string }{
			{http.MethodPost, collection, "refused"}, {http.MethodPatch, byName, ""}, {http.MethodPatch, byID, ""},
		} {
			attrs := map[string]any{imageCollectionsKey: bad.set}
			if w.name != "" {
				attrs["name"] = w.name
			}
			code, doc := f.do(t, f.manager, w.method, w.path, attrs)
			if code != http.StatusUnprocessableEntity {
				t.Errorf("%s: %s %s = %d, want 422", bad.name, w.method, w.path, code)
				continue
			}
			if text := fmt.Sprint(doc["errors"]); !strings.Contains(text, bad.entry) {
				t.Errorf("%s: %s %s answered %q, which does not name %s", bad.name, w.method, w.path, text, bad.entry)
			}
			if got, want := errorPointer(doc), fmt.Sprintf("/data/attributes/%s/%d", imageCollectionsKey, bad.index); got != want {
				t.Errorf("%s: %s %s points at %q, want %q", bad.name, w.method, w.path, got, want)
			}
		}
	}
	read("after the refused writes", "azure.azcollection")

	// 50 names are allowed, and a duplicate does not count.
	if code, doc := f.do(t, f.manager, http.MethodPatch, byID, map[string]any{imageCollectionsKey: append(many[:50:50], many[0])}); code != http.StatusOK {
		t.Errorf("50 names and a duplicate = %d: %v", code, doc)
	}

	// A caller who may read the project and not manage it changes nothing.
	for _, path := range []string{byName, byID} {
		if code, _ := f.do(t, f.reader, http.MethodGet, path, nil); code != http.StatusOK {
			t.Fatalf("reader GET %s = %d, want 200", path, code)
		}
		if code, _ := f.do(t, f.reader, http.MethodPatch, path, map[string]any{imageCollectionsKey: []string{}}); code != http.StatusForbidden {
			t.Errorf("reader PATCH %s = %d, want 403", path, code)
		}
	}
	if code, _ := f.do(t, f.reader, http.MethodPost, collection, map[string]any{"name": "nope", imageCollectionsKey: []string{}}); code != http.StatusForbidden {
		t.Errorf("reader POST = %d, want 403", code)
	}

	// A project that never had the setting reads as an empty array.
	code, plain := f.do(t, f.manager, http.MethodPost, collection, map[string]any{"name": "plain"})
	if code != http.StatusCreated {
		t.Fatalf("create without the list = %d", code)
	}
	wantImageCollections(t, "create without the list", plain)
	_, plain = f.do(t, f.manager, http.MethodGet, collection+"/plain", nil)
	wantImageCollections(t, "read without the list", plain)
}
