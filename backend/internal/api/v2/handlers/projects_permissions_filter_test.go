// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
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

func TestProjectListFilterByUpdatePermission(t *testing.T) {
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	create := func(row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	suffix := uuid.NewString()[:8]
	org := &models.Organization{Name: "project-update-" + suffix}
	create(org)
	var projectIDs []string
	var projects []*models.Project
	for _, name := range []string{"readable", "admin", "custom"} {
		project := &models.Project{OrganizationID: org.ID, Name: name}
		create(project)
		projects = append(projects, project)
		projectIDs = append(projectIDs, project.ID.String())
	}
	newMember := func(role string) (*models.User, *models.Team) {
		t.Helper()
		user := &models.User{ZitadelSubject: role + "-" + suffix, Email: role + "-" + suffix + "@test.local"}
		team := &models.Team{OrganizationID: org.ID, Name: role}
		create(user)
		create(team)
		create(&models.OrganizationMember{OrganizationID: org.ID, UserID: user.ID})
		create(&models.TeamMember{TeamID: team.ID, UserID: user.ID})
		return user, team
	}
	owner, _ := newMember("owners")
	delegated, team := newMember("delegated")
	member, reader := newMember("reader")
	read, admin, custom, manage := "read", "admin", "custom", "manage"
	create(&models.TeamProjectAccess{TeamID: team.ID, ProjectID: projects[0].ID, Access: &read})
	create(&models.TeamProjectAccess{TeamID: team.ID, ProjectID: projects[1].ID, Access: &admin})
	create(&models.TeamProjectAccess{TeamID: team.ID, ProjectID: projects[2].ID, Access: &custom, ProjectTeams: &manage})
	create(&models.TeamProjectAccess{TeamID: reader.ID, ProjectID: projects[0].ID, Access: &read})

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, nil, nil, auth.NewService(repository.NewUserRepository(db)), nil,
		rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	router := gin.New()
	router.GET("/organizations/:name/projects", func(c *gin.Context) {
		c.Set("user_id", uuid.MustParse(c.GetHeader("X-Test-User")))
		h.List(c)
	})

	for _, tc := range []struct {
		name, query string
		user        *models.User
		want        []string
	}{
		{"delegated", "filter[permissions][update]=true", delegated, projectIDs[1:]},
		{"owner", "filter[permissions][update]=true", owner, projectIDs},
		{"reader", "filter[permissions][update]=true", member, nil},
		{"unfiltered", "", delegated, projectIDs[:2]},
		{"second filtered page", "filter[permissions][update]=true&page[size]=1&page[number]=2", delegated, projectIDs[2:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/organizations/"+org.Name+"/projects?"+tc.query, nil)
			req.Header.Set("X-Test-User", tc.user.ID.String())
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("project list status = %d, want 200: %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data []struct{ ID string } `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, project := range doc.Data {
				got = append(got, project.ID)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("project IDs = %v, want %v", got, tc.want)
			}
		})
	}
}
