// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A notification configuration that belongs to a team, named by its own id, answers someone who does
// not see the team as an id that names nothing.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestTeamNotificationConfiguration_

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"os"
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
	"gorm.io/gorm"
)

func TestTeamNotificationConfiguration_DoesNotExistToSomeoneWhoDoesNotSeeTheTeam(t *testing.T) {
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
	org := &models.Organization{ID: uuid.New(), Name: "ncteam-" + sfx}
	user := func(name string) *models.User {
		return &models.User{ID: uuid.New(), ZitadelSubject: "ncteam-" + name + "-" + sfx, Email: "ncteam-" + name + "-" + sfx + "@test.local"}
	}
	owner, member, outsider := user("owner"), user("member"), user("outsider")
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	others := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "ncteam-others-" + sfx, Visibility: "organization"}
	secret := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "ncteam-secret-" + sfx, Visibility: "secret"}
	config := &models.NotificationConfiguration{
		ID: "nc-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16], TeamID: &secret.ID, Name: "ncteam-" + sfx,
		Destination: "generic", URL: "https://example.test/hook", Enabled: true,
	}
	t.Cleanup(func() {
		teams := []uuid.UUID{owners.ID, others.ID, secret.ID}
		db.Where("id = ?", config.ID).Delete(&models.NotificationConfiguration{})
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationMember{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{owner.ID, member.ID, outsider.ID}).Delete(&models.User{})
	})
	for _, row := range []any{
		org, owner, member, outsider, owners, others, secret, config,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: member.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: others.ID, UserID: member.ID},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db)
	h := NewNotificationConfigurationHandlerV2(
		repository.NewNotificationConfigurationRepository(db), repository.NewWorkspaceRepository(db), projectRepo, orgRepo, teamRepo,
		auth.NewService(repository.NewUserRepository(db)), rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo), nil, nil,
	)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			c.Set("user_id", id)
		}
		c.Next()
	})
	router.GET("/api/v2/notification-configurations/:id", h.Read)
	get := func(as uuid.UUID, id string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/api/v2/notification-configurations/"+id, nil)
		req.Header.Set("X-Test-User", as.String())
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	for name, caller := range map[string]uuid.UUID{"someone outside the organization": outsider.ID, "a member who does not see the team": member.ID} {
		code, existing := get(caller, config.ID)
		missingCode, missing := get(caller, "nc-"+strings.ReplaceAll(uuid.NewString(), "-", "")[:16])
		if code != http.StatusNotFound || code != missingCode || existing != missing {
			t.Errorf("%s: the team's configuration = %d %s, a missing one = %d %s; want the same 404", name, code, existing, missingCode, missing)
		}
	}
	if code, body := get(owner.ID, config.ID); code != http.StatusOK {
		t.Errorf("an owner reads the team's configuration = %d, want 200 (%s)", code, body)
	}
}
