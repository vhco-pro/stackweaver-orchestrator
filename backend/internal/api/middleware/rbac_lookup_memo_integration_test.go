// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package middleware

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestMutatingRequestSeesItsWrite (AC-07): a POST behind RBACLookupMemo that grants its caller's
// team access to a project and then checks the caller's permission there sees the grant.
func TestMutatingRequestSeesItsWrite(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrating the test schema: %v", err)
	}
	s := uuid.NewString()[:8]
	org, project, user, team := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	grant := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team, ProjectID: project}
	rows := []any{
		&models.Organization{ID: org, Name: "memo-write-" + s},
		&models.Project{ID: project, OrganizationID: org, Name: "memo-write-" + s},
		&models.User{ID: user, ZitadelSubject: "memo-write-" + s, Email: "memo-write-" + s + "@test.local"},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org, UserID: user},
		&models.Team{ID: team, OrganizationID: org, Name: "memo-write-" + s},
		&models.TeamMember{ID: uuid.New(), TeamID: team, UserID: user},
	}
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if err := db.Delete(grant).Error; err != nil {
			t.Error(err)
		}
		for i := len(rows) - 1; i >= 0; i-- {
			if err := db.Delete(rows[i]).Error; err != nil {
				t.Error(err)
			}
		}
		if err := db.Where("name = ?", "memo-write-"+s).Delete(&models.ReservedOrganizationName{}).Error; err != nil {
			t.Error(err)
		}
	})
	service := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	check := func(c *gin.Context) (bool, error) {
		return service.CheckResourcePermission(c.Request.Context(), user, rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobRead, &project)
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(RBACLookupMemo())
	var before, after bool
	var beforeErr, afterErr error
	r.POST("/grant", func(c *gin.Context) {
		before, beforeErr = check(c)
		access := "read"
		grant.Access = &access
		if err := db.Create(grant).Error; err != nil {
			t.Error(err)
		}
		after, afterErr = check(c)
		c.Status(http.StatusNoContent)
	})
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/grant", nil))
	if before || beforeErr != nil {
		t.Errorf("before the grant = %t, %v, want denied", before, beforeErr)
	}
	if !after || afterErr != nil {
		t.Errorf("after the grant in the same request = %t, %v, want allowed", after, afterErr)
	}
}
