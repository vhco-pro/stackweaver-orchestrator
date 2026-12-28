// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/errorcases"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The project delete 409 (#1599): a project that still owns inventories, credentials,
// variable sets, workflows or an Ansible configuration is not deleted.

const (
	projectOwnsResourcesCase    = "owns-resources"
	projectOwnsResourcesSummary = "The project still owns resources named in the error detail (Ansible inventories, Ansible credentials, variable sets, Ansible workflows or an Ansible configuration); move them where supported or delete them before retrying."
)

func projectWithInventory(t *testing.T, w *writeRun) *models.Project {
	t.Helper()
	project := platformEmptyProject(t, w)
	inventory := &models.AnsibleInventory{OrganizationID: project.OrganizationID, ProjectID: &project.ID, Name: "golden-refused-" + uuid.NewString()[:8]}
	if err := w.db.Create(inventory).Error; err != nil {
		t.Fatalf("creating an inventory in the project: %v", err)
	}
	return project
}

var projectDeleteErrorCases = []errorCase{
	{
		route:   "DELETE /api/v2/organizations/:name/projects/:project_name",
		name:    projectOwnsResourcesCase,
		summary: projectOwnsResourcesSummary,
		status:  http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			project := projectWithInventory(t, w)
			return w.jsonRequest(t, http.MethodDelete, "/api/v2/organizations/"+w.org()+"/projects/"+project.Name, nil)
		},
	},
	{
		route:   "DELETE /api/v2/projects/:id",
		name:    projectOwnsResourcesCase,
		summary: projectOwnsResourcesSummary,
		status:  http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			project := projectWithInventory(t, w)
			return w.jsonRequest(t, http.MethodDelete, "/api/v2/projects/"+project.ID.String(), nil)
		},
	},
}

func init() {
	registerErrorCases(projectDeleteErrorCases...)
}

// TestProjectDeleteErrorCaseFixturesMatchHandler drives both project delete routes through the
// full router against a project with an inventory and verifies that each live 409 response matches
// its committed error case fixture (#1599).
func TestProjectDeleteErrorCaseFixturesMatchHandler(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Fatal("TEST_DATABASE_URL is not set")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")

	db, err := dbtest.Open(t, dbURL, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("connecting to test db: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("ensuring test schema: %v", err)
	}

	sfx := uuid.NewString()[:8]
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "projdel409-" + sfx, Email: "projdel409-" + sfx + "@test.local"}
	if err := db.Create(owner).Error; err != nil {
		t.Fatalf("creating owner: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", owner.ID).Delete(&models.User{}).Error; err != nil {
			t.Errorf("cleaning up owner %s: %v", owner.ID, err)
		}
	})

	org := &models.Organization{ID: uuid.New(), Name: "projdel409-" + sfx}
	if err := db.Create(org).Error; err != nil {
		t.Fatalf("creating organization: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Unscoped().Where("id = ?", org.ID).Delete(&models.Organization{}).Error; err != nil {
			t.Errorf("cleaning up organization %s: %v", org.ID, err)
		}
	})

	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	if err := db.Create(ownersTeam).Error; err != nil {
		t.Fatalf("creating owners team: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", ownersTeam.ID).Delete(&models.Team{}).Error; err != nil {
			t.Errorf("cleaning up owners team %s: %v", ownersTeam.ID, err)
		}
	})

	orgMember := &models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID}
	if err := db.Create(orgMember).Error; err != nil {
		t.Fatalf("creating organization member: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", orgMember.ID).Delete(&models.OrganizationMember{}).Error; err != nil {
			t.Errorf("cleaning up organization member %s: %v", orgMember.ID, err)
		}
	})

	teamMember := &models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID}
	if err := db.Create(teamMember).Error; err != nil {
		t.Fatalf("creating team member: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", teamMember.ID).Delete(&models.TeamMember{}).Error; err != nil {
			t.Errorf("cleaning up team member %s: %v", teamMember.ID, err)
		}
	})

	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "projdel409-proj-" + sfx}
	if err := db.Create(project).Error; err != nil {
		t.Fatalf("creating project: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Unscoped().Where("id = ?", project.ID).Delete(&models.Project{}).Error; err != nil {
			t.Errorf("cleaning up project %s: %v", project.ID, err)
		}
	})

	inventory := &models.AnsibleInventory{OrganizationID: org.ID, ProjectID: &project.ID, Name: "projdel409-inventory-" + sfx}
	if err := db.Create(inventory).Error; err != nil {
		t.Fatalf("creating inventory: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", inventory.ID).Delete(&models.AnsibleInventory{}).Error; err != nil {
			t.Errorf("cleaning up inventory %s: %v", inventory.ID, err)
		}
	})

	apiKeyService := apikey.NewService(
		repository.NewAPIKeyRepository(db),
		repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db),
		repository.NewTeamRepository(db),
	)
	apiKey, token, err := apiKeyService.CreateUserToken(owner.ID, "projdel409-"+sfx, nil)
	if err != nil {
		t.Fatalf("creating user token: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", apiKey.ID).Delete(&models.APIKey{}).Error; err != nil {
			t.Errorf("cleaning up api key %s: %v", apiKey.ID, err)
		}
	})
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(apiKeyService)
	gin.SetMode(gin.TestMode)
	router := buildHarnessRouter(t, db, authService, identityFromEnv())
	listed := goldenListed(t)

	targets := map[string]string{
		"DELETE /api/v2/organizations/:name/projects/:project_name": "/api/v2/organizations/" + org.Name + "/projects/" + project.Name,
		"DELETE /api/v2/projects/:id":                               "/api/v2/projects/" + project.ID.String(),
	}
	for _, ec := range projectDeleteErrorCases {
		t.Run(ec.route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, targets[ec.route], nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			_, recorded, err := checkCaseResponse(ec, rec.Code, rec.Body.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			method, path, _ := strings.Cut(ec.route, " ")
			name := errorcases.CaseFileName(method, path, ec.name)
			if *updateGolden {
				if err := writeGoldenCaseFile(name, recorded); err != nil {
					t.Fatal(err)
				}
				return
			}
			committed, err := readGoldenCaseFile(name)
			if err != nil {
				t.Fatalf("%s has no committed fixture %s: %v", ec.label(), name, err)
			}
			if err := compareCase(ec, name, committed, recorded, listed); err != nil {
				t.Error(err)
			}
		})
	}
}
