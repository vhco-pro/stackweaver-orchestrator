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

// The workspace safe-delete 409 (#1599): a workspace that still manages infrastructure is refused
// on both safe-delete routes until infrastructure is destroyed.

const (
	workspaceActiveInfrastructureCase    = "active-infrastructure"
	workspaceActiveInfrastructureSummary = "The workspace still manages infrastructure; run a destroy operation first before safe-deleting it."
)

func workspaceWithActiveInfrastructure(t *testing.T, w *writeRun) *models.Workspace {
	t.Helper()
	project := platformEmptyProject(t, w)
	ws := &models.Workspace{ProjectID: project.ID, Name: "golden-active-" + uuid.NewString()[:8]}
	if err := w.db.Create(ws).Error; err != nil {
		t.Fatalf("creating a workspace in the project: %v", err)
	}
	run := &models.Run{
		WorkspaceID: ws.ID,
		Status:      models.RunStatusApplied,
		Operation:   models.RunOperationPlanAndApply,
	}
	if err := w.db.Create(run).Error; err != nil {
		t.Fatalf("creating an applied run in the workspace: %v", err)
	}
	return ws
}

var workspaceSafeDeleteErrorCases = []errorCase{
	{
		route:   "POST /api/v2/organizations/:name/workspaces/:workspace_name/actions/safe-delete",
		name:    workspaceActiveInfrastructureCase,
		summary: workspaceActiveInfrastructureSummary,
		status:  http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			ws := workspaceWithActiveInfrastructure(t, w)
			return w.jsonRequest(t, http.MethodPost, "/api/v2/organizations/"+w.org()+"/workspaces/"+ws.Name+"/actions/safe-delete", nil)
		},
	},
	{
		route:   "POST /api/v2/workspaces/:id/actions/safe-delete",
		name:    workspaceActiveInfrastructureCase,
		summary: workspaceActiveInfrastructureSummary,
		status:  http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			ws := workspaceWithActiveInfrastructure(t, w)
			return w.jsonRequest(t, http.MethodPost, "/api/v2/workspaces/"+ws.ID+"/actions/safe-delete", nil)
		},
	},
}

func init() {
	registerErrorCases(workspaceSafeDeleteErrorCases...)
}

// TestWorkspaceSafeDeleteErrorCaseFixturesMatchHandler drives both workspace safe-delete routes
// through the full router against a workspace with active infrastructure and verifies that each
// live 409 response matches its committed error case fixture (#1599).
func TestWorkspaceSafeDeleteErrorCaseFixturesMatchHandler(t *testing.T) {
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
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "wssafedel409-" + sfx, Email: "wssafedel409-" + sfx + "@test.local"}
	if err := db.Create(owner).Error; err != nil {
		t.Fatalf("creating owner: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", owner.ID).Delete(&models.User{}).Error; err != nil {
			t.Errorf("cleaning up owner %s: %v", owner.ID, err)
		}
	})

	org := &models.Organization{ID: uuid.New(), Name: "wssafedel409-" + sfx}
	if err := db.Create(org).Error; err != nil {
		t.Fatalf("creating organization: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", org.ID).Delete(&models.Organization{}).Error; err != nil {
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

	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "wssafedel409-proj-" + sfx}
	if err := db.Create(project).Error; err != nil {
		t.Fatalf("creating project: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", project.ID).Delete(&models.Project{}).Error; err != nil {
			t.Errorf("cleaning up project %s: %v", project.ID, err)
		}
	})

	ws := &models.Workspace{ProjectID: project.ID, Name: "wssafedel409-ws-" + sfx}
	if err := db.Create(ws).Error; err != nil {
		t.Fatalf("creating workspace: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", ws.ID).Delete(&models.Workspace{}).Error; err != nil {
			t.Errorf("cleaning up workspace %s: %v", ws.ID, err)
		}
	})

	appliedRun := &models.Run{
		WorkspaceID: ws.ID,
		Status:      models.RunStatusApplied,
		Operation:   models.RunOperationPlanAndApply,
	}
	if err := db.Create(appliedRun).Error; err != nil {
		t.Fatalf("creating applied run: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Where("id = ?", appliedRun.ID).Delete(&models.Run{}).Error; err != nil {
			t.Errorf("cleaning up applied run %s: %v", appliedRun.ID, err)
		}
	})

	apiKeyService := apikey.NewService(
		repository.NewAPIKeyRepository(db),
		repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db),
		repository.NewTeamRepository(db),
	)
	apiKey, token, err := apiKeyService.CreateUserToken(owner.ID, "wssafedel409-"+sfx, nil)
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
		"POST /api/v2/organizations/:name/workspaces/:workspace_name/actions/safe-delete": "/api/v2/organizations/" + org.Name + "/workspaces/" + ws.Name + "/actions/safe-delete",
		"POST /api/v2/workspaces/:id/actions/safe-delete":                                 "/api/v2/workspaces/" + ws.ID + "/actions/safe-delete",
	}
	for _, ec := range workspaceSafeDeleteErrorCases {
		t.Run(ec.route, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, targets[ec.route], nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			_, recorded, err := checkCaseResponse(ec, rec.Code, rec.Body.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			method, path, _ := strings.Cut(ec.route, " ")
			name := errorcases.CaseFileName(method, path, ec.name)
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
