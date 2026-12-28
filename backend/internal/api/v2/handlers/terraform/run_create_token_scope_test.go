// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// #806: POST /api/v2/runs is classified agnostic() in the org wall because the target
// workspace arrives in the request body, where the wall - which reads path params -
// cannot see it. The agnostic branch calls c.Next() immediately, so nothing about the
// token was checked, and RunHandlerV2.Create authorized purely through
// rbacService.CheckResourcePermission on the KEY OWNER's user id.
//
// The consequence: an org-A-bound API key created runs in an org-B workspace whenever
// its human owner happened to hold run permissions in B. This test pins the boundary at
// the handler, which is the half the middleware unit tests cannot reach - it proves the
// guard is actually wired into Create, and wired BEFORE the RBAC check rather than after.

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type runCreateScopeFixture struct {
	router    *gin.Engine
	handler   *RunHandlerV2
	db        *gorm.DB // for cases that need rows of their own; cleanup stays row-scoped
	runRepo   *repository.RunRepository
	orgA      uuid.UUID // holds the workspace
	orgB      uuid.UUID // the token is bound here
	ownerID   uuid.UUID // admin in org A, member of org B
	projectA  uuid.UUID // the workspace's project, in org A
	workspace string    // lives in org A
	baseline  string    // the workspace's uploaded configuration version
}

// setupRunCreateScope seeds the exact shape the escalation needs: one user who is
// legitimately privileged in org A, and a token bound to org B. Under the old code the
// owner's org-A permissions carried the org-B token straight through.
func setupRunCreateScope(t *testing.T) *runCreateScopeFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	// The full production migration, so run creation finds every table it writes (task stages,
	// team workspace access) on a fresh database too, not only on a development one.
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sfx := uuid.NewString()[:8]

	orgA := &models.Organization{ID: uuid.New(), Name: "runscope-a-" + sfx}
	orgB := &models.Organization{ID: uuid.New(), Name: "runscope-b-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "runscope-" + sfx, Email: "runscope-" + sfx + "@test.local"}
	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "owners"}
	projA := &models.Project{ID: uuid.New(), OrganizationID: orgA.ID, Name: "projA-" + sfx}
	// AllowDestroyPlan is set because the model has no default for it: the create handler supplies
	// true, and the run-create cases that queue a destroy run need a workspace that allows one.
	wsA := &models.Workspace{ID: "ws-" + sfx + "0000000", ProjectID: projA.ID, Name: "wsA", AllowDestroyPlan: true}

	// The workspace's configuration, older than any a case seeds, so a run that names none has one
	// to use, as on a workspace that has had an upload.
	baseline := &models.ConfigurationVersion{
		WorkspaceID: wsA.ID, Status: models.ConfigurationVersionStatusUploaded, CreatedAt: time.Now().Add(-24 * time.Hour),
	}

	adminAccess := "admin" // grants Runs + WorkspaceWrite on the project's workspaces
	seed := []interface{}{
		orgA, orgB, owner, ownersTeam, projA, wsA, baseline,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgB.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: ownersTeam.ID, ProjectID: projA.ID, Access: &adminAccess},
	}
	for _, obj := range seed {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	t.Cleanup(func() {
		// Row-scoped only: TEST_DATABASE_URL points at the live dev database. Every step runs,
		// and a failed one fails the test, so a leftover row is never silent.
		orgs := []uuid.UUID{orgA.ID, orgB.ID}
		for _, step := range []struct {
			what  string
			query *gorm.DB
			model any
		}{
			{"runs", db.Where("workspace_id = ?", wsA.ID), &models.Run{}},
			{"configuration versions", db.Where("workspace_id = ?", wsA.ID), &models.ConfigurationVersion{}},
			{"workspace", db.Where("id = ?", wsA.ID), &models.Workspace{}},
			{"team project access", db.Where("team_id = ?", ownersTeam.ID), &models.TeamProjectAccess{}},
			{"team members", db.Where("team_id = ?", ownersTeam.ID), &models.TeamMember{}},
			{"team", db.Where("id = ?", ownersTeam.ID), &models.Team{}},
			{"project", db.Where("id = ?", projA.ID), &models.Project{}},
			{"organization members", db.Where("organization_id IN ?", orgs), &models.OrganizationMember{}},
			// Run creation resolves the organization's hosted pool, creating it when it is missing.
			{"agent pools", db.Where("organization_id IN ?", orgs), &models.AgentPool{}},
			{"organizations", db.Where("id IN ?", orgs), &models.Organization{}},
			{"user", db.Where("id = ?", owner.ID), &models.User{}},
		} {
			if err := step.query.Delete(step.model).Error; err != nil {
				t.Errorf("cleanup %s: %v", step.what, err)
			}
		}
	})

	orgRepo := repository.NewOrganizationRepository(db)
	runRepo := repository.NewRunRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))

	sealer, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	h := NewRunHandlerV2(
		runRepo, repository.NewWorkspaceRepository(db), orgRepo, authService,
		nil, repository.NewConfigurationVersionRepository(db), repository.NewVCSConnectionRepository(db), nil, nil, repository.NewRunPhaseStateRepository(db), rbacService, nil, nil, sealer, repository.NewTaskStageRepository(db), nil,
		middleware.NewDBOrgResolver(db),
	)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(middleware.DefaultBodyLimit(nil))
	router.Use(func(c *gin.Context) {
		// Seed the context the way AuthMiddleware does for an api-key request. The caller is
		// the fixture's owner unless a case names another user.
		userID := owner.ID
		if id, err := uuid.Parse(c.GetHeader("X-Test-User")); err == nil {
			userID = id
		}
		c.Set("user_id", userID)
		if method := c.GetHeader("X-Test-Auth-Method"); method != "" {
			c.Set("auth_method", method)
		}
		if kind := c.GetHeader("X-Test-Token-Kind"); kind != "" {
			c.Set("token_kind", kind)
		}
		if bound := c.GetHeader("X-Test-Token-Org"); bound != "" {
			if id, err := uuid.Parse(bound); err == nil {
				c.Set("token_org_id", id)
			}
		}
		c.Next()
	})
	router.POST("/api/v2/runs", h.Create)
	router.GET("/api/v2/workspaces/:id/runs", h.ListByWorkspace)
	router.GET("/api/v2/runs/:id", h.Get)
	router.POST("/api/v2/runs/:id/actions/apply", h.Apply)
	router.GET("/api/v2/applies/:id", h.GetApply)

	return &runCreateScopeFixture{
		router: router, handler: h, db: db, runRepo: runRepo,
		orgA: orgA.ID, orgB: orgB.ID, ownerID: owner.ID, projectA: projA.ID, workspace: wsA.ID, baseline: baseline.ID,
	}
}

func (f *runCreateScopeFixture) postRun(t *testing.T, tokenKind string, boundOrg *uuid.UUID) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"data": map[string]any{
			"type":       "runs",
			"attributes": map[string]any{"message": "scope test"},
			"relationships": map[string]any{
				"workspace": map[string]any{
					"data": map[string]any{"type": "workspaces", "id": f.workspace},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v2/runs", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	if tokenKind != "" {
		req.Header.Set("X-Test-Token-Kind", tokenKind)
	}
	if boundOrg != nil {
		req.Header.Set("X-Test-Token-Org", boundOrg.String())
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

// The regression test for #806.
func TestRunCreate_OrgBoundTokenCannotReachAnotherOrg(t *testing.T) {
	f := setupRunCreateScope(t)

	_, before, err := f.runRepo.ListByWorkspace(f.workspace, 100, 0)
	if err != nil {
		t.Fatalf("count runs before: %v", err)
	}

	w := f.postRun(t, models.APIKeyKindOrg, &f.orgB)

	if w.Code != http.StatusNotFound {
		t.Fatalf("org-B-bound token creating a run in an org-A workspace: got %d, want 404.\nbody: %s",
			w.Code, w.Body.String())
	}

	// A refusal that still wrote the row would be no fix at all.
	_, after, err := f.runRepo.ListByWorkspace(f.workspace, 100, 0)
	if err != nil {
		t.Fatalf("count runs after: %v", err)
	}
	if after != before {
		t.Fatalf("denied request still created a run: %d -> %d", before, after)
	}
}

// The guard must not break the legitimate path: a token bound to the workspace's own
// org still gets past it and on to the normal RBAC check. The request may still fail
// further down (this fixture wires no storage or VCS), so the assertion is precisely
// "not blocked by the org guard".
func TestRunCreate_OrgBoundTokenAllowedInItsOwnOrg(t *testing.T) {
	f := setupRunCreateScope(t)

	w := f.postRun(t, models.APIKeyKindOrg, &f.orgA)

	if w.Code == http.StatusForbidden {
		t.Fatalf("org-A-bound token creating a run in an org-A workspace was blocked: got 403.\nbody: %s",
			w.Body.String())
	}
}

// A browser/JWT session carries no token_kind, so the guard must not govern it - the
// handler's existing RBAC remains its only gate, exactly as before.
func TestRunCreate_JWTIdentityUnaffected(t *testing.T) {
	f := setupRunCreateScope(t)

	w := f.postRun(t, "", nil)

	if w.Code == http.StatusForbidden {
		t.Fatalf("JWT identity with admin access was blocked by the token guard: got 403.\nbody: %s",
			w.Body.String())
	}
}
