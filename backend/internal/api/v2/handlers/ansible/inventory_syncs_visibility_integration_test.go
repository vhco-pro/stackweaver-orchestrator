// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestInventorySyncHistory_ProjectReader(t *testing.T) {
	f := setupCredentialUse(t)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "read"})
	orgs := repository.NewOrganizationRepository(f.db)
	handler := NewInventorySyncHandler(
		repository.NewAnsibleInventorySyncRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	)
	router := storedAsSentRouter()
	router.GET("/api/v2/ansible/inventories/:id/syncs", handler.List)
	router.GET("/api/v2/ansible/inventory-syncs/:sync_id", handler.Get)

	attempt := models.AnsibleInventorySync{
		ID: uuid.New(), InventoryID: f.ownInventory, Status: models.InventorySyncStatusSuccessful,
		Output: "Discovered 3 hosts in 1 groups",
	}
	if err := f.db.Create(&attempt).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&models.AnsibleInventorySync{}, "id = ?", attempt.ID).Error; err != nil {
			t.Error(err)
		}
	})
	endpoints := []struct {
		name, path, want string
	}{
		{"list", "/api/v2/ansible/inventories/" + f.ownInventory.String() + "/syncs", attempt.ID.String()},
		{"detail", "/api/v2/ansible/inventory-syncs/" + attempt.ID.String(), attempt.Output},
	}
	for _, tc := range endpoints {
		t.Run(tc.name, func(t *testing.T) {
			code, body := storedAsSentCall(t, router, http.MethodGet, tc.path, f.member, "")
			if code != http.StatusForbidden || strings.Contains(string(body), tc.want) {
				t.Errorf("sync history for a project reader = %d, want 403 without the history", code)
			}
		})
	}
	f.grant(t, nil, map[uuid.UUID]string{f.sibling: "read"})
	for _, tc := range endpoints {
		t.Run(tc.name+" of another project", func(t *testing.T) {
			code, body := storedAsSentCall(t, router, http.MethodGet, tc.path, f.member, "")
			if code != http.StatusForbidden || strings.Contains(string(body), tc.want) {
				t.Errorf("sync history for a reader of another project = %d, want 403 without the history", code)
			}
		})
	}
}

func TestInventorySyncHistory_FollowsProjectInventoryReadAccess(t *testing.T) {
	f := setupDirectLaunch(t)
	user := f.member(t, map[uuid.UUID]string{f.p.ID: "read"})
	// The project key's owner can also read Q. The key must stay in P.
	projectKey := f.projectKey(t, f.owner.ID, f.p, "read")
	_, orgKey, err := f.keys.CreateAPIKey(f.owner.ID, "sync-history-"+f.sfx, []string{"org:" + f.org.ID.String() + ":read"}, nil)
	if err != nil {
		t.Fatalf("minting the organization key: %v", err)
	}
	_, projectReaderOrgKey, err := f.keys.CreateAPIKey(user, "sync-history-project-reader-"+f.sfx, []string{"org:" + f.org.ID.String() + ":read"}, nil)
	if err != nil {
		t.Fatalf("minting the project reader's organization key: %v", err)
	}
	jobsOnlyKey := f.teamKey(t, &models.TeamOrganizationAccess{ReadAnsibleJobs: true}, nil)
	jobsAndProjectKey := f.teamKey(t, &models.TeamOrganizationAccess{ReadAnsibleJobs: true}, map[uuid.UUID]string{f.p.ID: "read"})

	orgs := repository.NewOrganizationRepository(f.db)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	authService.SetAPIKeyService(f.keys)
	handler := NewInventorySyncHandler(
		repository.NewAnsibleInventorySyncRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db),
		authService,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	)
	authenticate := middleware.AuthMiddleware(authService)
	router := gin.New()
	v2 := router.Group("/api/v2")
	v2.Use(func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			// A browser session reaches the handlers with its user ID.
			c.Set("user_id", user)
			c.Next()
			return
		}
		authenticate(c)
	})
	v2.Use(middleware.RBACLookupMemo(), middleware.OrgResolutionWall(middleware.NewDBOrgResolver(f.db)))
	v2.GET("/ansible/inventories/:id/syncs", handler.List)
	v2.GET("/ansible/inventory-syncs/:sync_id", handler.Get)

	storeAttempt := func(inventoryID uuid.UUID) models.AnsibleInventorySync {
		t.Helper()
		attempt := models.AnsibleInventorySync{
			ID: uuid.New(), InventoryID: inventoryID, Status: models.InventorySyncStatusSuccessful,
			Output: "Discovered hosts for " + inventoryID.String(),
		}
		if err := f.db.Create(&attempt).Error; err != nil {
			t.Fatalf("storing a sync attempt: %v", err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(&models.AnsibleInventorySync{}, "id = ?", attempt.ID).Error; err != nil {
				t.Errorf("removing a sync attempt: %v", err)
			}
		})
		return attempt
	}
	own := storeAttempt(uuid.MustParse(f.inventoryP))
	sibling := storeAttempt(uuid.MustParse(f.inventoryQ))
	foreignProject := storeAttempt(uuid.MustParse(f.foreignInventory))
	var inventory models.AnsibleInventory
	if err := f.db.First(&inventory, "id = ?", foreignProject.InventoryID).Error; err != nil {
		t.Fatalf("reading the foreign inventory: %v", err)
	}
	// The keys stay in their own organization even when their owner can read inventories in both.
	foreignReaders := &models.Team{ID: uuid.New(), OrganizationID: inventory.OrganizationID, Name: "inventory-readers"}
	for _, row := range []any{
		foreignReaders,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: inventory.OrganizationID, UserID: f.owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: foreignReaders.ID, UserID: f.owner.ID},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: foreignReaders.ID, ReadAnsibleInventories: true},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("granting inventory read in the foreign organization with %T: %v", row, err)
		}
	}
	orgInventory := models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: inventory.OrganizationID, Name: "sync-history-" + f.sfx, Type: models.InventoryTypeStatic,
	}
	if err := f.db.Create(&orgInventory).Error; err != nil {
		t.Fatalf("storing an organization-wide inventory: %v", err)
	}
	foreignOrg := storeAttempt(orgInventory.ID)

	for _, caller := range []struct {
		name, key                    string
		projectStatus, siblingStatus int
	}{
		{"user", "", http.StatusForbidden, http.StatusForbidden},
		{"organization key", orgKey, http.StatusOK, http.StatusOK},
		{"organization key of project reader", projectReaderOrgKey, http.StatusForbidden, http.StatusForbidden},
		{"project key", projectKey, http.StatusForbidden, http.StatusForbidden},
		{"team key with only job read", jobsOnlyKey, http.StatusForbidden, http.StatusForbidden},
		{"team key with job read and project inventory read", jobsAndProjectKey, http.StatusOK, http.StatusForbidden},
	} {
		t.Run(caller.name, func(t *testing.T) {
			for _, target := range []struct {
				name    string
				attempt models.AnsibleInventorySync
				status  int
			}{
				{"project with the reader grant", own, caller.projectStatus},
				{"sibling project", sibling, caller.siblingStatus},
				{"foreign project", foreignProject, http.StatusNotFound},
				{"foreign organization", foreignOrg, http.StatusNotFound},
			} {
				attempt := target.attempt
				for _, endpoint := range []struct {
					name, path string
					showOutput bool
				}{
					{"list", "/api/v2/ansible/inventories/" + attempt.InventoryID.String() + "/syncs", false},
					{"detail", "/api/v2/ansible/inventory-syncs/" + attempt.ID.String(), true},
				} {
					t.Run(target.name+"/"+endpoint.name, func(t *testing.T) {
						req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, endpoint.path, nil)
						if caller.key != "" {
							req.Header.Set("Authorization", "Bearer "+caller.key)
						}
						res := httptest.NewRecorder()
						router.ServeHTTP(res, req)
						assertStatus(t, endpoint.name, res.Code, res.Body.Bytes(), target.status)
						body := res.Body.String()
						allowed := target.status == http.StatusOK
						if strings.Contains(body, attempt.ID.String()) != allowed {
							t.Errorf("response includes the sync ID: want %t (%s)", allowed, body)
						}
						if want := allowed && endpoint.showOutput; strings.Contains(body, attempt.Output) != want {
							t.Errorf("response includes the captured output: want %t (%s)", want, body)
						}
					})
				}
			}
		})
	}
}
