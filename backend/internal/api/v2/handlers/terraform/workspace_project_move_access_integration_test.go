// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

func TestWorkspaceProjectMoveAccess(t *testing.T) {
	f := setupForceUnlockFixture(t)
	db, wsID := f.db, f.workspaceID
	remove := func(row any) {
		t.Helper()
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	seed := func(row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		remove(row)
	}
	destination := &models.Project{OrganizationID: f.org.ID, Name: "move-access-destination"}
	seed(destination)
	t.Cleanup(func() {
		if err := db.Model(&models.Workspace{}).Where("id = ?", wsID).Update("project_id", f.projectID).Error; err != nil {
			t.Error(err)
		}
	})
	pool := models.NewHostedPool(f.org.ID)
	seed(pool)
	cv := &models.ConfigurationVersion{WorkspaceID: wsID, Status: models.ConfigurationVersionStatusUploaded}
	seed(cv)
	t.Cleanup(func() {
		if err := db.Where("workspace_id = ?", wsID).Delete(&models.Run{}).Error; err != nil {
			t.Error(err)
		}
	})
	sv := &models.StateVersion{WorkspaceID: wsID, Version: 1}
	seed(sv)
	seed(&models.Variable{WorkspaceID: wsID, Key: "move_access", Value: "workspace-owned"})
	store := storagetest.NewMemory()
	stateBody := `{"version":4,"serial":1,"resources":[]}`
	states := repository.NewStateVersionRepository(db)
	if err := store.Put(t.Context(), sv.ObjectKey(), []byte(stateBody)); err != nil {
		t.Fatal(err)
	}

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), f.orgRepo, f.handler.projectRepo, f.handler.teamRepo)
	token := func(key *models.APIKey, raw string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		remove(key)
		return raw
	}
	team := func(name string) (teamID, userID uuid.UUID) {
		t.Helper()
		user := &models.User{ZitadelSubject: name + "-" + uuid.NewString(), Email: uuid.NewString() + "@test.local"}
		group := &models.Team{OrganizationID: f.org.ID, Name: name}
		seed(user)
		seed(group)
		seed(&models.OrganizationMember{OrganizationID: f.org.ID, UserID: user.ID})
		seed(&models.TeamMember{TeamID: group.ID, UserID: user.ID})
		return group.ID, user.ID
	}
	overlap, overlapUser := team("overlapping")
	custom, customUser := team("custom levels")
	read, write, customLevel, none, outputs := "read", "write", "custom", "none", "read-outputs"
	seed(&models.TeamProjectAccess{TeamID: overlap, ProjectID: f.projectID, Access: &read})
	seed(&models.TeamProjectAccess{TeamID: overlap, ProjectID: destination.ID, Access: &write})
	seed(&models.TeamProjectAccess{TeamID: custom, ProjectID: f.projectID, Access: &customLevel, WorkspaceRuns: &read, WorkspaceStateVersions: &outputs, WorkspaceVariables: &read})
	seed(&models.TeamProjectAccess{TeamID: custom, ProjectID: destination.ID, Access: &customLevel, WorkspaceRuns: &read, WorkspaceStateVersions: &read, WorkspaceVariables: &none})

	auth := f.handler.authService
	auth.SetAPIKeyService(keys)
	resolver := middleware.NewDBOrgResolver(db)
	workspaces := f.handler.workspaceRepo
	runs := NewRunHandlerV2(f.handler.runRepo, workspaces, f.orgRepo, auth, nil, repository.NewConfigurationVersionRepository(db),
		f.handler.vcsConnectionRepo, nil, nil, repository.NewRunPhaseStateRepository(db), f.rbac, nil, nil, nil,
		repository.NewTaskStageRepository(db), nil, resolver)
	variables := NewVariableHandlerV2(repository.NewVariableRepository(db), workspaces, auth, f.rbac, nil)
	stateService := state.NewService(states, nil, workspaces, store, nil, nil)
	stateVersions := NewStateVersionHandlerV2(states, workspaces, f.handler.projectRepo, auth, f.rbac, stateService, store, nil, nil)
	router := gin.New()
	v2 := router.Group("/api/v2", middleware.AuthMiddleware(auth), middleware.RBACLookupMemo(), middleware.OrgResolutionWall(resolver))
	v2.GET("/workspaces/:id", f.handler.GetByID)
	v2.PATCH("/workspaces/:id", f.handler.UpdateByID)
	v2.POST("/runs", runs.Create)
	v2.GET("/state-versions/:id/download", stateVersions.Download)
	v2.GET("/workspaces/:id/vars", variables.ListByWorkspace)
	request := func(token, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), method, "/api/v2"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/vnd.api+json")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	owner := f.users["owner"]
	ownerToken := token(keys.CreateUserToken(owner, "move access owner", nil))
	type statuses [4]int
	all := statuses{200, 201, 200, 200}
	denied := statuses{403, 403, 403, 403}
	cases := []struct {
		name, token   string
		before, after statuses
	}{
		{"source admin", token(keys.CreateUserToken(f.users["project-admin"], "source admin", nil)), all, denied},
		{"overlapping team", token(keys.CreateUserToken(overlapUser, "overlap", nil)), statuses{200, 403, 200, 200}, all},
		{"custom team", token(keys.CreateUserToken(customUser, "custom", nil)), statuses{403, 403, 403, 200}, statuses{403, 403, 200, 403}},
		{"direct workspace admin", token(keys.CreateUserToken(f.users["workspace-admin"], "direct admin", nil)), all, all},
		{"source project key", token(keys.CreateAPIKey(owner, "source key", []string{"project:" + f.projectID.String() + ":admin"}, nil)), all, denied},
		{"destination project key", token(keys.CreateAPIKey(owner, "destination key", []string{"project:" + destination.ID.String() + ":admin"}, nil)), denied, all},
	}
	path := "/workspaces/" + wsID
	plan := fmt.Sprintf(`{"data":{"type":"runs","attributes":{"plan-only":true},"relationships":{"workspace":{"data":{"type":"workspaces","id":%q}}}}}`, wsID)
	operations := []struct{ method, path, body string }{
		{http.MethodGet, path, ""},
		{http.MethodPost, "/runs", plan},
		{http.MethodGet, "/state-versions/" + sv.ID + "/download", ""},
		{http.MethodGet, path + "/vars", ""},
	}
	for _, phase := range []string{"source", "destination"} {
		if phase == "destination" {
			move := fmt.Sprintf(`{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, destination.ID)
			res := request(ownerToken, http.MethodPatch, path, move)
			if res.Code != http.StatusOK {
				t.Fatalf("move status %d: %s", res.Code, res.Body)
			}
		}
		for _, tc := range cases {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				want := tc.before
				if phase == "destination" {
					want = tc.after
				}
				for i, op := range operations {
					res := request(tc.token, op.method, op.path, op.body)
					if res.Code != want[i] {
						t.Errorf("%s %s = %d, want %d: %s", op.method, op.path, res.Code, want[i], res.Body)
					}
					if i == 2 && res.Code == http.StatusOK && res.Body.String() != stateBody {
						t.Errorf("state body = %q, want %q", res.Body.String(), stateBody)
					}
					if i == 3 && res.Code == http.StatusOK && !strings.Contains(res.Body.String(), "workspace-owned") {
						t.Errorf("workspace variable missing: %s", res.Body)
					}
					if i == 1 && res.Code == http.StatusCreated {
						q := db.Model(&models.Run{}).Where("workspace_id = ? AND status = ?", wsID, models.RunStatusPending)
						if update := q.Update("status", models.RunStatusCancelled); update.Error != nil || update.RowsAffected != 1 {
							t.Fatalf("ending the test's plan: %d rows, %v", update.RowsAffected, update.Error)
						}
					}
				}
			})
		}
	}
}
