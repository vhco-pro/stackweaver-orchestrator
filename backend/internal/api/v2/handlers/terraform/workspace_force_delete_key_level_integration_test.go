// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The level an organization key needs to force-delete a workspace (#1481, AC-14). While the
// organization does not allow force deletion, only its owners force one that manages resources, and a
// key of theirs needs admin. With the setting on, whoever may delete the workspace may force it.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestForceDelete

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestForceDelete_FollowsTheOrganizationSetting(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db),
		repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
	authService := auth.NewService(repository.NewUserRepository(f.db))
	authService.SetAPIKeyService(keys)
	r := gin.New()
	r.Use(authService.AuthenticateMiddleware())
	r.DELETE("/workspaces/:id", f.h.DeleteByID)
	r.POST("/workspaces/:id/actions/safe-delete", f.h.SafeDeleteByID)
	r.DELETE("/organizations/:name/workspaces/:workspace_name", f.h.Delete)
	t.Cleanup(func() {
		f.db.Where("user_id = ?", f.owner.ID).Delete(&models.APIKey{})
		f.db.Where("workspace_id IN (?)", f.db.Model(&models.Workspace{}).Select("id").Where("project_id = ?", f.project.ID)).Delete(&models.Run{})
		f.db.Where("project_id = ?", f.project.ID).Delete(&models.Workspace{})
	})
	tokens := map[string]string{}
	for _, level := range []string{"write", "admin"} {
		_, token, err := keys.CreateAPIKey(f.owner.ID, "force-delete-"+level, []string{"org:" + f.org.ID.String() + ":" + level}, nil)
		if err != nil {
			t.Fatalf("mint a %s key: %v", level, err)
		}
		tokens[level] = token
	}

	byID := func(w models.Workspace) (string, string) { return http.MethodDelete, "/workspaces/" + w.ID }
	byName := func(w models.Workspace) (string, string) {
		return http.MethodDelete, "/organizations/" + f.org.Name + "/workspaces/" + w.Name + "?force=true"
	}
	safe := func(w models.Workspace) (string, string) {
		return http.MethodPost, "/workspaces/" + w.ID + "/actions/safe-delete"
	}
	for _, tc := range []struct {
		name string
		// allowed is the organization's setting, manages whether the workspace manages resources.
		allowed, manages bool
		request          func(models.Workspace) (method, path string)
		write, admin     int
	}{
		{"force by ID, setting off", false, true, byID, http.StatusForbidden, http.StatusNoContent},
		{"force by name, setting off", false, true, byName, http.StatusForbidden, http.StatusNoContent},
		{"force by ID, setting on", true, true, byID, http.StatusNoContent, http.StatusNoContent},
		{"force by name, setting on", true, true, byName, http.StatusNoContent, http.StatusNoContent},
		{"by ID without resources, setting off", false, false, byID, http.StatusNoContent, http.StatusNoContent},
		{"safe delete without resources", false, false, safe, http.StatusNoContent, http.StatusNoContent},
		{"safe delete with resources", false, true, safe, http.StatusConflict, http.StatusConflict},
	} {
		for level, want := range map[string]int{"write": tc.write, "admin": tc.admin} {
			t.Run(tc.name+" with "+level, func(t *testing.T) {
				if err := f.db.Model(&models.Organization{}).Where("id = ?", f.org.ID).Update("allow_force_delete_workspaces", tc.allowed).Error; err != nil {
					t.Fatalf("set the organization's setting: %v", err)
				}
				s := uuid.NewString()[:8]
				w := models.Workspace{ID: "ws-fd" + s + "000000", ProjectID: f.project.ID, Name: "force-delete-" + s}
				if err := f.db.Create(&w).Error; err != nil {
					t.Fatalf("seed a workspace: %v", err)
				}
				if tc.manages {
					run := models.Run{ID: "run-fd" + s + "00000", WorkspaceID: w.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply}
					if err := f.db.Create(&run).Error; err != nil {
						t.Fatalf("seed an applied run: %v", err)
					}
				}
				method, path := tc.request(w)
				req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
				req.Header.Set("Authorization", "Bearer "+tokens[level])
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)
				if rec.Code != want {
					t.Errorf("got %d, want %d.\nbody: %s", rec.Code, want, rec.Body.String())
				}
				var left int64
				if err := f.db.Model(&models.Workspace{}).Where("id = ?", w.ID).Count(&left).Error; err != nil {
					t.Fatalf("count the workspace: %v", err)
				}
				if deleted := left == 0; deleted != (want == http.StatusNoContent) {
					t.Errorf("answered %d and deleted is %v", rec.Code, deleted)
				}
			})
		}
	}
}
