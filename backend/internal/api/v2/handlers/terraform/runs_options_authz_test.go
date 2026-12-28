// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestRunCreate_EmptyVariablesSkipVariablePermission(t *testing.T) {
	f := setupRunCreateScope(t)
	var membershipReads int
	queries := f.db.Callback().Query()
	const hook = "run_options_variable_permission"
	// The first two membership reads authorize creating the run. Make the next read fail
	// so an extra variable permission check can be distinguished from those checks.
	if err := queries.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
		if tx.Statement.Table == "organization_members" {
			membershipReads++
			if membershipReads == 3 {
				_ = tx.AddError(errors.New("reading variable permission: unavailable"))
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := queries.Remove(hook); err != nil {
			t.Errorf("removing the permission read hook: %v", err)
		}
	})
	for _, tt := range []struct {
		name, attrs string
		want        int
	}{
		{"omitted", "", http.StatusCreated},
		{"empty", `{"variables":[]}`, http.StatusCreated},
		{"one variable", `{"variables":[{"key":"input","value":"42"}]}`, http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			membershipReads = 0
			rec := f.postRunBody(t, f.runDocument(tt.attrs))
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d (%s)", rec.Code, tt.want, rec.Body)
			}
		})
	}
}

func TestRunCreate_OptionsUseTheCallersPermissions(t *testing.T) {
	f := setupRunCreateScope(t)
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db),
		repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
	f.handler.authService.SetAPIKeyService(keys)
	router := gin.New()
	router.Use(middleware.AuthMiddleware(f.handler.authService), middleware.OrgResolutionWall(f.handler.orgResolver))
	router.POST("/api/v2/runs", f.handler.Create)
	ownerKey, ownerToken, err := keys.CreateUserToken(f.ownerID, "run-options-owner", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.APIKey{}, "id = ?", ownerKey.ID) })
	for _, tt := range []struct {
		level string
		want  int
	}{
		{level: "read", want: http.StatusForbidden},
		{level: "write", want: http.StatusCreated},
	} {
		key, token, err := keys.CreateAPIKey(f.ownerID, "run-options-"+tt.level, []string{"project:" + f.projectA.String() + ":" + tt.level}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(&models.APIKey{}, "id = ?", key.ID) })
		t.Run(tt.level+" project key", func(t *testing.T) {
			testRunCreateOptionRequests(t, f, router, token, tt.want)
		})
	}
	t.Run("owner", func(t *testing.T) {
		testRunCreateOptionRequests(t, f, router, ownerToken, http.StatusCreated)
	})
}

func testRunCreateOptionRequests(t *testing.T, f *runCreateScopeFixture, router *gin.Engine, token string, want int) {
	t.Helper()
	for _, tt := range []struct {
		name       string
		attributes string
	}{
		{"plain", ""},
		{"target", `{"target-addrs":["terraform_data.item"]}`},
		{"replace", `{"replace-addrs":["terraform_data.item[0]"]}`},
		{"refresh-only", `{"refresh-only":true}`},
		{"skip refresh", `{"refresh":false}`},
		{"variables", `{"variables":[{"key":"input","value":"42"}]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := f.runCount(t)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", strings.NewReader(f.runDocument(tt.attributes)))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/vnd.api+json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("status = %d, want %d (%s)", rec.Code, want, rec.Body)
			}
			if want != http.StatusCreated && f.runCount(t) != before {
				t.Error("the refused request queued a run")
			}
		})
	}
}
