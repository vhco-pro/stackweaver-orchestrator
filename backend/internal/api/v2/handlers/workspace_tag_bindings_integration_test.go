// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestWorkspaceTagPatchReturnsSavedBindingsWhenListFails(t *testing.T) {
	f := newProjectRoutesFixture(t)
	project := models.Project{OrganizationID: f.org.ID, Name: "tagged"}
	require.NoError(t, f.db.Create(&project).Error)
	workspace := models.Workspace{ProjectID: project.ID, Name: "tagged"}
	require.NoError(t, f.db.Create(&workspace).Error)
	t.Cleanup(func() {
		if err := f.db.Where("workspace_id = ?", workspace.ID).Delete(&models.TagBinding{}).Error; err != nil {
			t.Errorf("deleting workspace tags: %v", err)
		}
		if err := f.db.Where("id = ?", workspace.ID).Delete(&models.Workspace{}).Error; err != nil {
			t.Errorf("deleting workspace: %v", err)
		}
	})

	tags := repository.NewTagBindingRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	orgs := repository.NewOrganizationRepository(f.db)
	permissions := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects)
	h := NewTagBindingHandlerV2(tags, projects, repository.NewWorkspaceRepository(f.db), orgs,
		auth.NewService(repository.NewUserRepository(f.db)), permissions)
	f.router.PATCH("/workspaces/:id/tag-bindings", h.PatchWorkspaceTagBindings)
	f.router.GET("/workspaces/:id/tag-bindings", h.GetWorkspaceTagBindings)
	path := "/workspaces/" + workspace.ID + "/tag-bindings"
	call := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Test-User", f.manager.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}

	// The collection PATCH adds by key. Keep an untouched binding and update an existing
	// binding alongside the new one, so the response must contain the whole committed set.
	seed := call(http.MethodPatch, `{"data":[
		{"type":"tag-bindings","attributes":{"key":"existing","value":"keep"}},
		{"type":"tag-bindings","attributes":{"key":"env","value":"staging"}}
	]}`)
	require.Equal(t, http.StatusOK, seed.Code, seed.Body.String())
	initial, err := tags.ListByWorkspace(workspace.ID)
	require.NoError(t, err)
	require.Len(t, initial, 2)

	const callback = "test:refuse_tag_lists"
	queries := f.db.Callback().Query()
	creates := f.db.Callback().Create()
	wroteTags := false
	require.NoError(t, creates.After("gorm:create").Register(callback, func(tx *gorm.DB) {
		if tx.Statement.Table == "tag_bindings" {
			wroteTags = true
		}
	}))
	t.Cleanup(func() { require.NoError(t, creates.Remove(callback)) })
	require.NoError(t, queries.Before("gorm:query").Register(callback, func(tx *gorm.DB) {
		if wroteTags && tx.Statement.Table == "tag_bindings" {
			_ = tx.AddError(errors.New("listing tag bindings is temporarily unavailable"))
		}
	}))
	t.Cleanup(func() { require.NoError(t, queries.Remove(callback)) })
	patch := call(http.MethodPatch, `{"data":[
		{"type":"tag-bindings","attributes":{"key":"team","value":"core"}},
		{"type":"tag-bindings","attributes":{"key":"env","value":"prod"}}
	]}`)
	require.True(t, wroteTags)
	refused := call(http.MethodGet, "")
	wroteTags = false
	require.Equal(t, http.StatusInternalServerError, refused.Code, refused.Body.String())
	require.Equal(t, http.StatusOK, patch.Code, patch.Body.String())

	stored := call(http.MethodGet, "")
	require.Equal(t, http.StatusOK, stored.Code, stored.Body.String())
	require.Contains(t, stored.Body.String(), `"value":"prod"`)
	require.Contains(t, stored.Body.String(), `"value":"core"`)
	require.Contains(t, stored.Body.String(), `"value":"keep"`)
	bindings, err := tags.ListByWorkspace(workspace.ID)
	require.NoError(t, err)
	require.Len(t, bindings, 3)
	require.Equal(t, initial[0].ID, bindings[0].ID, "updating a binding keeps its ID")
	require.JSONEq(t, stored.Body.String(), patch.Body.String(), "PATCH should return the full saved list")
}
