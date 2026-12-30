// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// The three writes of a workspace store the tag bindings of the request with the rest of it, or
// nothing at all. Inject a value that PostgreSQL refuses at the insert, after request validation.
func TestWorkspaceWritesStoreTagBindings(t *testing.T) {
	f := setupWorkspaceNames(t)
	t.Cleanup(func() {
		f.db.Where("workspace_id IN (?)", f.db.Model(&models.Workspace{}).Select("id").Where("project_id = ?", f.p1)).Delete(&models.TagBinding{})
	})
	tags := repository.NewTagBindingRepository(f.db)
	send := func(method, path string, attributes, tagBindings map[string]any) *httptest.ResponseRecorder {
		data := map[string]any{"type": "workspaces", "attributes": attributes}
		if tagBindings != nil {
			members := []any{}
			for key, value := range tagBindings {
				members = append(members, map[string]any{"type": "tag-bindings", "attributes": map[string]any{"key": key, "value": value}})
			}
			data["relationships"] = map[string]any{"tag-bindings": map[string]any{"data": members}}
		}
		body, err := json.Marshal(map[string]any{"data": data})
		require.NoError(t, err)
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Test-User", f.owner.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}
	stored := func(id string) map[string]string {
		bindings, err := tags.ListByWorkspace(id)
		require.NoError(t, err)
		found := map[string]string{}
		for _, b := range bindings {
			found[b.Key] = b.Value
		}
		return found
	}
	const failInsert = "reject-at-insert"
	const hook = "test:reject_tag_binding_insert"
	callbacks := f.db.Callback().Create()
	require.NoError(t, callbacks.Before("gorm:create").Register(hook, func(tx *gorm.DB) {
		if rows, ok := tx.Statement.Dest.(*[]models.TagBinding); ok {
			for i := range *rows {
				if (*rows)[i].Value == failInsert {
					(*rows)[i].Value = "\x00"
				}
			}
		}
	}))
	t.Cleanup(func() { require.NoError(t, callbacks.Remove(hook)) })
	unstorable := map[string]any{"env": failInsert}
	collection := "/organizations/" + f.org.Name + "/workspaces"

	for name, path := range map[string]func(name, id string) string{
		"by name": func(name, _ string) string { return collection + "/" + name },
		"by ID":   func(_, id string) string { return "/workspaces/" + id },
	} {
		t.Run(name, func(t *testing.T) {
			wsName := "tags-" + strings.ReplaceAll(name, " ", "-")
			id := f.seed(t, f.org, f.p1, wsName)
			url := path(wsName, id)

			rec := send(http.MethodPatch, url, map[string]any{}, map[string]any{"env": "prod", "team": "core"})
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, map[string]string{"env": "prod", "team": "core"}, stored(id))

			rec = send(http.MethodPatch, url, map[string]any{"description": "kept tags"}, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, map[string]string{"env": "prod", "team": "core"}, stored(id))

			rec = send(http.MethodPatch, url, map[string]any{"description": "half stored"}, unstorable)
			require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			require.Equal(t, map[string]string{"env": "prod", "team": "core"}, stored(id))
			var ws models.Workspace
			require.NoError(t, f.db.Take(&ws, "id = ?", id).Error)
			require.Equal(t, "kept tags", ws.Description)

			rec = send(http.MethodPatch, url, map[string]any{}, map[string]any{})
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Empty(t, stored(id))
		})
	}

	t.Run("create", func(t *testing.T) {
		rec := send(http.MethodPost, collection, map[string]any{"name": "tags-refused", "project-id": f.p1}, unstorable)
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		var left int64
		require.NoError(t, f.db.Model(&models.Workspace{}).Where("project_id = ? AND name = ?", f.p1, "tags-refused").Count(&left).Error)
		require.Zero(t, left, "a create that fails leaves no workspace")

		rec = send(http.MethodPost, collection, map[string]any{"name": "tags-created", "project-id": f.p1}, map[string]any{"env": "dev"})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var doc struct{ Data struct{ ID string } }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
		require.Equal(t, map[string]string{"env": "dev"}, stored(doc.Data.ID))
	})
}
