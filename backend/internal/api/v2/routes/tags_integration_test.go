// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func tagClient(t *testing.T, f workspaceListFixture) *tfe.Client {
	t.Helper()
	server := httptest.NewServer(f.router)
	t.Cleanup(server.Close)
	client, err := tfe.NewClient(&tfe.Config{Address: server.URL, Token: f.token, RetryServerErrors: false})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestWorkspaceFlatTagsGoTFE(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "default"}
	createWorkspaceSearchRow(t, f.db, project)
	client := tagClient(t, f)
	ctx := t.Context()

	t.Run("create", func(t *testing.T) {
		ws, err := client.Workspaces.Create(ctx, f.org.Name, tfe.WorkspaceCreateOptions{
			Name: tfe.String("with-flat-tags"), Project: &tfe.Project{ID: project.ID.String()},
			Tags: []*tfe.Tag{{Name: "bootstrap"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(&models.Workspace{ID: ws.ID}).Error; err != nil {
				t.Error(err)
			}
		})
		if !slices.Equal(ws.TagNames, []string{"bootstrap"}) {
			t.Fatalf("created workspace tag names = %v, want [bootstrap]", ws.TagNames)
		}
		updated, err := client.Workspaces.UpdateByID(ctx, ws.ID, tfe.WorkspaceUpdateOptions{
			TagBindings: []*tfe.TagBinding{{Key: "bootstrap", Value: "yes"}},
		})
		require.NoError(t, err)
		require.Equal(t, []string{"bootstrap"}, updated.TagNames)
	})

	ws := &models.Workspace{ProjectID: project.ID, Name: "legacy"}
	createWorkspaceSearchRow(t, f.db, ws)
	flat := &models.TagBinding{WorkspaceID: &ws.ID, Key: "keep", Value: ""}
	createWorkspaceSearchRow(t, f.db, &models.TagBinding{WorkspaceID: &ws.ID, Key: "team", Value: "platform"})
	createWorkspaceSearchRow(t, f.db, flat)

	t.Run("add and remove by name", func(t *testing.T) {
		ws := &models.Workspace{ProjectID: project.ID, Name: "add-remove"}
		createWorkspaceSearchRow(t, f.db, ws)
		valued := &models.TagBinding{WorkspaceID: &ws.ID, Key: "team", Value: "platform"}
		createWorkspaceSearchRow(t, f.db, valued)
		createWorkspaceSearchRow(t, f.db, &models.TagBinding{WorkspaceID: &ws.ID, Key: "keep"})
		names := []*tfe.Tag{{Name: "app"}, {Name: "team"}}
		for range 2 {
			if err := client.Workspaces.AddTags(ctx, ws.ID, tfe.WorkspaceAddTagsOptions{Tags: names}); err != nil {
				t.Fatalf("adding tags: %v", err)
			}
		}
		got, err := client.Workspaces.ReadByID(ctx, ws.ID)
		if err != nil || !slices.Equal(got.TagNames, []string{"app", "keep", "team"}) {
			t.Fatalf("reading added tags: workspace %+v, error %v", got, err)
		}
		list, err := client.Workspaces.List(ctx, f.org.Name, &tfe.WorkspaceListOptions{Tags: "app"})
		if err != nil || len(list.Items) != 1 || list.Items[0].ID != ws.ID || !slices.Contains(list.Items[0].TagNames, "app") {
			t.Fatalf("searching added tag: list %+v, error %v", list, err)
		}
		if err := client.Workspaces.RemoveTags(ctx, ws.ID, tfe.WorkspaceRemoveTagsOptions{Tags: names}); err != nil {
			t.Fatalf("removing tags by name: %v", err)
		}
		got, err = client.Workspaces.ReadByID(ctx, ws.ID)
		if err != nil || !slices.Equal(got.TagNames, []string{"keep"}) {
			t.Fatalf("reading after removal: workspace %+v, error %v", got, err)
		}
		bindings, err := client.Workspaces.ListTagBindings(ctx, ws.ID)
		if err != nil || len(bindings) != 2 || bindings[1].ID != valued.ID || bindings[1].Value != "platform" {
			t.Fatalf("checking retained bindings: %v, error %v", bindings, err)
		}
	})

	t.Run("replacement preserves flat tags", func(t *testing.T) {
		ws := &models.Workspace{ProjectID: project.ID, Name: "replacement"}
		createWorkspaceSearchRow(t, f.db, ws)
		createWorkspaceSearchRow(t, f.db, &models.TagBinding{WorkspaceID: &ws.ID, Key: "team", Value: "platform"})
		names := []*tfe.Tag{{Name: "app"}, {Name: "team"}}
		require.NoError(t, client.Workspaces.AddTags(ctx, ws.ID, tfe.WorkspaceAddTagsOptions{Tags: names}))
		_, err := client.Workspaces.UpdateByID(ctx, ws.ID, tfe.WorkspaceUpdateOptions{
			TagBindings: []*tfe.TagBinding{{Key: "team", Value: "engineering"}, {Key: "keep"}},
		})
		require.NoError(t, err)
		got, err := client.Workspaces.ReadByID(ctx, ws.ID)
		require.NoError(t, err)
		require.Equal(t, []string{"app", "keep", "team"}, got.TagNames)
		list, err := client.Workspaces.List(ctx, f.org.Name, &tfe.WorkspaceListOptions{Tags: "app"})
		require.NoError(t, err)
		require.Len(t, list.Items, 1)
		require.Equal(t, ws.ID, list.Items[0].ID)
		require.NoError(t, client.Workspaces.RemoveTags(ctx, ws.ID, tfe.WorkspaceRemoveTagsOptions{Tags: names}))
		got, err = client.Workspaces.ReadByID(ctx, ws.ID)
		require.NoError(t, err)
		require.Equal(t, []string{"keep"}, got.TagNames)
		bindings, err := client.Workspaces.ListTagBindings(ctx, ws.ID)
		require.NoError(t, err)
		require.Len(t, bindings, 2)
		require.Equal(t, "team", bindings[1].Key)
		require.Equal(t, "engineering", bindings[1].Value)
	})

	t.Run("search stored names", func(t *testing.T) {
		if err := f.db.Model(ws).UpdateColumn("tag_names", `["legacy-only","team"]`).Error; err != nil {
			t.Fatal(err)
		}
		for _, opts := range []tfe.WorkspaceListOptions{
			{Tags: "legacy-only"},
			{TagBindings: []*tfe.TagBinding{{Key: "legacy-only"}}},
		} {
			list, err := client.Workspaces.List(t.Context(), f.org.Name, &opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(list.Items) != 1 || list.Items[0].ID != ws.ID {
				t.Errorf("search %+v returned %d workspaces, want the workspace with the stored name", opts, len(list.Items))
			}
		}
		list, err := client.Workspaces.List(t.Context(), f.org.Name, &tfe.WorkspaceListOptions{ExcludeTags: "legacy-only"})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range list.Items {
			if item.ID == ws.ID {
				t.Error("excluding the stored name still returned its workspace")
			}
		}
	})

	t.Run("listed ID survives binding replacement", func(t *testing.T) {
		ws := &models.Workspace{ProjectID: project.ID, Name: "stable-id", TagNames: `["team"]`}
		createWorkspaceSearchRow(t, f.db, ws)
		createWorkspaceSearchRow(t, f.db, &models.TagBinding{WorkspaceID: &ws.ID, Key: "team"})
		list, err := client.Workspaces.ListTags(ctx, ws.ID, nil)
		require.NoError(t, err)
		require.Len(t, list.Items, 1)
		require.Equal(t, "team", list.Items[0].Name)

		updated, err := client.Workspaces.UpdateByID(ctx, ws.ID, tfe.WorkspaceUpdateOptions{
			TagBindings: []*tfe.TagBinding{{Key: "team", Value: "platform"}},
		})
		require.NoError(t, err)
		require.Equal(t, []string{"team"}, updated.TagNames)
		require.NoError(t, client.Workspaces.RemoveTags(ctx, ws.ID, tfe.WorkspaceRemoveTagsOptions{
			Tags: []*tfe.Tag{{ID: list.Items[0].ID}},
		}))
		got, err := client.Workspaces.ReadByID(ctx, ws.ID)
		require.NoError(t, err)
		require.Empty(t, got.TagNames)
		bindings, err := client.Workspaces.ListTagBindings(ctx, ws.ID)
		require.NoError(t, err)
		require.Len(t, bindings, 1)
		require.Equal(t, "team", bindings[0].Key)
		require.Equal(t, "platform", bindings[0].Value)
	})

	t.Run("stored ID round trip", func(t *testing.T) {
		if err := f.db.Model(ws).UpdateColumn("tag_names", `["`+flat.ID+`","keep"]`).Error; err != nil {
			t.Fatal(err)
		}
		list, err := client.Workspaces.ListTags(ctx, ws.ID, &tfe.WorkspaceTagListOptions{
			Query: &flat.ID, ListOptions: tfe.ListOptions{PageSize: 1},
		})
		if err != nil {
			t.Fatalf("listing stored tags: %v", err)
		}
		if list.Pagination == nil || list.TotalCount != 1 || len(list.Items) != 1 || list.Items[0].Name != flat.ID {
			t.Fatalf("filtered tag list = %+v, want only stored tag %q", list, flat.ID)
		}
		storedID := list.Items[0].ID
		if storedID == "" || storedID == flat.ID {
			t.Fatalf("stored tag ID %q collides with binding ID %q", storedID, flat.ID)
		}
		for _, id := range []string{storedID, flat.ID} {
			for range 2 {
				if err := client.Workspaces.RemoveTags(ctx, ws.ID, tfe.WorkspaceRemoveTagsOptions{Tags: []*tfe.Tag{{ID: id}}}); err != nil {
					t.Fatalf("removing tag by listed ID %q: %v", id, err)
				}
			}
			got, err := client.Workspaces.ReadByID(ctx, ws.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"keep"}
			if id == flat.ID {
				want = nil
			}
			if !slices.Equal(got.TagNames, want) {
				t.Fatalf("after deleting %q, tag names = %v, want %v", id, got.TagNames, want)
			}
		}
	})
}

func TestWorkspaceTagListUsesMoveSnapshot(t *testing.T) {
	f := newWorkspaceListFixture(t)
	db := f.db
	var owner models.OrganizationMember
	require.NoError(t, db.First(&owner, "organization_id = ?", f.org.ID).Error)
	source := &models.Project{OrganizationID: f.org.ID, Name: "source"}
	target := &models.Project{OrganizationID: f.org.ID, Name: "target"}
	createWorkspaceSearchRow(t, db, source)
	createWorkspaceSearchRow(t, db, target)
	createWorkspaceSearchRow(t, db, &models.TagBinding{ProjectID: &source.ID, Key: "source-inherited"})
	createWorkspaceSearchRow(t, db, &models.TagBinding{ProjectID: &target.ID, Key: "target-inherited"})
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	key, secret, err := keys.CreateAPIKey(owner.UserID, "source-reader", []string{"project:" + source.ID.String() + ":read"}, nil)
	reader := workspaceSearchToken(t, db, key, secret, err)
	key, secret, err = keys.CreateAPIKey(owner.UserID, "source-admin", []string{"project:" + source.ID.String() + ":admin"}, nil)
	writer := workspaceSearchToken(t, db, key, secret, err)

	for _, tc := range []struct {
		name, method, suffix, token, body, want string
	}{
		{name: "flat list", method: http.MethodGet, suffix: "/relationships/tags", token: reader, want: "source-tag"},
		{name: "workspace by ID", method: http.MethodGet, token: reader, want: "source-tag"},
		{name: "workspace by name", method: http.MethodGet, token: reader, want: "source-tag"},
		{name: "included bindings", method: http.MethodGet, suffix: "?include=effective-tag-bindings", token: reader, want: "source-inherited"},
		{name: "direct bindings", method: http.MethodGet, suffix: "/tag-bindings", token: reader, want: "source-tag"},
		{name: "effective bindings", method: http.MethodGet, suffix: "/effective-tag-bindings", token: reader, want: "source-inherited"},
		{
			name: "binding patch", method: http.MethodPatch, suffix: "/tag-bindings", token: writer, want: "added-tag",
			body: `{"data":[{"type":"tag-bindings","attributes":{"key":"added-tag","value":"on"}}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := &models.Workspace{ProjectID: source.ID, Name: strings.ReplaceAll(tc.name, " ", "-")}
			createWorkspaceSearchRow(t, db, ws)
			createWorkspaceSearchRow(t, db, &models.TagBinding{WorkspaceID: &ws.ID, Key: "source-tag"})
			t.Cleanup(func() {
				require.NoError(t, db.Where("workspace_id = ?", ws.ID).Delete(&models.TagBinding{}).Error)
			})
			path := "/api/v2/workspaces/" + ws.ID
			requestPath := path + tc.suffix
			if tc.name == "workspace by name" {
				requestPath = "/api/v2/organizations/" + f.org.Name + "/workspaces/" + ws.Name
			}
			move := func() {
				body := `{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":"` + target.ID.String() +
					`"}},"tag-bindings":{"data":[{"type":"tag-bindings","attributes":{"key":"target-tag","value":""}}]}}}}`
				rec := workspaceTagRequest(t, f.router, http.MethodPatch, path, f.token, body)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			}

			// Try the move just before the tag read. A PATCH holding the mutation guard must
			// finish its read before the move can commit.
			queries := db.Callback().Query()
			const hook = "test:move_workspace_before_tag_read"
			var attempted, locked bool
			require.NoError(t, queries.Before("gorm:query").Register(hook, func(tx *gorm.DB) {
				readingTags := tx.Statement.Table == "tag_bindings"
				if tc.suffix == "/effective-tag-bindings" {
					readingTags = tx.Statement.Table == "workspaces" && slices.Equal(tx.Statement.Selects, []string{"id", "project_id"})
				}
				if attempted || !readingTags {
					return
				}
				attempted = true
				if tc.method == http.MethodPatch {
					var unlocked bool
					require.NoError(t, db.Raw("SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0))", ws.ID).Scan(&unlocked).Error)
					locked = !unlocked
				}
				if !locked {
					move()
				}
			}))
			t.Cleanup(func() { require.NoError(t, queries.Remove(hook)) })

			rec := workspaceTagRequest(t, f.router, tc.method, requestPath, tc.token, tc.body)
			require.True(t, attempted, "the race must reach the tag read")
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.NotContains(t, rec.Body.String(), "target-tag")
			require.NotContains(t, rec.Body.String(), "target-inherited")
			require.NotContains(t, rec.Body.String(), target.ID.String())
			require.Contains(t, rec.Body.String(), "source-tag")
			require.Contains(t, rec.Body.String(), tc.want)
			if tc.method == http.MethodPatch {
				require.True(t, locked, "the response read must hold the mutation guard")
				move()
			}
			rec = workspaceSearchGet(t, f.router, requestPath, reader)
			require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, rec.Code, rec.Body.String())
			rec = workspaceSearchGet(t, f.router, requestPath, f.token)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), "target-tag")
		})
	}
}

func workspaceTagRequest(t *testing.T, router http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestWorkspaceFlatTagNameValidation(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "default"}
	createWorkspaceSearchRow(t, f.db, project)
	ws := &models.Workspace{ProjectID: project.ID, Name: "existing", TagNames: `["keep"]`}
	createWorkspaceSearchRow(t, f.db, ws)
	path := "/api/v2/organizations/" + f.org.Name + "/workspaces"

	t.Run("create", func(t *testing.T) {
		body := `{"data":{"type":"workspaces","attributes":{"name":"mixed","tag-names":["bad\u0000name"]},` +
			`"relationships":{"project":{"data":{"type":"projects","id":"` + project.ID.String() +
			`"}},"tags":{"data":[{"type":"tags","attributes":{"name":"valid"}}]}}}}`
		rec := workspaceTagRequest(t, f.router, http.MethodPost, path, f.token, body)
		t.Cleanup(func() {
			require.NoError(t, f.db.Where("project_id = ? AND name = ?", project.ID, "mixed").Delete(&models.Workspace{}).Error)
		})
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), `"pointer":"/data/attributes/tag-names"`)
		var count int64
		require.NoError(t, f.db.Model(&models.Workspace{}).Where("project_id = ? AND name = ?", project.ID, "mixed").Count(&count).Error)
		require.Zero(t, count)
	})
	for _, updatePath := range []string{"/api/v2/workspaces/" + ws.ID, path + "/" + ws.Name} {
		t.Run(updatePath, func(t *testing.T) {
			body := `{"data":{"type":"workspaces","attributes":{"tag-names":["valid","bad\u0000name"]}}}`
			rec := workspaceTagRequest(t, f.router, http.MethodPatch, updatePath, f.token, body)
			require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), `"pointer":"/data/attributes/tag-names"`)
			rec = workspaceSearchGet(t, f.router, updatePath, f.token)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), `"tag-names":["keep"]`)
		})
	}
}

func TestTagBindingWritesGoTFE(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "default"}
	createWorkspaceSearchRow(t, f.db, project)
	ws := &models.Workspace{ProjectID: project.ID, Name: "bindings"}
	createWorkspaceSearchRow(t, f.db, ws)
	for _, b := range []*models.TagBinding{
		{ProjectID: &project.ID, Key: "keep", Value: "inherited"},
		{ProjectID: &project.ID, Key: "change", Value: "before"},
		{WorkspaceID: &ws.ID, Key: "own", Value: "keep"},
		{WorkspaceID: &ws.ID, Key: "change", Value: "before"},
	} {
		createWorkspaceSearchRow(t, f.db, b)
	}
	client := tagClient(t, f)
	ctx := t.Context()

	for _, target := range []struct{ resource, id string }{
		{"workspaces", ws.ID},
		{"projects", project.ID.String()},
	} {
		t.Run(target.resource+" reject malformed upserts", func(t *testing.T) {
			path := "/api/v2/" + target.resource + "/" + target.id + "/tag-bindings"
			for _, body := range []string{`{}`, `{"data":null}`, `{"data":[{"type":"tag-bindings","attributes":{"key":""}}]}`} {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path, strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+f.token)
				req.Header.Set("Content-Type", "application/vnd.api+json")
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				require.Equal(t, http.StatusUnprocessableEntity, rec.Code, "request %s: %s", body, rec.Body)
			}
		})
	}

	t.Run("workspace upsert", func(t *testing.T) {
		got, err := client.Workspaces.AddTagBindings(ctx, ws.ID, tfe.WorkspaceAddTagBindingsOptions{
			TagBindings: []*tfe.TagBinding{{Key: "change", Value: "after"}},
		})
		if err != nil || len(got) != 2 || got[0].Value != "after" || got[1].Key != "own" {
			t.Fatalf("workspace additive write returned %v, error %v", got, err)
		}
	})
	t.Run("workspace clear", func(t *testing.T) {
		if err := client.Workspaces.DeleteAllTagBindings(ctx, ws.ID); err != nil {
			t.Fatalf("clearing workspace tag bindings: %v", err)
		}
		got, err := client.Workspaces.ListTagBindings(ctx, ws.ID)
		if err != nil || len(got) != 0 {
			t.Fatalf("workspace bindings after clearing = %d, error %v", len(got), err)
		}
	})
	t.Run("project upsert", func(t *testing.T) {
		got, err := client.Projects.AddTagBindings(ctx, project.ID.String(), tfe.ProjectAddTagBindingsOptions{
			TagBindings: []*tfe.TagBinding{{Key: "change", Value: "after"}},
		})
		if err != nil || len(got) != 2 || got[0].Value != "after" || got[1].Key != "keep" {
			t.Fatalf("project additive write returned %v, error %v", got, err)
		}
	})
	t.Run("project clear", func(t *testing.T) {
		if err := client.Projects.DeleteAllTagBindings(ctx, project.ID.String()); err != nil {
			t.Fatalf("clearing project tag bindings: %v", err)
		}
		got, err := client.Projects.ListTagBindings(ctx, project.ID.String())
		if err != nil || len(got) != 0 {
			t.Fatalf("project bindings after clearing = %d, error %v", len(got), err)
		}
	})
}

func TestInheritedTagBindingGoTFE(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "default"}
	createWorkspaceSearchRow(t, f.db, project)
	ws := &models.Workspace{ProjectID: project.ID, Name: "bindings"}
	createWorkspaceSearchRow(t, f.db, ws)
	createWorkspaceSearchRow(t, f.db, &models.TagBinding{ProjectID: &project.ID, Key: "inherited", Value: "yes"})
	createWorkspaceSearchRow(t, f.db, &models.TagBinding{WorkspaceID: &ws.ID, Key: "own", Value: "yes"})
	client := tagClient(t, f)
	check := func(t *testing.T, bindings []*tfe.EffectiveTagBinding, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if len(bindings) != 2 {
			t.Fatalf("got %d effective bindings, want 2", len(bindings))
		}
		for _, b := range bindings {
			link, _ := b.Links["inherited-from"].(string)
			if b.Key == "inherited" && !strings.HasSuffix(link, "/projects/"+project.ID.String()) || b.Key == "own" && link != "" {
				t.Errorf("binding %q has inherited-from link %q", b.Key, link)
			}
		}
	}
	t.Run("provider relationship", func(t *testing.T) {
		rec := workspaceSearchGet(t, f.router, "/api/v2/workspaces/"+ws.ID+"/effective-tag-bindings", f.token)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var doc struct {
			Data []struct {
				Attributes    struct{ Key string }
				Relationships map[string]struct {
					Data  struct{ ID, Type string }
					Links struct{ Related string }
				}
			}
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
		require.Len(t, doc.Data, 2)
		require.Equal(t, "inherited", doc.Data[0].Attributes.Key)
		origin := doc.Data[0].Relationships["inherited-from"]
		require.Equal(t, "projects", origin.Data.Type)
		require.Equal(t, project.ID.String(), origin.Data.ID)
		require.Equal(t, "/api/v2/projects/"+project.ID.String(), origin.Links.Related)
		require.Equal(t, "own", doc.Data[1].Attributes.Key)
		require.NotContains(t, doc.Data[1].Relationships, "inherited-from")
	})

	t.Run("endpoint", func(t *testing.T) {
		bindings, err := client.Workspaces.ListEffectiveTagBindings(t.Context(), ws.ID)
		check(t, bindings, err)
	})
	t.Run("include", func(t *testing.T) {
		got, err := client.Workspaces.ReadByIDWithOptions(t.Context(), ws.ID, &tfe.WorkspaceReadOptions{
			Include: []tfe.WSIncludeOpt{tfe.WSEffectiveTagBindings},
		})
		if err != nil {
			t.Fatal(err)
		}
		check(t, got.EffectiveTagBindings, nil)
	})
	t.Run("list include", func(t *testing.T) {
		got, err := client.Workspaces.List(t.Context(), f.org.Name, &tfe.WorkspaceListOptions{
			Include: []tfe.WSIncludeOpt{tfe.WSEffectiveTagBindings},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Items) != 1 || got.Items[0].ID != ws.ID {
			t.Fatalf("listed %d workspaces, want only %q", len(got.Items), ws.ID)
		}
		check(t, got.Items[0].EffectiveTagBindings, nil)
	})
}

func TestProjectTagBindingRelationship(t *testing.T) {
	f := newWorkspaceListFixture(t)
	for _, tc := range []struct {
		method string
		body   string
		status int
		want   string
	}{
		{http.MethodGet, "", http.StatusOK, "keep"},
		{http.MethodPost, `{"data":[{"type":"tag-bindings","attributes":{"key":"add","value":"yes"}}]}`, http.StatusNoContent, "add,keep"},
		{http.MethodPatch, `{"data":[{"type":"tag-bindings","attributes":{"key":"add","value":"yes"}}]}`, http.StatusNoContent, "add"},
		{http.MethodPatch, `{"data":[]}`, http.StatusNoContent, ""},
		{http.MethodPatch, `{}`, http.StatusUnprocessableEntity, "keep"},
	} {
		t.Run(tc.method+tc.want, func(t *testing.T) {
			project := &models.Project{OrganizationID: f.org.ID, Name: "project-" + tc.method + strings.ReplaceAll(tc.want, ",", "-")}
			createWorkspaceSearchRow(t, f.db, project)
			createWorkspaceSearchRow(t, f.db, &models.TagBinding{ProjectID: &project.ID, Key: "keep", Value: "yes"})
			path := "/api/v2/projects/" + project.ID.String() + "/relationships/tag-bindings"
			req := httptest.NewRequestWithContext(t.Context(), tc.method, path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+f.token)
			req.Header.Set("Content-Type", "application/vnd.api+json")
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if tc.method == http.MethodGet && !strings.Contains(rec.Body.String(), `"key":"keep"`) {
				t.Fatalf("relationship listing = %s", rec.Body)
			}
			var keys []string
			if err := f.db.Model(&models.TagBinding{}).Where("project_id = ?", project.ID).Order("key").Pluck("key", &keys).Error; err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(keys, ","); got != tc.want {
				t.Fatalf("stored keys = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWorkspaceTagBindingSettingsRejectsEmptyKey(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "default"}
	createWorkspaceSearchRow(t, f.db, project)
	ws := &models.Workspace{ProjectID: project.ID, Name: "bindings"}
	createWorkspaceSearchRow(t, f.db, ws)
	createWorkspaceSearchRow(t, f.db, &models.TagBinding{WorkspaceID: &ws.ID, Key: "env", Value: "prod"})

	collection := "/api/v2/organizations/" + f.org.Name + "/workspaces"
	for _, tc := range []struct{ name, method, path, attrs string }{
		{"create", http.MethodPost, collection, `"name":"invalid"`},
		{"update by name", http.MethodPatch, collection + "/" + ws.Name, `"description":"edited"`},
		{"update by ID", http.MethodPatch, "/api/v2/workspaces/" + ws.ID, `"description":"edited"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			projectRef := ""
			if tc.method == http.MethodPost {
				projectRef = `"project":{"data":{"type":"projects","id":"` + project.ID.String() + `"}},`
			}
			body := `{"data":{"type":"workspaces","attributes":{` + tc.attrs + `},"relationships":{` + projectRef + `"tag-bindings":{"data":[{"type":"tag-bindings","attributes":{"key":"","value":"prod"}}]}}}}`
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+f.token)
			req.Header.Set("Content-Type", "application/vnd.api+json")
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("writing workspace = %d, want 422: %s", rec.Code, rec.Body)
			}
			var workspaces []models.Workspace
			require.NoError(t, f.db.Find(&workspaces, "project_id = ?", project.ID).Error)
			for _, stored := range workspaces {
				if stored.ID != ws.ID {
					t.Cleanup(func() { require.NoError(t, f.db.Unscoped().Delete(&stored).Error) })
				}
			}
			require.Len(t, workspaces, 1)
			require.Empty(t, workspaces[0].Description)
			var tags []models.TagBinding
			require.NoError(t, f.db.Find(&tags, "workspace_id = ?", ws.ID).Error)
			require.Len(t, tags, 1)
			require.Equal(t, "env", tags[0].Key)
			require.Equal(t, "prod", tags[0].Value)
		})
	}
}

func TestTagBindingSettingsUpdateKeepsTagsWithoutData(t *testing.T) {
	f := newWorkspaceListFixture(t)
	project := &models.Project{OrganizationID: f.org.ID, Name: "default"}
	createWorkspaceSearchRow(t, f.db, project)
	ws := &models.Workspace{ProjectID: project.ID, Name: "bindings"}
	createWorkspaceSearchRow(t, f.db, ws)

	for _, tc := range []struct {
		resource, id, column string
		binding              models.TagBinding
	}{
		{"projects", project.ID.String(), "project_id", models.TagBinding{ProjectID: &project.ID, Key: "project", Value: "keep"}},
		{"workspaces", ws.ID, "workspace_id", models.TagBinding{WorkspaceID: &ws.ID, Key: "workspace", Value: "keep"}},
	} {
		t.Run(tc.resource, func(t *testing.T) {
			createWorkspaceSearchRow(t, f.db, &tc.binding)
			body := `{"data":{"type":"` + tc.resource + `","attributes":{"description":"changed"},"relationships":{"tag-bindings":{"links":{"related":"tag-bindings"}}}}}`
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/api/v2/"+tc.resource+"/"+tc.id, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+f.token)
			req.Header.Set("Content-Type", "application/vnd.api+json")
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("editing settings returned %d: %s", rec.Code, rec.Body)
			}
			var keys []string
			if err := f.db.Model(&models.TagBinding{}).Where(tc.column+" = ?", tc.id).Pluck("key", &keys).Error; err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(keys, []string{tc.binding.Key}) {
				t.Fatalf("settings update with no binding data left %v, want [%s]", keys, tc.binding.Key)
			}
		})
	}
}
