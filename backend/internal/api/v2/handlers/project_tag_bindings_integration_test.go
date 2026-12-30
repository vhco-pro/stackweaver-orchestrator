// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func TestProjectUpdateByNameReplacesTagBindings(t *testing.T) {
	f := newProjectRoutesFixture(t)
	collection := "/organizations/" + f.org.Name + "/projects"
	call := func(method, path, body string, want int) []byte {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Test-User", f.manager.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: got %d %s, want %d", method, path, rec.Code, rec.Body.String(), want)
		}
		return rec.Body.Bytes()
	}
	created := call(http.MethodPost, collection, `{"data":{"type":"projects","attributes":{"name":"tagged"},"relationships":{"tag-bindings":{"data":[{"type":"tag-bindings","attributes":{"key":"old","value":"test"}}]}}}}`, http.StatusCreated)
	var project struct {
		Data struct{ ID string }
	}
	if err := json.Unmarshal(created, &project); err != nil || project.Data.ID == "" {
		t.Fatalf("reading created project: %s (%v)", created, err)
	}
	assertTags := func(wantKey string) {
		t.Helper()
		raw := call(http.MethodGet, "/projects/"+project.Data.ID+"?include=effective_tag_bindings", "", http.StatusOK)
		var doc struct {
			Included []struct {
				Type       string
				Attributes struct{ Key, Value string }
			}
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("decoding project tags: %v", err)
		}
		tags := doc.Included
		if wantKey == "" {
			if len(tags) != 0 {
				t.Fatalf("tags = %+v, want none", tags)
			}
		} else if len(tags) != 1 || tags[0].Type != "effective-tag-bindings" || tags[0].Attributes.Key != wantKey || tags[0].Attributes.Value != "test" {
			t.Fatalf("tags = %+v, want %s=test", tags, wantKey)
		}
	}
	path := collection + "/tagged"
	assertTags("old")
	call(http.MethodPatch, path, `{"data":{"type":"projects","relationships":{"tag-bindings":{"data":[{"type":"tag-bindings","attributes":{"key":"new","value":"test"}}]}}}}`, http.StatusOK)
	assertTags("new")
	call(http.MethodPatch, path, `{"data":{"type":"projects","attributes":{"description":"keep tags"}}}`, http.StatusOK)
	assertTags("new")
	call(http.MethodPatch, path, `{"data":{"type":"projects","relationships":{"tag-bindings":{"data":[]}}}}`, http.StatusOK)
	assertTags("")
}

// A project is written with its tags or not at all, even if the insert of a valid tag fails.
func TestProjectWriteFailsWithItsTagBindings(t *testing.T) {
	f := newProjectRoutesFixture(t)
	const refusedValue = "reject-in-storage"
	const hook = "test:reject-project-tag-insert"
	creates := f.db.Callback().Create()
	refused := 0
	if err := creates.Before("gorm:create").Register(hook, func(tx *gorm.DB) {
		rows, ok := tx.Statement.Dest.(*[]models.TagBinding)
		if ok && len(*rows) == 1 && (*rows)[0].Value == refusedValue {
			// Run the fault on the transaction that already wrote the project and cleared its tags.
			refused++
			_ = tx.AddError(tx.Session(&gorm.Session{NewDB: true}).Exec("SELECT 1 / 0").Error)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := creates.Remove(hook); err != nil {
			t.Error(err)
		}
	})

	collection := "/organizations/" + f.org.Name + "/projects"
	call := func(method, path, attributes, value string, want int) []byte {
		t.Helper()
		priorRefusals := refused
		body := `{"data":{"type":"projects","attributes":` + attributes + `,"relationships":{"tag-bindings":{"data":[{"type":"tag-bindings","attributes":{"key":"env","value":"` + value + `"}}]}}}}`
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Test-User", f.manager.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("%s %s: got %d %s, want %d", method, path, rec.Code, rec.Body.String(), want)
		}
		if value == refusedValue && refused != priorRefusals+1 {
			t.Errorf("%s %s: request did not reach the failing tag insert exactly once", method, path)
		}
		return rec.Body.Bytes()
	}

	call(http.MethodPost, collection, `{"name":"refused"}`, refusedValue, http.StatusInternalServerError)
	var left int64
	if err := f.db.Model(&models.Project{}).Where("organization_id = ? AND name = ?", f.org.ID, "refused").Count(&left).Error; err != nil || left != 0 {
		t.Errorf("a create that failed left %d project(s) (%v)", left, err)
	}

	var created struct{ Data struct{ ID string } }
	if err := json.Unmarshal(call(http.MethodPost, collection, `{"name":"stored"}`, "prod", http.StatusCreated), &created); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{collection + "/stored", "/projects/" + created.Data.ID} {
		call(http.MethodPatch, path, `{"description":"half stored"}`, refusedValue, http.StatusInternalServerError)
		var project models.Project
		if err := f.db.Take(&project, "id = ?", created.Data.ID).Error; err != nil {
			t.Fatal(err)
		}
		var tags []models.TagBinding
		if err := f.db.Find(&tags, "project_id = ?", created.Data.ID).Error; err != nil {
			t.Fatal(err)
		}
		if project.Description != "" || len(tags) != 1 || tags[0].Value != "prod" {
			t.Errorf("after a refused PATCH %s: description %q, tags %+v", path, project.Description, tags)
		}
	}
}
