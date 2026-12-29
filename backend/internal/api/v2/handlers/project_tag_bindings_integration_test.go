// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
