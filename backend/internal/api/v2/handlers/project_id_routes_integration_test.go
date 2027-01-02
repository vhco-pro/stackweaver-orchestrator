// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestProjectWithSlashUsesIDRoutes(t *testing.T) {
	f := newProjectRoutesFixture(t)
	recorder := &countingRecorder{}
	f.handler.SetRecorder(recorder)
	// The organization's first project is its default and cannot be deleted on its own, so the
	// project under test is a second one.
	if err := repository.NewProjectRepository(f.db).Create(&models.Project{OrganizationID: f.org.ID, Name: "first"}); err != nil {
		t.Fatalf("creating the organization's first project: %v", err)
	}
	collection := "/organizations/" + f.org.Name + "/projects"
	const name = "Platform/QA"
	status, created := f.do(t, f.manager, http.MethodPost, collection, map[string]any{"name": name})
	if status != http.StatusCreated {
		t.Fatalf("creating project: got %d %v, want 201", status, created)
	}
	data, _ := created["data"].(map[string]any)
	id, _ := data["id"].(string)
	if id == "" {
		t.Fatalf("reading the new project ID: %v", created)
	}

	call := func(method, path string, want int) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		req.Header.Set("X-Test-User", f.manager.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: got %d %s, want %d", method, path, rec.Code, rec.Body, want)
		}
	}
	call(http.MethodGet, collection+"/"+url.PathEscape(name), http.StatusNotFound)

	path := "/projects/" + id
	status, read := f.do(t, f.manager, http.MethodGet, path, nil)
	if status != http.StatusOK || projectAttributes(t, read)["name"] != name {
		t.Fatalf("reading the created project by ID: got %d %v, want %q", status, read, name)
	}
	const renamed = "Platform/Test"
	const description = "Integration tests"
	status, updated := f.do(t, f.manager, http.MethodPatch, path, map[string]any{
		"name": renamed, "description": description,
		"tofu-run-image-id": "", "ansible-run-image-id": "", "identity-binding-id": "",
	})
	if status != http.StatusOK || projectAttributes(t, updated)["name"] != renamed {
		t.Fatalf("renaming project by ID: got %d %v, want %q", status, updated, renamed)
	}
	if len(recorder.events) != 2 || recorder.events[1].Action != "update" {
		t.Fatalf("audit events = %+v, want a create followed by an update", recorder.events)
	}
	if details := recorder.events[1].Details; details["name"] != renamed || details["description"] != description {
		t.Errorf("update audit details = %v, want the saved name and description", details)
	}
	status, read = f.do(t, f.manager, http.MethodGet, path, nil)
	if status != http.StatusOK || projectAttributes(t, read)["name"] != renamed {
		t.Fatalf("reading the renamed project by ID: got %d %v, want %q", status, read, renamed)
	}
	call(http.MethodDelete, path, http.StatusNoContent)
	call(http.MethodGet, path, http.StatusNotFound)
}
