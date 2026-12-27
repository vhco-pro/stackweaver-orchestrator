// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestWriteProjectOwnsDetail(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)

	writeProjectOwns(c, &repository.ProjectOwnsError{Kinds: []string{"workspaces", "Ansible credentials"}})

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusConflict)
	}
	var doc struct {
		Errors []struct {
			Status string `json:"status"`
			Title  string `json:"title"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding error response: %v", err)
	}
	if len(doc.Errors) != 1 {
		t.Fatalf("errors = %+v, want 1 error", doc.Errors)
	}
	detail := doc.Errors[0].Detail
	want := "The project still owns workspaces, Ansible credentials. Move those resources where supported, or delete them, before deleting the project."
	if detail != want {
		t.Errorf("detail = %q, want %q", detail, want)
	}
	if strings.Contains(detail, "Delete what it owns") {
		t.Errorf("detail %q still gives blanket delete advice", detail)
	}
}
