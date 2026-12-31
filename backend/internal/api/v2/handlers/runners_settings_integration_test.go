// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func TestRunnerUpdate_PreservesConcurrentDescription(t *testing.T) {
	f := setupRunnerDeleteFixture(t)
	router := platformAdminRouter()
	router.PATCH("/api/v2/runners/:id", f.handler.Update)
	path := "/api/v2/runners/" + f.runner.ID.String()

	// Commit the description edit after the label edit has loaded the launcher and
	// before it writes. Both requests use the real handler and database.
	const name = "test:overlapping-launcher-edits"
	callbacks := f.db.Callback().Update()
	overlapped := false
	if err := callbacks.Before("gorm:update").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table != "runners" || overlapped {
			return
		}
		overlapped = true
		rec := platformAdminCall(t, router, http.MethodPatch, path, browserAs(f.owner),
			`{"data":{"type":"runners","attributes":{"description":"Edge workloads"}}}`)
		if rec.Code != http.StatusOK {
			t.Errorf("description PATCH = %d %s, want 200", rec.Code, rec.Body.String())
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := callbacks.Remove(name); err != nil {
			t.Error(err)
		}
	})

	rec := platformAdminCall(t, router, http.MethodPatch, path, browserAs(f.owner),
		`{"data":{"type":"runners","attributes":{"labels":["edge"]}}}`)
	if rec.Code != http.StatusOK || !overlapped {
		t.Fatalf("label PATCH = %d %s, overlapping write = %t", rec.Code, rec.Body.String(), overlapped)
	}

	var saved models.Runner
	if err := f.db.First(&saved, "id = ?", f.runner.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Description != "Edge workloads" || !slices.Equal(saved.Labels, []string{"edge"}) {
		t.Fatalf("stored launcher has description %q and labels %v, want %q and [edge]", saved.Description, saved.Labels, "Edge workloads")
	}

	var reply struct {
		Data struct {
			Attributes RunnerAttributes `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if attrs := reply.Data.Attributes; attrs.Description != saved.Description || !slices.Equal(attrs.Labels, saved.Labels) {
		t.Fatalf("label PATCH answered with description %q and labels %v, want the stored settings", attrs.Description, attrs.Labels)
	}
}
