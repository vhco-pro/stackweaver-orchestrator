// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// #1290: a run created through POST /api/v2/runs without auto-apply takes its workspace's
// auto-apply setting, and one that sends auto-apply keeps it.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestRunCreate_AutoApply

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestRunCreate_AutoApplyFollowsTheWorkspaceUnlessSent(t *testing.T) {
	f := setupRunCreateScope(t)

	for _, tt := range []struct {
		workspace bool
		sent      *bool
		want      bool
		browser   bool
	}{
		{workspace: true, want: true},
		{},
		{workspace: true, sent: new(false)},
		{sent: new(true), want: true},
		{workspace: true, want: true, browser: true},
	} {
		name := fmt.Sprintf("workspace %t, sent %v", tt.workspace, tt.sent)
		if tt.sent != nil {
			name = fmt.Sprintf("workspace %t, sent %t", tt.workspace, *tt.sent)
		}
		if tt.browser {
			name = "workspace page uses the workspace policy"
		}
		t.Run(name, func(t *testing.T) {
			// A pending run of the same operation within ten seconds is answered as a duplicate.
			f.db.Where("workspace_id = ?", f.workspace).Delete(&models.Run{})
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspace).Update("auto_apply", tt.workspace).Error; err != nil {
				t.Fatal(err)
			}
			attributes := map[string]any{}
			if tt.sent != nil {
				attributes["auto-apply"] = *tt.sent
			}
			body, err := json.Marshal(map[string]any{"data": map[string]any{
				"type": "runs", "attributes": attributes,
				"relationships": map[string]any{"workspace": map[string]any{"data": map[string]any{"type": "workspaces", "id": f.workspace}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v2/runs", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/vnd.api+json")
			if tt.browser {
				req.Header.Set("X-Test-Auth-Method", "session")
			}
			w := httptest.NewRecorder()
			f.router.ServeHTTP(w, req)
			if w.Code != http.StatusCreated {
				t.Fatalf("creating the run = %d, want 201 (%s)", w.Code, w.Body.String())
			}

			var doc struct {
				Data struct {
					ID         string `json:"id"`
					Attributes struct {
						AutoApply bool `json:"auto-apply"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Data.Attributes.AutoApply != tt.want {
				t.Errorf("the response reports auto-apply %t, want %t", doc.Data.Attributes.AutoApply, tt.want)
			}
			var stored models.Run
			if err := f.db.First(&stored, "id = ?", doc.Data.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.AutoApply != tt.want {
				t.Errorf("the stored run has auto-apply %t, want %t", stored.AutoApply, tt.want)
			}
			if want := tt.sent != nil && *tt.sent; stored.AutoApplyExplicit != want {
				t.Errorf("the stored run has auto_apply_explicit %t, want %t", stored.AutoApplyExplicit, want)
			}
			if tt.browser && stored.Source != models.RunSourceUI {
				t.Errorf("the workspace page run has source %q, want %q", stored.Source, models.RunSourceUI)
			}
		})
	}
}
