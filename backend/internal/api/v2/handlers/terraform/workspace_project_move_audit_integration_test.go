// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"gorm.io/gorm"
)

type refusingMoveRecorder struct {
	coreaudit.Recorder
	called bool
}

func (r *refusingMoveRecorder) WithTx(*gorm.DB) coreaudit.Recorder { return r }

func (r *refusingMoveRecorder) Record(_ context.Context, _ coreaudit.Event) error {
	r.called = true
	return errors.New("injected audit refusal")
}

func TestWorkspaceProjectMoveAudit(t *testing.T) {
	for _, byName := range []bool{false, true} {
		name := "by ID"
		if byName {
			name = "by name"
		}
		t.Run(name, func(t *testing.T) {
			f := setupForceUnlockFixture(t)
			var ws models.Workspace
			if err := f.db.Take(&ws, "id = ?", f.workspaceID).Error; err != nil {
				t.Fatal(err)
			}
			capacity, err := state.NewPublicationCapacity(
				state.PublicationBudget{MemoryBytes: 32 << 30, ScratchBytes: 2 << 30, Operations: 1},
				[]runnercontract.PublicationProfile{{Name: runnercontract.PublicationLarge, Qualification: "large-fixture"}},
				func(runnercontract.PublicationProfile) bool { return true },
			)
			if err != nil {
				t.Fatal(err)
			}
			f.handler.stateRecoveryService = &state.Service{}
			f.handler.stateRecoveryService.SetPublicationCapacity(capacity)
			dest := &models.Project{OrganizationID: f.org.ID, Name: "move-audit-destination"}
			if err := f.db.Create(dest).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Model(&models.Workspace{}).Where("id = ?", ws.ID).Update("project_id", ws.ProjectID).Error; err != nil {
					t.Error(err)
				}
				if err := f.db.Delete(dest).Error; err != nil {
					t.Error(err)
				}
			})
			set := &models.VariableSet{OrganizationID: f.org.ID, ProjectID: &ws.ProjectID, Name: "source only"}
			if err := f.db.Create(set).Error; err != nil {
				t.Fatal(err)
			}
			const canary = "source-variable-audit-canary"
			value := &models.VariableSetVariable{VariableSetID: set.ID, Key: "source_key", Value: canary}
			attachment := &models.VariableSetWorkspace{WorkspaceID: ws.ID, VariableSetID: set.ID}
			t.Cleanup(func() {
				if err := f.db.Delete(attachment).Error; err != nil {
					t.Error(err)
				}
				if err := f.db.Delete(value).Error; err != nil {
					t.Error(err)
				}
				if err := f.db.Delete(set).Error; err != nil {
					t.Error(err)
				}
			})
			if err := f.db.Create(value).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Create(attachment).Error; err != nil {
				t.Fatal(err)
			}

			key := &models.APIKey{ID: uuid.New(), Kind: models.APIKeyKindUser}
			router := gin.New()
			router.Use(func(c *gin.Context) {
				c.Set("user_id", f.users["owner"])
				c.Set("auth_method", "api_key")
				c.Set("api_key", key)
			})
			path := "/api/v2/workspaces/" + ws.ID
			route := "/api/v2/workspaces/:id"
			handler := f.handler.UpdateByID
			if byName {
				path = "/api/v2/organizations/" + f.org.Name + "/workspaces/" + ws.Name
				route = "/api/v2/organizations/:name/workspaces/:workspace_name"
				handler = f.handler.Update
			}
			router.PATCH(route, handler)
			move := func() *httptest.ResponseRecorder {
				body := fmt.Sprintf(`{"data":{"type":"workspaces","attributes":{"description":"moved","auto-apply":true,"vcs-repository":"example/next-repo","state-publication-profile":"large"},"relationships":{"project":{"data":{"type":"projects","id":%q}},"tag-bindings":{"data":[{"type":"tag-bindings","attributes":{"key":"move","value":"tag-value-audit-canary"}}]}}}}`, dest.ID)
				req := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(body))
				res := httptest.NewRecorder()
				router.ServeHTTP(res, req)
				return res
			}
			assertStored := func(project uuid.UUID, description, profile string, attachments, tags int64) {
				t.Helper()
				var stored models.Workspace
				if err := f.db.Take(&stored, "id = ?", ws.ID).Error; err != nil {
					t.Fatal(err)
				}
				if stored.ProjectID != project || stored.Description != description {
					t.Errorf("stored project %s and description %q, want %s and %q", stored.ProjectID, stored.Description, project, description)
				}
				if stored.StatePublicationProfile != profile {
					t.Errorf("stored state publication profile %q, want %q", stored.StatePublicationProfile, profile)
				}
				for _, count := range []struct {
					row  any
					want int64
				}{{attachment, attachments}, {&models.TagBinding{}, tags}} {
					var got int64
					if err := f.db.Model(count.row).Where("workspace_id = ?", ws.ID).Count(&got).Error; err != nil || got != count.want {
						t.Errorf("counting %T: got %d and %v, want %d", count.row, got, err, count.want)
					}
				}
			}
			t.Cleanup(func() {
				if err := f.db.Where("workspace_id = ?", ws.ID).Delete(&models.TagBinding{}).Error; err != nil {
					t.Error(err)
				}
			})
			original := f.handler.recorder
			refusing := &refusingMoveRecorder{Recorder: original}
			f.handler.recorder = refusing
			res := move()
			if res.Code != http.StatusInternalServerError || !refusing.called {
				t.Errorf("audit refused move: status %d, recorder called %v, body %s", res.Code, refusing.called, res.Body)
			}
			assertStored(ws.ProjectID, ws.Description, ws.StatePublicationProfile, 1, 0)
			f.handler.recorder = original
			res = move()
			if res.Code != http.StatusOK {
				t.Fatalf("move status %d: %s", res.Code, res.Body)
			}
			assertStored(dest.ID, "moved", runnercontract.PublicationLarge, 0, 1)
			var rows []models.AuditLog
			if err := f.db.Find(&rows, "resource_ref = ? AND action = ?", ws.ID, "move").Error; err != nil || len(rows) != 1 {
				t.Fatalf("move events = %d, want one: %v", len(rows), err)
			}
			row := rows[0]
			if row.ProjectID == nil || *row.ProjectID != dest.ID || row.OrganizationID == nil || *row.OrganizationID != f.org.ID ||
				row.TokenID == nil || *row.TokenID != key.ID || row.Route == nil || *row.Route != route {
				t.Errorf("audit scope or credential differs: %+v", row)
			}
			for key, want := range map[string]any{
				"description": "moved", "auto_apply": true, "vcs_repository": "example/next-repo", "auto_queue_runs": true,
				"state_publication_profile": runnercontract.PublicationLarge,
			} {
				if got := row.Details[key]; got != want {
					t.Errorf("audited %s = %v, want %v", key, got, want)
				}
			}
			details, err := json.Marshal(row.Details)
			if err != nil {
				t.Fatal(err)
			}
			tagKeys, err := json.Marshal(row.Details["tag_binding_keys"])
			if err != nil || string(tagKeys) != `["move"]` {
				t.Errorf("audited tag binding keys = %s, want [move]: %v", tagKeys, err)
			}
			if row.Details["source-project-id"] != ws.ProjectID.String() || row.Details["destination-project-id"] != dest.ID.String() ||
				!strings.Contains(string(details), `"detached-variable-sets":["source only"]`) ||
				!strings.Contains(string(details), "source_key") || strings.Contains(string(details), canary) ||
				strings.Contains(string(details), "tag-value-audit-canary") {
				t.Errorf("unexpected audit details: %s", details)
			}
		})
	}
}
