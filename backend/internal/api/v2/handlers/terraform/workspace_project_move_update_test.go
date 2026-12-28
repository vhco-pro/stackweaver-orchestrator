// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/models"
)

func TestWorkspaceProjectMoveGoTFE(t *testing.T) {
	f := setupForceUnlockFixture(t)
	dest := &models.Project{OrganizationID: f.org.ID, Name: "move-go-tfe-destination"}
	if err := f.db.Create(dest).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).UpdateColumn("project_id", f.projectID).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Delete(dest).Error; err != nil {
			t.Error(err)
		}
	})
	var ws models.Workspace
	if err := f.db.First(&ws, "id = ?", f.workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(f.router)
	t.Cleanup(server.Close)

	for _, byID := range []bool{true, false} {
		name := "by name"
		if byID {
			name = "by ID"
		}
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name, caller, projectID, description string
			}{
				{"same project", "workspace-admin", f.projectID.String(), "ordinary edit"},
				{"move", "owner", dest.ID.String(), "moving edit"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).UpdateColumn("project_id", f.projectID).Error; err != nil {
						t.Fatal(err)
					}
					cfg := &tfe.Config{Address: server.URL, Token: "test", HTTPClient: server.Client()}
					cfg.Headers = make(map[string][]string)
					cfg.Headers.Set("X-Test-User", f.users[tc.caller].String())
					client, err := tfe.NewClient(cfg)
					if err != nil {
						t.Fatal(err)
					}
					options := tfe.WorkspaceUpdateOptions{Project: &tfe.Project{ID: tc.projectID}, Description: tfe.String(tc.description)}
					var updated *tfe.Workspace
					if byID {
						updated, err = client.Workspaces.UpdateByID(t.Context(), ws.ID, options)
					} else {
						updated, err = client.Workspaces.Update(t.Context(), f.org.Name, ws.Name, options)
					}
					if err != nil {
						t.Fatal(err)
					}
					if updated.ID != ws.ID || updated.Description != tc.description {
						t.Errorf("workspace ID = %q, description = %q", updated.ID, updated.Description)
					}
					read, err := client.Workspaces.ReadByID(t.Context(), ws.ID)
					if err != nil {
						t.Fatal(err)
					}
					if read.Project == nil || read.Project.ID != tc.projectID {
						t.Errorf("re-read project = %v, want %s", read.Project, tc.projectID)
					}
				})
			}
		})
	}
}
