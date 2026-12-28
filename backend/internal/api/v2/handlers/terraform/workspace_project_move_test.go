// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/models"
)

func TestWorkspaceProjectMovePreview(t *testing.T) {
	f := setupForceUnlockFixture(t)
	dest := &models.Project{OrganizationID: f.org.ID, Name: "move-preview-destination", TofuVersion: "1.12.0"}
	if err := f.db.Create(dest).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(dest).Error; err != nil {
			t.Error(err)
		}
	})
	run := &models.Run{WorkspaceID: f.workspaceID, Status: models.RunStatusPlanned}
	if err := f.db.Create(run).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(run).Error; err != nil {
			t.Error(err)
		}
	})
	f.router.GET("/api/v2/workspaces/:id/project-move", f.handler.PreviewProjectMove)
	var doc struct {
		Data struct {
			Type       string
			ID         string
			Attributes terraform.ProjectMovePreview
		}
	}
	f.get(t, "/api/v2/workspaces/"+f.workspaceID+"/project-move?filter[project]="+dest.ID.String(), f.users["owner"], &doc)
	data := doc.Data.Attributes
	if doc.Data.Type != "workspace-project-moves" || doc.Data.ID != f.workspaceID ||
		data.SourceProjectID != f.projectID.String() || data.DestinationProjectID != dest.ID.String() {
		t.Errorf("resource = %+v, want the workspace and both projects", doc.Data)
	}
	if len(data.Blockers) != 1 || data.Blockers[0].Code != "unfinished-run" {
		t.Errorf("blockers = %+v, want unfinished-run", data.Blockers)
	}
	if data.Identity.ProjectClaims["terraform_project_name"].After != dest.Name {
		t.Errorf("claims = %+v, want destination project", data.Identity.ProjectClaims)
	}
	var stored models.Workspace
	if err := f.db.First(&stored, "id = ?", f.workspaceID).Error; err != nil || stored.ProjectID != f.projectID {
		t.Fatalf("preview changed the workspace's project: %s (%v)", stored.ProjectID, err)
	}
}
