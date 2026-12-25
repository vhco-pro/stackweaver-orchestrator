// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// GitHub names a delivery's repository as the account wrote it. A workspace, playbook, inventory
// and module that store the name in other capitals are reached by its pushes, pull requests and
// tags, and rows of the same name on another installation are not.
func TestGitHubDeliveryReachesANameStoredInOtherCapitals(t *testing.T) {
	f := setupCapture(t)
	f.tagPublishing()
	stored := "Acme/Capture-" + strings.TrimPrefix(f.repo, "acme/capture-")
	if stored == f.repo || !strings.EqualFold(stored, f.repo) {
		t.Fatalf("the stored name %q must differ from the delivered %q in capitals alone", stored, f.repo)
	}
	sfx := uuid.NewString()[:8]
	project := f.wsApp.ProjectID
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.wsApp.ID).Update("vcs_repository", stored).Error; err != nil {
		t.Fatal(err)
	}
	elsewhere := &models.Workspace{
		ProjectID: project, Name: "elsewhere-" + sfx, VCSConnectionID: &f.connB.ID, VCSRepository: stored, VCSBranch: "main",
		SpeculativeEnabled: true, AutoQueueRuns: true, ExecutionMode: "remote",
	}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project, Name: "capitals-" + sfx, PlaybookPath: "site.yml", SourceMode: "cached", VCSConnectionID: &f.connA.ID, VCSRepository: stored, VCSBranch: "main"}
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &project, Name: "capitals-" + sfx, Type: models.InventoryTypeVCS, VCSConnectionID: &f.connA.ID, VCSRepository: stored, VCSBranch: "main", InventoryPath: "hosts.yml"}
	rows := []any{elsewhere, playbook, inventory}
	t.Cleanup(func() {
		f.db.Where("workspace_id = ?", elsewhere.ID).Delete(&models.Run{})
		f.db.Where("workspace_id = ?", elsewhere.ID).Delete(&models.ConfigurationVersion{})
		f.db.Where("id = ?", elsewhere.ID).Delete(&models.Workspace{})
		f.db.Where("playbook_id = ? OR inventory_id = ?", playbook.ID, inventory.ID).Delete(&models.WorkItem{})
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
		f.db.Where("id = ?", inventory.ID).Delete(&models.AnsibleInventory{})
	})
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	module := seedTagModule(t, f.installationWebhookFixture, f.org.ID, &f.connA.ID, stored)
	moduleElsewhere := seedTagModule(t, f.installationWebhookFixture, f.org.ID, &f.connB.ID, stored)
	items := func(column string, id any) int64 {
		t.Helper()
		var n int64
		if err := f.db.Model(&models.WorkItem{}).Where(column+" = ?", id).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A push that changes the configuration, the playbook and the inventory file.
	push := f.githubPush("1111111111111111111111111111111111111111")
	push["commits"] = []map[string]any{{
		"id": "1111111111111111111111111111111111111111", "modified": []string{"main.tf", "site.yml", "hosts.yml"},
		"author": map[string]any{"name": "a", "email": "a@example.test"},
	}}
	f.github(t, "push", push)
	if n := len(f.pairs(t, f.wsApp)); n != 1 {
		t.Errorf("the push started %d runs of the workspace stored as %s, want 1", n, stored)
	}
	if n := items("playbook_id", playbook.ID); n != 1 {
		t.Errorf("the push requested %d syncs of the playbook stored as %s, want 1", n, stored)
	}
	if n := items("inventory_id", inventory.ID); n != 1 {
		t.Errorf("the push requested %d syncs of the inventory stored as %s, want 1", n, stored)
	}
	if n := len(f.pairs(t, elsewhere)); n != 0 {
		t.Errorf("the push started %d runs of a workspace on another installation", n)
	}

	f.reset(t)
	f.github(t, "pull_request", f.githubPullRequest("2222222222222222222222222222222222222222"))
	if n := len(f.pairs(t, f.wsApp)); n != 1 {
		t.Errorf("the pull request started %d plans of the workspace stored as %s, want 1", n, stored)
	}
	if n := len(f.pairs(t, elsewhere)); n != 0 {
		t.Errorf("the pull request started %d plans of a workspace on another installation", n)
	}

	f.tagPush(t, "v1.0.0")
	if n := len(captures(t, f.installationWebhookFixture, module)); n != 1 {
		t.Errorf("the tag queued %d captures of the module stored as %s, want 1", n, stored)
	}
	if n := len(captures(t, f.installationWebhookFixture, moduleElsewhere)); n != 0 {
		t.Errorf("the tag queued %d captures of a module on another installation", n)
	}
}
