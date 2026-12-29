// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// A playbook registered under a GitHub repository name in other capitals is the one registered for
// that repository, so discovery shows it and an import does not add it a second time. Another
// provider's names are compared as they are.
func TestFindRegisteredPlaybooks_GitHubNameInOtherCapitals(t *testing.T) {
	f := setupNeighbourScope(t)
	sfx := uuid.NewString()[:8]
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.otherOrgID, Provider: models.VCSProviderGitHub, AccountName: "acme-" + sfx}
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	conn.OrganizationID = project.OrganizationID
	playbook := &models.AnsiblePlaybook{
		ID: uuid.New(), ProjectID: f.projectID, Name: "capitals-" + sfx, PlaybookPath: "site.yml", SourceMode: "cached",
		VCSConnectionID: &conn.ID, VCSRepository: "Acme-" + sfx + "/Infra", VCSBranch: "main",
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
		f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
	})
	for _, row := range []any{conn, playbook} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	h := &PlaybookHandler{playbookRepo: repository.NewAnsiblePlaybookRepository(f.db)}
	asked := "acme-" + sfx + "/infra"

	found, err := h.findRegisteredPlaybooks(t.Context(), conn, uuid.Nil, asked, "main", "", nil)
	if err != nil || found["site.yml"] == nil || found["site.yml"].ID != playbook.ID {
		t.Errorf("on a GitHub connection %s finds %v (%v), want the playbook stored as %s", asked, found, err, playbook.VCSRepository)
	}
	azure := *conn
	azure.Provider = models.VCSProviderAzureDevOps
	found, err = h.findRegisteredPlaybooks(t.Context(), &azure, uuid.Nil, asked, "main", "", nil)
	if err != nil || len(found) != 0 {
		t.Errorf("on an Azure DevOps connection %s finds %v (%v), want nothing: its names are compared as they are", asked, found, err)
	}
}
