// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
)

func TestCreatesUseRenamedDefaultProject(t *testing.T) {
	f := setupRequestContract(t)
	var project models.Project
	require.NoError(t, f.db.Take(&project, "id = ?", f.projectID).Error)
	require.NoError(t, f.db.Model(&project).UpdateColumn("name", "renamed").Error)
	// Simulate a backfilled organization whose default was newer, then renamed. The other
	// project now holds the name default, so both name and age lookups pick the wrong row.
	other := models.Project{OrganizationID: project.OrganizationID, Name: "default", CreatedAt: project.CreatedAt.Add(-time.Hour)}
	require.NoError(t, f.db.Create(&other).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Unscoped().Delete(&other).Error) })

	orgs := repository.NewOrganizationRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	teams := repository.NewTeamRepository(f.db)
	workspaces := terraform.NewWorkspaceHandlerV2(repository.NewWorkspaceRepository(f.db), projects, orgs,
		repository.NewVCSConnectionRepository(f.db), teams, repository.NewAgentPoolRepository(f.db), repository.NewRunRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), nil, rbac.NewServiceWithTeams(orgs, teams, projects), nil, f.db)
	f.router.POST("/organizations/:name/workspaces", workspaces.Create)

	source := fmt.Sprintf(`"vcs-connection-id":%q,"repository":"acme/infra","branch":"main"`, f.connectionID)
	for _, tc := range []struct {
		name, path, resourceType, attributes string
		model                                any
		status                               int
	}{
		{"workspace", "/workspaces", "workspaces", `"name":"default-workspace"`, &models.Workspace{}, http.StatusCreated},
		{"inventory", "/ansible/inventories", "ansible-inventories", `"name":"default-inventory"`, &models.AnsibleInventory{}, http.StatusCreated},
		{"workflow", "/ansible/workflows", "ansible-workflows", `"name":"default-workflow"`, &models.AnsibleWorkflow{}, http.StatusCreated},
		{"playbook", "/ansible/playbooks", "ansible-playbooks", `"name":"default-playbook"`, &models.AnsiblePlaybook{}, http.StatusCreated},
		{"find or create", "/ansible/playbooks/actions/find-or-create", "ansible-playbooks", source + `,"path":"deploy.yml"`, &models.AnsiblePlaybook{}, http.StatusCreated},
		{"bulk import", "/ansible/playbooks/actions/bulk-import", "ansible-playbooks", source + `,"playbooks":[{"path":"site.yml"}]`, &models.AnsiblePlaybook{}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"data":{"type":%q,"attributes":{%s}}}`, tc.resourceType, tc.attributes)
			doc := f.accepted(t, http.MethodPost, "/organizations/"+f.orgName+tc.path, body, tc.status)
			var resource contractResource
			if tc.name == "bulk import" {
				rows := many(t, doc, tc.resourceType)
				require.Len(t, rows, 1)
				resource = rows[0]
			} else {
				resource = one(t, doc, tc.resourceType)
			}
			t.Cleanup(func() {
				require.NoError(t, f.db.Unscoped().Delete(tc.model, "id = ?", resource.ID).Error)
			})
			var relation struct{ Data struct{ ID string } }
			require.NoError(t, json.Unmarshal(resource.Relationships["project"], &relation))
			require.Equal(t, f.projectID, relation.Data.ID)
		})
	}
}
