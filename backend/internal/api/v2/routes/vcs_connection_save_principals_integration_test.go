// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestVCSConnectionSaveRefusalsByPrincipal(t *testing.T) {
	f := setupVCSInstallAuthz(t)
	db := f.h.db
	var owners models.Team
	if err := db.Take(&owners, "organization_id = ? AND name = ?", f.org.ID, "vcs-admins").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&owners).Update("name", "owners").Error; err != nil {
		t.Fatal(err)
	}
	var member models.TeamMember
	if err := db.Take(&member, "team_id = ?", owners.ID).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OrganizationID: f.org.ID, Name: "destination"}
	granted := models.Project{OrganizationID: f.org.ID, Name: "source"}
	limited := false
	seed := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
	}
	seed(&project, &granted)
	connection := models.VCSConnection{
		OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "limited",
		InstallationID: "939", OrganizationScoped: &limited, AllowedProjects: []models.Project{granted},
	}
	wide := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "wide", InstallationID: "940"}
	workspace := models.Workspace{ProjectID: project.ID, Name: "workspace"}
	playbook := models.AnsiblePlaybook{ProjectID: project.ID, Name: "playbook"}
	inventory := models.AnsibleInventory{
		OrganizationID: f.org.ID, ProjectID: &project.ID, Name: "inventory", Type: models.InventoryTypeVCS,
		VCSRepository: "acme/infra", VCSBranch: "main", InventoryPath: "hosts.yml",
	}
	seed(&connection, &wide, &workspace, &playbook, &inventory)
	credential := models.GitCredential{
		OrganizationID: f.org.ID, Name: "credential", Kind: models.GitCredentialKindGitHubApp,
		Host: "github.com", VCSConnectionID: &connection.ID,
	}
	switchCredential := models.GitCredential{
		OrganizationID: f.org.ID, Name: "project-grant", Kind: models.GitCredentialKindGitHubApp,
		Host: "github.com", VCSConnectionID: &wide.ID,
	}
	seed(&credential, &switchCredential)
	if err := repository.NewGitCredentialRepository(db).GrantProjectsInOrganization(t.Context(), f.org.ID, switchCredential.ID, []uuid.UUID{project.ID}); err != nil {
		t.Fatal(err)
	}

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	_, teamToken, err := keys.CreateTeamToken(member.UserID, owners.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, projectKey, err := keys.CreateAPIKey(member.UserID, "destination-key", []string{"project:" + project.ID.String() + ":admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	org := "/api/v2/organizations/" + f.org.Name
	projectRel := fmt.Sprintf(`"project":{"data":{"type":"projects","id":%q}}`, project.ID)
	link := `"vcs-connection":{"data":{"type":"vcs-connections","id":%q}}`
	workspaceAttrs := `"vcs-connection-id":%q,"vcs-repository":"acme/infra","vcs-branch":"main"`
	workspaceCreate := `{"data":{"type":"workspaces","attributes":{"name":"new-workspace",` + workspaceAttrs + `},"relationships":{` + projectRel + `}}}`
	workspaceEdit := `{"data":{"type":"workspaces","attributes":{` + workspaceAttrs + `}}}`
	playbookCreate := `{"data":{"type":"ansible-playbooks","attributes":{"name":"new-playbook","vcs-repository":"acme/infra","vcs-branch":"main","playbook-path":"site.yml"},"relationships":{` + projectRel + `,` + link + `}}}`
	inventoryCreate := `{"data":{"type":"ansible-inventories","attributes":{"name":"new-inventory","inventory-type":"vcs","vcs-repository":"acme/infra","vcs-branch":"main","inventory-path":"hosts.yml"},"relationships":{` + projectRel + `,` + link + `}}}`
	playbookEdit := `{"data":{"type":"ansible-playbooks","relationships":{` + link + `}}}`
	inventoryEdit := `{"data":{"type":"ansible-inventories","relationships":{` + link + `}}}`
	discoveryAttrs := fmt.Sprintf(`"project-id":%q,`, project.ID) + `"vcs-connection-id":%q,"repository":"acme/infra","branch":"main","source-mode":"fresh"`
	bulkImport := `{"data":{"type":"ansible-playbooks","attributes":{` + discoveryAttrs + `,"playbooks":[{"path":"site.yml"}]}}}`
	findOrCreate := `{"data":{"type":"ansible-playbooks","attributes":{` + discoveryAttrs + `,"path":"deploy.yml"}}}`
	moduleCreate := `{"data":{"type":"registry-modules","attributes":{"name":"infra","provider":"aws","vcs_connection_id":%q,"vcs_repository":"acme/infra"}}}`
	credentialCreate := `{"data":{"type":"git-credentials","attributes":{"name":"new-credential","kind":"github-app","host":"github.com","global":true},"relationships":{` + link + `}}}`
	makeGlobal := `{"data":{"type":"git-credentials","attributes":{"global":true}}}`
	switchConnection := `{"data":{"type":"git-credentials","relationships":{` + link + `}}}`
	replaceGrants := fmt.Sprintf(`{"data":{"type":"git-credentials","relationships":{"projects":{"data":[{"type":"projects","id":%q}]},"workspaces":{"data":[{"type":"workspaces","id":%q}]}}}}`, project.ID, workspace.ID)
	grantProject := fmt.Sprintf(`{"data":[{"type":"projects","id":%q}]}`, project.ID)
	grantWorkspace := fmt.Sprintf(`{"data":[{"type":"workspaces","id":%q}]}`, workspace.ID)
	credentialPath := "/api/v2/git-credentials/" + credential.ID

	for _, caller := range []struct {
		name, token string
		projectKey  bool
	}{
		{"user", f.manager, false},
		{"team token", teamToken, false},
		{"project key", projectKey, true},
	} {
		t.Run(caller.name, func(t *testing.T) {
			for _, tc := range []struct {
				name, method, path, body string
				want                     int
				orgPermission            bool
			}{
				{"workspace create", http.MethodPost, org + "/workspaces", workspaceCreate, 400, true},
				{"workspace update", http.MethodPatch, "/api/v2/workspaces/" + workspace.ID, workspaceEdit, 400, false},
				{"workspace update by name", http.MethodPatch, org + "/workspaces/" + workspace.Name, workspaceEdit, 400, false},
				{"playbook create", http.MethodPost, org + "/ansible/playbooks", playbookCreate, 400, true},
				{"playbook update", http.MethodPatch, "/api/v2/ansible/playbooks/" + playbook.ID.String(), playbookEdit, 400, false},
				{"inventory create", http.MethodPost, org + "/ansible/inventories", inventoryCreate, 400, true},
				{"inventory update", http.MethodPatch, "/api/v2/ansible/inventories/" + inventory.ID.String(), inventoryEdit, 400, false},
				{"bulk import", http.MethodPost, org + "/ansible/playbooks/actions/bulk-import", bulkImport, 404, true},
				{"find or create", http.MethodPost, org + "/ansible/playbooks/actions/find-or-create", findOrCreate, 404, true},
				{"module create", http.MethodPost, org + "/registry/modules", moduleCreate, 400, true},
				{"credential create", http.MethodPost, org + "/git-credentials", credentialCreate, 404, true},
				{"credential global edit", http.MethodPatch, credentialPath, makeGlobal, 404, true},
				{"credential connection edit", http.MethodPatch, "/api/v2/git-credentials/" + switchCredential.ID, switchConnection, 404, true},
				{"credential replacement grants", http.MethodPatch, credentialPath, replaceGrants, 404, true},
				{"credential project grant", http.MethodPost, credentialPath + "/relationships/projects", grantProject, 404, true},
				{"credential workspace grant", http.MethodPost, credentialPath + "/relationships/workspaces", grantWorkspace, 404, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					body := tc.body
					if strings.Contains(body, "%q") {
						body = fmt.Sprintf(body, connection.ID)
					}
					rec := f.doBody(t, tc.method, tc.path, caller.token, body)
					if caller.projectKey && tc.orgPermission {
						if rec.Code != http.StatusForbidden {
							t.Fatalf("organization permission gate = %d, want 403: %s", rec.Code, rec.Body)
						}
						if strings.Contains(tc.body, "%q") {
							available := f.doBody(t, tc.method, tc.path, caller.token, fmt.Sprintf(tc.body, wide.ID))
							if rec.Code != available.Code || rec.Body.String() != available.Body.String() {
								t.Errorf("organization permission gate with an available connection = %d %s, want %d %s", available.Code, available.Body, rec.Code, rec.Body)
							}
						}
						return
					}
					if rec.Code != tc.want || !strings.Contains(strings.ToLower(rec.Body.String()), "vcs connection") {
						t.Fatalf("connection refusal = %d, want %d with VCS connection detail: %s", rec.Code, tc.want, rec.Body)
					}
					if strings.Contains(tc.body, "%q") {
						missing := f.doBody(t, tc.method, tc.path, caller.token, fmt.Sprintf(tc.body, uuid.New()))
						if rec.Code != missing.Code || rec.Body.String() != missing.Body.String() {
							t.Errorf("missing connection = %d %s, scoped connection = %d %s", missing.Code, missing.Body, rec.Code, rec.Body)
						}
					}
				})
			}
		})
	}
}
