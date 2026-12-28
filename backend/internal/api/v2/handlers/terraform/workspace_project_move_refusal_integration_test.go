// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

func TestWorkspaceProjectMoveRefusals(t *testing.T) {
	t.Setenv(settings.EnvAllowedRegistries, "allowed.example.test")
	cases := []struct {
		name       string
		pool       string
		binding    bool
		image      bool
		work       string
		connection string
		mixed      bool
		wantCodes  []string
	}{
		{name: "inherited pool allows only the source", pool: "source only", wantCodes: []string{"execution-target"}},
		{name: "inherited pool allows the workspace directly", pool: "direct"},
		{name: "inherited binding belongs to another pool", pool: "organization", binding: true, wantCodes: []string{"identity-binding"}},
		{name: "image registry is disallowed", image: true, wantCodes: []string{"run-image"}},
		{name: "repository connection allows only the source", connection: "repository", wantCodes: []string{"vcs-connection"}},
		{name: "workspace Git grant allows only the source", connection: "credential", wantCodes: []string{"git-credential-connection"}},
		{name: "organization Git credential after App uninstall", connection: "uninstalled"},
		{name: "run waiting for confirmation", work: "run", wantCodes: []string{"unfinished-run"}},
		{name: "snapshot is unfinished", work: "snapshot", wantCodes: []string{"unfinished-snapshot"}},
		{name: "state write is held", work: "state hold", wantCodes: []string{"state-write-hold"}},
		{name: "ineligible pool and disallowed image", pool: "source only", image: true, wantCodes: []string{"execution-target", "run-image"}},
		{name: "mixed request chooses an allowed pool", pool: "source only", mixed: true, wantCodes: []string{"execution-target"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setupForceUnlockFixture(t)
			seed := func(row any) {
				t.Helper()
				if err := f.db.Create(row).Error; err != nil {
					t.Fatalf("creating %T: %v", row, err)
				}
				t.Cleanup(func() {
					if err := f.db.Delete(row).Error; err != nil {
						t.Errorf("deleting %T: %v", row, err)
					}
				})
			}
			var ws models.Workspace
			if err := f.db.Take(&ws, "id = ?", f.workspaceID).Error; err != nil {
				t.Fatal(err)
			}
			allowed := &models.AgentPool{OrganizationID: f.org.ID, Name: "move-allowed", OrganizationScoped: true}
			seed(allowed)
			dest := &models.Project{OrganizationID: f.org.ID, Name: "destination"}
			if tc.pool != "" {
				pool := &models.AgentPool{OrganizationID: f.org.ID, Name: "move-pool", OrganizationScoped: tc.pool == "organization"}
				seed(pool)
				switch tc.pool {
				case "direct":
					association := f.db.Model(pool).Association("AllowedWorkspaces")
					if err := association.Append(&ws); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := association.Delete(&ws); err != nil {
							t.Error(err)
						}
					})
				case "source only":
					source := &models.Project{ID: f.projectID}
					association := f.db.Model(pool).Association("AllowedProjects")
					if err := association.Append(source); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := association.Delete(source); err != nil {
							t.Error(err)
						}
					})
				}
				dest.DefaultExecutionMode, dest.DefaultAgentPoolID, dest.SettingsOverwritten = "agent", &pool.ID, true
			}
			if tc.binding {
				binding := &models.IdentityBinding{
					OrganizationID: f.org.ID, AgentPoolID: allowed.ID, Name: "move-binding",
					Mechanism: models.IdentityMechanismAWSIRSA, ServiceAccount: "move-binding",
				}
				seed(binding)
				dest.IdentityBindingID = &binding.ID
			}
			if tc.image {
				image := &models.RunImage{OrganizationID: f.org.ID, Kind: models.RunImageKindTofu, Name: "move-image", Image: "other.example.test/tofu:latest"}
				seed(image)
				dest.TofuRunImageID = &image.ID
			}
			if tc.connection != "" {
				uninstalled := tc.connection == "uninstalled"
				conn := models.VCSConnection{
					OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub,
					AccountName: "move-connection", InstallationID: uuid.NewString(), OrganizationScoped: &uninstalled,
				}
				seed(&conn)
				source := models.Project{ID: f.projectID}
				if !uninstalled {
					if err := f.db.Model(&conn).Omit("AllowedProjects.*").Association("AllowedProjects").Append(&source); err != nil {
						t.Fatal(err)
					}
				}
				if tc.connection == "repository" {
					if err := f.db.Model(&ws).Updates(map[string]any{"vcs_connection_id": conn.ID, "vcs_repository": "acme/infra"}).Error; err != nil {
						t.Fatal(err)
					}
				} else {
					cred := models.GitCredential{
						OrganizationID: f.org.ID, Kind: models.GitCredentialKindGitHubApp, Name: "move-credential",
						Host: "github.com", PathPrefix: "acme", VCSConnectionID: &conn.ID, Global: uninstalled,
					}
					seed(&cred)
					if uninstalled {
						removed, err := repository.NewVCSConnectionRepository(f.db).DeleteByInstallationID(conn.InstallationID)
						if err != nil || len(removed) != 1 || removed[0] != conn.ID {
							t.Fatalf("uninstall removed %v: %v", removed, err)
						}
					} else {
						seed(&models.GitCredentialWorkspace{GitCredentialID: cred.ID, WorkspaceID: ws.ID})
					}
				}
			}

			seed(dest)
			switch tc.work {
			case "run":
				seed(&models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPlanned})
			case "snapshot", "state hold":
				run := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusErrored}
				seed(run)
				if tc.work == "snapshot" {
					seed(&models.WorkItem{Kind: models.WorkItemConfigurationSnapshot, OrganizationID: f.org.ID, RunID: &run.ID})
				} else {
					now := time.Now()
					seed(&models.RunnerMutationAttempt{
						WorkspaceID: ws.ID, RunID: run.ID, Attempt: 1, OrganizationID: f.org.ID,
						InputStateAbsent: true, PlanDigest: make([]byte, 32), AuthorizedAt: now, ExecutionDeadline: now, ReportDeadline: now,
					})
				}
			}

			f.router.GET("/api/v2/workspaces/:id/project-move", f.handler.PreviewProjectMove)
			request := func(method, path, body string) *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
				req.Header.Set("X-Test-User", f.users["owner"].String())
				res := httptest.NewRecorder()
				f.router.ServeHTTP(res, req)
				return res
			}
			idPath := "/api/v2/workspaces/" + ws.ID
			namePath := "/api/v2/organizations/" + f.org.Name + "/workspaces/" + ws.Name
			preview := request(http.MethodGet, idPath+"/project-move?filter[project]="+dest.ID.String(), "")
			var doc struct {
				Data jsonapi.Resource[terraform.ProjectMovePreview]
			}
			if preview.Code != http.StatusOK {
				t.Fatalf("preview = %d: %s", preview.Code, preview.Body)
			}
			if err := json.Unmarshal(preview.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			var codes []string
			for _, blocker := range doc.Data.Attributes.Blockers {
				codes = append(codes, blocker.Code)
			}
			if !slices.Equal(codes, tc.wantCodes) {
				t.Errorf("preview blockers = %v, want %v", codes, tc.wantCodes)
			}

			for _, path := range []string{idPath, namePath} {
				wantStatus, project, description, pool := http.StatusUnprocessableEntity, ws.ProjectID, ws.Description, ws.AgentPoolID
				attrs := `"description":"mixed edit"`
				if tc.mixed {
					attrs += fmt.Sprintf(`,"execution-mode":"agent","agent-pool-id":%q`, allowed.ID)
					pool = &allowed.ID
				}
				if len(tc.wantCodes) == 0 || tc.mixed {
					wantStatus, project, description = http.StatusOK, dest.ID, "mixed edit"
				}
				body := fmt.Sprintf(`{"data":{"type":"workspaces","attributes":{%s},"relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, attrs, dest.ID)
				res := request(http.MethodPatch, path, body)
				if res.Code != wantStatus {
					t.Errorf("PATCH %s = %d, want %d: %s", path, res.Code, wantStatus, res.Body)
				} else if wantStatus == http.StatusUnprocessableEntity {
					var refusal jsonapi.ErrorDocument
					if err := json.Unmarshal(res.Body.Bytes(), &refusal); err != nil {
						t.Fatal(err)
					}
					var blockers []terraform.ProjectMoveBlocker
					for _, reason := range refusal.Errors {
						if reason.Detail == nil {
							t.Fatal("move refusal has no detail")
						}
						blockers = append(blockers, terraform.ProjectMoveBlocker{Code: reason.Code, Detail: *reason.Detail})
					}
					if !slices.Equal(blockers, doc.Data.Attributes.Blockers) {
						t.Errorf("PATCH %s blockers = %v, preview reports %v", path, blockers, doc.Data.Attributes.Blockers)
					}
				}
				var stored models.Workspace
				if err := f.db.Take(&stored, "id = ?", ws.ID).Error; err != nil {
					t.Fatal(err)
				}
				if stored.ProjectID != project || stored.Description != description || !reflect.DeepEqual(stored.AgentPoolID, pool) {
					t.Errorf("PATCH %s did not store the expected project, description and agent pool", path)
				}
				if stored.ProjectID != ws.ProjectID {
					if err := f.db.Model(&models.Workspace{}).Where("id = ?", ws.ID).Updates(map[string]any{
						"project_id": ws.ProjectID, "description": ws.Description, "agent_pool_id": ws.AgentPoolID,
						"execution_mode": ws.ExecutionMode, "execution_overwritten": ws.ExecutionOverwritten,
					}).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
	t.Run("project-limited VCS connection", func(t *testing.T) {
		t.Skip("Pending docs/internal/plans/features/vcs/project-limited-vcs-connections.md")
	})
	t.Run("binding's allowed projects", func(t *testing.T) {
		t.Skip("Pending docs/internal/plans/infrastructure/runners/scoped-cloud-identities.md")
	})
	t.Run("held identity subject", func(t *testing.T) {
		t.Skip("Pending docs/internal/plans/infrastructure/runners/scoped-cloud-identities.md")
	})
}
