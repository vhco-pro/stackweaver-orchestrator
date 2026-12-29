// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration test for the inventory source effective-settings read (#933, D0, AC32): a source
// with its own sync timeout reports that value from the inventory-source level, through the real
// handler over real Postgres, and a source without one inherits its project's run timeout and then
// the deployment's sync_timeout, which is the limit its syncs run under
// (WorkItemService.RequestSourceSync in core/services/ansible).
//
// The rows are the test's own and are deleted by id (the database may be live).
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestEffectiveSettings_InventorySource

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/tofu"
)

// A workspace whose workspace, project and organization set no OpenTofu version runs the
// installation default, the version the job image bakes when TOFU_DEFAULT_VERSION is unset, and
// the read says it comes from the deployment level (#1069, D2, AC5).
func TestEffectiveSettings_WorkspaceTofuVersionFromTheInstallation(t *testing.T) {
	t.Setenv(settings.EnvTofuDefaultVersion, "")
	f := setupPlatformAdminFixture(t)
	db := f.db

	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "efftofu-" + f.sfx}
	if err := db.Create(project).Error; err != nil {
		t.Fatalf("create project: %v", err)
	}
	ws := &models.Workspace{ProjectID: project.ID, Name: "efftofu-" + f.sfx}
	if err := db.Create(ws).Error; err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	t.Cleanup(func() {
		db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
		db.Where("id = ?", project.ID).Delete(&models.Project{})
	})

	orgs := repository.NewOrganizationRepository(db)
	projects := repository.NewProjectRepository(db)
	h := NewEffectiveSettingsHandlerV2(
		repository.NewWorkspaceRepository(db), repository.NewAnsibleJobTemplateRepository(db),
		repository.NewAnsibleInventorySourceRepository(db), repository.NewAnsibleInventoryRepository(db),
		projects, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(db), projects),
	)
	r := platformAdminRouter()
	r.GET("/api/v2/workspaces/:id/effective-settings", h.GetWorkspace)

	rec := platformAdminCall(t, r, http.MethodGet, "/api/v2/workspaces/"+ws.ID+"/effective-settings", browserAs(f.owner), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("effective settings = %d %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct {
			Attributes struct {
				TofuVersion EffectiveSetting[string] `json:"tofu-version"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	got := doc.Data.Attributes.TofuVersion
	if got.Value != tofu.BundledVersion || got.Level == nil || *got.Level != "deployment" {
		level := "<nil>"
		if got.Level != nil {
			level = *got.Level
		}
		t.Errorf("tofu-version = {%q, %s}, want {%q, deployment}", got.Value, level, tofu.BundledVersion)
	}
}

func TestEffectiveSettings_InventorySourceSyncTimeout(t *testing.T) {
	t.Setenv(settings.EnvSyncTimeout, "1500")
	t.Setenv(settings.EnvRunTimeoutDefault, "5000")
	f := setupPlatformAdminFixture(t)
	db := f.db

	if err := db.Model(&models.Organization{}).Where("id = ?", f.orgA.ID).Update("run_timeout", 0).Error; err != nil {
		t.Fatal(err)
	}
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "effsrc-" + f.sfx, RunTimeout: 900}
	if err := db.Create(project).Error; err != nil {
		t.Fatalf("create project: %v", err)
	}
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA.ID, ProjectID: &project.ID, Name: "effsrc-" + f.sfx, Type: models.InventoryTypeDynamic}
	if err := db.Create(inventory).Error; err != nil {
		t.Fatalf("create inventory: %v", err)
	}
	orgInventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "effsrc-org-" + f.sfx, Type: models.InventoryTypeDynamic}
	if err := db.Create(orgInventory).Error; err != nil {
		t.Fatalf("create organization inventory: %v", err)
	}
	newSource := func(inv uuid.UUID, name string, seconds int) *models.AnsibleInventorySource {
		t.Helper()
		s := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: inv, Name: name, Type: models.InventorySourceTypeAWS, TimeoutSeconds: seconds}
		if err := db.Create(s).Error; err != nil {
			t.Fatalf("create source: %v", err)
		}
		return s
	}
	own := newSource(inventory.ID, "own", 600)
	inherits := newSource(inventory.ID, "inherits", 0)
	orgScoped := newSource(orgInventory.ID, "org-scoped", 0)
	t.Cleanup(func() {
		db.Where("id IN ?", []uuid.UUID{own.ID, inherits.ID, orgScoped.ID}).Delete(&models.AnsibleInventorySource{})
		db.Where("id IN ?", []uuid.UUID{inventory.ID, orgInventory.ID}).Delete(&models.AnsibleInventory{})
		db.Where("id = ?", project.ID).Delete(&models.Project{})
	})

	orgs := repository.NewOrganizationRepository(db)
	projects := repository.NewProjectRepository(db)
	h := NewEffectiveSettingsHandlerV2(
		repository.NewWorkspaceRepository(db), repository.NewAnsibleJobTemplateRepository(db),
		repository.NewAnsibleInventorySourceRepository(db), repository.NewAnsibleInventoryRepository(db),
		projects, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(db), projects),
	)
	r := platformAdminRouter()
	r.GET("/api/v2/ansible/inventory-sources/:source_id/effective-settings", h.GetInventorySource)

	runTimeout := func(source uuid.UUID) EffectiveSetting[int] {
		t.Helper()
		rec := platformAdminCall(t, r, http.MethodGet, "/api/v2/ansible/inventory-sources/"+source.String()+"/effective-settings", browserAs(f.owner), "")
		if rec.Code != http.StatusOK {
			t.Fatalf("effective settings of %s = %d %s", source, rec.Code, rec.Body.String())
		}
		var doc struct {
			Data struct {
				Attributes struct {
					RunTimeout EffectiveSetting[int] `json:"run-timeout"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Data.Attributes.RunTimeout
	}
	levelString := func(s EffectiveSetting[int]) string {
		if s.Level == nil {
			return "<nil>"
		}
		return *s.Level
	}

	for _, tc := range []struct {
		name      string
		source    uuid.UUID
		value     int
		wantLevel string
	}{
		{"its own sync timeout", own.ID, 600, "inventory-source"},
		{"the project's run timeout when it sets none", inherits.ID, 900, "project"},
		{"sync_timeout without a project or an organization value", orgScoped.ID, 1500, "deployment"},
	} {
		got := runTimeout(tc.source)
		if got.Value != tc.value || levelString(got) != tc.wantLevel {
			t.Errorf("%s: run-timeout = {%d, %s}, want {%d, %s}", tc.name, got.Value, levelString(got), tc.value, tc.wantLevel)
		}
	}
}

func TestEffectiveSettings_JobTemplatePoolName(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	db := f.db
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "pool-name"}
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA.ID, ProjectID: &project.ID, Name: "pool-name"}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project.ID, Name: "pool-name"}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "restricted-agents"}
	foreign := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgB.ID, Name: "other-org-agents"}
	template := &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: project.ID, PlaybookID: playbook.ID, InventoryID: inventory.ID,
		Name: "stored-pool", AgentPoolID: &pool.ID,
	}
	for _, row := range []any{project, inventory, playbook, pool, foreign, template} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}

	orgs := repository.NewOrganizationRepository(db)
	projects := repository.NewProjectRepository(db)
	h := NewEffectiveSettingsHandlerV2(
		repository.NewWorkspaceRepository(db), repository.NewAnsibleJobTemplateRepository(db),
		repository.NewAnsibleInventorySourceRepository(db), repository.NewAnsibleInventoryRepository(db),
		projects, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(db), projects),
	)
	r := platformAdminRouter()
	r.GET("/api/v2/ansible/job-templates/:id/effective-settings", h.GetJobTemplate)

	for _, tc := range []struct {
		label string
		pool  *models.AgentPool
		name  *string
	}{
		{"restricted pool in the same organization", pool, &pool.Name},
		{"pool from another organization", foreign, nil},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if err := db.Model(template).Update("agent_pool_id", tc.pool.ID).Error; err != nil {
				t.Fatal(err)
			}
			rec := platformAdminCall(t, r, http.MethodGet, "/api/v2/ansible/job-templates/"+template.ID.String()+"/effective-settings", browserAs(f.owner), "")
			if rec.Code != http.StatusOK {
				t.Fatalf("effective settings = %d %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data struct {
					Attributes struct {
						AgentPoolID struct {
							EffectiveSetting[string]
							Name *string `json:"name"`
						} `json:"agent-pool-id"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			attrs := doc.Data.Attributes
			if attrs.AgentPoolID.Value != tc.pool.ID.String() || attrs.AgentPoolID.Level == nil || *attrs.AgentPoolID.Level != "job-template" {
				t.Errorf("effective pool settings = %s, want pool %s at the job-template level", rec.Body.String(), tc.pool.ID)
			}
			if tc.name == nil && attrs.AgentPoolID.Name != nil {
				t.Errorf("agent-pool-id name = %q for a pool from another organization", *attrs.AgentPoolID.Name)
			}
			if tc.name != nil && (attrs.AgentPoolID.Name == nil || *attrs.AgentPoolID.Name != *tc.name) {
				t.Errorf("agent-pool-id name missing or wrong in %s, want %q", rec.Body.String(), *tc.name)
			}
			// The provider decodes every attribute as one resolved setting.
			var resolved struct {
				Data struct {
					Attributes map[string]struct {
						Value any     `json:"value"`
						Level *string `json:"level"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resolved); err != nil {
				t.Fatalf("decoding every attribute as a value and a level: %v", err)
			}
			for name, setting := range resolved.Data.Attributes {
				if setting.Level == nil {
					t.Errorf("%s has no level in %s", name, rec.Body.String())
				}
			}
		})
	}
}
