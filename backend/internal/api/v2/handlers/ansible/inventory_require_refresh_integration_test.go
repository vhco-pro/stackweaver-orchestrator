// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The setting that makes an inventory's jobs require a successful refresh (#1610, AC-07): on the wire
// for every inventory type, and out of reach of a caller who may only launch.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventoryRequireRefresh

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestInventoryRequireRefresh_API(t *testing.T) {
	f := setupInventoryIdentity(t)
	create := func(typ string, attrs map[string]any) (int, []byte) {
		t.Helper()
		attrs["name"], attrs["inventory-type"] = "invid-req-"+uuid.NewString()[:6], typ
		if typ == "constructed" {
			attrs["input-inventory-ids"] = []string{f.static.String()}
		}
		return f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/inventories",
			neighbourDocument(t, "ansible-inventories", attrs, map[string]string{"project": f.projectID.String()}, nil))
	}
	wantRead := func(t *testing.T, id string, want bool) {
		t.Helper()
		code, body := f.call(t, http.MethodGet, "/api/v2/ansible/inventories/"+id, "")
		if code != http.StatusOK {
			t.Fatalf("GET = %d (%s)", code, body)
		}
		if got := inventoryAttr(t, body, "require-refresh"); got != want {
			t.Errorf("require-refresh = %#v, want %v", got, want)
		}
	}
	for _, typ := range []string{"static", "dynamic", "vcs", "constructed"} {
		t.Run(typ, func(t *testing.T) {
			code, body := create(typ, map[string]any{"require-refresh": true})
			wantRead(t, createdResource(t, code, body).ID, true)

			code, body = create(typ, map[string]any{})
			id := createdResource(t, code, body).ID
			wantRead(t, id, false)
			for _, step := range []struct {
				attrs map[string]any
				want  bool
			}{
				{map[string]any{"require-refresh": true}, true},
				{map[string]any{"description": "unrelated"}, true},
				{map[string]any{"require-refresh": false}, false},
				{map[string]any{"description": "unrelated again"}, false},
			} {
				code, body := f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id, neighbourDocument(t, "ansible-inventories", step.attrs, nil, nil))
				if code != http.StatusOK {
					t.Fatalf("PATCH %v = %d (%s)", step.attrs, code, body)
				}
				if got := inventoryAttr(t, body, "require-refresh"); got != step.want {
					t.Errorf("PATCH %v answers require-refresh %#v, want %v", step.attrs, got, step.want)
				}
				wantRead(t, id, step.want)
			}
			code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id, neighbourDocument(t, "ansible-inventories", map[string]any{"require-refresh": "true"}, nil, nil))
			assertStatus(t, "a value that is a string", code, body, http.StatusBadRequest)
		})
	}
}

// A caller who may run jobs but not write the inventory cannot turn the requirement off, and nothing a
// launch may send gets a job past it.
func TestInventoryRequireRefresh_LaunchOnlyCaller(t *testing.T) {
	f := setupCredentialUse(t)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, nil)
	sfx := uuid.NewString()[:8]
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.org, Provider: models.VCSProviderGitHub, InstallationID: "4243", AccountName: "req-" + sfx}
	// The pool lets no project use it, so every request of the inventory's file sync is refused.
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org, Name: "req-files-" + sfx}
	binding := &models.IdentityBinding{
		ID: uuid.New(), OrganizationID: f.org, AgentPoolID: pool.ID, Name: "req-" + sfx,
		Mechanism: models.IdentityMechanismAzureWorkloadIdentity, ServiceAccount: "sw-req",
	}
	for _, row := range []any{conn, pool, binding} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	if err := f.db.Model(pool).Update("organization_scoped", false).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Update("inventory_id", f.inventory)
		f.db.Where("inventory_id = ?", f.ownInventory).Delete(&models.WorkItem{})
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.ownInventory).Updates(map[string]any{"vcs_connection_id": nil, "identity_binding_id": nil})
		f.db.Where("id = ?", binding.ID).Delete(&models.IdentityBinding{})
		f.db.Where("id = ?", pool.ID).Delete(&models.AgentPool{})
		f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
	})
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.ownInventory).Updates(map[string]any{
		"type": models.InventoryTypeVCS, "vcs_connection_id": conn.ID, "vcs_repository": "acme/inventory", "inventory_path": "hosts.yml",
		"identity_binding_id": binding.ID, "update_on_launch": true, "require_refresh": true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Updates(map[string]any{
		"inventory_id": f.ownInventory, "ask_job_type_on_launch": true, "ask_diff_mode_on_launch": true,
		"ask_variables_on_launch": true, "ask_limit_on_launch": true, "ask_tags_on_launch": true, "ask_skip_tags_on_launch": true,
	}).Error; err != nil {
		t.Fatal(err)
	}

	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	templateRepo, inventoryRepo := repository.NewAnsibleJobTemplateRepository(f.db), repository.NewAnsibleInventoryRepository(f.db)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo)
	jobService := ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		inventoryRepo, templateRepo, projectRepo, nil)
	jobService.SetWorkItems(ansiblesvc.NewWorkItemService(f.db, nil))
	router := storedAsSentRouter()
	router.PATCH("/api/v2/ansible/inventories/:id", NewInventoryHandler(ansiblesvc.NewInventoryService(inventoryRepo, orgRepo), inventoryRepo,
		orgRepo, projectRepo, authService, rbacService, nil, nil, repository.NewVCSConnectionRepository(f.db)).Update)
	router.POST("/api/v2/ansible/job-templates/:id/launch",
		NewJobHandler(jobService, projectRepo, orgRepo, templateRepo, authService, rbacService).LaunchFromTemplate)
	required := func() bool {
		t.Helper()
		var inv models.AnsibleInventory
		if err := f.db.First(&inv, "id = ?", f.ownInventory).Error; err != nil {
			t.Fatal(err)
		}
		return inv.RequireRefresh
	}

	code, body := storedAsSentCall(t, router, http.MethodPatch, "/api/v2/ansible/inventories/"+f.ownInventory.String(), f.member,
		neighbourDocument(t, "ansible-inventories", map[string]any{"require-refresh": false}, nil, nil))
	assertStatus(t, "an update by a caller who may only launch", code, body, http.StatusForbidden)
	if !required() {
		t.Fatal("the refused update turned the requirement off")
	}

	code, body = storedAsSentCall(t, router, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", f.member,
		neighbourDocument(t, "ansible-jobs", map[string]any{
			"extra-vars": map[string]any{"require_refresh": false, "require-refresh": false}, "limit": "all", "tags": "a", "skip-tags": "b",
			"job-type": "check", "diff-mode": true,
		}, nil, nil))
	launched := createdResource(t, code, body)
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", launched.ID).Error; err != nil {
		t.Fatal(err)
	}
	if job.Status != models.AnsibleJobStatusFailed || job.QueuedAt != nil || !strings.HasPrefix(job.ErrorMessage, "This job did not run.") {
		t.Errorf("the job is %s, queued %v, message %q, want failed by the requirement", job.Status, job.QueuedAt, job.ErrorMessage)
	}
	if job.Limit != "all" || job.JobType != models.AnsibleJobTypeCheck {
		t.Errorf("the launch's overrides were not applied: limit %q, type %s", job.Limit, job.JobType)
	}
	if !required() {
		t.Error("the launch turned the requirement off")
	}
}
