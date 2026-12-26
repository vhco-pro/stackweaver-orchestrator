// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Update on launch of a VCS inventory through the routes a caller without any right on the inventory
// uses (#1321, AC-07): turning the setting on is the delegation, so a launch refreshes the inventory
// for a caller who could not sync it, on the inventory's own pool.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestVCSUpdateOnLaunch|TestInventoryUpdateOnLaunch'

//go:build integration

package ansible

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestVCSUpdateOnLaunch_LaunchOnlyCallerAndCallback(t *testing.T) {
	const key, address = "callback-key", "192.0.2.1" // the address httptest gives every request
	f := setupCredentialUse(t)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, nil)
	sfx := uuid.NewString()[:8]
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.org, Provider: models.VCSProviderGitHub, InstallationID: "4242", AccountName: "uol-" + sfx}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org, Name: "uol-files-" + sfx, OrganizationScoped: true}
	binding := &models.IdentityBinding{
		ID: uuid.New(), OrganizationID: f.org, AgentPoolID: pool.ID, Name: "uol-" + sfx,
		Mechanism: models.IdentityMechanismAzureWorkloadIdentity, ServiceAccount: "sw-uol",
	}
	for _, row := range []any{conn, pool, binding} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Update("inventory_id", f.inventory)
		f.db.Where("inventory_id = ?", f.ownInventory).Delete(&models.WorkItem{})
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.ownInventory).Updates(map[string]any{"vcs_connection_id": nil, "identity_binding_id": nil})
		f.db.Where("inventory_id = ?", f.ownInventory).Delete(&models.AnsibleInventoryHost{})
		f.db.Where("id = ?", binding.ID).Delete(&models.IdentityBinding{})
		f.db.Where("id = ?", pool.ID).Delete(&models.AgentPool{})
		f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
	})
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.ownInventory).Updates(map[string]any{
		"type": models.InventoryTypeVCS, "vcs_connection_id": conn.ID, "vcs_repository": "acme/inventory", "inventory_path": "hosts.yml",
		"identity_binding_id": binding.ID, "update_on_launch": true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.AnsibleInventoryHost{InventoryID: f.ownInventory, Name: address, Enabled: true}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).
		Updates(map[string]any{"inventory_id": f.ownInventory, "allow_callbacks": true, "host_config_key": key}).Error; err != nil {
		t.Fatal(err)
	}

	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	templateRepo, inventoryRepo := repository.NewAnsibleJobTemplateRepository(f.db), repository.NewAnsibleInventoryRepository(f.db)
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo)
	jobService := ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		inventoryRepo, templateRepo, projectRepo, nil)
	jobService.SetWorkItems(ansiblesvc.NewWorkItemService(f.db, nil))
	router := storedAsSentRouter()
	router.POST("/api/v2/ansible/job-templates/:id/launch",
		NewJobHandler(jobService, projectRepo, orgRepo, templateRepo, auth.NewService(repository.NewUserRepository(f.db)), rbacService).LaunchFromTemplate)
	router.POST("/api/v2/ansible/job-templates/:id/callback", NewProvisioningCallbackHandler(templateRepo, inventoryRepo, jobService).Handle)

	mayWrite, err := rbacService.CheckAnsibleResourcePermission(t.Context(), f.member, rbac.ResourceTypeAnsibleInventory,
		f.ownInventory.String(), rbac.PermissionAnsibleInventoryWrite, &f.projectID)
	if err != nil || mayWrite {
		t.Fatalf("the caller may write the inventory: %v, err %v; the test needs one who may not", mayWrite, err)
	}

	for _, tc := range []struct {
		name, action, body string
		user               uuid.UUID
	}{
		{"launch-only caller", "launch", `{"data":{"type":"ansible-jobs"}}`, f.member},
		{"provisioning callback", "callback", `{"host_config_key":"` + key + `"}`, uuid.Nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Each launch finds the inventory idle, so the sync it waits for is its own.
			if err := f.db.Where("inventory_id = ?", f.ownInventory).Delete(&models.WorkItem{}).Error; err != nil {
				t.Fatal(err)
			}
			code, body := storedAsSentCall(t, router, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/"+tc.action, tc.user, tc.body)
			launched := createdResource(t, code, body)
			var job models.AnsibleJob
			if err := f.db.First(&job, "id = ?", launched.ID).Error; err != nil {
				t.Fatal(err)
			}
			if job.QueuedAt != nil || job.Status != models.AnsibleJobStatusPending {
				t.Errorf("the job is %s, queued %v, want it held", job.Status, job.QueuedAt)
			}
			var syncs []models.WorkItem
			if err := f.db.Where("inventory_id = ?", f.ownInventory).Find(&syncs).Error; err != nil {
				t.Fatal(err)
			}
			if len(syncs) != 1 || syncs[0].Kind != models.WorkItemInventoryFileSync || syncs[0].TriggeredBy != "launch" {
				t.Fatalf("syncs = %+v, want one file sync with trigger launch", syncs)
			}
			if syncs[0].AgentPoolID == nil || *syncs[0].AgentPoolID != pool.ID {
				t.Errorf("the sync waits on pool %v, want the inventory's %s", syncs[0].AgentPoolID, pool.ID)
			}
			if job.AgentPoolID != nil && *job.AgentPoolID == pool.ID {
				t.Error("the job runs on the inventory's pool, so the test cannot tell the two apart")
			}
		})
	}
}

// AC-10: the two attributes on the wire. Every check reads the inventory back through the API.
func TestInventoryUpdateOnLaunch_API(t *testing.T) {
	const refusal = "update-on-launch and update-cache-timeout apply only to VCS inventories"
	f := setupInventoryIdentity(t)
	constructed := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgID, ProjectID: &f.projectID, Name: "invid-constructed-" + uuid.NewString()[:6], Type: models.InventoryTypeConstructed}
	if err := f.db.Create(constructed).Error; err != nil {
		t.Fatal(err)
	}
	create := func(typ string, attrs map[string]any) (int, []byte) {
		t.Helper()
		attrs["name"], attrs["inventory-type"] = "invid-uol-"+uuid.NewString()[:6], typ
		return f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/inventories",
			neighbourDocument(t, "ansible-inventories", attrs, map[string]string{"project": f.projectID.String()}, nil))
	}
	patch := func(id string, attrs map[string]any) (int, []byte) {
		t.Helper()
		return f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id, neighbourDocument(t, "ansible-inventories", attrs, nil, nil))
	}
	wantRead := func(t *testing.T, id string, enabled bool, timeout int) {
		t.Helper()
		code, body := f.call(t, http.MethodGet, "/api/v2/ansible/inventories/"+id, "")
		if code != http.StatusOK {
			t.Fatalf("GET = %d (%s)", code, body)
		}
		if got := inventoryAttr(t, body, "update-on-launch"); got != enabled {
			t.Errorf("update-on-launch = %#v, want %v", got, enabled)
		}
		if got := inventoryAttr(t, body, "update-cache-timeout"); got != float64(timeout) {
			t.Errorf("update-cache-timeout = %#v, want %d", got, timeout)
		}
	}

	t.Run("create", func(t *testing.T) {
		code, body := create("vcs", map[string]any{"update-on-launch": true, "update-cache-timeout": 300})
		wantRead(t, createdResource(t, code, body).ID, true, 300)
		code, body = create("vcs", map[string]any{})
		wantRead(t, createdResource(t, code, body).ID, false, 0)
	})
	t.Run("update", func(t *testing.T) {
		id := f.vcs.String()
		for _, step := range []struct {
			attrs   map[string]any
			enabled bool
			timeout int
		}{
			{map[string]any{"update-on-launch": true, "update-cache-timeout": 300}, true, 300},
			{map[string]any{"update-cache-timeout": 600}, true, 600}, // the flag stays as it is
			{map[string]any{"description": "unrelated"}, true, 600},
			{map[string]any{"update-cache-timeout": 0}, true, 0},
			{map[string]any{"update-on-launch": false}, false, 0},
			{map[string]any{"update-cache-timeout": 2147483647}, false, 2147483647},
		} {
			if code, body := patch(id, step.attrs); code != http.StatusOK {
				t.Fatalf("PATCH %v = %d (%s)", step.attrs, code, body)
			}
			wantRead(t, id, step.enabled, step.timeout)
		}
	})
	t.Run("refused", func(t *testing.T) {
		if code, body := patch(f.vcs.String(), map[string]any{"update-on-launch": true, "update-cache-timeout": 60}); code != http.StatusOK {
			t.Fatalf("PATCH = %d (%s)", code, body)
		}
		for _, timeout := range []int64{-1, 2147483648} {
			code, body := patch(f.vcs.String(), map[string]any{"update-on-launch": false, "update-cache-timeout": timeout})
			assertStatus(t, "an update with timeout "+strconv.FormatInt(timeout, 10), code, body, http.StatusUnprocessableEntity)
			code, body = create("vcs", map[string]any{"update-cache-timeout": timeout})
			assertStatus(t, "a create with timeout "+strconv.FormatInt(timeout, 10), code, body, http.StatusUnprocessableEntity)
		}
		wantRead(t, f.vcs.String(), true, 60)
		code, body := patch(f.vcs.String(), map[string]any{"update-cache-timeout": "60"})
		assertStatus(t, "a timeout that is a string", code, body, http.StatusBadRequest)

		for name, id := range map[string]string{"static": f.static.String(), "constructed": constructed.ID.String()} {
			for _, attrs := range []map[string]any{{"update-on-launch": true}, {"update-cache-timeout": 60}} {
				code, body := patch(id, attrs)
				assertStatus(t, "an update of a "+name+" inventory", code, body, http.StatusUnprocessableEntity)
				if !strings.Contains(string(body), refusal) {
					t.Errorf("the refusal for a %s inventory reads %s", name, body)
				}
			}
			code, body := patch(id, map[string]any{"update-on-launch": false, "update-cache-timeout": 0})
			assertStatus(t, "an update of a "+name+" inventory to the values it has", code, body, http.StatusOK)
			wantRead(t, id, false, 0)
		}
		code, body = create("static", map[string]any{"update-on-launch": true})
		assertStatus(t, "a create of a static inventory", code, body, http.StatusUnprocessableEntity)
	})
}
