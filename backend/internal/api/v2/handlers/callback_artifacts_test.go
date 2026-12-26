// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The launcher of a provisioning callback's job gets an inventory of one host, at the address that
// called, whatever the inventory's variables say (#1647).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// AC-02.
func TestJobArtifacts_CallbackInventoryIsOneHostAtTheCallersAddress(t *testing.T) {
	f := setupAgentPrepFixture(t)
	const address = "192.0.2.7"
	create := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := f.db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
	}
	t.Cleanup(func() {
		groups := f.db.Model(&models.AnsibleInventoryGroup{}).Select("id").Where("inventory_id = ?", f.inventory)
		f.db.Exec("DELETE FROM ansible_inventory_host_groups WHERE ansible_inventory_group_id IN (?)", groups)
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleInventoryHost{})
		f.db.Where("inventory_id = ? AND parent_id IS NOT NULL", f.inventory).Delete(&models.AnsibleInventoryGroup{})
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleInventoryGroup{})
	})
	if err := f.db.Model(&models.AnsibleInventory{ID: f.inventory}).Update("variables", models.InventoryVariables{
		"ansible_port": 2222, "ansible_host": "203.0.113.11", "ansible_connection": "local",
	}).Error; err != nil {
		t.Fatal(err)
	}
	site := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: f.inventory, Name: "site", Variables: models.InventoryVariables{"tier": "prod"}}
	web := &models.AnsibleInventoryGroup{
		ID: uuid.New(), InventoryID: f.inventory, Name: "web", ParentID: &site.ID,
		Variables: models.InventoryVariables{"ansible_host": "203.0.113.10", "ansible_ssh_host": "203.0.113.10", "ansible_ssh_common_args": "-J 203.0.113.10", "role": "web"},
	}
	db := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: f.inventory, Name: "db", ParentID: &site.ID, Variables: models.InventoryVariables{"db_password": "of-another-host"}}
	// A name that reads as a pattern, and one that is also a group.
	pattern := &models.AnsibleInventoryHost{
		ID: uuid.New(), InventoryID: f.inventory, Name: "web*", Hostname: address, Enabled: true,
		Variables: models.InventoryVariables{"ansible_host": "203.0.113.9", "ansible_paramiko_host": "203.0.113.9", "rack": "r1"},
	}
	grouped := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.inventory, Name: "db", Hostname: "192.0.2.8", Port: new(22), Enabled: true}
	named := &models.AnsibleInventoryHost{
		ID: uuid.New(), InventoryID: f.inventory, Name: "loose", Enabled: true,
		Variables: models.InventoryVariables{"ansible_host": "Loose.example.test"},
	}
	create(site, web, db, pattern, grouped, named)
	for host, group := range map[uuid.UUID]uuid.UUID{pattern.ID: web.ID, grouped.ID: db.ID} {
		if err := f.db.Exec("INSERT INTO ansible_inventory_host_groups (ansible_inventory_host_id, ansible_inventory_group_id) VALUES (?, ?)", host, group).Error; err != nil {
			t.Fatal(err)
		}
	}

	h := &RunnerAgentHandler{
		db: f.db, ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		inventoryService: ansible.NewInventoryService(repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db)),
	}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
	})
	_, svc := f.jobTokenRouter()
	mint, _ := f.jobTokenRouter()

	for _, tt := range []struct {
		name, limit, address, names string
		inventory                   string
	}{
		{
			"a host whose name reads as a pattern", pattern.Name, address, "",
			`{"all": {"children": {"site": null}, "vars": {"ansible_port": 2222}},
			  "site": {"children": {"web": null}, "vars": {"tier": "prod"}},
			  "web": {"hosts": {"web*": {"ansible_host": "192.0.2.7", "rack": "r1"}}, "vars": {"role": "web"}}}`,
		},
		{
			"a host named like its group", grouped.Name, "192.0.2.8", "",
			`{"all": {"children": {"site": null}, "vars": {"ansible_port": 2222}},
			  "site": {"children": {"db": null}, "vars": {"tier": "prod"}},
			  "db": {"hosts": {"db": {"ansible_host": "192.0.2.8", "ansible_port": 22}}, "vars": {"db_password": "of-another-host"}}}`,
		},
		{
			"a host in no group, found by a confirmed name", named.Name, "192.0.2.9", "loose.example.test",
			`{"all": {"children": {"ungrouped": null}, "vars": {"ansible_port": 2222}},
			  "ungrouped": {"hosts": {"loose": {"ansible_host": "192.0.2.9"}}}}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			job := f.seedJob(t, nil, f.runnerA1)
			if err := f.db.Model(job).Updates(map[string]any{"limit": tt.limit, "callback_address": tt.address, "callback_names": tt.names}).Error; err != nil {
				t.Fatal(err)
			}
			if code, _ := f.mintJobToken(t, mint, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
				t.Fatalf("mint: %d", code)
			}
			rec := runnerDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
			var artifacts runnercontract.AnsibleArtifacts
			if err := json.Unmarshal(rec.Body.Bytes(), &artifacts); rec.Code != http.StatusOK || err != nil || artifacts.JobConfig == nil {
				t.Fatalf("artifacts = HTTP %d, %v: %s", rec.Code, err, rec.Body)
			}
			if artifacts.JobConfig.Limit != "" || !artifacts.JobConfig.ProvisioningCallback {
				t.Errorf("the job's configuration is %+v, want a callback's without a limit", artifacts.JobConfig)
			}
			var got, want map[string]any
			if err := errors.Join(json.Unmarshal([]byte(artifacts.InventoryContent), &got), json.Unmarshal([]byte(tt.inventory), &want)); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("the inventory is\n%s\nwant\n%s", artifacts.InventoryContent, tt.inventory)
			}
		})
	}
}
