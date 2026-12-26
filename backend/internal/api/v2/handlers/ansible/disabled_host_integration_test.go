// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A host its source disabled leaves the inventory a job receives: it stays in the inventory's host count
// and its groups (#1627), and its provisioning callback starts no job (#1647).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestDisabledHost

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

// syncSource completes one sync of the fixture's source, as the API does when a launcher reports it.
func (f *ansibleAuthzFixture) syncSource(t *testing.T, output map[string]any) {
	t.Helper()
	var source models.AnsibleInventorySource
	if err := f.db.Preload("Inventory").First(&source, "id = ?", f.sourceID).Error; err != nil {
		t.Fatalf("loading the source: %v", err)
	}
	t.Cleanup(func() {
		for _, row := range []any{&models.WorkItem{}, &models.AnsibleInventorySync{}} {
			if err := f.db.Where("inventory_id = ?", source.InventoryID).Delete(row).Error; err != nil {
				t.Errorf("cleanup: deleting %T: %v", row, err)
			}
		}
		f.db.Exec("DELETE FROM ansible_inventory_host_groups WHERE ansible_inventory_host_id IN (SELECT id FROM ansible_inventory_hosts WHERE inventory_id = ?)", source.InventoryID)
	})
	raw, err := json.Marshal(output)
	if err != nil {
		t.Fatal(err)
	}
	item := &models.WorkItem{
		OrganizationID: source.Inventory.OrganizationID, Kind: models.WorkItemDynamicSourceSync,
		InventoryID: &source.InventoryID, InventorySourceID: &source.ID, TriggeredBy: "manual",
	}
	if err := f.db.Create(item).Error; err != nil {
		t.Fatalf("creating the work item: %v", err)
	}
	runtime := ansiblesvc.NewWorkItemRuntime(f.db, nil, nil)
	if err := runtime.Started(item); err != nil {
		t.Fatalf("starting the work item: %v", err)
	}
	held, err := runtime.FinishedContext(t.Context(), item, models.WorkItemStatusCompleted, "", &runnercontract.WorkResult{Inventory: raw})
	if err != nil || !held {
		t.Fatalf("finishing the work item: held %t, %v", held, err)
	}
}

func TestDisabledHost_CountsAndCallback(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	db := f.db
	if err := db.Model(&models.AnsibleInventorySource{}).Where("id = ?", f.sourceID).
		Updates(map[string]any{"enabled_var": "state", "enabled_value": "running"}).Error; err != nil {
		t.Fatalf("setting the enabled variable: %v", err)
	}
	if err := db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.templateID).Updates(map[string]any{
		"allow_callbacks": true, "host_config_key": "callback-key", "inventory_id": f.inventoryID,
	}).Error; err != nil {
		t.Fatalf("enabling callbacks: %v", err)
	}
	t.Cleanup(func() { db.Where("template_id = ?", f.templateID).Delete(&models.AnsibleJob{}) })
	var host models.AnsibleInventoryHost
	if err := db.First(&host, "id = ?", f.hostID).Error; err != nil {
		t.Fatalf("loading the host: %v", err)
	}
	templates := repository.NewAnsibleJobTemplateRepository(db)
	jobs := ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db),
		f.inventoryRepo, templates, repository.NewProjectRepository(db), nil)

	type answer struct {
		Total        int
		Enabled      bool
		Groups       int
		CallbackCode int
		Limit        string
	}
	observe := func(state string) answer {
		t.Helper()
		f.syncSource(t, map[string]any{
			"_meta": map[string]any{"hostvars": map[string]any{host.Name: map[string]any{"ansible_host": "10.0.0.1", "state": state}}},
			"all":   map[string]any{"children": []string{"fleet"}},
			"fleet": map[string]any{"hosts": []string{host.Name}},
		})
		var list struct {
			Data []struct {
				ID         string `json:"id"`
				Attributes struct {
					Enabled bool `json:"enabled"`
				} `json:"attributes"`
				Relationships struct {
					Groups struct {
						Data []struct{ ID uuid.UUID } `json:"data"`
					} `json:"groups"`
				} `json:"relationships"`
			} `json:"data"`
			Meta struct {
				Pagination struct {
					TotalCount int `json:"total-count"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ansible/inventories/"+f.inventoryID+"/hosts", nil)
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK || len(list.Data) != 1 {
			t.Fatalf("listing the hosts: %d, %v: %s", rec.Code, err, rec.Body)
		}
		got := answer{Total: list.Meta.Pagination.TotalCount, Enabled: list.Data[0].Attributes.Enabled, Groups: len(list.Data[0].Relationships.Groups.Data)}

		rec = httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Params = gin.Params{{Key: "id", Value: f.templateID}}
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(`{"host_config_key":"callback-key"}`))
		c.Request.RemoteAddr = "10.0.0.1:4000"
		NewProvisioningCallbackHandler(templates, jobs).Handle(c)
		var job struct {
			Data struct {
				Attributes struct {
					Limit string `json:"limit"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
			t.Fatalf("reading the callback's answer %s: %v", rec.Body, err)
		}
		got.CallbackCode, got.Limit = rec.Code, job.Data.Attributes.Limit
		return got
	}

	want := answer{Total: 1, Enabled: true, Groups: 1, CallbackCode: http.StatusCreated, Limit: host.Name}
	if got := observe("running"); got != want {
		t.Errorf("an enabled host: %+v, want %+v", got, want)
	}
	if err := db.Model(&models.AnsibleJob{}).Where("template_id = ?", f.templateID).Update("status", models.AnsibleJobStatusSuccessful).Error; err != nil {
		t.Fatalf("ending the callback's job: %v", err)
	}
	want.Enabled, want.CallbackCode, want.Limit = false, http.StatusBadRequest, ""
	if got := observe("stopped"); got != want {
		t.Errorf("a disabled host: %+v, want %+v", got, want)
	}
}
