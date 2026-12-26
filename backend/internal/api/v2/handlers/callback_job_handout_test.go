// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job a provisioning callback started is bound to the host that called. The executor learns of it
// from the job's artifacts (#1648, D3), and the job is never started again as an ordinary one.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	ansiblehandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

func TestAnsibleArtifacts_ProvisioningCallback(t *testing.T) {
	f := setupAgentPrepFixture(t)
	const address = "10.87.3.5"
	sfx := uuid.NewString()[:8]
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.projectA, Name: "callback-" + sfx, PlaybookPath: "site.yml", SourceMode: models.PlaybookSourceModeCached}
	host := &models.AnsibleInventoryHost{InventoryID: f.inventory, Name: "web-" + sfx, Hostname: address, Enabled: true}
	other := &models.AnsibleInventoryHost{InventoryID: f.inventory, Name: "db-" + sfx, Hostname: "10.87.3.6", Enabled: true}
	template := &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.projectA, Name: "callback-" + sfx, PlaybookID: playbook.ID, InventoryID: f.inventory,
		AllowCallbacks: true, HostConfigKey: "callback-key", AllowSimultaneous: true,
	}
	t.Cleanup(func() {
		f.db.Where("template_id = ?", template.ID).Delete(&models.AnsibleJob{})
		f.db.Unscoped().Where("id = ?", template.ID).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("inventory_id = ? AND name IN ?", f.inventory, []string{host.Name, other.Name}).Delete(&models.AnsibleInventoryHost{})
		f.db.Unscoped().Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
	})
	for _, row := range []any{playbook, host, other, template} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	templates, inventories := repository.NewAnsibleJobTemplateRepository(f.db), repository.NewAnsibleInventoryRepository(f.db)
	jobs := ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		inventories, templates, repository.NewProjectRepository(f.db), nil)

	// handedOut is what the launcher that runs the job receives.
	mint, svc := f.jobTokenRouter()
	h := &RunnerAgentHandler{
		db: f.db, ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		inventoryService: ansible.NewInventoryService(inventories, repository.NewOrganizationRepository(f.db)),
	}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
	})
	handedOut := func(t *testing.T, id uuid.UUID) runnercontract.AnsibleArtifacts {
		t.Helper()
		// The job as a launcher of pool A runs it; without its playbook, whose snapshot is not the matter here.
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", id).Updates(map[string]any{
			"agent_pool_id": f.poolA, "runner_id": f.runnerA1.ID, "status": models.AnsibleJobStatusRunning, "playbook_id": nil,
		}).Error; err != nil {
			t.Fatal(err)
		}
		if code, _ := f.mintJobToken(t, mint, svc, "a1", id.String(), "job"); code != http.StatusOK {
			t.Fatalf("mint: %d", code)
		}
		rec := runnerDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+id.String()+"/artifacts", nil)
		var arts runnercontract.AnsibleArtifacts
		if err := json.Unmarshal(rec.Body.Bytes(), &arts); rec.Code != http.StatusOK || err != nil || arts.JobConfig == nil {
			t.Fatalf("artifacts: status %d, %v (%s)", rec.Code, err, rec.Body.String())
		}
		return arts
	}

	launched, err := jobs.LaunchFromTemplate(t.Context(), template.ID, nil, nil)
	if err != nil {
		t.Fatalf("launching the template: %v", err)
	}
	if arts := handedOut(t, launched.ID); arts.JobConfig.ProvisioningCallback || !strings.Contains(arts.InventoryContent, other.Name) {
		t.Errorf("an ordinary launch is handed out as a callback's job, or without a host of its inventory: %+v, %s", arts.JobConfig, arts.InventoryContent)
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/api/v2/ansible/job-templates/:id/callback", ansiblehandlers.NewProvisioningCallbackHandler(templates, jobs).Handle)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/ansible/job-templates/"+template.ID.String()+"/callback", strings.NewReader(`{"host_config_key":"callback-key"}`))
	req.RemoteAddr = address + ":4000"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var doc struct {
		Data struct {
			ID uuid.UUID `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); rec.Code != http.StatusCreated || err != nil {
		t.Fatalf("callback: status %d, %v (%s)", rec.Code, err, rec.Body.String())
	}
	// The inventory names the host, so no limit does: Ansible would read one as a pattern.
	arts := handedOut(t, doc.Data.ID)
	if !arts.JobConfig.ProvisioningCallback || arts.JobConfig.Limit != "" {
		t.Errorf("the callback's job is handed out as %+v, want a callback's job without a limit", arts.JobConfig)
	}
	var groups map[string]struct {
		Hosts map[string]map[string]any `json:"hosts"`
	}
	if err := json.Unmarshal([]byte(arts.InventoryContent), &groups); err != nil {
		t.Fatalf("decoding the inventory %s: %v", arts.InventoryContent, err)
	}
	hosts := map[string]map[string]any{}
	for _, group := range groups {
		maps.Copy(hosts, group.Hosts)
	}
	if len(hosts) != 1 || hosts[host.Name]["ansible_host"] != address {
		t.Errorf("the callback's job gets the hosts %v, want only %s at %s", hosts, host.Name, address)
	}

	var stored models.AnsibleJob
	if err := f.db.First(&stored, "id = ?", doc.Data.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.CallbackAddress != address {
		t.Errorf("the job's callback address = %q, want %q", stored.CallbackAddress, address)
	}
	if _, err := jobs.RelaunchJob(t.Context(), doc.Data.ID, nil); !errors.Is(err, ansible.ErrCallbackJobRelaunch) {
		t.Errorf("relaunching the callback's job: %v, want %v", err, ansible.ErrCallbackJobRelaunch)
	}
}
