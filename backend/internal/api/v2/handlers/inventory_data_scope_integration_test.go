// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

func TestJobUsesInventoryDataAcrossVCSProjectScope(t *testing.T) {
	f := setupAgentPrepFixture(t)
	source := models.Project{OrganizationID: f.orgA, Name: "inventory-source-" + uuid.NewString()[:8]}
	if err := f.db.Create(&source).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleInventorySync{})
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleInventoryHost{})
		f.db.Where("inventory_id = ?", f.inventory).Delete(&models.AnsibleInventorySyncedLevel{})
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.inventory).Update("project_id", nil)
		f.db.Delete(&source)
	})
	const token = "inventory-source-credential"
	if err := f.db.Model(&models.VCSConnection{}).Where("id = ?", f.vcsConn).
		Updates(map[string]any{"organization_scoped": false, "access_token": token}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", f.vcsConn, source.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.inventory).Updates(map[string]any{
		"project_id": source.ID, "type": models.InventoryTypeVCS, "vcs_connection_id": f.vcsConn,
		"vcs_repository": "source/infra", "inventory_path": "inventory.yml",
	}).Error; err != nil {
		t.Fatal(err)
	}
	item := &models.WorkItem{OrganizationID: f.orgA, Kind: models.WorkItemInventoryFileSync, InventoryID: &f.inventory, TriggeredBy: "manual"}
	if err := f.db.Create(item).Error; err != nil {
		t.Fatal(err)
	}
	rt := ansible.NewWorkItemRuntime(f.db, nil, nil)
	if err := rt.Started(item); err != nil {
		t.Fatal(err)
	}
	result := &runnercontract.WorkResult{Inventory: json.RawMessage(`{"_meta":{"hostvars":{"web-1":{"ansible_host":"10.12.0.4"}}},"all":{"vars":{"site":"source-site"},"children":["web"]},"web":{"hosts":["web-1"]}}`)}
	if status, err := rt.FinishedStatus(t.Context(), item, models.WorkItemStatusCompleted, "", result); err != nil || status != models.WorkItemStatusCompleted {
		t.Fatalf("completing the inventory file sync = %q, %v", status, err)
	}

	playbooks := repository.NewAnsiblePlaybookRepository(f.db)
	templates := repository.NewAnsibleJobTemplateRepository(f.db)
	inventories := repository.NewAnsibleInventoryRepository(f.db)
	jobRepo := repository.NewAnsibleJobRepository(f.db)
	jobs := ansible.NewJobService(jobRepo, playbooks, inventories, templates, repository.NewProjectRepository(f.db), nil)
	playbook := models.AnsiblePlaybook{ProjectID: f.projectA, Name: "inventory-consumer", PlaybookPath: "site.yml"}
	if err := f.db.Create(&playbook).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&playbook) })
	template := models.AnsibleJobTemplate{ProjectID: f.projectA, Name: "inventory-consumer", PlaybookID: playbook.ID, InventoryID: f.inventory}
	if err := jobs.CheckTemplateReferents(t.Context(), f.projectA, &playbook.ID, &f.inventory, nil); err != nil {
		t.Fatal(err)
	}
	if err := templates.Create(&template); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&template) })
	job, err := jobs.LaunchFromTemplate(t.Context(), template.ID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(job) })
	if err := f.db.Model(job).Updates(map[string]any{
		"agent_pool_id": f.poolA, "runner_id": f.runnerA1.ID, "status": models.AnsibleJobStatusRunning,
	}).Error; err != nil {
		t.Fatal(err)
	}

	mint, svc := f.jobTokenRouter()
	if code, _ := f.mintJobToken(t, mint, svc, "a1", job.ID.String(), "inventory-consumer"); code != http.StatusOK {
		t.Fatalf("minting the job token = %d, want 200", code)
	}
	h := &RunnerAgentHandler{
		db: f.db, ansibleJobRepo: jobRepo, playbookRepo: playbooks,
		inventoryService: ansible.NewInventoryService(inventories, repository.NewOrganizationRepository(f.db)),
	}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
	})
	rec := runnerDo(t, r, "inventory-consumer", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
	var artifacts runnercontract.AnsibleArtifacts
	if err := json.Unmarshal(rec.Body.Bytes(), &artifacts); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("getting job artifacts = %d %s (%v)", rec.Code, rec.Body, err)
	}
	for _, text := range []string{"web-1", "10.12.0.4", "source-site"} {
		if !strings.Contains(artifacts.InventoryContent, text) {
			t.Errorf("inventory is missing %q: %s", text, artifacts.InventoryContent)
		}
	}
	if artifacts.VCS != nil || artifacts.Credential != nil || strings.Contains(rec.Body.String(), token) {
		t.Error("job received a credential from the inventory's connection")
	}
}
