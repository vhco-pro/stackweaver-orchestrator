// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

func TestTombstoneWebhookStartsNoWork(t *testing.T) {
	f := setupInstallationWebhook(t)
	recorder := pushHandler(f)
	installation := f.installation(t)
	name := "acme/retained-" + uuid.NewString()[:8]
	org := f.organization(t)
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub, InstallationID: strconv.FormatInt(installation, 10), AccountName: "acme"}
	fixture := seedAttributedOrg(t, f, recorder, org, conn, name, "retained")
	var workspace models.Workspace
	if err := f.db.Take(&workspace, "organization_id = ? AND name = ?", org.ID, fixture.workspace).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Unscoped().Model(&models.Workspace{}).Where("id = ?", workspace.ID).UpdateColumn("deleted_at", nil).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Unscoped().Model(&models.Project{}).Where("id = ?", workspace.ProjectID).UpdateColumn("deleted_at", nil).Error; err != nil {
			t.Error(err)
		}
	})
	if retired, err := repository.NewProjectRepository(f.db).Tombstone(workspace.ProjectID, uuid.New()); !retired || err != nil {
		t.Fatalf("tombstoning project = %v, %v", retired, err)
	}
	if response := githubPush(t, f, name, installation, "main.tf", "playbooks/site.yml"); response.Code != http.StatusOK {
		t.Fatalf("push = %d, %s", response.Code, response.Body)
	}
	checks := []struct {
		table, scope string
		id           any
	}{
		{"runs", "workspace_id", workspace.ID},
		{"configuration_versions", "workspace_id", workspace.ID},
		{"work_items", "project_id", workspace.ProjectID},
		{"ansible_jobs", "project_id", workspace.ProjectID},
	}
	for _, check := range checks {
		var n int64
		if err := f.db.Table(check.table).Where(check.scope+" = ?", check.id).Count(&n).Error; err != nil || n != 0 {
			t.Errorf("push left %d new rows in %s, error %v", n, check.table, err)
		}
	}
}

func TestTombstoneHeartbeatOffersNoRetainedWork(t *testing.T) {
	f := setupClaimRouteFixture(t)
	f.runnerA1.Capabilities = append(f.runnerA1.Capabilities, runnercontract.CapabilityWorkItems)
	if err := f.db.Model(f.runnerA1).Update("capabilities", f.runnerA1.Capabilities).Error; err != nil {
		t.Fatal(err)
	}
	runID, _ := f.seedStart(t, startRouteCases[2])
	jobID, _ := f.seedStart(t, startRouteCases[0])
	itemID, _ := f.seedStart(t, startRouteCases[1])
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", itemID).UpdateColumn("project_id", f.projectA).Error; err != nil {
		t.Fatal(err)
	}
	var run models.Run
	if err := f.db.Take(&run, "id = ?", runID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Unscoped().Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).UpdateColumn("deleted_at", nil).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Unscoped().Model(&models.Project{}).Where("id = ?", f.projectA).UpdateColumn("deleted_at", nil).Error; err != nil {
			t.Error(err)
		}
	})
	// These rows model requests that inserted work after reading a live parent.
	for _, row := range []struct {
		model any
		id    string
	}{
		{&models.Workspace{}, run.WorkspaceID},
		{&models.Project{}, f.projectA.String()},
	} {
		if err := f.db.Model(row.model).Where("id = ?", row.id).UpdateColumn("deleted_at", gorm.Expr("now()")).Error; err != nil {
			t.Fatal(err)
		}
	}
	liveID, _ := f.seedStart(t, startRouteCases[1])
	for _, phase := range []string{"waiting", "held"} {
		t.Run(phase, func(t *testing.T) {
			if phase == "held" {
				for table, id := range map[string]string{"runs": runID, "ansible_jobs": jobID, "work_items": itemID} {
					if err := f.db.Table(table).Where("id = ?", id).UpdateColumn("runner_id", f.runnerA1.ID).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
			rec := f.do(t, f.token, http.MethodPost, "/heartbeat", runnercontract.HeartbeatRequest{RunnerID: f.runnerA1.ID.String(), Status: "online", AvailableCapacity: 1})
			var response runnercontract.HeartbeatResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &response); rec.Code != http.StatusOK || err != nil {
				t.Fatalf("heartbeat response = %d, %v", rec.Code, err)
			}
			if len(response.PendingJobs) != 1 || response.PendingJobs[0].JobID != liveID {
				t.Errorf("heartbeat offered %+v, want only live work item %s", response.PendingJobs, liveID)
			}
		})
	}
	t.Run("hosted capacity", func(t *testing.T) {
		var pool models.AgentPool
		if err := f.db.Take(&pool, "organization_id = ? AND kind = ?", f.orgA, models.AgentPoolKindHosted).Error; err != nil {
			t.Fatal(err)
		}
		group := "recovery-" + uuid.NewString()[:8]
		if err := f.db.Model(&pool).Updates(map[string]any{"placement_group": group, "max_concurrent_jobs": 1}).Error; err != nil {
			t.Fatal(err)
		}
		// Such a row is never reserved, so it takes no place under the cap; the queue length counts it.
		for table, ids := range map[string][]string{"runs": {runID}, "ansible_jobs": {jobID}, "work_items": {itemID, liveID}} {
			if err := f.db.Table(table).Where("id IN ?", ids).UpdateColumns(map[string]any{"agent_pool_id": pool.ID, "runner_id": nil}).Error; err != nil {
				t.Fatal(err)
			}
		}
		queue, err := repository.HostedQueue(f.db, pool.ID, 1)
		if err != nil || queue.InFlight != 0 {
			t.Errorf("hosted queue = %+v, %v, want zero in flight", queue, err)
		}
		engines := repository.RunnerEngines{Tofu: true, Ansible: true, WorkItems: true}
		reserved, err := repository.ReserveHosted(f.db, f.runnerA1.ID, group, 1, 1, engines)
		if err != nil || len(reserved) != 1 || reserved[0].WorkItem == nil || reserved[0].WorkItem.ID != liveID {
			t.Errorf("hosted reservations = %+v, %v, want only live work item %s", reserved, err, liveID)
		}
	})
}

func TestTombstoneRegistrationRefusesRetainedPool(t *testing.T) {
	f := setupAgentPrepFixture(t)
	suffix := uuid.NewString()[:8]
	owner := models.User{ZitadelSubject: "recovery-" + suffix, Email: suffix + "@example.test"}
	if err := f.db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&owner).Error; err != nil {
			t.Error(err)
		}
	})
	key := models.APIKey{
		Name: "recovery-" + suffix, Kind: models.APIKeyKindOrg, KeyHash: "fixture-" + suffix,
		KeyPrefix: "tfe-" + suffix[:4], Scopes: models.StringArray{"org:" + f.orgA.String() + ":runner:register"},
		OrganizationID: &f.orgA, UserID: &owner.ID, IsAgentToken: true, AgentPoolID: &f.poolA,
	}
	if err := f.db.Create(&key).Error; err != nil {
		t.Fatal(err)
	}
	name := "recovery-" + suffix
	t.Cleanup(func() {
		if err := f.db.Unscoped().Model(&models.Organization{}).Where("id = ?", f.orgA).UpdateColumn("deleted_at", nil).Error; err != nil {
			t.Error(err)
		}
		var runner models.Runner
		if err := f.db.Take(&runner, "organization_id = ? AND name = ?", f.orgA, name).Error; err == nil {
			if err := f.db.Where("agent_pool_id = ? AND name = ?", f.poolA, "runner-"+name).Delete(&models.APIKey{}).Error; err != nil {
				t.Error(err)
			}
			if err := f.db.Delete(&runner).Error; err != nil {
				t.Error(err)
			}
		}
		if err := f.db.Delete(&key).Error; err != nil {
			t.Error(err)
		}
	})
	// A request that reached registration before key revocation must still
	// refuse the pool after the organization is stamped.
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).UpdateColumn("deleted_at", gorm.Expr("now()")).Error; err != nil {
		t.Fatal(err)
	}
	f.keys["recovery"] = &key
	rec := runnerDo(t, f.registerRouter(owner.ID), "recovery", http.MethodPost, "/api/v2/runner/register", runnercontract.RegisterRequest{
		AgentPoolID: f.poolA.String(), Name: name, Engines: []string{"tofu"}, Capabilities: jobTokenCapabilities,
	})
	if rec.Code != http.StatusNotFound {
		t.Errorf("registration in the tombstoned organization = HTTP %d, want 404", rec.Code)
	}
	var n int64
	if err := f.db.Model(&models.Runner{}).Where("name = ? AND organization_id = ?", name, f.orgA).Count(&n).Error; err != nil || n != 0 {
		t.Errorf("registration left %d launchers, error %v", n, err)
	}
}
