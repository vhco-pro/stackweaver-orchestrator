// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the runner control plane and the push webhook hand out when the row they act on names a
// VCS connection of another organization (#916). The API refuses to store such an identifier,
// but a row written before it did may hold one, and these are the places a stored identifier
// becomes a token-embedded clone URL with no caller to authorize: for a self-hosted runner, and
// for the sync a push queues.
//
// The defect these tests were written against: both loaded the connection by identifier alone,
// so the runner of one organization, or its sync worker, received a clone URL built with another
// organization's token.
//
// The rows are written directly, the way one stored before the API checked would be. GitLab is
// the provider whose clone URL is built from the stored token with no network.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is created under
// a unique name and removed by primary key. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'VCSConnectionOfAnotherOrganization'

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// The token of the second organization's connection: a string that shows up in anything built
// with it.
const otherVCSToken = "token-of-the-other-organization"

// seedOtherConnection adds a connection of organization B to the agent fixture.
func (f *agentPrepFixture) seedOtherConnection(t *testing.T) *models.VCSConnection {
	t.Helper()
	other := &models.VCSConnection{
		ID: uuid.New(), OrganizationID: f.runnerB1.OrgID(), Provider: models.VCSProviderGitLab,
		AccessToken: otherVCSToken, AccountName: "vcsscope-b-" + uuid.NewString()[:8],
	}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatalf("seeding the other organization's connection: %v", err)
	}
	// Registered before the rows that name it are seeded, so it runs after their cleanup.
	t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.VCSConnection{}) })
	return other
}

// storedPlaybookNaming seeds a playbook of organization A and rewrites its connection directly.
func (f *agentPrepFixture) storedPlaybookNaming(t *testing.T, spec playbookSpec, connection *models.VCSConnection) *models.AnsiblePlaybook {
	t.Helper()
	playbook := f.seedPlaybook(t, spec)
	if err := f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", playbook.ID).Update("vcs_connection_id", connection.ID).Error; err != nil {
		t.Fatalf("rewriting the playbook's connection: %v", err)
	}
	playbook.VCSConnectionID = &connection.ID
	return playbook
}

// TestRunnerJobArtifacts_PlaybookVCSConnectionOfAnotherOrganization is the payload of a
// self-hosted Ansible runner: the clone instructions for a fresh playbook, and for a cached one
// that has no snapshot yet (which also queues a sync).
func TestRunnerJobArtifacts_PlaybookVCSConnectionOfAnotherOrganization(t *testing.T) {
	for _, mode := range []string{models.PlaybookSourceModeFresh, models.PlaybookSourceModeCached} {
		t.Run(mode, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			other := f.seedOtherConnection(t)
			store := newSnapshotStore()
			router := f.artifactsRouter(store)
			playbook := f.storedPlaybookNaming(t, playbookSpec{mode: mode}, other)
			job := f.seedJob(t, &playbook.ID, nil)

			rec := runnerGet(t, router, "a1", "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts")

			if strings.Contains(rec.Body.String(), otherVCSToken) {
				t.Errorf("the artifacts carry the other organization's token")
			}
			var doc map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err == nil {
				if _, ok := doc["vcs"]; ok {
					t.Errorf("the artifacts carry clone instructions for a playbook naming another organization's connection: %v", doc["vcs"])
				}
			}
			if count := f.snapshotSyncs(t, playbook.ID); count != 0 {
				t.Errorf("a runner read requested %d captures", count)
			}
		})
	}
}

// storedWorkspaceNaming writes an agent-executed workspace of organization A that names the given
// connection, with one pending run that has no configuration version: the shape of a workspace
// row stored before the API checked the connection, at the point a self-hosted runner asks what
// to clone for it.
func (f *agentPrepFixture) storedWorkspaceNaming(t *testing.T, connection uuid.UUID) (*models.Workspace, *models.Run) {
	t.Helper()
	sfx := uuid.NewString()[:8]
	workspace := &models.Workspace{
		ID: "ws-" + sfx + "9160000", ProjectID: f.projectA, Name: "vcsscope-ws-" + sfx,
		VCSConnectionID: &connection, VCSRepository: "acme/infra", VCSBranch: "main",
		ExecutionMode: "agent", AgentPoolID: &f.poolA, AutoQueueRuns: true,
	}
	run := &models.Run{
		ID: "run-" + sfx + "9160000", WorkspaceID: workspace.ID, Status: models.RunStatusPending,
		Operation: models.RunOperationPlanOnly, AgentPoolID: &f.poolA,
	}
	for _, row := range []any{workspace, run} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("writing %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", run.ID).Delete(&models.Run{})
		f.db.Where("workspace_id = ?", workspace.ID).Delete(&models.ConfigurationVersion{})
		f.db.Where("id = ?", workspace.ID).Delete(&models.Workspace{})
	})
	allowWorkspace(t, f.db, f.poolA, workspace.ID)
	return workspace, run
}

// TestRunnerRunArtifacts_WorkspaceVCSConnectionOfAnotherOrganization is the payload of a
// self-hosted OpenTofu runner. The platform runner never resolves a connection: it downloads the
// configuration version the API or a webhook cloned.
func TestRunnerRunArtifacts_WorkspaceVCSConnectionOfAnotherOrganization(t *testing.T) {
	f := setupAgentPrepFixture(t)
	other := f.seedOtherConnection(t)
	h := &RunnerAgentHandler{db: f.db, vcsRegistry: vcs.NewProviderRegistry(nil, nil, nil, nil), cryptoService: artifactTestKeyring(t)}
	router := f.router(func(authed *gin.RouterGroup) {
		authed.GET("/jobs/:id/artifacts", h.GetJobArtifacts)
	})
	artifacts := func(t *testing.T, run *models.Run) (string, map[string]any) {
		t.Helper()
		rec := runnerGet(t, router, "a1", "/api/v2/runner/jobs/"+run.ID+"/artifacts")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET artifacts: status = %d (%s)", rec.Code, rec.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("decoding the artifacts: %v", err)
		}
		return rec.Body.String(), doc
	}

	_, storedRun := f.storedWorkspaceNaming(t, other.ID)
	body, doc := artifacts(t, storedRun)
	if strings.Contains(body, otherVCSToken) {
		t.Errorf("the artifacts carry the other organization's token")
	}
	if _, ok := doc["vcs"]; ok {
		t.Errorf("the artifacts carry clone instructions for a workspace naming another organization's connection: %v", doc["vcs"])
	}

	// A job reads a captured configuration, never clone instructions, so its own connection is not
	// served either (#1276, D4).
	_, ownRun := f.storedWorkspaceNaming(t, f.vcsConn)
	body, doc = artifacts(t, ownRun)
	if _, ok := doc["vcs"]; ok || strings.Contains(body, "glpat-") {
		t.Errorf("the artifacts carry clone instructions for the organization's own connection: %v", doc["vcs"])
	}
}

// TestWebhook_WorkspaceVCSConnectionOfAnotherOrganization is a push or a pull request for a
// workspace. The match of a workspace to a delivery goes by the installation of the workspace's
// connection, and it is what decides whether a run is started and cloned for: a workspace of one
// organization that names the other's connection must not be matched to a delivery of the
// other's installation.
func TestWebhook_WorkspaceVCSConnectionOfAnotherOrganization(t *testing.T) {
	f := setupAgentPrepFixture(t)
	other := f.seedOtherConnection(t)
	const ownInstallation, otherInstallation = "880003", "880004"
	for id, installation := range map[uuid.UUID]string{f.vcsConn: ownInstallation, other.ID: otherInstallation} {
		if err := f.db.Model(&models.VCSConnection{}).Where("id = ?", id).Update("installation_id", installation).Error; err != nil {
			t.Fatalf("setting the installation of connection %s: %v", id, err)
		}
	}
	storedEarlier, _ := f.storedWorkspaceNaming(t, other.ID)
	own, _ := f.storedWorkspaceNaming(t, f.vcsConn)
	h := &VCSAppInstallationHandlerV2{
		vcsRegistry:       vcs.NewProviderRegistry(nil, nil, nil, nil),
		vcsConnectionRepo: repository.NewVCSConnectionRepository(f.db),
	}

	if conn, err := h.workspaceConnection(storedEarlier); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("a workspace naming another organization's connection resolved to %v (err %v), want not found", conn, err)
	}
	if conn, err := h.workspaceConnection(own); err != nil || conn.ID != f.vcsConn {
		t.Errorf("a workspace naming its organization's connection resolved to %v (err %v)", conn, err)
	}

	both := []models.Workspace{*storedEarlier, *own}
	if kept := h.filterWorkspacesByInstallation(both, otherInstallation); len(kept) != 0 {
		t.Errorf("a delivery of the other organization's installation is matched to %d workspace(s) of the first", len(kept))
	}
	kept := h.filterWorkspacesByInstallation(both, ownInstallation)
	if len(kept) != 1 || kept[0].ID != own.ID {
		t.Errorf("a delivery of the organization's own installation is matched to %d workspace(s), want the one naming its own connection", len(kept))
	}
}

// TestWebhookSync_PlaybookVCSConnectionOfAnotherOrganization is the sync a push requests for a
// playbook. It is a work item and carries no clone URL (#933, D2): the connection's credential is
// resolved only when a launcher runs it, within the playbook's organization, so a playbook naming
// another organization's connection gets none (runner_agent_work_items_integration_test.go).
func TestWebhookSync_PlaybookVCSConnectionOfAnotherOrganization(t *testing.T) {
	f := setupAgentPrepFixture(t)
	other := f.seedOtherConnection(t)
	h := &VCSAppInstallationHandlerV2{workItems: coreansible.NewWorkItemService(f.db, nil)}

	stored := f.storedPlaybookNaming(t, playbookSpec{}, other)
	h.requestPlaybookSync(stored)
	var item models.WorkItem
	if err := f.db.Where("playbook_id = ?", stored.ID).First(&item).Error; err != nil {
		t.Fatalf("no sync was requested for playbook %s: %v", stored.ID, err)
	}
	if item.Kind != models.WorkItemPlaybookSnapshot || item.TriggeredBy != "webhook" {
		t.Errorf("the push requested %q triggered by %q, want a webhook playbook_snapshot", item.Kind, item.TriggeredBy)
	}
}

// TestWebhook_InventoryVCSConnectionOfAnotherOrganization is a push for a VCS inventory: which
// inventories a delivery is matched to.
//
// The match is by the installation of the inventory's connection. An inventory of one
// organization that names the other's connection must not be matched to a delivery of the
// other's installation, or a push there would sync the first organization's inventory from the
// other's repository.
func TestWebhook_InventoryVCSConnectionOfAnotherOrganization(t *testing.T) {
	f := setupAgentPrepFixture(t)
	other := f.seedOtherConnection(t)
	const ownInstallation, otherInstallation = "880001", "880002"
	for id, installation := range map[uuid.UUID]string{f.vcsConn: ownInstallation, other.ID: otherInstallation} {
		if err := f.db.Model(&models.VCSConnection{}).Where("id = ?", id).Update("installation_id", installation).Error; err != nil {
			t.Fatalf("setting the installation of connection %s: %v", id, err)
		}
	}
	// Written directly: the shape of an inventory row stored before the API checked the connection.
	stored := func(connection uuid.UUID) models.AnsibleInventory {
		t.Helper()
		inventory := models.AnsibleInventory{
			ID: uuid.New(), OrganizationID: f.orgA, Name: "vcsscope-inv-" + uuid.NewString()[:8], Type: models.InventoryTypeVCS,
			VCSConnectionID: &connection, VCSRepository: "acme/inventories", VCSBranch: "main", InventoryPath: "hosts.yml",
		}
		if err := f.db.Create(&inventory).Error; err != nil {
			t.Fatalf("writing the inventory row: %v", err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", inventory.ID).Delete(&models.AnsibleInventory{}) })
		return inventory
	}
	storedEarlier, own := stored(other.ID), stored(f.vcsConn)
	h := &VCSAppInstallationHandlerV2{
		vcsRegistry:       vcs.NewProviderRegistry(nil, nil, nil, nil),
		vcsConnectionRepo: repository.NewVCSConnectionRepository(f.db),
	}

	t.Run("the delivery match", func(t *testing.T) {
		both := []models.AnsibleInventory{storedEarlier, own}
		if kept := h.filterInventoriesByInstallation(both, otherInstallation); len(kept) != 0 {
			t.Errorf("a delivery of the other organization's installation is matched to %d inventor(ies) of the first", len(kept))
		}
		kept := h.filterInventoriesByInstallation(both, ownInstallation)
		if len(kept) != 1 || kept[0].ID != own.ID {
			t.Errorf("a delivery of the organization's own installation is matched to %d inventor(ies), want the one naming its own connection", len(kept))
		}
	})
}

// A push whose playbook was deleted after the delivery was matched to it asks for no sync, and says so
// instead of recording a failure on a playbook that is gone (#1497).
func TestWebhookSync_DeletedMeanwhile(t *testing.T) {
	f := setupAgentPrepFixture(t)
	h := &VCSAppInstallationHandlerV2{workItems: coreansible.NewWorkItemService(f.db, nil)}
	stored := f.storedPlaybookNaming(t, playbookSpec{}, f.seedOtherConnection(t))
	if err := f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", stored.ID).Error; err != nil {
		t.Fatal(err)
	}
	if item, err := h.requestPlaybookSync(stored); !errors.Is(err, repository.ErrWorkItemParentGone) {
		t.Errorf("the push of a deleted playbook returned %v, %v, want ErrWorkItemParentGone", item, err)
	}
	var synced ansibleTally
	h.syncPushedPlaybooks([]models.AnsiblePlaybook{*stored}, "acme/playbooks", "main", "", deliveryAttribution{}, tallies{}, &synced)
	if synced.playbooks != 0 || len(synced.failedPlaybooks) != 0 {
		t.Errorf("a deleted playbook was counted: %+v", synced)
	}
}
