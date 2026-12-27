// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// The tests of the webhook handlers call the parts of a dispatch by the names below. Each only
// resolves the delivery's connections, as the handlers do, and calls vcsdispatch.

// webhookSyncTimeout is the dispatcher's SyncTimeout in requestInventorySync.
var webhookSyncTimeout = 30 * time.Second

func connectionIDs(conns []models.VCSConnection) map[uuid.UUID]bool {
	ids := map[uuid.UUID]bool{}
	for i := range conns {
		ids[conns[i].ID] = true
	}
	return ids
}

// onInstallation is every connection with the installation id, whatever its provider: a fixture puts
// one on a GitLab connection, which installationConnections leaves out.
func (h *VCSAppInstallationHandlerV2) onInstallation(installationID string) map[uuid.UUID]bool {
	ids := map[uuid.UUID]bool{}
	for _, provider := range []models.VCSProvider{models.VCSProviderGitHub, models.VCSProviderGitLab} {
		conns, _ := h.vcsConnectionRepo.ListByProvider(provider)
		for i := range conns {
			if installationID != "" && conns[i].InstallationID == installationID {
				ids[conns[i].ID] = true
			}
		}
	}
	return ids
}

func (h *VCSAppInstallationHandlerV2) requestInventorySync(inv *models.AnsibleInventory) bool {
	d := h.dispatcher()
	d.SyncTimeout = webhookSyncTimeout
	counted, _ := d.RequestInventorySync(context.Background(), inv, models.VCSChangeSourceWebhook)
	return counted
}

func (h *VCSAppInstallationHandlerV2) requestPlaybookSync(pb *models.AnsiblePlaybook) (*models.WorkItem, error) {
	return h.dispatcher().RequestPlaybookSync(context.Background(), pb, models.VCSChangeSourceWebhook)
}

func (h *VCSAppInstallationHandlerV2) launchWebhookTemplates(pb *models.AnsiblePlaybook, repo string, push coreansible.PushLaunch, capture *models.WorkItem) int {
	launched, _ := h.dispatcher().LaunchTemplates(context.Background(), pb, &vcsdispatch.PushChange{
		Repository: repo, Branch: push.Ref, Commit: push.Commit, AtHead: push.AtHead, Source: models.VCSChangeSourceWebhook,
	}, capture)
	return launched
}

func (h *VCSAppInstallationHandlerV2) syncPushedPlaybooks(matched []models.AnsiblePlaybook, repo, branch, commit string, _ deliveryAttribution, _ tallies, synced *ansibleTally) {
	var conns []models.VCSConnection
	for i := range matched {
		conns = append(conns, models.VCSConnection{ID: *matched[i].VCSConnectionID}) // also when it is gone
	}
	reached, _ := h.dispatcher().SyncPlaybooks(context.Background(), vcsdispatch.PushChange{
		Targets: vcsdispatch.TargetsOf(conns), Repository: repo, Branch: branch, Commit: commit, Source: models.VCSChangeSourceWebhook,
	}, matched)
	synced.playbooks += reached.Playbooks
	synced.failedPlaybooks = append(synced.failedPlaybooks, reached.FailedPlaybooks...)
}

func (h *VCSAppInstallationHandlerV2) filterInventoriesByInstallation(inventories []models.AnsibleInventory, installationID string) []models.AnsibleInventory {
	return h.dispatcher().KeepInventories(context.Background(), inventories, h.onInstallation(installationID))
}

func (h *VCSAppInstallationHandlerV2) filterInventoriesByADOOrg(inventories []models.AnsibleInventory, adoOrg string) []models.AnsibleInventory {
	return h.dispatcher().KeepInventories(context.Background(), inventories, connectionIDs(h.adoConnections(adoOrg)))
}

func (h *VCSAppInstallationHandlerV2) filterPlaybooksByInstallation(playbooks []models.AnsiblePlaybook, installationID string) []models.AnsiblePlaybook {
	return h.dispatcher().KeepPlaybooks(context.Background(), playbooks, h.onInstallation(installationID))
}

func (h *VCSAppInstallationHandlerV2) filterPlaybooksByADOOrg(playbooks []models.AnsiblePlaybook, adoOrg string) []models.AnsiblePlaybook {
	return h.dispatcher().KeepPlaybooks(context.Background(), playbooks, connectionIDs(h.adoConnections(adoOrg)))
}

func (h *VCSAppInstallationHandlerV2) syncAnsibleOnGitHubPush(repo, branch, commit, installationID string, _ deliveryAttribution, _ tallies) ansibleTally {
	return h.syncAnsible(h.installationConnections(installationID), models.VCSProviderGitHub, repo, branch, commit)
}

func (h *VCSAppInstallationHandlerV2) syncAnsibleOnADOPush(repo, branch, commit, adoOrg string, _ deliveryAttribution, _ tallies) ansibleTally {
	return h.syncAnsible(h.adoConnections(adoOrg), models.VCSProviderAzureDevOps, repo, branch, commit)
}

func (h *VCSAppInstallationHandlerV2) syncAnsible(conns []models.VCSConnection, provider models.VCSProvider, repo, branch, commit string) ansibleTally {
	reached, _ := h.dispatcher().PushAnsible(context.Background(), vcsdispatch.PushChange{
		Targets: vcsdispatch.TargetsOf(conns), Provider: provider,
		Repository: repo, Branch: branch, Commit: commit, Source: models.VCSChangeSourceWebhook,
	})
	return ansibleTally{playbooks: reached.Playbooks, inventories: reached.Inventories, failedPlaybooks: reached.FailedPlaybooks}
}

func (h *VCSAppInstallationHandlerV2) workspaceConnection(ws *models.Workspace) (*models.VCSConnection, error) {
	return h.dispatcher().WorkspaceConnection(ws)
}

func (h *VCSAppInstallationHandlerV2) filterWorkspacesByInstallation(workspaces []models.Workspace, installationID string) []models.Workspace {
	return h.dispatcher().KeepWorkspaces(workspaces, h.onInstallation(installationID))
}

func (h *VCSAppInstallationHandlerV2) filterWorkspacesByADOOrg(workspaces []models.Workspace, adoOrg string) []models.Workspace {
	return h.dispatcher().KeepWorkspaces(workspaces, connectionIDs(h.adoConnections(adoOrg)))
}

func (h *VCSAppInstallationHandlerV2) filterModulesByInstallation(modules []models.Module, installationID string) []models.Module {
	return h.dispatcher().KeepModules(modules, h.onInstallation(installationID))
}

// deliveryAttribution names the organizations a delivery belongs to; tallies is no longer read.
type (
	deliveryAttribution struct{ orgs []uuid.UUID }
	tallies             struct{}
	ansibleTally        struct {
		playbooks, inventories int
		failedPlaybooks        []string
	}
)

func (h *VCSAppInstallationHandlerV2) adoAttribution(adoOrg string) (a deliveryAttribution) {
	for _, conn := range h.adoConnections(adoOrg) {
		if !slices.Contains(a.orgs, conn.OrganizationID) {
			a.orgs = append(a.orgs, conn.OrganizationID)
		}
	}
	return a
}

// captureSpec is the commit a webhook delivery asks one workspace to run, and where to fetch it.
type captureSpec struct {
	commit       string
	fetchRef     string // the ref a commit outside the branches is fetched by, such as refs/pull/7/head
	committer    string
	sourceBranch string
	prNumber     int
	speculative  bool
	checkHead    bool
}

const maxPushAttempts = vcsdispatch.MaxPushAttempts

// queueCapturedRun is vcsdispatch.Dispatcher.QueueRun for a webhook delivery.
func (h *VCSAppInstallationHandlerV2) queueCapturedRun(ctx context.Context, ws *models.Workspace, s captureSpec, supersede func(*gorm.DB, *repository.RunRepository, *repository.ConfigurationVersionRepository)) (run *models.Run, created bool, err error) {
	return h.dispatcher().QueueRun(ctx, ws, vcsdispatch.Capture{
		Commit: s.commit, FetchRef: s.fetchRef, Committer: s.committer, Branch: ws.VCSBranch,
		SourceBranch: s.sourceBranch, PRNumber: s.prNumber, Speculative: s.speculative, CheckHead: s.checkHead,
	}, supersede)
}
