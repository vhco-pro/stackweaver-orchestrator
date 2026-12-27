// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	terraform "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/response"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// VCSAppInstallationHandlerV2 handles VCS App installation flow (GitHub, Azure DevOps)
type VCSAppInstallationHandlerV2 struct {
	vcsConnectionRepo  *repository.VCSConnectionRepository
	orgRepo            *repository.OrganizationRepository
	moduleRepo         *repository.ModuleRepository
	workspaceRepo      *repository.WorkspaceRepository
	runRepo            *repository.RunRepository
	configVersionRepo  *repository.ConfigurationVersionRepository
	inventoryRepo      *repository.AnsibleInventoryRepository
	playbookRepo       *repository.AnsiblePlaybookRepository
	webhookEventRepo   *repository.WebhookEventRepository // For recording webhook deliveries
	authService        *auth.Service
	rbacService        *rbac.Service // For the manage-vcs-settings check on the installation flows
	githubAppManager   *vcs.GitHubAppManager
	azureDevOpsManager *vcs.AzureDevOpsManager
	vcsRegistry        *vcs.ProviderRegistry
	statusService      *vcs.GitHubStatusService      // For GitHub status checks
	adoStatusService   *vcs.AzureDevOpsStatusService // For Azure DevOps PR status checks
	registryPublisher  *RegistryPublishingHandler    // For tag push event handling
	storageClient      storage.Client
	workItems          *coreansible.WorkItemService // inventory and playbook syncs, as work items (#933, D2)

	// verifyADOAccount proves that an Azure DevOps connection's token reaches the Azure DevOps
	// organization it names. Nil means verifyADOAccountWithToken; a test replaces it.
	verifyADOAccount func(ctx context.Context, conn *models.VCSConnection) error

	// appURL is the SPA's public origin (STACKWEAVER_APP_URL). GitHub returns a person who
	// authorized the App to its /vcs/github/authorized page (SetAppURL).
	appURL string

	// orgResolver answers the token checks of a completion whose organization is in its state
	// (SetOrgResolver). Without one such a completion refuses every token.
	orgResolver middleware.OrgResolver

	// Optional webhook template launcher (SetTemplateLauncher): templates with
	// launch_on_webhook fire when their playbook's repo receives a push.
	templateRepo      *repository.AnsibleJobTemplateRepository
	webhookJobService *coreansible.JobService

	// prWorkspacesLoaded, when set, sees the workspaces a pull request delivery loaded, before the
	// delivery filters and captures them. Only tests set it (#1212).
	prWorkspacesLoaded func(workspaces []models.Workspace)

	// playbooksLoaded, when set, sees the playbooks a push delivery matched, before the delivery
	// requests their captures. Only tests set it.
	playbooksLoaded func(playbooks []models.AnsiblePlaybook)

	// playbookCaptureRequested, when set, sees the capture a push delivery requested for a playbook, before
	// the delivery launches the playbook's templates. Only tests set it.
	playbookCaptureRequested func(capture *models.WorkItem)

	// captureTimeout bounds the creation of one delivered run; zero means defaultCaptureTimeout.
	// Only tests set it.
	captureTimeout time.Duration

	// branchHead reads the commit a workspace's branch points at. Nil asks the VCS provider; a test
	// replaces it.
	branchHead func(ctx context.Context, ws *models.Workspace) (string, error)

	// playbookHead is branchHead for the branch of a playbook, and changedPaths lists the paths a push
	// changed on the branch of a workspace. Nil asks the VCS provider; a test replaces them.
	playbookHead func(ctx context.Context, pb *models.AnsiblePlaybook) (string, error)
	changedPaths func(ctx context.Context, ws *models.Workspace, update vcs.BranchUpdate) ([]string, error)

	// pushDecided, when set, runs between the decision that a push may run and the transaction that
	// creates its run. Only tests set it.
	pushDecided func()
}

// SetTemplateLauncher wires webhook-triggered template launches. Optional;
// without it pushes only sync playbooks/inventories (legacy behavior).
func (h *VCSAppInstallationHandlerV2) SetTemplateLauncher(templateRepo *repository.AnsibleJobTemplateRepository, jobService *coreansible.JobService) {
	h.templateRepo = templateRepo
	h.webhookJobService = jobService
}

// launchWebhookTemplates launches every enabled template of the playbook that
// opted into webhook launches. The jobs wait for capture, the snapshot the push requested, and run
// it, also when it ended before they are launched; without one nothing launches, because a job would run the code the push replaced.
// A push launches a template once, however often it is delivered. Best-effort:
// failures are logged and never fail the webhook delivery. Returns the number of launched jobs.
func (h *VCSAppInstallationHandlerV2) launchWebhookTemplates(playbook *models.AnsiblePlaybook, repo string, push coreansible.PushLaunch, capture *models.WorkItem) int {
	if h.templateRepo == nil || h.webhookJobService == nil || capture == nil {
		return 0
	}
	templates, err := h.templateRepo.ListWebhookLaunchByPlaybook(playbook.ID)
	if err != nil {
		logger.Errorf("Webhook launch: failed to list templates for playbook %s: %v", playbook.ID, err)
		return 0
	}
	launched := 0
	for i := range templates {
		template := &templates[i]
		launch := func(push coreansible.PushLaunch) (*models.AnsibleJob, error) {
			return h.webhookJobService.LaunchUnattended(context.Background(), template.ID,
				coreansible.TemplateLaunchOverrides{PlaybookCapture: capture.ID, LaunchType: models.JobLaunchWebhook, Push: &push}, nil)
		}
		job, err := launch(push)
		if errors.Is(err, coreansible.ErrPushPassed) && h.playbookAt(playbook, push.Commit) {
			// Not an old delivery: the branch has returned to the commit.
			push.AtHead = true
			job, err = launch(push)
		}
		if errors.Is(err, coreansible.ErrPushLaunched) || errors.Is(err, coreansible.ErrPushPassed) {
			logger.Infof("Webhook launch: push to %s@%s at %s starts no job of template %q: %v", repo, push.Ref, push.Commit, template.Name, err)
			continue
		}
		if errors.Is(err, coreansible.ErrWebhookLaunchOff) {
			logger.Infof("Webhook launch: launch on push of template %q was turned off meanwhile", template.Name)
			continue
		}
		if err != nil {
			logger.Warnf("Webhook launch: template %q failed to launch: %v", template.Name, err)
			continue
		}
		logger.Infof("Webhook launch: push to %s@%s launched template %q (playbook %q) as job %s", repo, push.Ref, template.Name, playbook.Name, job.ID)
		launched++
	}
	return launched
}

// playbookAt reports whether the playbook's branch is known to be at the commit.
func (h *VCSAppInstallationHandlerV2) playbookAt(playbook *models.AnsiblePlaybook, commit string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), webhookSyncTimeout)
	defer cancel()
	read := h.playbookHead
	if read == nil {
		read = func(ctx context.Context, pb *models.AnsiblePlaybook) (string, error) {
			conn, err := h.playbookConnection(ctx, pb)
			if err != nil {
				return "", fmt.Errorf("reading the VCS connection: %w", err)
			}
			return h.headOfBranch(ctx, conn, pb.VCSRepository, pb.VCSBranch)
		}
	}
	head, err := read(ctx, playbook)
	if err != nil {
		logger.Warnf("Webhook launch: reading the head of the branch of playbook %s: %v", playbook.ID, err)
	}
	return err == nil && head == commit
}

func NewVCSAppInstallationHandlerV2(
	vcsConnectionRepo *repository.VCSConnectionRepository,
	orgRepo *repository.OrganizationRepository,
	moduleRepo *repository.ModuleRepository,
	workspaceRepo *repository.WorkspaceRepository,
	runRepo *repository.RunRepository,
	configVersionRepo *repository.ConfigurationVersionRepository,
	inventoryRepo *repository.AnsibleInventoryRepository,
	playbookRepo *repository.AnsiblePlaybookRepository,
	webhookEventRepo *repository.WebhookEventRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	githubAppManager *vcs.GitHubAppManager,
	azureDevOpsManager *vcs.AzureDevOpsManager,
	vcsRegistry *vcs.ProviderRegistry,
	registryPublisher *RegistryPublishingHandler,
	storageClient storage.Client,
	workItems *coreansible.WorkItemService,
) *VCSAppInstallationHandlerV2 {
	// Create status service from app manager if available
	var statusService *vcs.GitHubStatusService
	if githubAppManager != nil && githubAppManager.IsEnabled() {
		appService := githubAppManager.GetService()
		if appService != nil {
			statusService = vcs.NewGitHubStatusService(appService)
		}
	}

	// Create Azure DevOps status service if available
	var adoStatusService *vcs.AzureDevOpsStatusService
	if azureDevOpsManager != nil && azureDevOpsManager.IsEnabled() && vcsRegistry != nil {
		adoStatusService = vcs.NewAzureDevOpsStatusService(azureDevOpsManager, vcsRegistry.GetConnUpdater())
	}

	return &VCSAppInstallationHandlerV2{
		vcsConnectionRepo:  vcsConnectionRepo,
		orgRepo:            orgRepo,
		moduleRepo:         moduleRepo,
		workspaceRepo:      workspaceRepo,
		runRepo:            runRepo,
		configVersionRepo:  configVersionRepo,
		inventoryRepo:      inventoryRepo,
		playbookRepo:       playbookRepo,
		webhookEventRepo:   webhookEventRepo,
		authService:        authService,
		rbacService:        rbacService,
		githubAppManager:   githubAppManager,
		azureDevOpsManager: azureDevOpsManager,
		vcsRegistry:        vcsRegistry,
		statusService:      statusService,
		adoStatusService:   adoStatusService,
		registryPublisher:  registryPublisher,
		storageClient:      storageClient,
		workItems:          workItems,
	}
}

// webhookSyncTimeout bounds a webhook-triggered inventory sync request and its failure record,
// including every lock wait in them (#1113, D2).
var webhookSyncTimeout = 30 * time.Second

// requestInventorySync requests the webhook-triggered sync of an inventory as a work item. The
// credential the clone needs is resolved when a launcher runs it, never carried on the request. A
// refused or failed file sync request is recorded on the inventory unless a file sync of it is
// waiting or running; a request whose wait timed out writes nothing (#1113, D2). The request is for the
// source the delivery matched inv by: an inventory whose source changed since gets no sync and no
// record. requestInventorySync reports whether the delivery counts the inventory: true when it queued
// a sync, recorded the refusal or failure, or left it to an active sync; false when the source
// changed before the queueing or the record, or when the queueing or the record failed.
func (h *VCSAppInstallationHandlerV2) requestInventorySync(inv *models.AnsibleInventory) bool {
	if h.workItems == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), webhookSyncTimeout)
	defer cancel()
	source := coreansible.SourceOf(inv)
	_, err := h.workItems.RequestInventorySyncOf(ctx, inv, "webhook", source)
	if errors.Is(err, coreansible.ErrSyncSourceChanged) {
		return false
	}
	if err == nil {
		return true
	}
	if errors.Is(err, repository.ErrWorkItemParentGone) {
		logger.Infof("Skipping inventory %s: it was deleted after the push was matched to it", inv.ID)
		return false
	}
	deleting := errors.Is(err, repository.ErrWorkItemParentDeleting)
	if deleting {
		logger.Warnf("Inventory %q (%s) gets no sync for this push: its project or organization is being deleted", inv.Name, inv.ID)
	} else {
		logger.Errorf("Error requesting a sync of inventory %s: %v", inv.ID, err)
	}
	// A queueing that failed or timed out started nothing and records nothing, so it is not counted.
	if inv.Type == models.InventoryTypeConstructed || ctx.Err() != nil {
		return false
	}
	reason, refused := coreansible.FileSyncRefusal(err)
	switch {
	case deleting:
		reason = coreansible.PushedInventoryDeletingReason
	case !refused:
		reason = coreansible.FirstSyncRetryReason
	}
	recordCtx, recordCancel := context.WithTimeout(context.Background(), webhookSyncTimeout)
	defer recordCancel()
	// The refusal or failure is counted once it is recorded, or left to an active sync of the
	// inventory or a later status write; a record refused because the source changed, or one that
	// failed, is not.
	if recErr := h.workItems.RecordFileSyncFailure(recordCtx, inv.ID, reason, coreansible.WebhookSyncFailure, coreansible.ForSource(source), coreansible.ObservedVersion(inv.SyncStatusVersion)); recErr != nil {
		if !errors.Is(recErr, coreansible.ErrSyncSourceChanged) {
			logger.Errorf("Error recording the refused sync of inventory %s: %v", inv.ID, recErr)
		}
		return false
	}
	return true
}

// requestPlaybookSync requests the webhook-triggered snapshot of a playbook, for the source the
// delivery matched it by. A request that fails is recorded as the playbook's last sync and returned.
// The error is ErrSyncSourceChanged when the playbook has another source by now: the delivery is not
// for it, so the caller neither launches its templates nor counts it. The same holds for
// ErrWorkItemParentGone, when the playbook was deleted.
func (h *VCSAppInstallationHandlerV2) requestPlaybookSync(pb *models.AnsiblePlaybook) (*models.WorkItem, error) {
	if h.workItems == nil {
		return nil, nil //nolint:nilnil // without the service nothing is requested, and nothing failed
	}
	item, err := h.workItems.RequestPlaybookSnapshotOf(context.Background(), pb, "webhook", pb.SnapshotSource())
	if err == nil {
		return item, nil
	}
	if errors.Is(err, repository.ErrWorkItemParentGone) {
		logger.Infof("Skipping playbook %s: it was deleted after the push was matched to it", pb.ID)
		return nil, err
	}
	if !errors.Is(err, coreansible.ErrSyncSourceChanged) {
		reason := coreansible.PushSyncRetryReason
		if errors.Is(err, repository.ErrWorkItemParentDeleting) {
			reason = coreansible.PushedPlaybookDeletingReason
			logger.Warnf("Playbook %q (%s) gets no sync for this push, and its webhook templates do not launch: its project or organization is being deleted", pb.Name, pb.ID)
		} else {
			logger.Errorf("Error requesting a sync of playbook %s, whose webhook templates do not launch: %v", pb.ID, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), webhookSyncTimeout)
		defer cancel()
		recErr := h.workItems.RecordPlaybookSyncFailure(ctx, pb, reason)
		if recErr == nil {
			return nil, err
		}
		if errors.Is(recErr, gorm.ErrRecordNotFound) {
			return nil, repository.ErrWorkItemParentGone // the delete went through
		}
		if !errors.Is(recErr, coreansible.ErrSyncSourceChanged) {
			logger.Errorf("%v", recErr)
			return nil, err
		}
		err = recErr
	}
	logger.Infof("Skipping playbook %s: its source changed after the push was matched to it", pb.ID)
	return nil, err
}

// notForDelivery reports whether err says that what a delivery was matched to has another source by now or was
// deleted, so the delivery is not for it.
func notForDelivery(err error) bool {
	return errors.Is(err, coreansible.ErrSyncSourceChanged) || errors.Is(err, repository.ErrWorkItemParentGone)
}

// syncPushedPlaybooks requests the snapshots of the playbooks a push of repository and branch to commit matched,
// launches the webhook-enabled templates of each one requested, and adds both outcomes to synced and to
// the delivery's tallies.
func (h *VCSAppInstallationHandlerV2) syncPushedPlaybooks(matched []models.AnsiblePlaybook, repository, branch, commit string, attribution deliveryAttribution, reached tallies, synced *ansibleTally) {
	if h.playbooksLoaded != nil {
		h.playbooksLoaded(matched)
	}
	for i := range matched {
		playbook := &matched[i]
		logger.Infof("Triggering sync for playbook: %s (ID: %s)", playbook.Name, playbook.ID)
		item, err := h.requestPlaybookSync(playbook)
		if notForDelivery(err) {
			continue
		}
		org := attribution.tally(reached, playbook.VCSConnectionID)
		if err != nil {
			synced.failedPlaybooks = append(synced.failedPlaybooks, playbook.Name)
			org.failedPlaybooks = append(org.failedPlaybooks, playbook.Name)
			continue
		}
		synced.playbooks++
		org.playbooks++
		if h.playbookCaptureRequested != nil {
			h.playbookCaptureRequested(item)
		}
		h.launchWebhookTemplates(playbook, repository, coreansible.PushLaunch{Ref: branch, Commit: commit}, item)
	}
}

// inventoryConnection loads the VCS connection an inventory names, within the inventory's
// organization. A push has no caller to authorize, so this is where an inventory row that names
// another organization's connection stops: the connection is not found, the inventory is not
// matched to the delivery and gets no clone URL. The inventory must name a connection.
func (h *VCSAppInstallationHandlerV2) inventoryConnection(ctx context.Context, inv *models.AnsibleInventory) (*models.VCSConnection, error) {
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx)
	return coreansible.InventoryVCSConnection(scope, inv.OrganizationID, *inv.VCSConnectionID)
}

// workspaceConnection loads the VCS connection a workspace names, within the workspace's
// organization, which is that of its project. It is how every webhook path reaches a workspace's
// connection: to match the workspace to a delivery, to clone for the run a push or a pull request
// starts, and to post a commit status. None of them has a caller to authorize, so a workspace row
// that names another organization's connection stops here: the connection is not found
// (gorm.ErrRecordNotFound), exactly as if it did not exist. The workspace must name a connection.
func (h *VCSAppInstallationHandlerV2) workspaceConnection(ws *models.Workspace) (*models.VCSConnection, error) {
	return h.vcsConnectionRepo.OrganizationScope().VCSConnectionForProject(*ws.VCSConnectionID, ws.ProjectID)
}

// CompleteAzureDevOpsInstallation is the last step of connecting an Azure DevOps organization.
// The SPA posts it, as the signed-in person, with the code and state Microsoft returned. The
// tokens it stores are those of whoever authorized at Microsoft, so it takes the person the
// state was issued to, still allowed to connect the organization the state names.
// POST /api/v2/vcs-connections/azure-devops/callback
func (h *VCSAppInstallationHandlerV2) CompleteAzureDevOpsInstallation(c *gin.Context) {
	// The code travels in the body, which access logs do not record, as a vcs-connections document.
	var req InstallationCompletionRequest
	if !jsonapi.BindDocument(c, &req, vcsConnectionsType) {
		return
	}
	code := req.Data.Attributes.Code
	if code == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "The authorization code is missing")
		return
	}

	if h.azureDevOpsManager == nil || !h.azureDevOpsManager.IsEnabled() {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Configuration Error", "Azure DevOps OAuth is not configured")
		return
	}

	// AUD-155: verify the HMAC-signed state before trusting any field.
	started, ok := readAzureDevOpsInstallState(c.Query("state"))
	if !ok {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid or expired state parameter")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if user.ID != started.userID {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", azureDevOpsInstallStateRefusal)
		return
	}
	adoOrgName := started.adoOrg

	org, err := h.orgRepo.GetByName(started.orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	// The organization is in the state and not in the URL, so the org wall leaves holding a
	// token to it to this handler. The permission is asked for again because the start may be up
	// to the state's lifetime ago.
	if !middleware.AuthorizeBodyResolvedOrg(c, h.orgResolver, func(middleware.OrgResolver) (uuid.UUID, error) { return org.ID, nil }) {
		return
	}
	if !h.authorizeConnecting(c, org.ID) {
		return
	}

	ctx := c.Request.Context()
	tokenResult, err := h.azureDevOpsManager.ExchangeCode(ctx, code)
	if err != nil {
		logger.Warnf("Exchanging the Azure DevOps authorization code for organization %s: %v", org.Name, err)
		if errors.Is(err, vcs.ErrAzureDevOpsUnavailable) {
			jsonapi.WriteError(c, http.StatusBadGateway, "Bad Gateway", azureDevOpsUnavailableDetail)
			return
		}
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", azureDevOpsAuthorizationRefusal)
		return
	}

	// Validate the token against Azure DevOps before saving the connection.
	// This call hits the global VSSPS profile endpoint first (which can trigger identity
	// materialization), then verifies access to the specified organization.
	adoProvider := vcs.NewAzureDevOpsProvider(h.azureDevOpsManager)
	if validationErr := adoProvider.ValidateTokenAndOrg(ctx, tokenResult.AccessToken, adoOrgName); validationErr != nil {
		logger.Warnf("Checking access to the Azure DevOps organization %q for organization %s: %v", adoOrgName, org.Name, validationErr)
		switch {
		case errors.Is(validationErr, vcs.ErrAzureDevOpsUnavailable):
			jsonapi.WriteError(c, http.StatusBadGateway, "Bad Gateway", azureDevOpsUnavailableDetail)
		case isIdentityNotMaterialized(validationErr):
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Azure DevOps Access Error", azureDevOpsIdentityInactive)
		default:
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Azure DevOps Access Error", azureDevOpsAccessRefusal)
		}
		return
	}
	verifiedAt := time.Now()

	var tokenExpiresAt *time.Time
	if tokenResult.ExpiresIn > 0 {
		t := time.Now().Add(time.Duration(tokenResult.ExpiresIn) * time.Second)
		tokenExpiresAt = &t
	}

	// The Azure DevOps organization is the connection's identity (#938): reconnecting it, in any
	// case, refreshes that connection's tokens, and another Azure DevOps organization adds one.
	existing, getErr := h.vcsConnectionRepo.GetByOrganizationProviderAndAccount(org.ID, models.VCSProviderAzureDevOps, adoOrgName)
	// Only "not found" means there is none. Any other error leaves the question unanswered, and
	// creating on it would be refused by the identity index anyway.
	if getErr != nil && !errors.Is(getErr, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check for an existing VCS connection")
		return
	}

	update := func(existing *models.VCSConnection) {
		existing.AccessToken = tokenResult.AccessToken
		existing.RefreshToken = tokenResult.RefreshToken
		existing.TokenExpiresAt = tokenExpiresAt
		if adoOrgName != "" {
			existing.AccountName = adoOrgName
			// ValidateTokenAndOrg above proved these tokens against adoOrgName.
			existing.AccountVerifiedAt = &verifiedAt
		}
		// Encrypt tokens at rest (#95, AUD-005) before persisting. No-op when encryption
		// is disabled. Without this the ADO OAuth callback stored tokens in cleartext,
		// unlike every other VCS connection write path.
		if h.vcsRegistry != nil {
			if err := h.vcsRegistry.EncryptTokens(existing); err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to encrypt VCS tokens")
				return
			}
		}
		if err := h.vcsConnectionRepo.Update(existing); err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update VCS connection")
			return
		}
		jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[VCSConnectionAckAttributes]{
			ID:         existing.ID.String(),
			Type:       "vcs-connections",
			Attributes: VCSConnectionAckAttributes{Provider: existing.Provider, AccountName: existing.AccountName},
		})
	}
	if getErr == nil {
		update(existing)
		return
	}

	connection := &models.VCSConnection{
		OrganizationID: org.ID,
		Provider:       models.VCSProviderAzureDevOps,
		AccessToken:    tokenResult.AccessToken,
		RefreshToken:   tokenResult.RefreshToken,
		TokenExpiresAt: tokenExpiresAt,
		AccountName:    adoOrgName,
		AccountType:    "organization",
	}
	if adoOrgName != "" {
		connection.AccountVerifiedAt = &verifiedAt
	}
	// Encrypt tokens at rest (#95, AUD-005) before persisting - matches the create path
	// in vcs_connections.go. No-op when encryption is disabled.
	if h.vcsRegistry != nil {
		if err := h.vcsRegistry.EncryptTokens(connection); err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to encrypt VCS tokens")
			return
		}
	}
	if err := h.vcsConnectionRepo.Create(connection); err != nil {
		// A concurrent completion for the same Azure DevOps organization created it first; this
		// one refreshes it.
		if repository.IsUniqueViolation(err) {
			if winner, err := h.vcsConnectionRepo.GetByOrganizationProviderAndAccount(org.ID, models.VCSProviderAzureDevOps, adoOrgName); err == nil {
				update(winner)
				return
			}
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create VCS connection")
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, jsonapi.Resource[VCSConnectionAckAttributes]{
		ID:         connection.ID.String(),
		Type:       "vcs-connections",
		Attributes: VCSConnectionAckAttributes{Provider: connection.Provider, AccountName: connection.AccountName},
	})
}

// verifyAzureDevOpsWebhook authenticates an Azure DevOps service-hook delivery via the
// Basic-auth password configured on the subscription (AUD-002). Fails closed: a missing
// secret, missing Basic-auth header, or password mismatch each yield 401.
func (h *VCSAppInstallationHandlerV2) verifyAzureDevOpsWebhook(c *gin.Context) bool {
	secret := h.azureDevOpsManager.GetWebhookSecret()
	if secret == "" {
		logger.Errorf("Azure DevOps webhook rejected: AZURE_DEVOPS_WEBHOOK_SECRET is not configured")
		webhookUnauthorized(c, "webhook authentication is not configured")
		return false
	}
	_, password, ok := c.Request.BasicAuth()
	if !ok {
		webhookUnauthorized(c, "missing webhook credentials")
		return false
	}
	if !hmac.Equal([]byte(password), []byte(secret)) {
		logger.Warnf("Azure DevOps webhook rejected: credential mismatch")
		webhookUnauthorized(c, "invalid webhook credentials")
		return false
	}
	return true
}

// HandleAzureDevOpsWebhook handles Azure DevOps Service Hook events (push and pull request)
// POST /api/v2/vcs-connections/azure-devops/webhook
func (h *VCSAppInstallationHandlerV2) HandleAzureDevOpsWebhook(c *gin.Context) {
	// AUD-002: authenticate the delivery before parsing. Azure DevOps service hooks carry no
	// HMAC; they authenticate with the Basic-auth credential configured on the subscription.
	// Fail closed: reject unless AZURE_DEVOPS_WEBHOOK_SECRET is set and matches the request's
	// Basic-auth password.
	if !h.verifyAzureDevOpsWebhook(c) {
		return // verifyAzureDevOpsWebhook already wrote the 401
	}

	payload, err := c.GetRawData()
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to read webhook payload")
		return
	}

	adoProvider := vcs.NewAzureDevOpsProvider(h.azureDevOpsManager)
	wp, err := adoProvider.ParseWebhookPayload(payload)
	if err != nil {
		logger.Errorf("Failed to parse Azure DevOps webhook payload: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to parse webhook payload")
		return
	}

	logger.Infof("Azure DevOps webhook - eventType=%s, repository=%s, branch=%s, commit=%s, PR=%d",
		wp.EventType, wp.Repository, wp.Branch, wp.Commit, wp.PRNumber)

	switch wp.EventType {
	case "push":
		h.handleAzureDevOpsPushEvent(c, wp, payload)
	case "pull_request":
		h.handleAzureDevOpsPullRequestEvent(c, wp, payload)
	default:
		h.recordAttributed(h.adoAttribution(wp.Organization), nil, fixedSummary("ignored", fmt.Sprintf("Event type %q not handled", wp.EventType)),
			wp.EventType, "azure_devops", wp.Repository, wp.Branch, wp.Commit, http.StatusOK, string(payload))
		response.Message(c, http.StatusOK, fmt.Sprintf("Event type %q ignored", wp.EventType))
	}
}

// handleAzureDevOpsPushEvent handles Azure DevOps git.push events - triggers plan-and-apply runs on the
// workspaces of every branch the push updated. A deleted branch is not one of them: nothing can be
// captured from it. The delivery is recorded with the first live branch, also behind a tag.
func (h *VCSAppInstallationHandlerV2) handleAzureDevOpsPushEvent(c *gin.Context, wp *vcs.WebhookPayload, payload []byte) {
	live := slices.DeleteFunc(slices.Clone(wp.BranchUpdates), func(u vcs.BranchUpdate) bool { return branchDeleted(u.Commit) })
	branchName, commitHash := wp.Branch, wp.Commit
	if len(live) > 0 {
		branchName, commitHash = live[0].Branch, live[0].Commit
	}
	if len(live) == 0 && branchDeleted(wp.Commit) {
		h.recordAttributed(h.adoAttribution(wp.Organization), nil, fixedSummary("ignored", branchDeletedIgnored),
			"push", "azure_devops", wp.Repository, wp.Branch, wp.Commit, http.StatusOK, string(payload))
		response.Message(c, http.StatusOK, branchDeletedIgnored)
		return
	}

	// Finding no workspace does not end the delivery: the repository's playbooks and inventories
	// are synced below either way, because an Ansible resource is linked to its repository, not to
	// a workspace.
	var queued, failed, stale []models.Workspace
	for _, update := range live {
		q, f, s := h.queueAzureDevOpsPushRuns(c, wp, update)
		queued, failed, stale = append(queued, q...), append(failed, f...), append(stale, s...)
	}

	// Sync inventories and playbooks for the repo and branch, whether or not a workspace matched.
	attribution := h.adoAttribution(wp.Organization)
	reached := tallies{}
	attribution.addWorkspaces(reached, queued, failed, stale)
	var synced ansibleTally
	for _, update := range live {
		synced.add(h.syncAnsibleOnADOPush(wp.Repository, update.Branch, update.Commit, wp.Organization, attribution, reached))
	}

	_, eventMessage := pushTallySummary(&orgTally{workspaces: queued, failed: failed, stale: stale, ansibleTally: synced})
	h.recordAttributed(attribution, reached, pushTallySummary,
		"push", "azure_devops", wp.Repository, branchName, commitHash, http.StatusOK, string(payload))

	response.Message(c, http.StatusOK, "Azure DevOps push event processed: "+eventMessage)
}

// queueAzureDevOpsPushRuns queues a run at the updated commit for each workspace that tracks the branch
// through the delivery's Azure DevOps organization and that the push's changes to this branch affect. It returns the
// workspaces that have their run, those whose run could not be queued and those the commit is no longer the
// branch's for.
func (h *VCSAppInstallationHandlerV2) queueAzureDevOpsPushRuns(c *gin.Context, wp *vcs.WebhookPayload, update vcs.BranchUpdate) (queued, failed, stale []models.Workspace) {
	workspaces, err := h.workspaceRepo.FindByVCSRepositoryAndBranch(wp.Repository, update.Branch)
	if err != nil {
		logger.Errorf("Error finding workspaces for %s/%s: %v", wp.Repository, update.Branch, err)
		return nil, nil, nil
	}
	// AUD-102 (ADO residual): only trigger workspaces connected through THIS delivery's ADO org.
	type changes struct {
		paths []string
		known bool
	}
	read := map[uuid.UUID]changes{} // by connection: each reads the repository with its own rights
	for _, ws := range h.filterWorkspacesByADOOrg(workspaces, wp.Organization) {
		if ws.FileTriggersEnabled {
			changed, ok := read[*ws.VCSConnectionID]
			if !ok {
				changed.paths, changed.known = h.pushedPaths(c.Request.Context(), &ws, update)
				read[*ws.VCSConnectionID] = changed
			}
			if changed.known && !h.isWorkspaceAffectedByFiles(ws, changed.paths) {
				logger.Infof("Workspace %s skipped (no changed files in its path)", ws.ID)
				continue
			}
		}
		run, created, err := h.queueDeliveredRun(c, &ws, captureSpec{commit: update.Commit, committer: wp.Committer}, func(_ *gorm.DB, runs *repository.RunRepository, versions *repository.ConfigurationVersionRepository) {
			terraform.AutoCancelConflictingRuns(runs, ws.ID, models.RunOperationPlanAndApply)
		})
		switch {
		case errors.Is(err, errStalePush):
			logger.Infof("Azure DevOps push: %v", err)
			stale = append(stale, ws)
			continue
		case err != nil:
			logger.Errorf("Azure DevOps push: %v", err)
			failed = append(failed, ws)
			continue
		case !created:
			logger.Infof("Azure DevOps push: workspace %s already has a run at %s", ws.ID, update.Commit)
		default:
			logger.Infof("Created run %s for workspace %s (ADO push, commit %s)", run.ID, ws.ID, update.Commit)
		}
		queued = append(queued, ws)
	}
	return queued, failed, stale
}

// syncAnsibleOnADOPush syncs the inventories and playbooks of an Azure DevOps push to repository
// and branch, connected through the delivery's Azure DevOps organization adoOrg, whatever files it
// changed, as syncAnsibleOnGitHubPush does. Only inventories of type vcs match
// (FindByVCSRepositoryAndBranch).
func (h *VCSAppInstallationHandlerV2) syncAnsibleOnADOPush(repositoryName, branchName, commit, adoOrg string, attribution deliveryAttribution, reached tallies) (synced ansibleTally) {
	inventories, _ := h.inventoryRepo.FindByVCSRepositoryAndBranch(repositoryName, branchName)
	// AUD-102 (ADO residual): only sync inventories connected through THIS delivery's ADO org.
	for _, inventory := range h.filterInventoriesByADOOrg(inventories, adoOrg) {
		inv := inventory
		if !h.requestInventorySync(&inv) {
			continue
		}
		synced.inventories++
		attribution.tally(reached, inv.VCSConnectionID).inventories++
	}
	if h.playbookRepo != nil {
		playbooks, _ := h.playbookRepo.ListByVCSRepositoryAndBranch(repositoryName, branchName)
		// Only sync playbooks connected through THIS delivery's Azure DevOps organization.
		h.syncPushedPlaybooks(h.filterPlaybooksByADOOrg(playbooks, adoOrg), repositoryName, branchName, commit, attribution, reached, &synced)
	}
	return synced
}

// branchDeletedIgnored is the recorded reason the deletion of a branch starts nothing.
const branchDeletedIgnored = "The branch was deleted"

// forkPullRequestIgnored is the recorded reason a pull request from a fork starts no run.
const forkPullRequestIgnored = "Pull requests from forks do not start speculative plans"

// handleAzureDevOpsPullRequestEvent handles Azure DevOps git.pullrequest.* events - triggers speculative plan runs.
// As in Terraform Enterprise by default, a pull request from a fork starts none.
func (h *VCSAppInstallationHandlerV2) handleAzureDevOpsPullRequestEvent(c *gin.Context, wp *vcs.WebhookPayload, payload []byte) {
	if wp.BaseBranch == "" || wp.HeadBranch == "" {
		logger.Infof("Azure DevOps PR event missing base/head branch, ignoring")
		response.Message(c, http.StatusOK, "PR event missing branch info, ignored")
		return
	}

	logger.Infof("Azure DevOps PR #%d: head=%s -> base=%s, commit=%s, repo=%s",
		wp.PRNumber, wp.HeadBranch, wp.BaseBranch, wp.Commit, wp.Repository)

	if wp.FromFork {
		h.recordAttributed(h.adoAttribution(wp.Organization), nil, fixedSummary("ignored", forkPullRequestIgnored),
			"pull_request", "azure_devops", wp.Repository, wp.BaseBranch, wp.Commit, http.StatusOK, string(payload))
		response.Message(c, http.StatusOK, forkPullRequestIgnored)
		return
	}

	// Find workspaces that match the target (base) branch with speculative plans enabled
	workspaces, err := h.workspaceRepo.ListSpeculativeByVCSRepositoryAndBranch(wp.Repository, wp.BaseBranch)
	if err != nil {
		logger.Errorf("Error finding workspaces for %s/%s: %v", wp.Repository, wp.BaseBranch, err)
		response.Message(c, http.StatusOK, fmt.Sprintf("No workspaces found: %v", err))
		return
	}
	if h.prWorkspacesLoaded != nil {
		h.prWorkspacesLoaded(workspaces)
	}
	// AUD-102 (ADO residual): only trigger workspaces connected through THIS delivery's ADO org.
	filteredWorkspaces := h.filterWorkspacesByADOOrg(workspaces, wp.Organization)

	if len(filteredWorkspaces) == 0 {
		h.recordAttributed(h.adoAttribution(wp.Organization), nil, fixedSummary("ignored", "No workspaces with speculative plans enabled"),
			"pull_request", "azure_devops", wp.Repository, wp.BaseBranch, wp.Commit, http.StatusOK, string(payload))
		response.Message(c, http.StatusOK, "No workspaces with speculative plans enabled")
		return
	}

	// Path-based filtering using changed files (if available)
	var untriggered []models.Workspace
	if len(wp.ChangedFiles) > 0 {
		pathFiltered := make([]models.Workspace, 0, len(filteredWorkspaces))
		for _, ws := range filteredWorkspaces {
			if h.isWorkspaceAffectedByFiles(ws, wp.ChangedFiles) {
				pathFiltered = append(pathFiltered, ws)
			}
		}
		// tfe_organization send_passing_statuses_for_untriggered_speculative_plans (ADO): skipped
		// workspaces still get a passing PR status when their org opts in.
		untriggered = splitUntriggeredWorkspaces(filteredWorkspaces, pathFiltered)
		if len(pathFiltered) == 0 {
			h.inBackground("passing statuses", func() {
				h.postUntriggeredPassingStatusesADO(context.Background(), untriggered, wp.PRNumber)
			})
			h.recordAttributed(h.adoAttribution(wp.Organization), nil,
				fixedSummary("ignored", "No workspace with speculative plans enabled matches the changed files"),
				"pull_request", "azure_devops", wp.Repository, wp.BaseBranch, wp.Commit, http.StatusOK, string(payload))
			response.Message(c, http.StatusOK, "No workspaces match the changed files")
			return
		}
		filteredWorkspaces = pathFiltered
	}

	logger.Infof("Azure DevOps PR #%d: triggering speculative plans for %d workspace(s)", wp.PRNumber, len(filteredWorkspaces))

	commitHash := wp.Commit

	var queued, failed []models.Workspace
	for _, workspace := range filteredWorkspaces {
		ws := workspace
		// The source branch's head is fetched by its ref: a pull request's commit need not be on the
		// workspace's branch.
		run, created, err := h.queueDeliveredRun(c, &ws, captureSpec{
			commit: commitHash, fetchRef: "refs/heads/" + wp.HeadBranch, committer: wp.Committer,
			sourceBranch: wp.HeadBranch, prNumber: wp.PRNumber, speculative: true,
		}, h.supersedeSpeculative(&ws, wp.HeadBranch, wp.PRNumber))
		if err != nil {
			logger.Errorf("Azure DevOps PR #%d: %v", wp.PRNumber, err)
			failed = append(failed, ws)
			continue
		}
		queued = append(queued, ws)
		if !created {
			logger.Infof("Azure DevOps PR #%d: workspace %s already has a run at %s", wp.PRNumber, ws.ID, commitHash)
			continue
		}
		logger.Infof("Created speculative run %s for workspace %s (ADO PR #%d, commit %s)",
			run.ID, ws.ID, wp.PRNumber, commitHash)

		var vcsConn *models.VCSConnection
		if ws.VCSConnectionID != nil {
			if vcsConn, err = h.workspaceConnection(&ws); err != nil {
				logger.Errorf("Failed to get VCS connection for workspace %s: %v", ws.ID, err)
				continue
			}
		}
		// The pending status is posted in the background, so the delivery is answered at once.
		go func(ws models.Workspace, run *models.Run, vcsConn *models.VCSConnection) {
			defer func() {
				if r := recover(); r != nil {
					logger.Errorf("PANIC posting the ADO PR status for workspace %s: %v", ws.ID, r)
				}
			}()
			ctx := context.Background()
			var err error

			// Create Azure DevOps PR status check (pending)
			if h.adoStatusService != nil && vcsConn != nil && wp.PRNumber > 0 {
				repoPath := ws.VCSRepository
				if repoPath == "" {
					repoPath = wp.Repository
				}
				repoParts := strings.SplitN(repoPath, "/", 2)
				if len(repoParts) == 2 {
					// Generate target URL for the status check
					baseURL := os.Getenv("STACKWEAVER_BASE_URL")
					if baseURL == "" {
						baseURL = "http://localhost:5173"
					}
					workspaceForURL, urlErr := h.workspaceRepo.GetByID(ws.ID)
					var targetURL string
					if urlErr == nil && workspaceForURL.Project.Organization.Name != "" {
						targetURL = fmt.Sprintf("%s/app/%s/workspaces/%s/runs/%s", baseURL, workspaceForURL.Project.Organization.Name, workspaceForURL.Name, run.ID)
					} else {
						targetURL = fmt.Sprintf("%s/workspaces/%s/runs/%s", baseURL, ws.ID, run.ID)
					}

					statusContext := fmt.Sprintf("terraform-plan/%s", ws.Name)
					if wsOrg := h.orgForWorkspace(&ws); wsOrg != nil && wsOrg.AggregatedCommitStatusEnabled {
						// tfe_organization aggregated_commit_status_enabled: one rolled-up context.
						statusContext = "terraform-plan"
					}
					token, tokenErr := func() (string, error) {
						if h.vcsRegistry != nil {
							if provider, pErr := h.vcsRegistry.GetProvider(vcsConn); pErr == nil {
								return provider.GetFreshToken(ctx, vcsConn)
							}
						}
						return vcsConn.AccessToken, nil
					}()
					if tokenErr == nil {
						err = h.adoStatusService.CreateOrUpdatePRStatus(
							ctx,
							token,
							vcsConn.AccountName,
							repoParts[0],
							repoParts[1],
							wp.PRNumber,
							vcs.StatusStatePending,
							statusContext,
							"Terraform plan is queued",
							targetURL,
						)
						if err != nil {
							logger.Errorf("Failed to create ADO PR status for run %s: %v", run.ID, err)
						} else {
							logger.Infof("Created ADO PR status for run %s (PR #%d, commit %s)", run.ID, wp.PRNumber, commitHash)
						}
					}
				}
			}
		}(ws, run, vcsConn)
	}

	// Every run is queued before the statuses that need none: each is a call to Azure DevOps.
	h.inBackground("passing statuses", func() {
		h.postUntriggeredPassingStatusesADO(context.Background(), untriggered, wp.PRNumber)
	})

	adoPRAttribution := h.adoAttribution(wp.Organization)
	adoPRReached := tallies{}
	adoPRAttribution.addWorkspaces(adoPRReached, queued, failed, nil)
	h.recordAttributed(adoPRAttribution, adoPRReached, pullRequestTallySummary(wp.PRNumber),
		"pull_request", "azure_devops", wp.Repository, wp.BaseBranch, commitHash, http.StatusOK, string(payload))

	response.Message(c, http.StatusOK, fmt.Sprintf("Azure DevOps PR event processed: %d workspace(s) queued for speculative plans", len(queued)))
}

// adoConnectionTrusted reports whether a delivery from the Azure DevOps organization adoOrg may
// reach conn. The connection must be an Azure DevOps connection for that organization, and its
// token must have proven access to it. The OAuth flow and the direct-create API prove it when the
// connection is made. A connection without the mark proves it here, once, with its stored token,
// and keeps the mark on success. Without the proof, anyone could create a connection naming
// another tenant's Azure DevOps organization and receive its deliveries. Fails closed.
func (h *VCSAppInstallationHandlerV2) adoConnectionTrusted(ctx context.Context, conn *models.VCSConnection, adoOrg string) bool {
	if conn == nil || conn.Provider != models.VCSProviderAzureDevOps || adoOrg == "" || !strings.EqualFold(conn.AccountName, adoOrg) {
		return false
	}
	if conn.AccountVerifiedAt != nil {
		return true
	}
	verify := h.verifyADOAccount
	if verify == nil {
		verify = h.verifyADOAccountWithToken
	}
	if err := verify(ctx, conn); err != nil {
		logger.Warnf("webhook: Azure DevOps connection %s has not proven access to %q; skipping: %v", conn.ID, conn.AccountName, err)
		return false
	}
	now := time.Now()
	if err := h.vcsConnectionRepo.MarkAccountVerified(conn.ID, now); err != nil {
		logger.Warnf("webhook: recording the verification of Azure DevOps connection %s: %v", conn.ID, err)
	}
	conn.AccountVerifiedAt = &now
	return true
}

// adoAccountValidator is the Azure DevOps provider's account check, declared where it is used.
type adoAccountValidator interface {
	ValidateTokenAndOrg(ctx context.Context, token, org string) error
}

// verifyADOAccountWithToken proves the connection's stored token against its Azure DevOps
// organization, refreshing the token first when needed.
func (h *VCSAppInstallationHandlerV2) verifyADOAccountWithToken(ctx context.Context, conn *models.VCSConnection) error {
	if h.vcsRegistry == nil {
		return errors.New("no VCS provider registry")
	}
	// GetProvider decrypts the tokens in place, so work on a copy and leave conn as loaded.
	c := *conn
	provider, err := h.vcsRegistry.GetProvider(&c)
	if err != nil {
		return fmt.Errorf("getting the provider: %w", err)
	}
	validator, ok := provider.(adoAccountValidator)
	if !ok {
		return errors.New("provider cannot validate an Azure DevOps account")
	}
	token, err := provider.GetFreshToken(ctx, &c)
	if err != nil {
		return fmt.Errorf("getting a fresh token: %w", err)
	}
	return validator.ValidateTokenAndOrg(ctx, token, c.AccountName)
}

// recordWebhookEvent records a webhook event for debugging and auditing, in the organization
// the delivery was proven to come from: one connected through its GitHub App installation or its
// Azure DevOps organization (recordAttributed calls it once per such organization). Without such
// an organization the event is recorded with none.
//
// It never guesses an organization from the repository name. Repository names are not unique
// across Azure DevOps organizations, and anyone can name a repository after another's, so a
// guess files one tenant's deliveries, payload included, into another tenant's event log.
func (h *VCSAppInstallationHandlerV2) recordWebhookEvent(trustedOrgID *uuid.UUID, eventType, provider, repoFullName, branch, commit, status, message string, responseCode int, payload string) {
	if h.webhookEventRepo == nil {
		return
	}

	orgID := trustedOrgID
	if orgID == nil {
		logger.Infof("Webhook delivery for repository %s comes from no connected installation or organization, recording without org", repoFullName)
	}

	event := &models.WebhookEvent{
		OrganizationID: orgID,
		EventType:      eventType,
		Provider:       provider,
		Repository:     repoFullName,
		Branch:         branch,
		Commit:         commit,
		Status:         status,
		ResponseCode:   responseCode,
		Message:        message,
		Payload:        payload,
		DeliveredAt:    time.Now(),
	}

	if err := h.webhookEventRepo.Create(event); err != nil {
		logger.Errorf("Failed to record webhook event: %v", err)
	}
}

// webhookUnauthorized writes a JSON:API 401 for a rejected webhook delivery.
func webhookUnauthorized(c *gin.Context, detail string) {
	jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", detail)
}

// verifyGitHubWebhook authenticates an incoming GitHub webhook via HMAC-SHA256 of the raw
// body against the configured secret (AUD-002). It fails closed: a missing secret, a missing
// X-Hub-Signature-256 header, or a signature mismatch each yield 401. Returns true only when
// the delivery is authentic.
func (h *VCSAppInstallationHandlerV2) verifyGitHubWebhook(c *gin.Context, payload []byte) bool {
	secret := ""
	if h.githubAppManager != nil {
		secret = h.githubAppManager.GetWebhookSecret()
	}
	if secret == "" {
		logger.Errorf("GitHub webhook rejected: GITHUB_WEBHOOK_SECRET is not configured")
		webhookUnauthorized(c, "webhook signature verification is not configured")
		return false
	}
	signature := c.GetHeader("X-Hub-Signature-256")
	if signature == "" {
		webhookUnauthorized(c, "missing webhook signature")
		return false
	}
	if !validGitHubSignature(payload, signature, secret) {
		logger.Warnf("GitHub webhook rejected: signature mismatch")
		webhookUnauthorized(c, "invalid webhook signature")
		return false
	}
	return true
}

// validGitHubSignature reports whether signatureHeader ("sha256=<hex>") is a valid HMAC-SHA256
// of payload under secret, compared in constant time.
func validGitHubSignature(payload []byte, signatureHeader, secret string) bool {
	const prefix = "sha256="
	if !strings.HasPrefix(signatureHeader, prefix) {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(signatureHeader[len(prefix):]), []byte(expected))
}

// filterWorkspacesByInstallation drops workspaces whose VCS connection does not belong to the
// webhook delivery's GitHub App installation (AUD-102). Matching by repo full_name + branch
// alone lets an attacker who installs the app on a same-named repo trigger runs in a victim
// org (VCS runs auto-apply); binding to the installation the workspace was actually connected
// through closes that. A workspace with no connection, an unloadable connection, or a
// mismatched/empty installation id is skipped and logged, never run.
func (h *VCSAppInstallationHandlerV2) filterWorkspacesByInstallation(workspaces []models.Workspace, installationID string) []models.Workspace {
	kept := make([]models.Workspace, 0, len(workspaces))
	for _, ws := range workspaces {
		if ws.VCSConnectionID == nil {
			logger.Warnf("webhook: workspace %s has no VCS connection; skipping (AUD-102)", ws.ID)
			continue
		}
		conn, err := h.workspaceConnection(&ws)
		if err != nil || conn == nil {
			logger.Warnf("webhook: workspace %s VCS connection load failed; skipping", ws.ID)
			continue
		}
		if conn.InstallationID == "" || conn.InstallationID != installationID {
			logger.Warnf("webhook: workspace %s connection installation %q != delivery installation %q; skipping cross-org trigger (AUD-102)", ws.ID, conn.InstallationID, installationID)
			continue
		}
		kept = append(kept, ws)
	}
	return kept
}

// filterInventoriesByInstallation is the ansible counterpart of filterWorkspacesByInstallation
// (AUD-102): it drops VCS inventories whose connection is not the delivery's installation, so a
// forged/foreign push cannot trigger another org's inventory sync (which runs cloud inventory
// plugins with that org's credentials).
func (h *VCSAppInstallationHandlerV2) filterInventoriesByInstallation(inventories []models.AnsibleInventory, installationID string) []models.AnsibleInventory {
	kept := make([]models.AnsibleInventory, 0, len(inventories))
	for _, inv := range inventories {
		if inv.VCSConnectionID == nil {
			continue
		}
		conn, err := h.inventoryConnection(context.Background(), &inv)
		if err != nil || conn == nil || conn.InstallationID == "" || conn.InstallationID != installationID {
			logger.Warnf("webhook: inventory %s connection installation does not match delivery installation %q; skipping (AUD-102)", inv.ID, installationID)
			continue
		}
		kept = append(kept, inv)
	}
	return kept
}

// filterWorkspacesByADOOrg is the Azure DevOps analogue of filterWorkspacesByInstallation
// (AUD-102 ADO residual). ADO has no installation id, but each connection is bound to one ADO
// organization (conn.AccountName), and the org is recoverable from the delivery's repository
// remoteUrl. Keep only workspaces whose connection is an ADO connection for the delivery's org
// - a same-named project/repo in another ADO org (all of which share the one webhook secret)
// can no longer inject runs. Fails closed: an empty/unresolved org keeps nothing.
func (h *VCSAppInstallationHandlerV2) filterWorkspacesByADOOrg(workspaces []models.Workspace, adoOrg string) []models.Workspace {
	kept := make([]models.Workspace, 0, len(workspaces))
	for _, ws := range workspaces {
		if ws.VCSConnectionID == nil {
			logger.Warnf("webhook: workspace %s has no VCS connection; skipping (AUD-102 ADO)", ws.ID)
			continue
		}
		conn, err := h.workspaceConnection(&ws)
		if err != nil || conn == nil {
			logger.Warnf("webhook: workspace %s VCS connection load failed; skipping", ws.ID)
			continue
		}
		if !h.adoConnectionTrusted(context.Background(), conn, adoOrg) {
			logger.Warnf("webhook: workspace %s connection ADO org %q != delivery org %q; skipping cross-org trigger (AUD-102 ADO)", ws.ID, conn.AccountName, adoOrg)
			continue
		}
		kept = append(kept, ws)
	}
	return kept
}

// filterInventoriesByADOOrg is the ansible-inventory counterpart of filterWorkspacesByADOOrg.
func (h *VCSAppInstallationHandlerV2) filterInventoriesByADOOrg(inventories []models.AnsibleInventory, adoOrg string) []models.AnsibleInventory {
	kept := make([]models.AnsibleInventory, 0, len(inventories))
	for _, inv := range inventories {
		if inv.VCSConnectionID == nil {
			continue
		}
		conn, err := h.inventoryConnection(context.Background(), &inv)
		if err != nil || !h.adoConnectionTrusted(context.Background(), conn, adoOrg) {
			logger.Warnf("webhook: inventory %s connection ADO org does not match delivery org %q; skipping (AUD-102 ADO)", inv.ID, adoOrg)
			continue
		}
		kept = append(kept, inv)
	}
	return kept
}

// playbookConnection loads the VCS connection a playbook names, within the organization of the
// playbook's project. A playbook row that names another organization's connection gets none.
// The playbook must name a connection.
func (h *VCSAppInstallationHandlerV2) playbookConnection(ctx context.Context, pb *models.AnsiblePlaybook) (*models.VCSConnection, error) {
	return coreansible.PlaybookVCSConnection(h.vcsConnectionRepo.OrganizationScope().WithContext(ctx), pb.ProjectID, *pb.VCSConnectionID)
}

// filterPlaybooksByInstallation keeps the playbooks connected through the delivery's GitHub App
// installation, as filterWorkspacesByInstallation does for workspaces. A push syncs a matched
// playbook and launches its webhook-enabled job templates, so a playbook matched by repository
// name alone would let a delivery for one installation run another organization's jobs.
func (h *VCSAppInstallationHandlerV2) filterPlaybooksByInstallation(playbooks []models.AnsiblePlaybook, installationID string) []models.AnsiblePlaybook {
	kept := make([]models.AnsiblePlaybook, 0, len(playbooks))
	for _, pb := range playbooks {
		if pb.VCSConnectionID == nil {
			continue
		}
		conn, err := h.playbookConnection(context.Background(), &pb)
		if err != nil || conn == nil || conn.InstallationID == "" || conn.InstallationID != installationID {
			logger.Warnf("webhook: playbook %s connection installation does not match delivery installation %q; skipping", pb.ID, installationID)
			continue
		}
		kept = append(kept, pb)
	}
	return kept
}

// filterPlaybooksByADOOrg is the Azure DevOps counterpart of filterPlaybooksByInstallation. Azure
// DevOps repository names (project/repository) are only unique within one Azure DevOps
// organization, so this binding is what tells two tenants' same-named repositories apart. Fails
// closed: an empty or unresolved delivery organization keeps nothing.
func (h *VCSAppInstallationHandlerV2) filterPlaybooksByADOOrg(playbooks []models.AnsiblePlaybook, adoOrg string) []models.AnsiblePlaybook {
	kept := make([]models.AnsiblePlaybook, 0, len(playbooks))
	for _, pb := range playbooks {
		if pb.VCSConnectionID == nil {
			continue
		}
		conn, err := h.playbookConnection(context.Background(), &pb)
		if err != nil || !h.adoConnectionTrusted(context.Background(), conn, adoOrg) {
			logger.Warnf("webhook: playbook %s connection Azure DevOps organization does not match delivery organization %q; skipping", pb.ID, adoOrg)
			continue
		}
		kept = append(kept, pb)
	}
	return kept
}

// filterModulesByInstallation keeps the registry modules connected through the delivery's GitHub
// App installation. A tag push publishes a version of every matched module, so a module matched
// by repository name alone would publish into another organization's registry.
func (h *VCSAppInstallationHandlerV2) filterModulesByInstallation(modules []models.Module, installationID string) []models.Module {
	kept := make([]models.Module, 0, len(modules))
	for _, m := range modules {
		if m.VCSConnectionID == nil {
			continue
		}
		conn, err := h.vcsConnectionRepo.OrganizationScope().VCSConnection(*m.VCSConnectionID, m.OrganizationID)
		if err != nil || conn == nil || conn.InstallationID == "" || conn.InstallationID != installationID {
			logger.Warnf("webhook: module %s connection installation does not match delivery installation %q; skipping", m.ID, installationID)
			continue
		}
		kept = append(kept, m)
	}
	return kept
}

// HandleInstallationWebhook handles GitHub App installation webhook events
// POST /api/v2/vcs-connections/github/webhook
func (h *VCSAppInstallationHandlerV2) HandleInstallationWebhook(c *gin.Context) {
	logger.Infof("Received webhook request - Method: %s, Path: %s", c.Request.Method, c.Request.URL.Path)

	// Verify webhook signature
	payload, err := c.GetRawData()
	if err != nil {
		logger.Errorf("Failed to read webhook payload: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to read webhook payload")
		return
	}

	logger.Infof("Received payload (size: %d bytes)", len(payload))

	// AUD-002: authenticate the delivery via HMAC-SHA256 of the raw body BEFORE parsing
	// anything. This webhook secret is the only authentication on the endpoint - without
	// this check an unauthenticated attacker could forge push/PR events and trigger
	// plan-and-apply runs. Fail closed: reject when the secret is unset or the signature is
	// missing/invalid (the routes sit outside the auth middleware group).
	if !h.verifyGitHubWebhook(c, payload) {
		return // verifyGitHubWebhook already wrote the 401
	}

	// Parse webhook event
	eventType := c.GetHeader("X-GitHub-Event")
	logger.Infof("Event type: %s", eventType)

	// Handle push events (both tag pushes for modules and branch pushes for workspaces)
	if eventType == "push" {
		// First check if it's a tag push (for module publishing)
		var pushEvent struct {
			Ref string `json:"ref"`
		}
		if err := json.Unmarshal(payload, &pushEvent); err == nil {
			if strings.HasPrefix(pushEvent.Ref, "refs/tags/") {
				// Tag push - handle module publishing
				h.handlePushEvent(c, payload)
				return
			} else if strings.HasPrefix(pushEvent.Ref, "refs/heads/") {
				// Branch push - handle workspace runs
				h.handleBranchPushEvent(c, payload)
				return
			}
		}
		// Fallback to old handler for tag pushes
		h.handlePushEvent(c, payload)
		return
	}

	// Handle pull request events (for speculative plans and status checks)
	if eventType == "pull_request" {
		h.handlePullRequestEvent(c, payload)
		return
	}

	if eventType != "installation" && eventType != "installation_repositories" {
		// Ignore other event types
		response.Message(c, http.StatusOK, "Event ignored")
		return
	}

	var installationEvent struct {
		Action       string `json:"action"`
		Installation struct {
			ID                  int64  `json:"id"`
			RepositorySelection string `json:"repository_selection"` // "all" or "selected"
			Repositories        []struct {
				ID   int64  `json:"id"`
				Name string `json:"name"`
			} `json:"repositories,omitempty"`
		} `json:"installation"`
		RepositoriesAdded []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"repositories_added,omitempty"`
		RepositoriesRemoved []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"repositories_removed,omitempty"`
		Sender struct {
			Login string `json:"login"`
		} `json:"sender"`
	}

	if err := json.Unmarshal(payload, &installationEvent); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to parse webhook payload")
		return
	}

	installationID := strconv.FormatInt(installationEvent.Installation.ID, 10)

	// Handle different installation events
	switch installationEvent.Action {
	case "created":
		// Acknowledged, and nothing else. A connection is made through the interactive flow:
		// InitiateInstallation sends a signed-in user to GitHub, and
		// CreateConnectionFromInstallation records the installation they came back with for
		// the organization they named.
		//
		// This used to connect the organization whose name equalled the installing account's
		// login. A delivery proves only that some GitHub account installed the app, and on an
		// app installable by any account that is anyone who holds a login equal to an
		// organization's name. Do not derive an organization from the payload here.
		c.Status(http.StatusOK)

	case "deleted":
		// The installation is gone from GitHub, so it goes from every organization that connected
		// it (#938); their workspaces, modules, playbooks and inventories are detached.
		deleted, err := h.vcsConnectionRepo.DeleteByInstallationID(installationID)
		if err != nil {
			logger.Errorf("Removing the connections on uninstalled installation %s: %v", installationID, err)
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		logger.Infof("Installation %s was uninstalled; removed %d connection(s)", installationID, len(deleted))
		response.Message(c, http.StatusOK, "Installation deleted")

	case "suspend":
		// Installation suspended - mark as inactive
		connections, _ := h.vcsConnectionRepo.ListByProvider(models.VCSProviderGitHub)
		for _, conn := range connections {
			if conn.InstallationID == installationID {
				// TODO: Add status field to mark as suspended
				break
			}
		}
		response.Message(c, http.StatusOK, "Installation suspended")

	case "unsuspend":
		// Installation unsuspended - mark as active
		connections, _ := h.vcsConnectionRepo.ListByProvider(models.VCSProviderGitHub)
		for _, conn := range connections {
			if conn.InstallationID == installationID {
				// TODO: Add status field to mark as active
				break
			}
		}
		response.Message(c, http.StatusOK, "Installation unsuspended")

	default:
		response.Message(c, http.StatusOK, "Event processed")
	}
}

// handlePushEvent handles GitHub push events for tag-based module publishing
func (h *VCSAppInstallationHandlerV2) handlePushEvent(c *gin.Context, payload []byte) {
	if h.registryPublisher == nil || h.moduleRepo == nil {
		logger.Infof("Registry publishing not configured (registryPublisher=%v, moduleRepo=%v)", h.registryPublisher != nil, h.moduleRepo != nil)
		response.Message(c, http.StatusOK, "Registry publishing not configured")
		return
	}

	var pushEvent struct {
		Ref        string `json:"ref"`
		RefType    string `json:"ref_type"`
		Repository struct {
			FullName string `json:"full_name"`
			ID       int64  `json:"id"`
		} `json:"repository"`
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
	}

	if err := json.Unmarshal(payload, &pushEvent); err != nil {
		logger.Errorf("Failed to parse push event: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to parse push event")
		return
	}

	logger.Infof("Received push event - ref=%s, repository=%s", pushEvent.Ref, pushEvent.Repository.FullName)

	// Only process tag push events
	if !strings.HasPrefix(pushEvent.Ref, "refs/tags/") {
		logger.Infof("Not a tag push event (ref=%s)", pushEvent.Ref)
		response.Message(c, http.StatusOK, "Not a tag push event")
		return
	}

	// Extract tag name
	tagName := strings.TrimPrefix(pushEvent.Ref, "refs/tags/")
	repositoryFullName := pushEvent.Repository.FullName

	logger.Infof("Processing tag push - tag=%s, repository=%s", tagName, repositoryFullName)

	// Find modules connected to this repository with auto-publish enabled
	modules, err := h.moduleRepo.FindByGitHubRepository(repositoryFullName)
	if err != nil {
		logger.Errorf("Error finding modules for repository %s: %v", repositoryFullName, err)
		response.Message(c, http.StatusOK, fmt.Sprintf("No modules found for repository: %v", err))
		return
	}
	// Only modules connected through this delivery's installation publish its tag.
	modules = h.filterModulesByInstallation(modules, strconv.FormatInt(pushEvent.Installation.ID, 10))

	if len(modules) == 0 {
		logger.Infof("No modules found for repository %s (auto-publish enabled)", repositoryFullName)
		response.Message(c, http.StatusOK, "No modules found for repository")
		return
	}

	logger.Infof("Found %d module(s) for repository %s", len(modules), repositoryFullName)

	// Process each module
	successCount := 0
	var unqueued []string // the modules whose organization was being deleted
	// GitHub drops the delivery after 10 seconds, and one organization being deleted can take 2 seconds for each
	// module. The modules after it are still captured.
	ctx := context.WithoutCancel(c.Request.Context())
	for _, module := range modules {
		if !module.AutoPublishTags {
			logger.Infof("Module %s/%s/%s has auto-publish disabled, skipping", module.Organization.Name, module.Name, module.Provider)
			continue
		}

		logger.Infof("Queueing the capture of module %s/%s/%s at tag %s", module.Organization.Name, module.Name, module.Provider, tagName)

		// Queue the tag's capture; the version is published when the capture uploads (#938).
		if err := h.registryPublisher.PublishFromGitTag(
			ctx,
			module.ID,
			tagName,
			repositoryFullName,
		); err != nil {
			if errors.Is(err, repository.ErrWorkItemParentGone) {
				logger.Infof("Module %s gets no capture of tag %s: %v", module.ID, tagName, err)
				continue
			}
			if errors.Is(err, repository.ErrWorkItemParentDeleting) {
				name := module.Name + "/" + module.Provider
				unqueued = append(unqueued, name)
				logger.Warnf("Module %s (%s) gets no capture of tag %s, whose version is not published: its organization is being deleted. Redeliver the event if it still exists afterwards", name, module.ID, tagName)
				continue
			}
			// Log error but continue processing other modules
			logger.Errorf("Failed to queue the capture of module %s/%s/%s at tag %s: %v", module.Organization.Name, module.Name, module.Provider, tagName, err)
			continue
		}

		successCount++
		logger.Infof("Queued the capture of module %s/%s/%s at tag %s", module.Organization.Name, module.Name, module.Provider, tagName)
	}

	message := fmt.Sprintf("Tag push event processed: %d module capture(s) queued", successCount)
	if len(unqueued) > 0 {
		message += fmt.Sprintf("; %d not queued because the organization is being deleted: %s", len(unqueued), strings.Join(unqueued, ", "))
	}
	response.Message(c, http.StatusOK, message)
}

// handleBranchPushEvent handles GitHub branch push events for workspace runs
// TFE-compatible: Creates plan runs (and apply runs if auto-apply enabled) when code is pushed to the default branch
func (h *VCSAppInstallationHandlerV2) handleBranchPushEvent(c *gin.Context, payload []byte) {
	var pushEvent struct {
		Ref        string `json:"ref"`
		After      string `json:"after"` // Commit SHA
		Deleted    bool   `json:"deleted"`
		Forced     bool   `json:"forced"`
		Repository struct {
			FullName string `json:"full_name"`
			ID       int64  `json:"id"`
		} `json:"repository"`
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
		Commits []struct {
			ID       string   `json:"id"`
			Message  string   `json:"message"`
			Added    []string `json:"added"`
			Removed  []string `json:"removed"`
			Modified []string `json:"modified"`
			Author   struct {
				Name  string `json:"name"`
				Email string `json:"email"`
			} `json:"author"`
		} `json:"commits"`
		Pusher struct {
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"pusher"`
	}

	if err := json.Unmarshal(payload, &pushEvent); err != nil {
		logger.Errorf("Failed to parse branch push event: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to parse push event")
		return
	}

	// Extract branch name from ref (e.g., "refs/heads/main" -> "main")
	branchName := strings.TrimPrefix(pushEvent.Ref, "refs/heads/")
	repositoryFullName := pushEvent.Repository.FullName
	commitHash := pushEvent.After
	committer := ""
	if len(pushEvent.Commits) > 0 {
		// Use the last commit's author as committer
		lastCommit := pushEvent.Commits[len(pushEvent.Commits)-1]
		committer = fmt.Sprintf("%s <%s>", lastCommit.Author.Name, lastCommit.Author.Email)
	} else if pushEvent.Pusher.Email != "" {
		committer = fmt.Sprintf("%s <%s>", pushEvent.Pusher.Name, pushEvent.Pusher.Email)
	}

	logger.Infof("Received branch push event - ref=%s, branch=%s, repository=%s, commit=%s", pushEvent.Ref, branchName, repositoryFullName, commitHash)

	installationID := strconv.FormatInt(pushEvent.Installation.ID, 10)
	if pushEvent.Deleted || branchDeleted(commitHash) {
		h.recordAttributed(h.installationAttribution(installationID), nil, fixedSummary("ignored", branchDeletedIgnored),
			"push", "github", repositoryFullName, branchName, commitHash, http.StatusOK, string(payload))
		response.Message(c, http.StatusOK, branchDeletedIgnored)
		return
	}

	// Collect all changed files from commits for path-based filtering
	commitsForCheck := make([]pushCommitFiles, len(pushEvent.Commits))
	allChangedFilesList := make([]string, 0)
	for i, commit := range pushEvent.Commits {
		commitsForCheck[i] = pushCommitFiles{Added: commit.Added, Removed: commit.Removed, Modified: commit.Modified}
		allChangedFilesList = append(allChangedFilesList, commit.Added...)
		allChangedFilesList = append(allChangedFilesList, commit.Modified...)
		allChangedFilesList = append(allChangedFilesList, commit.Removed...)
	}
	logger.Infof("Changed files in push: %v", allChangedFilesList)
	// A push that rewrites the branch, or moves it without a new commit, does not list the files that
	// differ from before. Without a list it reaches every workspace on the branch, as in Terraform Enterprise.
	filesKnown := !pushEvent.Forced && len(pushEvent.Commits) > 0

	// Find workspaces that match this repository and branch with AutoQueueRuns enabled. Finding
	// none does not end the delivery: the repository's playbooks and inventories are synced below
	// either way, because an Ansible resource is linked to its repository, not to a workspace.
	workspaces, err := h.workspaceRepo.FindByGitHubRepositoryAndBranch(repositoryFullName, branchName)
	if err != nil {
		logger.Errorf("Error finding workspaces for repository %s, branch %s: %v", repositoryFullName, branchName, err)
		workspaces = nil
	}
	// AUD-102: only trigger workspaces connected through THIS delivery's installation.
	workspaces = h.filterWorkspacesByInstallation(workspaces, installationID)
	logger.Infof("Found %d workspace(s) for repository %s, branch %s", len(workspaces), repositoryFullName, branchName)

	// Filter workspaces based on changed files and their WorkingDirectory paths (GitOps-style filtering)
	filteredWorkspaces := make([]models.Workspace, 0)
	for _, workspace := range workspaces {
		if !filesKnown || h.isWorkspaceAffected(workspace, commitsForCheck) {
			filteredWorkspaces = append(filteredWorkspaces, workspace)
			logger.Infof("Workspace %s (path: %q) will be triggered - files in its path were changed", workspace.ID, workspace.WorkingDirectory)
		} else {
			logger.Infof("Workspace %s (path: %q) skipped - no files in its path were changed", workspace.ID, workspace.WorkingDirectory)
		}
	}

	var queued, failed, stale []models.Workspace
	for _, workspace := range filteredWorkspaces {
		ws := workspace
		// TFE-compatible: a VCS push runs plan and apply, after cancelling the workspace's other
		// pending plan-and-apply runs (the same auto-cancel a UI-triggered run applies).
		run, created, err := h.queueDeliveredRun(c, &ws, captureSpec{commit: commitHash, committer: committer, checkHead: !filesKnown}, func(_ *gorm.DB, runs *repository.RunRepository, versions *repository.ConfigurationVersionRepository) {
			terraform.AutoCancelConflictingRuns(runs, ws.ID, models.RunOperationPlanAndApply)
		})
		switch {
		case errors.Is(err, errStalePush):
			logger.Infof("GitHub push: %v", err)
			stale = append(stale, ws)
			continue
		case err != nil:
			logger.Errorf("GitHub push: %v", err)
			failed = append(failed, ws)
			continue
		case !created:
			logger.Infof("GitHub push: workspace %s already has a run at %s", ws.ID, commitHash)
		default:
			logger.Infof("Created plan-and-apply run %s for workspace %s from commit %s", run.ID, ws.ID, commitHash)
		}
		queued = append(queued, ws)
	}

	attribution := h.installationAttribution(installationID)
	reached := tallies{}
	attribution.addWorkspaces(reached, queued, failed, stale)
	synced := h.syncAnsibleOnGitHubPush(repositoryFullName, branchName, commitHash, installationID, attribution, reached)

	_, eventMessage := pushTallySummary(&orgTally{workspaces: queued, failed: failed, stale: stale, ansibleTally: synced})
	h.recordAttributed(attribution, reached, pushTallySummary,
		"push", "github", repositoryFullName, branchName, commitHash, http.StatusOK, string(payload))

	response.Message(c, http.StatusOK, "Branch push event processed: "+eventMessage)
}

// pushCommitFiles is the files one pushed commit added, removed and modified, the shape the
// path check of workspaces (isWorkspaceAffected) takes.
type pushCommitFiles = struct {
	Added    []string `json:"added"`
	Removed  []string `json:"removed"`
	Modified []string `json:"modified"`
}

// branchDeleted reports whether a push left its branch at no commit: GitHub and Azure DevOps report a
// deleted branch as a push to the all-zero commit. Nothing can be captured from it.
func branchDeleted(commit string) bool {
	return commit != "" && strings.Trim(commit, "0") == ""
}

// syncAnsibleOnGitHubPush syncs the VCS inventories and playbooks a GitHub push reaches, and
// launches their webhook-enabled job templates. It runs whether or not the push also triggered a
// workspace: a playbook or inventory is linked to its repository and branch, not to a Terraform
// workspace. Every resource connected through the delivery's installation is synced, whatever files the
// push changed: a play reads any file of its repository, and an inventory the group_vars and host_vars
// beside its file.
func (h *VCSAppInstallationHandlerV2) syncAnsibleOnGitHubPush(repositoryFullName, branchName, commit, installationID string, attribution deliveryAttribution, reached tallies) (synced ansibleTally) {
	inventories, err := h.inventoryRepo.FindByGitHubRepositoryAndBranch(repositoryFullName, branchName)
	if err != nil {
		logger.Errorf("Error finding inventories for repository %s, branch %s: %v", repositoryFullName, branchName, err)
	}
	// AUD-102: only sync inventories connected through THIS delivery's installation.
	for _, inventory := range h.filterInventoriesByInstallation(inventories, installationID) {
		logger.Infof("Triggering sync for inventory: %s (ID: %s)", inventory.Name, inventory.ID)
		if !h.requestInventorySync(&inventory) {
			continue
		}
		synced.inventories++
		attribution.tally(reached, inventory.VCSConnectionID).inventories++
	}

	if h.playbookRepo == nil {
		return synced
	}
	playbooks, err := h.playbookRepo.ListByGitHubRepositoryAndBranch(repositoryFullName, branchName)
	if err != nil {
		logger.Errorf("Error finding playbooks for repository %s, branch %s: %v", repositoryFullName, branchName, err)
	}
	// Only sync playbooks connected through THIS delivery's installation.
	h.syncPushedPlaybooks(h.filterPlaybooksByInstallation(playbooks, installationID), repositoryFullName, branchName, commit, attribution, reached, &synced)
	return synced
}

// pushEventSummary is the webhook-event status and message for a push: "ignored" when it
// reached nothing, otherwise "success". Ansible counts come first, because the Webhooks page
// reads the workspace names from the end of the message ("N workspace(s) triggered: a, b").
func pushEventSummary(workspaces []models.Workspace, syncedPlaybooks, syncedInventories int) (status, message string) {
	if len(workspaces) == 0 && syncedPlaybooks == 0 && syncedInventories == 0 {
		return "ignored", "No workspace, playbook or inventory tracks the changed files"
	}
	names := make([]string, 0, len(workspaces))
	for _, ws := range workspaces {
		names = append(names, ws.Name)
	}
	message = fmt.Sprintf("%d workspace(s) triggered", len(workspaces))
	if len(names) > 0 {
		message += ": " + strings.Join(names, ", ")
	}
	if syncedPlaybooks > 0 || syncedInventories > 0 {
		message = fmt.Sprintf("%d playbook(s) and %d inventory(ies) synced; %s", syncedPlaybooks, syncedInventories, message)
	}
	return "success", message
}

// pushTallySummary is pushEventSummary over one organization's tally.
func pushTallySummary(e *orgTally) (string, string) {
	status, message := pushEventSummary(e.workspaces, e.playbooks, e.inventories)
	return e.withFailures(status, message)
}

// pullRequestTallySummary is the webhook-event status and message for a pull request in one
// organization: the workspaces of that organization it triggered, or "ignored" when it
// triggered none there.
func pullRequestTallySummary(prNumber int) func(*orgTally) (string, string) {
	return func(e *orgTally) (string, string) {
		if len(e.workspaces) == 0 {
			return e.withFailures("ignored", fmt.Sprintf("PR #%d: no workspace triggered", prNumber))
		}
		names := make([]string, 0, len(e.workspaces))
		for _, ws := range e.workspaces {
			names = append(names, ws.Name)
		}
		return e.withFailures("success", fmt.Sprintf("PR #%d: %d workspace(s) triggered: %s", prNumber, len(e.workspaces), strings.Join(names, ", ")))
	}
}

// handlePullRequestEvent handles GitHub pull request events for speculative plans
// TFE-compatible: Creates speculative plan-only runs when PRs are opened or updated. A pull request
// from a fork starts none, as in Terraform Enterprise by default.
func (h *VCSAppInstallationHandlerV2) handlePullRequestEvent(c *gin.Context, payload []byte) {
	var prEvent struct {
		Action      string `json:"action"` // "opened", "synchronize", "reopened", etc.
		Number      int    `json:"number"` // PR number
		PullRequest struct {
			Head struct {
				Ref string `json:"ref"` // Source branch
				SHA string `json:"sha"` // Head commit SHA
				// Repo is the repository the source branch is in; null once that repository is deleted.
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"head"`
			Base struct {
				Ref string `json:"ref"` // Target branch (typically "main")
				SHA string `json:"sha"` // Target branch commit the delivery compares against
			} `json:"base"`
			User struct {
				Login string `json:"login"` // PR author username
			} `json:"user"`
		} `json:"pull_request"`
		Repository struct {
			FullName string `json:"full_name"`
			ID       int64  `json:"id"`
		} `json:"repository"`
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
	}

	if err := json.Unmarshal(payload, &prEvent); err != nil {
		logger.Errorf("Failed to parse pull request event: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to parse pull request event")
		return
	}

	// Only process opened, synchronize (new commits), and reopened PRs
	if prEvent.Action != "opened" && prEvent.Action != "synchronize" && prEvent.Action != "reopened" {
		logger.Infof("Ignoring PR event action: %s", prEvent.Action)
		response.Message(c, http.StatusOK, fmt.Sprintf("PR action %s ignored", prEvent.Action))
		return
	}

	baseBranch := prEvent.PullRequest.Base.Ref
	headBranch := prEvent.PullRequest.Head.Ref
	headSHA := prEvent.PullRequest.Head.SHA
	repositoryFullName := prEvent.Repository.FullName
	prNumber := prEvent.Number
	// A delivery that triggers nothing is still recorded in each organization connected through the
	// installation, as an Azure DevOps pull request is, so the event log shows why nothing ran.
	ignored := func(message string) {
		h.recordAttributed(h.installationAttribution(strconv.FormatInt(prEvent.Installation.ID, 10)), nil, fixedSummary("ignored", message),
			"pull_request", "github", repositoryFullName, baseBranch, headSHA, http.StatusOK, string(payload))
		response.Message(c, http.StatusOK, message)
	}

	logger.Infof("Received pull request event - action=%s, PR=%d, base=%s, head=%s, headSHA=%s, repository=%s",
		prEvent.Action, prNumber, baseBranch, headBranch, headSHA, repositoryFullName)

	if !strings.EqualFold(prEvent.PullRequest.Head.Repo.FullName, repositoryFullName) {
		ignored(forkPullRequestIgnored)
		return
	}

	// Find workspaces that match this repository and base branch (target branch)
	// Only trigger speculative plans for workspaces connected to the target branch
	workspaces, err := h.workspaceRepo.ListSpeculativeByGitHubRepositoryAndBranch(repositoryFullName, baseBranch)
	if err != nil {
		logger.Errorf("Error finding workspaces for repository %s, branch %s: %v", repositoryFullName, baseBranch, err)
		ignored(fmt.Sprintf("No workspaces found or error: %v", err))
		return
	}
	if h.prWorkspacesLoaded != nil {
		h.prWorkspacesLoaded(workspaces)
	}
	// AUD-102: only workspaces connected through THIS delivery's installation.
	filteredWorkspaces := h.filterWorkspacesByInstallation(workspaces, strconv.FormatInt(prEvent.Installation.ID, 10))

	if len(filteredWorkspaces) == 0 {
		logger.Infof("No workspaces with speculative plans enabled for repository %s, branch %s", repositoryFullName, baseBranch)
		ignored("No workspaces with speculative plans enabled")
		return
	}

	logger.Infof("Found %d workspace(s) for PR #%d", len(filteredWorkspaces), prNumber)

	// The files this delivery's revision changes, from GitHub's API with the delivering
	// installation's token, decide which workspaces' paths are affected (#938). They are read for
	// the delivered commit, so a pull request that moved on meanwhile does not change them. Without
	// a complete list every workspace is triggered.
	changedFiles := h.pullRequestFiles(context.WithoutCancel(c.Request.Context()), strconv.FormatInt(prEvent.Installation.ID, 10),
		repositoryFullName, prEvent.PullRequest.Base.SHA, headSHA)

	// Filter workspaces based on changed files and their WorkingDirectory paths (GitOps-style filtering)
	// This prevents unnecessary plan runs for workspaces whose code wasn't changed
	finalFilteredWorkspaces := make([]models.Workspace, 0)
	var untriggered []models.Workspace
	// nil is no list; an empty list is a complete answer that matches only workspaces with file
	// triggers disabled.
	if changedFiles != nil {
		logger.Infof("PR #%d changed files: %v", prNumber, changedFiles)
		for _, workspace := range filteredWorkspaces {
			if h.isWorkspaceAffectedByFiles(workspace, changedFiles) {
				finalFilteredWorkspaces = append(finalFilteredWorkspaces, workspace)
				logger.Infof("Workspace %s (path: %q) will be triggered - files in its path were changed", workspace.ID, workspace.WorkingDirectory)
			} else {
				logger.Infof("Workspace %s (path: %q) skipped - no files in its path were changed", workspace.ID, workspace.WorkingDirectory)
			}
		}
		// tfe_organization send_passing_statuses_for_untriggered_speculative_plans: workspaces the
		// path filter skipped still get a passing status when their org opts in.
		untriggered = splitUntriggeredWorkspaces(filteredWorkspaces, finalFilteredWorkspaces)
		if len(finalFilteredWorkspaces) == 0 {
			h.inBackground("passing statuses", func() {
				h.postUntriggeredPassingStatuses(context.Background(), untriggered, headSHA)
			})
			logger.Infof("No workspaces match the changed files for PR #%d (found %d workspace(s) but none match path filters)", prNumber, len(filteredWorkspaces))
			// The count would cover every organization the installation reaches, so the recorded
			// event, which each organization reads, carries none.
			ignored("No workspace with speculative plans enabled matches the changed files")
			return
		}
		logger.Infof("Filtered to %d workspace(s) that match changed files (from %d total with speculative enabled)", len(finalFilteredWorkspaces), len(filteredWorkspaces))
		if len(finalFilteredWorkspaces) != len(filteredWorkspaces) {
			logger.Infof("Summary - %d workspace(s) filtered out due to path mismatch", len(filteredWorkspaces)-len(finalFilteredWorkspaces))
		}
		filteredWorkspaces = finalFilteredWorkspaces
	} else {
		logger.Infof("Could not determine changed files for PR #%d, triggering all %d workspaces with speculative enabled", prNumber, len(filteredWorkspaces))
	}

	var queued, failed []models.Workspace
	for _, workspace := range filteredWorkspaces {
		ws := workspace
		// A pull request's head is fetched by its pull request ref.
		run, created, err := h.queueDeliveredRun(c, &ws, captureSpec{
			commit: headSHA, fetchRef: fmt.Sprintf("refs/pull/%d/head", prNumber), committer: prEvent.PullRequest.User.Login,
			sourceBranch: headBranch, prNumber: prNumber, speculative: true,
		}, h.supersedeSpeculative(&ws, headBranch, prNumber))
		if err != nil {
			logger.Errorf("GitHub PR #%d: %v", prNumber, err)
			failed = append(failed, ws)
			continue
		}
		queued = append(queued, ws)
		if !created {
			logger.Infof("GitHub PR #%d: workspace %s already has a run at %s", prNumber, ws.ID, headSHA)
			continue
		}
		logger.Infof("Created speculative plan-only run %s for workspace %s from PR #%d commit %s", run.ID, ws.ID, prNumber, headSHA)

		var vcsConn *models.VCSConnection
		if ws.VCSConnectionID != nil {
			if vcsConn, err = h.workspaceConnection(&ws); err != nil {
				logger.Errorf("Failed to get VCS connection for workspace %s: %v", ws.ID, err)
				continue
			}
		}
		// The pending status check is posted in the background, so the delivery is answered at once.
		go func(ws models.Workspace, run *models.Run, vcsConn *models.VCSConnection) {
			defer func() {
				if r := recover(); r != nil {
					logger.Errorf("PANIC posting the status check for workspace %s: %v", ws.ID, r)
				}
			}()
			ctx := context.Background()
			var err error

			// Create GitHub status check
			if h.statusService == nil {
				logger.Warnf("Status service is nil, cannot create status check for run %s", run.ID)
				return
			}
			if vcsConn == nil {
				logger.Warnf("VCS connection is nil for workspace %s, cannot create status check for run %s", ws.ID, run.ID)
				return
			}
			if vcsConn.InstallationID == "" {
				logger.Warnf("VCS connection has no installation ID for workspace %s, cannot create status check for run %s", ws.ID, run.ID)
				return
			}
			// Use workspace VCS repository if available, otherwise use PR event repository
			repoFullName := repositoryFullName
			if ws.VCSRepository != "" {
				repoFullName = ws.VCSRepository
				logger.Infof("Using workspace VCS repository %s for status check (PR event had %s)", repoFullName, repositoryFullName)
			}

			// Extract owner and repo from full name (e.g., "owner/repo")
			parts := strings.Split(repoFullName, "/")
			if len(parts) != 2 {
				logger.Warnf("Invalid repository full name format '%s' for workspace %s, cannot create status check", repoFullName, ws.ID)
			} else {
				owner := parts[0]
				repo := parts[1]

				// Generate target URL for status check
				// Format: /app/:orgName/workspaces/:workspaceName/runs/:runId
				// Use request host if available, otherwise construct from config
				host := c.GetHeader("Host")
				if host == "" {
					host = c.Request.Host
				}
				if host == "" {
					host = "localhost:5173" // Fallback to frontend default
				}
				scheme := forwardedScheme(c)
				if scheme == "" {
					scheme = "http"
					if c.Request.TLS != nil {
						scheme = "https"
					}
				}

				// Get organization name from workspace (need to fetch with project preloaded)
				workspaceForURL, urlErr := h.workspaceRepo.GetByID(ws.ID)
				var targetURL string
				if urlErr == nil && workspaceForURL.Project.ID != (uuid.UUID{}) && workspaceForURL.Project.Organization.ID != (uuid.UUID{}) && workspaceForURL.Project.Organization.Name != "" {
					// Use organization name and workspace name for proper routing
					targetURL = fmt.Sprintf("%s://%s/app/%s/workspaces/%s/runs/%s", scheme, host, workspaceForURL.Project.Organization.Name, workspaceForURL.Name, run.ID)
				} else {
					// Fallback to workspace ID if org info not available
					logger.Warnf("Could not get org info for workspace %s, using fallback URL with workspace ID", ws.ID)
					targetURL = fmt.Sprintf("%s://%s/workspaces/%s/runs/%s", scheme, host, ws.ID, run.ID)
				}

				// Status check context: terraform-plan/<workspace-name>
				statusContext := fmt.Sprintf("terraform-plan/%s", ws.Name)
				if wsOrg := h.orgForWorkspace(&ws); wsOrg != nil && wsOrg.AggregatedCommitStatusEnabled {
					// tfe_organization aggregated_commit_status_enabled: one rolled-up context per
					// commit instead of one per workspace.
					statusContext = "terraform-plan"
				}

				logger.Infof("Creating status check for run %s - installationID=%s, owner=%s, repo=%s, sha=%s, context=%s",
					run.ID, vcsConn.InstallationID, owner, repo, headSHA, statusContext)

				// Create pending status check
				err = h.statusService.CreateStatusCheck(
					ctx,
					vcsConn.InstallationID,
					owner,
					repo,
					headSHA,
					statusContext,
					vcs.StatusStatePending,
					"Terraform plan is queued",
					targetURL,
				)
				if err != nil {
					// Log error but don't fail the run creation
					logger.Errorf("Failed to create status check for run %s: %v", run.ID, err)
				} else {
					logger.Infof("Created status check for run %s (PR #%d, commit %s)", run.ID, prNumber, headSHA)
				}
			}
		}(ws, run, vcsConn)
	}

	// Every run is queued before the statuses that need none: each is a call to GitHub.
	h.inBackground("passing statuses", func() {
		h.postUntriggeredPassingStatuses(context.Background(), untriggered, headSHA)
	})

	prAttribution := h.installationAttribution(strconv.FormatInt(prEvent.Installation.ID, 10))
	prReached := tallies{}
	prAttribution.addWorkspaces(prReached, queued, failed, nil)
	h.recordAttributed(prAttribution, prReached, pullRequestTallySummary(prNumber),
		"pull_request", "github", repositoryFullName, headBranch, headSHA, http.StatusOK, string(payload))

	response.Message(c, http.StatusOK, fmt.Sprintf("Pull request event processed: %d workspace(s) queued for speculative plans", len(queued)))
}

// pullRequestFiles returns the files a pull request delivery changes, read from GitHub's Compare two
// commits endpoint at the delivery's base and head commits with an installation token of the
// delivering installation, so the list describes that revision. It returns nil, which triggers
// every workspace, when either commit is missing or the list cannot be read or is truncated: GitHub
// lists at most MaxCompareFiles files.
func (h *VCSAppInstallationHandlerV2) pullRequestFiles(ctx context.Context, installationID, repo, baseSHA, headSHA string) []string {
	if h.githubAppManager == nil || !h.githubAppManager.IsEnabled() {
		return nil
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || gitargs.RepoFullNameRe.FindString(repo) == "" {
		return nil
	}
	if gitargs.CommitSHARe.FindString(baseSHA) == "" || gitargs.CommitSHARe.FindString(headSHA) == "" {
		logger.Infof("Pull request delivery of %s names no base or head commit, triggering every workspace", repo)
		return nil
	}
	files, complete, err := h.githubAppManager.GetService().CompareFiles(ctx, installationID, owner, name, baseSHA, headSHA)
	if err != nil {
		logger.Warnf("Comparing %s...%s of %s failed, triggering every workspace: %v", baseSHA, headSHA, repo, err)
		return nil
	}
	if !complete {
		logger.Infof("Comparing %s...%s of %s reached GitHub's %d-file limit, triggering every workspace", baseSHA, headSHA, repo, vcs.MaxCompareFiles)
		return nil
	}
	return files
}

// Helper function to get keys from map for logging
func getKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
