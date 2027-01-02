// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/response"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsidentity"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/redis/go-redis/v9"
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
	vcsPollRepo        *repository.VCSPollRepository      // The last commit handled per branch (SetPolling)
	vcsHealthRepo      *repository.VCSConnectionHealthRepository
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
	appURL     string
	usedStates *redis.Client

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

	// captureTimeout bounds the creation of one delivered run; zero means the dispatcher's own.
	// Only tests set it.
	captureTimeout time.Duration

	// These are the dispatcher's fields of the same names. Only tests set them.
	branchHead               func(ctx context.Context, ws *models.Workspace) (string, error)
	playbookHead             func(ctx context.Context, pb *models.AnsiblePlaybook) (string, error)
	changedPaths             func(ctx context.Context, ws *models.Workspace, update vcs.BranchUpdate) ([]string, error)
	playbooksLoaded          func(playbooks []models.AnsiblePlaybook)
	playbookCaptureRequested func(capture *models.WorkItem)
	pushDecided              func()

	// captures queues the runs that deliveries create by workspace (SetCaptureQueue).
	captures *keyqueue.Queue
	// held limits the deliveries that wait for captures by the memory they take (SetCaptureQueue).
	held *keyqueue.Budget
}

// SetCaptureQueue makes the captures of one workspace wait for each other in q, and refuses the
// deliveries that held has no room for. The handlers of all providers share both.
func (h *VCSAppInstallationHandlerV2) SetCaptureQueue(q *keyqueue.Queue, held *keyqueue.Budget) {
	h.captures, h.held = q, held
}

// SetPolling shares what deliveries and the orchestrator's polls have handled, so that neither
// repeats the other. Without it every delivery is dispatched on its own.
func (h *VCSAppInstallationHandlerV2) SetPolling(polls *repository.VCSPollRepository, health *repository.VCSConnectionHealthRepository) {
	h.vcsPollRepo, h.vcsHealthRepo = polls, health
}

// SetTemplateLauncher wires webhook-triggered template launches. Optional;
// without it pushes only sync playbooks/inventories (legacy behavior).
func (h *VCSAppInstallationHandlerV2) SetTemplateLauncher(templateRepo *repository.AnsibleJobTemplateRepository, jobService *coreansible.JobService) {
	h.templateRepo = templateRepo
	h.webhookJobService = jobService
}

// dispatcher acts on the changes webhooks deliver, with the handler's repositories and services.
func (h *VCSAppInstallationHandlerV2) dispatcher() *vcsdispatch.Dispatcher {
	return &vcsdispatch.Dispatcher{
		Connections: h.vcsConnectionRepo,
		Workspaces:  h.workspaceRepo,
		Runs:        h.runRepo,
		Inventories: h.inventoryRepo,
		Playbooks:   h.playbookRepo,
		Events:      h.webhookEventRepo,
		WorkItems:   h.workItems,
		Captures:    h.captures,
		Polls:       h.vcsPollRepo,
		Templates:   h.templateRepo,
		Jobs:        h.webhookJobService,

		GitHubStatus:      h.statusService,
		AzureDevOpsStatus: h.adoStatusService,
		Providers:         h.vcsRegistry,
		TargetURL:         runURL,
		WorkspacesLoaded:  h.prWorkspacesLoaded,
		CaptureTimeout:    h.captureTimeout,
		BranchHead:        h.branchHead,
		PlaybookHead:      h.playbookHead,
		ChangedPaths:      h.changedPaths,
		PushDecided:       h.pushDecided,
		PlaybooksLoaded:   h.playbooksLoaded,
		CaptureRequested:  h.playbookCaptureRequested,
	}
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
	first, err := h.spendState(ctx, "azure-devops-install", started.nonce)
	if err != nil {
		logger.Errorf("Recording an Azure DevOps connection state as used: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "The Azure DevOps connection could not be continued. Try again.")
		return
	}
	if !first {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", azureDevOpsInstallStateRefusal)
		return
	}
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
		if err := h.vcsConnectionRepo.Reconnect(existing); err != nil {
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

	payload, ok := readWebhookPayload(c)
	if !ok {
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

	conns := h.adoConnections(wp.Organization)
	h.recordDelivery(c.Request.Context(), conns)
	switch wp.EventType {
	case "push":
		h.handleAzureDevOpsPushEvent(c, conns, wp, payload)
	case "pull_request", "pull_request_closed":
		h.handleAzureDevOpsPullRequestEvent(c, conns, wp, payload)
	default:
		h.dispatcher().Ignored(vcsdispatch.TargetsOf(conns), vcsdispatch.Event{
			Type: wp.EventType, Provider: models.VCSProviderAzureDevOps, Repository: wp.Repository, Branch: wp.Branch,
			Commit: wp.Commit, DefaultBranch: wp.DefaultBranch, Source: models.VCSChangeSourceWebhook, Payload: string(payload),
		}, fmt.Sprintf("Event type %q not handled", wp.EventType))
		response.Message(c, http.StatusOK, fmt.Sprintf("Event type %q ignored", wp.EventType))
	}
}

func (h *VCSAppInstallationHandlerV2) checkDeliveredRepository(ctx context.Context, conns []models.VCSConnection, name, id string) {
	if id == "" || h.vcsRegistry == nil || h.workspaceRepo == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, conn := range conns {
		if ctx.Err() != nil {
			return
		}
		if err := vcsidentity.CheckDelivery(ctx, h.workspaceRepo.DB(), h.vcsRegistry, conn, name, id); err != nil {
			logger.Warnf("Checking delivered repository %s for VCS connection %s: %v", name, conn.ID, err)
		}
	}
}

// handleAzureDevOpsPushEvent handles Azure DevOps git.push events: it dispatches every branch the push
// updated, through the connections that have proven access to the delivery's Azure DevOps organization. The
// delivery lists its files without their branch, so each branch's are read from the repository. A deleted
// branch is not one of them: nothing can be captured from it. The delivery is recorded with the first live
// branch, also behind a tag.
func (h *VCSAppInstallationHandlerV2) handleAzureDevOpsPushEvent(c *gin.Context, conns []models.VCSConnection, wp *vcs.WebhookPayload, payload []byte) {
	d := h.dispatcher()
	var changes []vcsdispatch.PushChange
	for _, update := range wp.BranchUpdates {
		if branchDeleted(update.Commit) {
			continue
		}
		changes = append(changes, vcsdispatch.PushChange{
			Targets:           vcsdispatch.TargetsOf(conns),
			Provider:          models.VCSProviderAzureDevOps,
			Repository:        wp.Repository,
			RepositoryID:      wp.RepositoryID,
			Branch:            update.Branch,
			DefaultBranch:     wp.DefaultBranch,
			PreviousCommit:    update.OldCommit,
			Commit:            update.Commit,
			Committer:         wp.Committer,
			FilesInRepository: true,
			Source:            models.VCSChangeSourceWebhook,
			Payload:           string(payload),
		})
	}
	if len(changes) == 0 {
		ignored := "No branch was updated"
		if branchDeleted(wp.Commit) {
			ignored = branchDeletedIgnored
		}
		d.Ignored(vcsdispatch.TargetsOf(conns), vcsdispatch.Event{
			Type: "push", Provider: models.VCSProviderAzureDevOps, Repository: wp.Repository, Branch: wp.Branch,
			Commit: wp.Commit, DefaultBranch: wp.DefaultBranch, Source: models.VCSChangeSourceWebhook, Payload: string(payload),
		}, ignored)
		response.Message(c, http.StatusOK, ignored)
		return
	}
	release, admitted := h.admitPush(c, d, changes)
	if !admitted {
		return
	}
	defer release()
	h.checkDeliveredRepository(c.Request.Context(), conns, wp.Repository, wp.RepositoryID)
	reached, err := d.DeliverPush(c.Request.Context(), changes[0], changes[1:]...)
	if err != nil {
		logger.Errorf("Azure DevOps push to %s@%s: %v", wp.Repository, changes[0].Branch, err)
	}
	_, message := reached.Summary()
	response.Message(c, http.StatusOK, "Azure DevOps push event processed: "+message)
}

// branchDeletedIgnored is the recorded reason the deletion of a branch starts nothing.
const branchDeletedIgnored = "The branch was deleted"

// forkPullRequestIgnored is the recorded reason a pull request from a fork starts no run.
const forkPullRequestIgnored = "Pull requests from forks do not start speculative plans"

// handleAzureDevOpsPullRequestEvent handles Azure DevOps git.pullrequest.* events - triggers speculative plan runs.
// As in Terraform Enterprise by default, a pull request from a fork starts none.
func (h *VCSAppInstallationHandlerV2) handleAzureDevOpsPullRequestEvent(c *gin.Context, conns []models.VCSConnection, wp *vcs.WebhookPayload, payload []byte) {
	if wp.EventType == "pull_request_closed" {
		h.closePullRequest(c, conns, models.VCSProviderAzureDevOps, wp.Repository, wp.RepositoryID, wp.BaseBranch, wp.Commit, wp.PRNumber, payload)
		return
	}
	if wp.BaseBranch == "" || wp.HeadBranch == "" {
		logger.Infof("Azure DevOps PR event missing base/head branch, ignoring")
		response.Message(c, http.StatusOK, "PR event missing branch info, ignored")
		return
	}

	d := h.dispatcher()
	if wp.FromFork {
		d.Ignored(vcsdispatch.TargetsOf(conns), vcsdispatch.Event{
			Type: "pull_request", Provider: models.VCSProviderAzureDevOps, Repository: wp.Repository, Branch: wp.BaseBranch,
			Commit: wp.Commit, DefaultBranch: wp.DefaultBranch, Source: models.VCSChangeSourceWebhook, Payload: string(payload),
		}, forkPullRequestIgnored)
		response.Message(c, http.StatusOK, forkPullRequestIgnored)
		return
	}
	// The sender stops waiting after some seconds (GitHub after 10) and does not deliver again, so the
	// work outlives its request.
	ctx := context.WithoutCancel(c.Request.Context())
	change := vcsdispatch.PullRequestChange{
		Targets:       vcsdispatch.TargetsOf(conns),
		Provider:      models.VCSProviderAzureDevOps,
		Repository:    wp.Repository,
		RepositoryID:  wp.RepositoryID,
		BaseBranch:    wp.BaseBranch,
		DefaultBranch: wp.DefaultBranch,
		HeadBranch:    wp.HeadBranch,
		HeadCommit:    wp.Commit,
		Number:        wp.PRNumber,
		FetchRef:      "refs/heads/" + wp.HeadBranch,
		Author:        wp.Committer,
		// Active updates carry the current target, with no previous branch to compare.
		CancelPreviousBase: true,
		Files: func(context.Context) vcsdispatch.Files {
			return vcsdispatch.Files{Paths: wp.ChangedFiles, Complete: len(wp.ChangedFiles) > 0}
		},
		Source:  models.VCSChangeSourceWebhook,
		Payload: string(payload),
	}
	release, admitted := h.admitPullRequest(c, d, &change)
	if !admitted {
		return
	}
	defer release()
	h.checkDeliveredRepository(ctx, conns, wp.Repository, wp.RepositoryID)
	restoreHead := h.stagePullHead(ctx, conns, wp.Repository, wp.RepositoryID, wp.PRNumber, models.PullHeadRevision(wp.Commit, wp.BaseBranch))
	reached, ignored, err := d.PullRequest(ctx, change)
	if err != nil {
		logger.Errorf("Azure DevOps pull request #%d of %s: %v", wp.PRNumber, wp.Repository, err)
		restoreHead()
	}
	if ignored != "" {
		response.Message(c, http.StatusOK, ignored)
		return
	}
	response.Message(c, http.StatusOK, fmt.Sprintf("Azure DevOps PR event processed: %d workspace(s) queued for speculative plans", len(reached.Workspaces)))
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

// HandleInstallationWebhook handles GitHub App installation webhook events
// POST /api/v2/vcs-connections/github/webhook
func (h *VCSAppInstallationHandlerV2) HandleInstallationWebhook(c *gin.Context) {
	logger.Infof("Received webhook request - Method: %s, Path: %s", c.Request.Method, c.Request.URL.Path)

	// Verify webhook signature
	payload, ok := readWebhookPayload(c)
	if !ok {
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
	h.recordGitHubDelivery(c.Request.Context(), payload)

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

	if eventType == "repository" {
		h.handleGitHubRepositoryEvent(c, payload)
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
		ctx := coreaudit.ContextWithMeta(c.Request.Context(), audit.RequestMeta(c))
		deleted, err := h.vcsConnectionRepo.WithContext(ctx).DeleteByInstallationID(installationID)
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

func (h *VCSAppInstallationHandlerV2) handleGitHubRepositoryEvent(c *gin.Context, payload []byte) {
	var event struct {
		Action     string `json:"action"`
		Repository struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
		} `json:"repository"`
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
	}
	if err := json.Unmarshal(payload, &event); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid repository event payload")
		return
	}
	if event.Action != "renamed" {
		response.Message(c, http.StatusOK, "Event ignored")
		return
	}
	conns := h.installationConnections(strconv.FormatInt(event.Installation.ID, 10))
	h.checkDeliveredRepository(c.Request.Context(), conns, event.Repository.FullName, deliveryGitHubRepositoryID(event.Repository.ID))
	response.Message(c, http.StatusOK, "Repository rename event processed")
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
		After      string `json:"after"`
		Deleted    bool   `json:"deleted"`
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

	if pushEvent.Deleted || branchDeleted(pushEvent.After) {
		response.Message(c, http.StatusOK, "Tag deletion ignored")
		return
	}

	// Extract tag name
	tagName := strings.TrimPrefix(pushEvent.Ref, "refs/tags/")
	repositoryFullName := pushEvent.Repository.FullName

	logger.Infof("Processing tag push - tag=%s, repository=%s", tagName, repositoryFullName)

	d := h.registryPublisher.dispatcher()
	d.Connections = h.vcsConnectionRepo
	ctx := context.WithoutCancel(c.Request.Context())
	conns := h.installationConnections(strconv.FormatInt(pushEvent.Installation.ID, 10))
	repositoryID := deliveryGitHubRepositoryID(pushEvent.Repository.ID)
	h.checkDeliveredRepository(ctx, conns, repositoryFullName, repositoryID)
	// GitHub drops the delivery after 10 seconds, and one organization being deleted can take 2 seconds for
	// each module. The modules after it are still captured.
	tagged, err := d.Tag(ctx, vcsdispatch.TagChange{
		Targets:      vcsdispatch.TargetsOf(conns),
		Provider:     models.VCSProviderGitHub,
		Repository:   repositoryFullName,
		RepositoryID: repositoryID,
		Tag:          tagName,
	})
	message := fmt.Sprintf("%d module capture(s) queued", tagged.Queued)
	if n := len(tagged.Deleting); n > 0 {
		message += fmt.Sprintf("; %d not queued because the organization is being deleted: %s", n, strings.Join(tagged.Deleting, ", "))
	}
	if err != nil {
		logger.Errorf("Tag %s of %s: %v", tagName, repositoryFullName, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Some module captures could not be queued. "+message)
		return
	}
	response.Message(c, http.StatusOK, "Tag push event processed: "+message)
}

func deliveryGitHubRepositoryID(id int64) string {
	if id <= 0 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

// githubPushCommitLimit is how many commits GitHub lists in a push delivery at most.
const githubPushCommitLimit = 2048

// handleBranchPushEvent handles GitHub branch push events for workspace runs
// TFE-compatible: Creates plan runs (and apply runs if auto-apply enabled) when code is pushed to the default branch
func (h *VCSAppInstallationHandlerV2) handleBranchPushEvent(c *gin.Context, payload []byte) {
	var pushEvent struct {
		Ref        string `json:"ref"`
		Before     string `json:"before"` // the commit the branch was at, zeros for a new branch
		After      string `json:"after"`  // Commit SHA
		Deleted    bool   `json:"deleted"`
		Forced     bool   `json:"forced"`
		Repository struct {
			FullName      string `json:"full_name"`
			DefaultBranch string `json:"default_branch"`
			ID            int64  `json:"id"`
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

	conns := h.installationConnections(strconv.FormatInt(pushEvent.Installation.ID, 10))
	targets := vcsdispatch.TargetsOf(conns)
	if pushEvent.Deleted || branchDeleted(commitHash) {
		h.dispatcher().Ignored(targets, vcsdispatch.Event{
			Type: "push", Provider: models.VCSProviderGitHub, Repository: repositoryFullName, Branch: branchName,
			Commit: commitHash, DefaultBranch: pushEvent.Repository.DefaultBranch, Source: models.VCSChangeSourceWebhook, Payload: string(payload),
		}, branchDeletedIgnored)
		response.Message(c, http.StatusOK, branchDeletedIgnored)
		return
	}

	commits := make([]pushCommitFiles, len(pushEvent.Commits))
	for i, commit := range pushEvent.Commits {
		commits[i] = pushCommitFiles{Added: commit.Added, Removed: commit.Removed, Modified: commit.Modified}
	}
	files := pushedFiles(commits)
	logger.Infof("Changed files in push: %v", files.Paths)
	// A push that rewrites the branch, or moves it without a new commit, does not list the files that
	// differ from before. Without a list it reaches every workspace on the branch, as in Terraform Enterprise.
	// A list at GitHub's limit may leave commits out, so it is not complete either.
	files.Complete = !pushEvent.Forced && len(pushEvent.Commits) > 0 && len(pushEvent.Commits) < githubPushCommitLimit

	repositoryID := deliveryGitHubRepositoryID(pushEvent.Repository.ID)
	change := vcsdispatch.PushChange{
		Targets:        targets,
		Provider:       models.VCSProviderGitHub,
		Repository:     repositoryFullName,
		RepositoryID:   repositoryID,
		Branch:         branchName,
		DefaultBranch:  pushEvent.Repository.DefaultBranch,
		PreviousCommit: pushEvent.Before,
		Commit:         commitHash,
		Committer:      committer,
		Files:          files,
		Unlisted:       !files.Complete,
		Source:         models.VCSChangeSourceWebhook,
		Payload:        string(payload),
	}
	d := h.dispatcher()
	release, admitted := h.admitPush(c, d, []vcsdispatch.PushChange{change})
	if !admitted {
		return
	}
	defer release()
	h.checkDeliveredRepository(c.Request.Context(), conns, repositoryFullName, repositoryID)
	reached, err := d.DeliverPush(c.Request.Context(), change)
	if err != nil {
		logger.Errorf("GitHub push to %s@%s: %v", repositoryFullName, branchName, err)
	}
	_, message := reached.Summary()
	response.Message(c, http.StatusOK, "Branch push event processed: "+message)
}

// pushCommitFiles is the files one pushed commit added, removed and modified.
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

// pushedFiles lists every file a push's commits added, modified or removed.
func pushedFiles(commits []pushCommitFiles) vcsdispatch.Files {
	files := vcsdispatch.Files{Complete: true}
	for _, commit := range commits {
		files.Paths = append(files.Paths, commit.Added...)
		files.Paths = append(files.Paths, commit.Modified...)
		files.Paths = append(files.Paths, commit.Removed...)
	}
	return files
}

// handlePullRequestEvent handles GitHub pull request events for speculative plans
// TFE-compatible: Creates speculative plan-only runs when PRs are opened or updated. A pull request
// from a fork starts none, as in Terraform Enterprise by default.
func (h *VCSAppInstallationHandlerV2) handlePullRequestEvent(c *gin.Context, payload []byte) {
	var prEvent struct {
		Action  string `json:"action"` // "opened", "synchronize", "reopened", etc.
		Number  int    `json:"number"` // PR number
		Changes struct {
			Base *struct{} `json:"base"`
		} `json:"changes"`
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
			FullName      string `json:"full_name"`
			DefaultBranch string `json:"default_branch"`
			ID            int64  `json:"id"`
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

	retargeted := prEvent.Action == "edited" && prEvent.Changes.Base != nil
	if prEvent.Action != "opened" && prEvent.Action != "synchronize" && prEvent.Action != "reopened" &&
		prEvent.Action != "closed" && !retargeted {
		logger.Infof("Ignoring PR event action: %s", prEvent.Action)
		response.Message(c, http.StatusOK, fmt.Sprintf("PR action %s ignored", prEvent.Action))
		return
	}

	installationID := strconv.FormatInt(prEvent.Installation.ID, 10)
	head, base, repo := prEvent.PullRequest.Head, prEvent.PullRequest.Base, prEvent.Repository.FullName
	conns := h.installationConnections(installationID)
	if prEvent.Action == "closed" {
		h.closePullRequest(c, conns, models.VCSProviderGitHub, repo, deliveryGitHubRepositoryID(prEvent.Repository.ID), base.Ref, head.SHA, prEvent.Number, payload)
		return
	}
	d := h.dispatcher()
	if !strings.EqualFold(head.Repo.FullName, repo) {
		d.Ignored(vcsdispatch.TargetsOf(conns), vcsdispatch.Event{
			Type: "pull_request", Provider: models.VCSProviderGitHub, Repository: repo, Branch: base.Ref,
			Commit: head.SHA, DefaultBranch: prEvent.Repository.DefaultBranch, Source: models.VCSChangeSourceWebhook, Payload: string(payload),
		}, forkPullRequestIgnored)
		response.Message(c, http.StatusOK, forkPullRequestIgnored)
		return
	}
	// The sender stops waiting after some seconds (GitHub after 10) and does not deliver again, so the
	// work outlives its request.
	ctx := context.WithoutCancel(c.Request.Context())
	repositoryID := deliveryGitHubRepositoryID(prEvent.Repository.ID)
	change := vcsdispatch.PullRequestChange{
		Targets:            vcsdispatch.TargetsOf(conns),
		Provider:           models.VCSProviderGitHub,
		Repository:         repo,
		RepositoryID:       repositoryID,
		BaseBranch:         base.Ref,
		DefaultBranch:      prEvent.Repository.DefaultBranch,
		HeadBranch:         head.Ref,
		HeadCommit:         head.SHA,
		Number:             prEvent.Number,
		CancelPreviousBase: retargeted,
		// A pull request's head is fetched by its pull request ref.
		FetchRef: fmt.Sprintf("refs/pull/%d/head", prEvent.Number),
		Author:   prEvent.PullRequest.User.Login,
		// The files this delivery's revision changes, read for the delivered commit, so a pull
		// request that moved on meanwhile does not change them (#938).
		Files: func(ctx context.Context) vcsdispatch.Files {
			files := h.pullRequestFiles(ctx, installationID, repo, base.SHA, head.SHA)
			return vcsdispatch.Files{Paths: files, Complete: files != nil}
		},
		Source:  models.VCSChangeSourceWebhook,
		Payload: string(payload),
	}
	release, admitted := h.admitPullRequest(c, d, &change)
	if !admitted {
		return
	}
	defer release()
	h.checkDeliveredRepository(ctx, conns, repo, repositoryID)
	restoreHead := h.stagePullHead(ctx, conns, repo, repositoryID, prEvent.Number, models.PullHeadRevision(head.SHA, base.Ref))
	reached, ignored, err := d.PullRequest(ctx, change)
	if err != nil {
		logger.Errorf("GitHub pull request #%d of %s: %v", prEvent.Number, repo, err)
		restoreHead()
	}
	if ignored != "" {
		response.Message(c, http.StatusOK, ignored)
		return
	}
	response.Message(c, http.StatusOK, fmt.Sprintf("Pull request event processed: %d workspace(s) queued for speculative plans", len(reached.Workspaces)))
}

func (h *VCSAppInstallationHandlerV2) closePullRequest(c *gin.Context, conns []models.VCSConnection, provider models.VCSProvider, repo, repositoryID, base, head string, number int, payload []byte) {
	ctx := context.WithoutCancel(c.Request.Context())
	restoreHead := h.stagePullHead(ctx, conns, repo, repositoryID, number, models.ClosedPullHead)
	if err := h.dispatcher().CancelPullRequestPlans(ctx, vcsdispatch.PullRequestChange{
		Targets: vcsdispatch.TargetsOf(conns), Provider: provider, Repository: repo, RepositoryID: repositoryID, BaseBranch: base,
		HeadCommit: head, Number: number, Source: models.VCSChangeSourceWebhook, Payload: string(payload),
	}); err != nil {
		logger.Errorf("Closing pull request #%d of %s: %v", number, repo, err)
		restoreHead()
		response.Message(c, http.StatusOK, "Error canceling pending pull request plans")
		return
	}
	response.Message(c, http.StatusOK, "Pull request closed")
}

// requestOrigin returns the origin serving the request.
func requestOrigin(c *gin.Context) string {
	scheme := forwardedScheme(c)
	if scheme == "" {
		scheme = "http"
		if c.Request.TLS != nil {
			scheme = "https"
		}
	}
	return scheme + "://" + cmp.Or(c.GetHeader("Host"), c.Request.Host, "localhost:5173")
}

// runURL returns the run detail link when a public app address is configured.
func runURL(ws *models.Workspace, runID string) string {
	origin := vcsdispatch.StatusAppURL()
	if origin == "" {
		return ""
	}
	if org := ws.Project.Organization.Name; org != "" {
		return fmt.Sprintf("%s/app/%s/workspaces/%s/runs/%s", origin, org, ws.Name, runID)
	}
	return fmt.Sprintf("%s/workspaces/%s/runs/%s", origin, ws.ID, runID)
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
