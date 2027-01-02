// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/placement"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/response"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/snapshotbudget"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/services/oidc"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/wakeup"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// RunnerAgentHandler handles runner agent API endpoints
// These endpoints are used by the runner agents to register, heartbeat, and report job status.
type RunnerAgentHandler struct {
	// snapshotAuthorized and beforeWorkItemFinish are test seams, nil in production: each is called
	// with the work item's id between a request's authorization check and its effect, so a test can
	// cancel the capture in that window (#938).
	snapshotAuthorized   func(workItemID string)
	beforeWorkItemFinish func(workItemID string)

	runnerRepo        *repository.RunnerRepository
	heldJobs          heldJobReleaser
	jobExecRepo       *repository.RunnerJobExecutionRepository
	poolRepo          *repository.AgentPoolRepository
	apiKeyService     *apikey.Service
	rbacService       *rbac.Service
	ansibleJobRepo    *repository.AnsibleJobRepository
	playbookRepo      *repository.AnsiblePlaybookRepository
	inventoryRepo     *repository.AnsibleInventoryRepository
	credentialRepo    *repository.AnsibleCredentialRepository
	ansibleConfigRepo *repository.AnsibleConfigRepository
	inventoryService  *ansible.InventoryService
	vcsRegistry       *vcs.ProviderRegistry
	// tokenMinter mints one-repository GitHub tokens for the git credential broker; nil uses vcsRegistry.
	tokenMinter RepositoryTokenMinter
	// repositoryIDs looks up a repository's permanent identifier; nil uses vcsRegistry.
	repositoryIDs RepositoryIdentifier
	cryptoService *crypto.CryptoService
	// Terraform run support
	variableService     *variable.Service
	storageClient       storage.Client
	mutationAuthority   MutationAdmissionAuthority
	publicationCapacity *state.PublicationCapacity
	// keptStateCapacity bounds the kept-state uploads of this process. The constructor sets it, and
	// the scoped copies of the handler share it.
	keptStateCapacity *state.KeptStateCapacity
	// OIDC workload identity support for self-hosted runners
	azureOIDCRepo    *repository.AzureOIDCConfigurationRepository
	awsOIDCRepo      *repository.AWSOIDCConfigurationRepository
	gcpOIDCRepo      *repository.GCPOIDCConfigurationRepository
	vaultOIDCRepo    *repository.VaultOIDCConfigurationRepository
	oidcTokenService *oidc.TokenService
	db               *gorm.DB
	// recorder writes the cache refusal; nil means a recorder over db.
	recorder coreaudit.Recorder
	// State object access (encryption at rest) - optional, injected after creation.
	// Routes self-hosted-runner state reads/writes through the encrypt/decrypt chokepoint.
	stateService *state.Service
	// Redis log buffer - optional, injected after creation. When set, agent job output streams
	// through Redis (O(1) APPEND) instead of the O(n²) read-modify-write on object storage
	// (AUD-028), and is copied to MinIO once at completion.
	logBuffer *logbuffer.RedisLogBuffer
	// inlineArtifactLimit overrides DefaultInlineArtifactLimit; zero keeps the default.
	inlineArtifactLimit int
	// registryHost is the host OpenTofu addresses the platform's private module registry by; when
	// set, a job's artifacts carry a registry token for it (SetRegistryHost).
	registryHost string
	// mirror is the deployment's mirror, proxy and CA block served to every job (SetMirror).
	mirror *runnercontract.Mirror
	// allowedRegistries is images.allowed_registries, checked again at job start (SetAllowedRegistries).
	allowedRegistries []string
	// tools are the preparation tool definitions, nil for the default ones (SetPreparationTools).
	tools *preparation.Table
	// logLimits caps one job's stored output; the zero value reads the deployment's cap.
	logLimits logbuffer.Limits
	// outputBodyCap bounds one output request; zero means DefaultOutputBodyCap.
	outputBodyCap int64
	// wakeHub holds this replica's long-poll heartbeats, wakeRedis publishes wakeups to every
	// replica, and longPollMax caps a heartbeat's wait (SetWakeup). Without a hub a heartbeat is
	// answered at once.
	wakeHub     *wakeup.Hub
	wakeRedis   *redis.Client
	longPollMax time.Duration
	// workItems runs the sync work items (#933, D2; SetWorkItems). Without it none is offered.
	workItems *ansible.WorkItemRuntime
	// modulePublisher publishes the version a module_tag_snapshot uploads (#938;
	// SetModulePublisher).
	modulePublisher *registry.ModulePublisher
	publishLimiter  *RegistryPublishLimiter
	// pauseRegistration holds new launcher registration and work admission during staged upgrades.
	pauseRegistration bool
	// reports queues the output and events of an Ansible job by its ID (SetReportQueue).
	reports *keyqueue.Queue
	// metrics counts the claims that reports end; nil while metrics are off (SetMetrics).
	metrics *metrics.Metrics
}

// SetRegistryPublishLimiter shares the API process's limit with the other registry publish paths.
func (h *RunnerAgentHandler) SetRegistryPublishLimiter(limiter *RegistryPublishLimiter) {
	h.publishLimiter = limiter
}

// SetReportQueue makes the reports of one Ansible job wait for each other in q, so that they hold
// one pooled connection between them. The queue's timeout bounds a report's wait and storage together.
func (h *RunnerAgentHandler) SetReportQueue(q *keyqueue.Queue) { h.reports = q }

// SetMetrics sets where the handler counts the claims that reports end.
func (h *RunnerAgentHandler) SetMetrics(m *metrics.Metrics) { h.metrics = m }

// SetModulePublisher sets the publisher of module versions captured from a tag.
func (h *RunnerAgentHandler) SetModulePublisher(p *registry.ModulePublisher) { h.modulePublisher = p }

// DefaultLongPollMax caps a heartbeat's wait below the idle timeouts of the proxies between a
// launcher and the API (ingress-nginx's proxy-read-timeout defaults to 60 seconds; #933, D3).
const DefaultLongPollMax = 25 * time.Second

// SetWakeup enables the long-poll heartbeat: hub holds this replica's waiting heartbeats, rdb
// publishes wakeups, and maxWait caps a requested wait (zero means DefaultLongPollMax).
func (h *RunnerAgentHandler) SetWakeup(hub *wakeup.Hub, rdb *redis.Client, maxWait time.Duration) {
	if maxWait <= 0 {
		maxWait = DefaultLongPollMax
	}
	h.wakeHub, h.wakeRedis, h.longPollMax = hub, rdb, maxWait
}

// DefaultOutputBodyCap bounds one POST /runner/jobs/:id/output body (#933, D2, AC73).
const DefaultOutputBodyCap = 4 << 20

// jobLogLimits is the cap applied to a job's stored output.
func (h *RunnerAgentHandler) jobLogLimits() logbuffer.Limits {
	if h.logLimits.MaxBytes > 0 {
		return h.logLimits
	}
	return logbuffer.Limits{MaxBytes: settings.JobLogMaxBytes(os.Getenv), TailBytes: logbuffer.DefaultTailBytes}
}

// SetMirror sets the deployment's mirror, proxy and CA block. Job artifacts
// receive the addresses and CA settings they need (#933, D2).
func (h *RunnerAgentHandler) SetMirror(m *runnercontract.Mirror) {
	h.mirror = m
}

// SetRegistryHost sets the host of the platform's private module registry, taken from its public
// URL, for which a job token's artifacts carry a per-job registry token (#933, D2, AC14).
func (h *RunnerAgentHandler) SetRegistryHost(host string) {
	h.registryHost = host
}

// NewRunnerAgentHandlerWithRepos creates a new runner agent handler with all repositories
func NewRunnerAgentHandlerWithRepos(
	runnerRepo *repository.RunnerRepository,
	jobExecRepo *repository.RunnerJobExecutionRepository,
	poolRepo *repository.AgentPoolRepository,
	apiKeyService *apikey.Service,
	ansibleJobRepo *repository.AnsibleJobRepository,
	playbookRepo *repository.AnsiblePlaybookRepository,
	inventoryRepo *repository.AnsibleInventoryRepository,
	credentialRepo *repository.AnsibleCredentialRepository,
	ansibleConfigRepo *repository.AnsibleConfigRepository,
	inventoryService *ansible.InventoryService,
	vcsRegistry *vcs.ProviderRegistry,
	cryptoService *crypto.CryptoService,
	variableService *variable.Service,
	storageClient storage.Client,
	db *gorm.DB,
) *RunnerAgentHandler {
	return &RunnerAgentHandler{
		runnerRepo:        runnerRepo,
		jobExecRepo:       jobExecRepo,
		poolRepo:          poolRepo,
		apiKeyService:     apiKeyService,
		ansibleJobRepo:    ansibleJobRepo,
		playbookRepo:      playbookRepo,
		inventoryRepo:     inventoryRepo,
		credentialRepo:    credentialRepo,
		ansibleConfigRepo: ansibleConfigRepo,
		inventoryService:  inventoryService,
		vcsRegistry:       vcsRegistry,
		cryptoService:     cryptoService,
		variableService:   variableService,
		storageClient:     storageClient,
		db:                db,
		pauseRegistration: os.Getenv("RUNNER_UPGRADE_PAUSE_REGISTRATION") == "true",
		keptStateCapacity: new(state.KeptStateCapacity),
	}
}

// SetOIDCServices injects OIDC workload identity services for self-hosted runner OIDC injection.
// Called after handler creation because OIDC is optional (may not be configured).
func (h *RunnerAgentHandler) SetOIDCServices(
	azureOIDCRepo *repository.AzureOIDCConfigurationRepository,
	awsOIDCRepo *repository.AWSOIDCConfigurationRepository,
	gcpOIDCRepo *repository.GCPOIDCConfigurationRepository,
	vaultOIDCRepo *repository.VaultOIDCConfigurationRepository,
	oidcTokenService *oidc.TokenService,
) {
	h.azureOIDCRepo = azureOIDCRepo
	h.awsOIDCRepo = awsOIDCRepo
	h.gcpOIDCRepo = gcpOIDCRepo
	h.vaultOIDCRepo = vaultOIDCRepo
	h.oidcTokenService = oidcTokenService
}

// SetStateService injects the state service so self-hosted-runner state reads/writes
// route through the encryption-at-rest chokepoint (#95). Optional: when unset, state
// objects are read/written directly via the storage client (legacy/dev behaviour).
func (h *RunnerAgentHandler) SetStateService(s *state.Service) {
	h.stateService = s
}

// SetLogBuffer injects the Redis log buffer so agent job output streams through Redis instead of
// the O(n²) object-storage read-modify-write (AUD-028). Optional: when unset, output falls back to
// the direct object-storage append.
func (h *RunnerAgentHandler) SetLogBuffer(lb *logbuffer.RedisLogBuffer) {
	h.logBuffer = lb
}

// SetRBACService injects the permission check that holds an organization registration key to its
// owner's current permission (registrationKeyVerdict). Without it such keys register nothing; agent
// and just-in-time tokens are unaffected.
func (h *RunnerAgentHandler) SetRBACService(s *rbac.Service) {
	h.rbacService = s
}

// registrationKeyVerdict holds an organization key carrying runner:register to its owner's current
// permission. A key created on request stands for its owner, who must hold
// org:manage-agent-pools in orgID now, so a key created before that was required, or whose owner
// has since lost the permission, registers nothing. A just-in-time token is held to its owner, the
// user whose credential minted it, the same way. An agent token is a pool credential issued under
// that permission and passes. It answers 0 when the key may act, or the status and detail to
// refuse with.
func registrationKeyVerdict(c *gin.Context, rbacService *rbac.Service, orgID uuid.UUID) (int, string) {
	raw, _ := c.Get("api_key")
	key, ok := raw.(*models.APIKey)
	if !ok || key == nil {
		return http.StatusUnauthorized, "API key required for launcher registration"
	}
	if key.IsAgentToken && !key.IsJITToken {
		return 0, ""
	}
	const refused = "the owner of this key may not manage the organization's agent pools, so it cannot register launchers; use an agent token of the pool"
	if key.UserID == nil || rbacService == nil {
		return http.StatusForbidden, refused
	}
	may, err := rbacService.CheckOrgManageAgentPools(rbac.WithoutKeyLevel(c.Request.Context()), *key.UserID, orgID)
	if err != nil {
		return http.StatusInternalServerError, "the key owner's agent pool permission could not be read"
	}
	if !may {
		return http.StatusForbidden, refused
	}
	return 0, ""
}

// RegisterRequest is runnercontract.RegisterRequest, the shared runner wire contract.
type RegisterRequest = runnercontract.RegisterRequest

// RegisterResponse is runnercontract.RegisterResponse, the shared runner wire contract.
type RegisterResponse = runnercontract.RegisterResponse

// poolBindingVerdict is the pool-binding check shared by registration and the queue-depth read:
// it answers 0 when a key may act on poolID, or the status and detail to refuse with. A binding
// that could not be read refuses, because reading it as "no binding" would let an agent token
// reach every pool of its organization.
func poolBindingVerdict(bound *uuid.UUID, err error, poolID uuid.UUID) (int, string) {
	switch {
	case err != nil:
		return http.StatusInternalServerError, "the token's agent pool binding could not be read"
	case bound != nil && *bound != poolID:
		return http.StatusForbidden, "this agent token is bound to a different agent pool"
	default:
		return 0, ""
	}
}

// grantsRunnerRegister reports whether a key's scopes name runner:register on orgID. An
// unrestricted key (no scopes, or the wildcard) is a general-purpose user token, not a runner
// credential, so it never qualifies; HasOrgPermission alone treats an empty scope list as full
// access.
func grantsRunnerRegister(checker *apikey.ScopeChecker, orgID uuid.UUID) bool {
	return !checker.IsUnrestricted() && checker.HasOrgPermission(orgID, "runner:register")
}

// Register registers a new runner
// POST /api/v2/runner/register
// Requires an API key with runner:register scope
// deriveRunnerType maps reported tool capabilities to a runner type. A runner that reports both
// (or neither) is treated as combined.
// runnerTypeFor is the stored runner type for the engines a runner declared (#933, D3, AC78), or,
// for a runner that declared none, for the tool versions it reported.
func runnerTypeFor(engines []string, tofuVersion, ansibleVersion string) models.RunnerType {
	if len(engines) > 0 {
		tofu, ansible := slices.Contains(engines, runnercontract.EngineTofu), slices.Contains(engines, runnercontract.EngineAnsible)
		switch {
		case tofu && !ansible:
			return models.RunnerTypeTofu
		case ansible && !tofu:
			return models.RunnerTypeAnsible
		}
		return models.RunnerTypeCombined
	}
	return deriveRunnerType(tofuVersion, ansibleVersion)
}

func deriveRunnerType(tofuVersion, ansibleVersion string) models.RunnerType {
	switch {
	case tofuVersion != "" && ansibleVersion == "":
		return models.RunnerTypeTofu
	case ansibleVersion != "" && tofuVersion == "":
		return models.RunnerTypeAnsible
	default:
		return models.RunnerTypeCombined
	}
}

func (h *RunnerAgentHandler) rejectPausedRegistration(c *gin.Context) bool {
	if !h.pauseRegistration {
		return false
	}
	jsonapi.WriteCodedError(c, http.StatusServiceUnavailable, "runner-upgrade-registration-paused",
		"Service Unavailable", "Launcher registration is paused during this upgrade. Retry after cutover.")
	return true
}

func (h *RunnerAgentHandler) Register(c *gin.Context) {
	var req RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// The hosted registration secret registers the one platform-level hosted runner identity (#933,
	// D9); every other key registers into a customer pool.
	if kind, _ := c.Get("token_kind"); kind == models.APIKeyKindHosted {
		h.registerHosted(c, req)
		return
	}
	if req.Hosted {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "only the deployment's hosted registration secret registers a hosted launcher")
		return
	}

	// Parse agent pool ID
	poolID, err := uuid.Parse(req.AgentPoolID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid agent_pool_id")
		return
	}

	// Get the pool to verify it exists and get org ID
	pool, err := h.poolRepo.GetByID(poolID, false)
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Agent pool not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	// A hosted pool is served by the hosted launchers alone (#933, D9): no organization key
	// registers a runner into it.
	if pool.IsHosted() {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "hosted capacity is served by the platform's hosted launchers; register into one of the organization's agent pools")
		return
	}

	// Get the API key from context (set by auth middleware)
	apiKeyID, exists := c.Get("api_key_id")
	if !exists {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "API key required for launcher registration")
		return
	}

	// Only an organization key registers a runner into a customer pool: an agent token or an org
	// key carrying runner:register (#933, AC65). A user token, a job token or any other kind is
	// refused before its scopes are read, whatever they name.
	if kind, _ := c.Get("token_kind"); kind != models.APIKeyKindOrg {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "only an agent token or an organization key carrying runner:register may register a launcher")
		return
	}

	// Check if API key has runner:register scope for this organization
	scopes, _ := c.Get("api_key_scopes")
	scopeStrs, ok := scopes.([]string)
	if !ok {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}

	scopeChecker, err := apikey.NewScopeChecker(scopeStrs)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Check for runner:register permission on the organization
	if !grantsRunnerRegister(scopeChecker, pool.OrganizationID) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "API key does not have the launcher registration scope (runner:register) for this organization")
		return
	}
	if status, detail := registrationKeyVerdict(c, h.rbacService, pool.OrganizationID); status != 0 {
		jsonapi.WriteError(c, status, http.StatusText(status), detail)
		return
	}

	// Pool-binding enforcement: an agent token (tfe_agent_token) is bound to a single pool, so a runner
	// presenting one may only join THAT pool. An ordinary org-level runner:register key has no binding
	// (nil) and keeps the historical behavior of joining any pool named in the body.
	var boundPool *uuid.UUID
	if apiKeyUUID, perr := uuid.Parse(fmt.Sprintf("%v", apiKeyID)); perr == nil {
		var berr error
		boundPool, berr = h.apiKeyService.AgentPoolBindingForKey(apiKeyUUID)
		if status, detail := poolBindingVerdict(boundPool, berr, poolID); status != 0 {
			jsonapi.WriteError(c, status, http.StatusText(status), detail)
			return
		}
	}

	if refuseLauncherWithoutJobTokens(c, req.Capabilities) {
		return
	}
	if h.rejectPausedRegistration(c) {
		return
	}
	rawKey, _ := c.Get("api_key")
	registrationKey, _ := rawKey.(*models.APIKey)
	registeringUserID, _ := c.Get("user_id")
	registeringUserUUID, _ := registeringUserID.(uuid.UUID)
	apiKeyUUID, _ := uuid.Parse(fmt.Sprintf("%v", apiKeyID))
	runner, raw, created, err := h.registerCustomerRunner(c.Request.Context(), req, pool, registrationKey, boundPool, apiKeyUUID, registeringUserUUID, c.ClientIP())
	if errors.Is(err, errRegistrationOrganizationGone) {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Agent pool not found")
		return
	}
	if errors.Is(err, errJITRegistrationConsumed) {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "this just-in-time token has been used or has expired")
		return
	}
	if inUse, ok := errors.AsType[nameInUseError](err); ok {
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeLauncherNameInUse, "Conflict", inUse.Error())
		return
	}
	if errors.Is(err, errLauncherNameInOtherPool) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "a launcher with this name is registered outside this token's agent pool; choose another name, or delete that launcher first")
		return
	}
	if err != nil {
		logger.Warnf("Launcher registration failed for pool %s: %v", poolID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to register launcher")
		return
	}
	logger.Infof("Launcher registered: %s (ID: %s, pool: %s)", runner.Name, runner.ID, poolID)

	// Fetch post-registration state after commit. No response may disclose an
	// identity or key that failed to commit alongside the one-time token.
	active, refused := h.claimInventory(c.Request.Context(), runner.ID)
	if !created {
		pendingJobs := []PendingJob{}
		if jobs, err := h.findPendingJobsForRunner(c.Request.Context(), runner, max(runner.MaxConcurrentJobs, 1)-len(active)-refused); err == nil {
			pendingJobs = jobs
		}
		c.JSON(http.StatusOK, RunnerReRegisterResponse{
			RunnerID: runner.ID.String(), RunnerAPIKey: raw, Status: "re-registered",
			PendingJobs: pendingJobs, Capabilities: runnercontract.APICapabilities, ActiveClaims: active,
			ToolchainDigests: h.toolchainDigests(),
		})
		return
	}
	c.JSON(http.StatusCreated, RunnerRegisterResponse{
		RunnerID: runner.ID.String(), RunnerAPIKey: raw, PollIntervalSeconds: 10,
		ActiveClaims: active, Capabilities: runnercontract.APICapabilities,
		ToolchainDigests: h.toolchainDigests(),
	})
}

// refuseLauncherWithoutJobTokens answers 422 launcher-upgrade-required to a registration whose
// launcher does not declare the job-token capability, before anything is stored (#1276, D4): job
// data is reachable only with a job token, so such a launcher, of a release before job tokens,
// could run no work.
func refuseLauncherWithoutJobTokens(c *gin.Context, capabilities []string) bool {
	if slices.Contains(capabilities, runnercontract.CapabilityJobToken) {
		return false
	}
	jsonapi.WriteCodedError(c, http.StatusUnprocessableEntity, runnercontract.ErrorCodeLauncherUpgradeRequired, "Unprocessable Entity",
		"this launcher does not use job tokens; upgrade it to the platform's release")
	return true
}

// registerHosted registers a hosted launcher (#933, D9, AC69): one runner row of kind hosted with
// no organization and no pool, named uniquely among hosted runners, serving every hosted pool of
// its placement group, with a hosted runner token. Only the hosted registration secret gets here;
// a hosted runner token, which is of the same kind, is refused.
func (h *RunnerAgentHandler) registerHosted(c *gin.Context, req RegisterRequest) {
	raw, _ := c.Get("api_key")
	key, _ := raw.(*models.APIKey)
	if !apikey.IsHostedRegistrationKey(key) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "only the hosted registration secret may register a hosted launcher")
		return
	}
	if refuseLauncherWithoutJobTokens(c, req.Capabilities) {
		return
	}
	if h.rejectPausedRegistration(c) {
		return
	}
	if h.apiKeyService == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	group := strings.TrimSpace(req.HostedGroup)
	if group == "" {
		group = "default"
	}
	now := time.Now()
	maxJobs := max(req.MaxConcurrentJobs, 1)
	runner, err := h.runnerRepo.GetHostedByName(req.Name)
	status := http.StatusOK
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		runner = &models.Runner{Kind: models.RunnerKindHosted, Name: req.Name, RegisteredAt: now}
		status = http.StatusCreated
	} else if err := refuseNameInUse(runner, req.Hostname, now); err != nil {
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeLauncherNameInUse, "Conflict", err.Error())
		return
	}
	runner.Status = models.RunnerStatusOnline
	runner.SettleAfter = nil // a deregistration's grace ends with the launcher's return
	runner.HostedGroup = group
	runner.RunnerType = runnerTypeFor(req.Engines, req.TofuVersion, req.AnsibleVersion)
	runner.Hostname, runner.IPAddress, runner.OSType, runner.OSVersion = req.Hostname, c.ClientIP(), req.OSType, req.OSVersion
	runner.AgentVersion, runner.TofuVersion, runner.AnsibleVersion = req.AgentVersion, req.TofuVersion, req.AnsibleVersion
	runner.MaxConcurrentJobs = maxJobs
	runner.Labels = models.RunnerLabels(req.Labels)
	runner.Capabilities = models.RunnerLabels(req.Capabilities)
	runner.Driver, runner.NetworkMode = req.Driver, req.NetworkMode
	applyLauncherSettings(runner, req)
	runner.DrainRequestedAt = nil
	runner.LastHeartbeatAt = &now
	runner.RegisteredWithAPIKeyID = &key.ID
	if status == http.StatusCreated {
		err = h.runnerRepo.Create(runner)
	} else {
		err = h.runnerRepo.Update(runner)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to register the hosted launcher")
		return
	}
	_ = h.apiKeyService.DeleteAPIKeysForRunner(runner.ID)
	_, token, err := h.apiKeyService.CreateHostedRunnerToken(runner.ID, "runner-"+runner.Name)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to mint the hosted launcher token")
		return
	}
	logger.Infof("Hosted launcher registered: %s (ID: %s, group: %s)", runner.Name, runner.ID, group)
	c.JSON(status, RunnerRegisterResponse{RunnerID: runner.ID.String(), RunnerAPIKey: token, PollIntervalSeconds: 10, Capabilities: runnercontract.APICapabilities, ActiveClaims: h.activeClaims(c.Request.Context(), runner.ID), ToolchainDigests: h.toolchainDigests()})
}

// HeartbeatRequest is runnercontract.HeartbeatRequest, the shared runner wire contract.
type HeartbeatRequest = runnercontract.HeartbeatRequest

// HeartbeatResponse is runnercontract.HeartbeatResponse, the shared runner wire contract.
type HeartbeatResponse = runnercontract.HeartbeatResponse

// PendingJob is runnercontract.PendingJob, the shared runner wire contract.
type PendingJob = runnercontract.PendingJob

// Heartbeat processes a runner heartbeat and returns pending jobs
// POST /api/v2/runner/heartbeat
func (h *RunnerAgentHandler) Heartbeat(c *gin.Context) {
	var req HeartbeatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// AUD-001: the authenticated runner (from its runner-scoped token) is the only
	// identity we trust. A runner may only heartbeat as itself, so the body
	// runner_id must match - otherwise a runner could drive another runner's job
	// offers/reservations.
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	runnerID := runner.ID
	if req.RunnerID != "" && req.RunnerID != runner.ID.String() {
		writeRunnerForbidden(c, "runner_id does not match the authenticated launcher")
		return
	}

	// Update runner status
	status := models.RunnerStatusOnline
	if req.Status == "busy" {
		status = models.RunnerStatusBusy
	}
	if err := h.runnerRepo.UpdateHeartbeat(runnerID, status, req.CurrentJobs); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	hasPoolInventory := !runner.IsHosted() && runner.AgentPoolID != nil && runner.Driver == "kubernetes"
	// Store the inventory before holding the heartbeat open for work. The wait is not part
	// of the collection age the launcher reported.
	if !h.pauseRegistration && hasPoolInventory && req.Inventory != nil {
		h.reportInventory(c.Request.Context(), runner, req.Inventory, *req.InventoryAge)
	}
	// The runner token lives as long as its runner keeps calling (#933, D1).
	if raw, ok := c.Get("api_key"); ok && h.apiKeyService != nil {
		if key, isKey := raw.(*models.APIKey); isKey {
			if err := h.apiKeyService.RenewRunnerToken(key); err != nil {
				logger.Warnf("heartbeat of runner %s: %v", runnerID, err)
			}
		}
	}

	// A runner asked to drain is offered nothing and told so (D11).
	draining := runner.DrainRequestedAt != nil
	// Before the offers, and also for a launcher that takes nothing now: the work it has no place for is
	// another launcher's to run. A draining one starts nothing more, so all of it goes at once.
	age := unclaimedAfter
	if draining {
		age = 0
	}
	h.releaseUnstarted(c.Request.Context(), runnerID, age)

	// Find pending jobs for this runner's pool
	pendingJobs := []PendingJob{}

	// The launcher says how much it takes now, zero included: it holds back while it starts and while
	// it cannot place jobs, and work reserved for it then waits although another launcher is free.
	availableCapacity := req.AvailableCapacity

	if draining || h.pauseRegistration {
		availableCapacity = 0
	}

	// Only query for jobs if runner has capacity
	if availableCapacity > 0 {
		// The launcher names its free places, and its maximum less the jobs it runs bounds them. Those
		// are counted when the offers are made, since one may end during the wait. A job the launcher
		// is refused is not among them: it has left that one out of its free places already if it
		// still runs there, and it takes none if it does not.
		offers := func() []PendingJob {
			running := req.CurrentJobs
			if claims := h.activeClaims(c.Request.Context(), runner.ID); claims != nil {
				running = len(claims)
			}
			return h.offers(c.Request.Context(), runner, min(availableCapacity, max(runner.MaxConcurrentJobs, 1)-running))
		}
		pendingJobs = offers()
		// The long poll (#933, D3): with nothing to offer, hold the request until a wakeup for the
		// runner's pool or the wait ends, then query again. The waiter is registered before the
		// second query, so work that became offerable between the two is not missed; while it waits
		// the request holds a goroutine, no database connection.
		if len(pendingJobs) == 0 && req.WaitSeconds > 0 && h.wakeHub != nil {
			wait := min(time.Duration(req.WaitSeconds)*time.Second, h.longPollMax)
			woken, forget := h.wakeHub.Wait(wakeKey(runner))
			if pendingJobs = offers(); len(pendingJobs) == 0 {
				timer := time.NewTimer(wait)
				select {
				case <-woken:
				case <-timer.C:
				case <-c.Request.Context().Done():
				}
				timer.Stop()
				forget()
				if c.Request.Context().Err() != nil {
					return
				}
				// The runner was here for the whole wait: stamp it again, so the monitor measures
				// only the time the launcher spends between requests, claiming what it is offered
				// (AC17). A failed stamp leaves the one taken when the request arrived.
				if err := h.runnerRepo.UpdateHeartbeat(runnerID, status, req.CurrentJobs); err != nil {
					logger.Warnf("heartbeat of runner %s after its wait: %v", runnerID, err)
				}
				// A drain accepted during the wait holds for the work that arrived with it.
				if asked, err := h.runnerRepo.DrainRequested(c.Request.Context(), runnerID); err != nil {
					logger.Warnf("heartbeat of runner %s after its wait: %v", runnerID, err)
				} else {
					draining = asked
				}
				if draining {
					h.releaseUnstarted(c.Request.Context(), runnerID, 0)
					h.wakeCallersPool(c)
				} else {
					pendingJobs = offers()
				}
			} else {
				forget()
			}
		}
	}

	resp := HeartbeatResponse{
		PendingJobs: pendingJobs, Capabilities: runnercontract.APICapabilities,
		Drain: draining, ActiveClaims: h.activeClaims(c.Request.Context(), runner.ID),
		ToolchainDigests: h.toolchainDigests(),
	}
	if !h.pauseRegistration {
		if hasPoolInventory {
			ensure, err := h.ensurePoolObjects(*runner.AgentPoolID)
			if err != nil {
				logger.Warnf("Reconciling the pool's pull Secrets: %v", err)
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
				return
			}
			resp.Ensure = ensure
		}
		resp.HostedDepth = h.hostedDepth(runner)
		resp.ReapRunners = h.lostPeers(runner)
		if resp.CachePromotions = h.pendingPromotions(runner); len(resp.CachePromotions) > 0 {
			if runner.IsHosted() {
				resp.Mirror = h.mirror
			} else {
				resp.Mirror = h.jobMirror()
			}
		}
	}
	c.JSON(http.StatusOK, resp)
}

// releaseUnstarted returns to the pool the work reserved for the runner for at least age that it has not
// started. During an upgrade pause everything unstarted goes. A failure leaves it to the monitor.
func (h *RunnerAgentHandler) releaseUnstarted(ctx context.Context, runnerID uuid.UUID, age time.Duration) {
	var err error
	if h.pauseRegistration {
		err = h.runnerRepo.ReleaseUpgradeReservations(ctx, runnerID)
	} else if h.db != nil {
		err = repository.ReleaseUnclaimedReservations(h.db.WithContext(ctx), runnerID, age)
	}
	if err != nil {
		logger.Warnf("releasing the unstarted work of runner %s: %v", runnerID, err)
	}
}

// lostPeerWindow bounds how long after a runner was last heard from its leftovers are reaped: a
// placement outlives its job's timeout by at most its keep window, so a week covers every one.
const lostPeerWindow = 7 * 24 * time.Hour

// lostPeers names the offline runners of the caller's pool or hosted group, whose leftover
// placements the launcher stops and removes (#933, D3, AC67); a failed lookup names none.
func (h *RunnerAgentHandler) lostPeers(runner *models.Runner) []string {
	if h.runnerRepo == nil {
		return nil
	}
	peers, err := h.runnerRepo.LostPeers(runner, lostPeerWindow)
	if err != nil {
		logger.Warnf("listing the lost peers of runner %s: %v", runner.ID, err)
		return nil
	}
	return peers
}

// Drain asks a runner to drain (#933, D11): its next heartbeat answers drain and offers nothing,
// and the launcher finishes its in-flight jobs, claims nothing more and deregisters, as on
// SIGTERM. The caller is the runner's own token, so whatever holds it (the launcher, or the
// operator that started it with a just-in-time token) drains it; another runner is refused.
//
// POST /api/v2/runner/drain
func (h *RunnerAgentHandler) Drain(c *gin.Context) {
	var req DrainRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	if req.RunnerID != runner.ID.String() {
		writeRunnerForbidden(c, "a launcher drains itself only")
		return
	}
	if err := h.runnerRepo.RequestDrain(runner.ID); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	c.Status(http.StatusAccepted)
}

// DrainRequest is runnercontract.DrainRequest, the shared runner wire contract.
type DrainRequest = runnercontract.DrainRequest

// offers is the work offered to runner now for its free places; a failed query offers nothing and
// the next heartbeat asks again.
func (h *RunnerAgentHandler) offers(ctx context.Context, runner *models.Runner, free int) []PendingJob {
	jobs, err := h.findPendingJobsForRunner(ctx, runner, free)
	if err != nil || jobs == nil {
		return []PendingJob{}
	}
	return jobs
}

// JobStartRequest is runnercontract.JobStartRequest, the shared runner wire contract.
type JobStartRequest = runnercontract.JobStartRequest

// JobStart marks a job as started
// POST /api/v2/runner/jobs/:id/start
func (h *RunnerAgentHandler) JobStart(c *gin.Context) {
	var req JobStartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	if isWorkItem(c.Param("id")) && h.workItems == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Work item not found")
		return
	}
	result, err := h.startExpectedClaim(c.Request.Context(), c.Param("id"), runner.ID, req)
	if errors.Is(err, errRunWaitsForLock) || errors.Is(err, repository.ErrRunWaitsForQueue) {
		// Kept, the reservation would be offered and refused again until the lock is gone, and would
		// take this launcher's capacity all that time.
		if releaseErr := repository.NewRunRepository(h.db).ReleaseReservation(c.Param("id"), runner.ID); releaseErr != nil {
			logger.Warnf("Failed to release the reservation of waiting run %s: %v", c.Param("id"), releaseErr)
		}
	}
	if err != nil {
		writeRunnerClaimError(c, err)
		return
	}
	h.metrics.ObserveClaimQueue(result.kind, result.queuedAt, result.claimedAt)
	jsonapi.WriteMeta(c, http.StatusOK, result.JobStartResponse)
}

// upsertJobExecution ensures a running RunnerJobExecution record exists for the
// (claimed) Ansible job, bound to the winning runner. Created at claim time so a
// runner is only counted as busy with jobs it actually owns.
func (h *RunnerAgentHandler) upsertJobExecution(job *models.AnsibleJob, runnerID uuid.UUID) error {
	exec, err := h.jobExecRepo.GetByJobID(job.ID)
	if err == nil {
		return h.db.Model(&models.RunnerJobExecution{}).Where("id = ?", exec.ID).Updates(map[string]any{
			"runner_id": runnerID, "attempt": job.Attempt, "status": models.JobExecutionStatusRunning,
			"started_at": job.StartedAt, "finished_at": nil, "error_message": "",
			"workspace_name": job.Project.Name,
		}).Error
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("loading the job execution: %w", err)
	}

	return h.jobExecRepo.Create(&models.RunnerJobExecution{
		RunnerID:      runnerID,
		JobType:       models.JobTypeAnsibleJob,
		JobID:         job.ID,
		Attempt:       job.Attempt,
		WorkspaceName: job.Project.Name,
		Status:        models.JobExecutionStatusRunning,
		StartedAt:     job.StartedAt,
	})
}

// JobOutputRequest is runnercontract.JobOutputRequest, the shared runner wire contract.
type JobOutputRequest = runnercontract.JobOutputRequest

// JobOutput receives streaming output from a job and stores it as structured events
// POST /api/v2/runner/jobs/:id/output
func (h *RunnerAgentHandler) JobOutput(c *gin.Context) {
	jobIDStr := c.Param("id")

	bodyCap := h.outputBodyCap
	if bodyCap <= 0 {
		bodyCap = DefaultOutputBodyCap
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, bodyCap)
	var req JobOutputRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", "the output body exceeds the size limit")
			return
		}
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if len(req.PrivateDiagnostics) != 0 || req.MutationProgress != nil {
		h.storeGuardedRunOutput(c, jobIDStr, req)
		return
	}
	// A placement alone is a launcher reporting what it learnt after the claim: the image digest a
	// kubelet pulled (the Kubernetes driver).
	if req.Output == "" && req.PhaseState == nil && req.Placement == nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "output, phase_state or placement is required")
		return
	}
	if p := req.Placement; p != nil && p.ImagePull != nil {
		if _, ok := callingJob(c); !ok {
			writeRunnerForbidden(c, "the image pull output requires the attempt's job token")
			return
		}
		if !h.authorizeImagePullReport(c) {
			return
		}
		if !placement.ValidImagePull(*p.ImagePull) {
			jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid placement image pull report")
			return
		}
	}
	if isWorkItem(jobIDStr) {
		h.jobOutputWorkItem(c, jobIDStr, req)
		return
	}

	// Terraform run output - store in MinIO logs for the run
	if strings.HasPrefix(jobIDStr, "run-") {
		// AUD-001: only the assigned runner may append to a run's logs - otherwise
		// any runner could poison another tenant's plan/apply output.
		var run models.Run
		if err := h.db.First(&run, "id = ?", jobIDStr).Error; err != nil {
			writeRunnerJobReadError(c, err)
			return
		}
		if !h.authorizeRunnerForRunReport(c, &run) {
			return
		}
		if err := h.recordImagePull(c.Request.Context(), &models.Run{}, run.ID, run.RunnerID, run.Attempt, req.Placement, []string{"planning", "applying"}); err != nil {
			writeRunnerJobReadError(c, err)
			return
		}
		h.recordPlacement(models.JobTypeTofuRun, run.ID, req.Placement)
		if req.Output != "" {
			ctx := c.Request.Context()
			phase := "plan"
			if req.Stream == "apply" {
				phase = "apply"
			}
			organization := c.MustGet(runOrganizationKey).(uuid.UUID) //nolint:forcetypeassert // set by the authorization above
			firstDrop, appendErr := h.appendRunPhaseLog(ctx, &run, organization, phase, req)
			if errors.Is(appendErr, logbuffer.ErrLogOffset) {
				jsonapi.WriteErrorNoDetail(c, http.StatusConflict, "Log chunk does not follow the stored output")
				return
			}
			if appendErr != nil {
				logger.Warnf("storing run output for %s phase %s: %v", jobIDStr, phase, appendErr)
				// Keep the capacity policy: a later chunk can continue once there is room.
				if req.Offset != nil && !errors.Is(appendErr, logbuffer.ErrNoRoom) {
					jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Run output could not be stored")
					return
				}
			}
			if firstDrop {
				logger.Infof("Run %s phase %s output passed the job log cap; the middle is dropped", jobIDStr, phase)
			}
		}
		if req.PhaseState != nil {
			if !h.storePhaseState(c, run.ID, req.PhaseState) {
				return
			}
		}
		response.Status(c, http.StatusOK, "received")
		return
	}
	if req.Output == "" && req.Placement == nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "output is required")
		return
	}

	jobID, err := uuid.Parse(jobIDStr)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid job ID")
		return
	}

	if h.ansibleJobRepo == nil {
		response.Status(c, http.StatusOK, "received")
		return
	}

	// AUD-001: only the runner that owns the job may write its output/events.
	outputJob, err := h.ansibleJobRepo.GetByID(jobID)
	if err != nil {
		writeRunnerJobReadError(c, err)
		return
	}
	if !h.authorizeRunnerForAnsibleJobReport(c, outputJob) {
		return
	}
	line := strings.TrimSpace(req.Output)
	if line == "" && req.Placement == nil {
		response.Status(c, http.StatusOK, "received")
		return
	}
	answered, stored := h.inReportQueue(c, outputJob, func(reports *RunnerAgentHandler) error {
		if err := reports.recordImagePull(c.Request.Context(), &models.AnsibleJob{}, jobIDStr, outputJob.RunnerID, outputJob.Attempt, req.Placement, []string{"running"}); err != nil {
			return err
		}
		reports.recordPlacement(models.JobTypeAnsibleJob, jobIDStr, req.Placement)
		if line == "" {
			return nil
		}
		if err := reports.storeOutputLine(outputJob, req.Stream, line); err != nil {
			return err
		}
		// The stored output of a job is capped (#933, D2, AC73); trimming runs after this line is stored.
		return reports.capAnsibleOutput(jobID, int64(len(line)))
	})
	if answered {
		return
	}
	// Any other failure to store a line of output does not stop the job.
	if stored != nil {
		logger.Warnf("storing the output of job %s: %v", jobID, stored)
		if req.Placement != nil && req.Placement.ImagePull != nil {
			writeRunnerJobReadError(c, stored)
			return
		}
	}
	response.Status(c, http.StatusOK, "received")
}

// phaseLogStorageProbe leaves time for an append inside the executor's output deadline.
const phaseLogStorageProbe = time.Second

func (h *RunnerAgentHandler) appendRunPhaseLog(ctx context.Context, run *models.Run, organization uuid.UUID, phase string, req JobOutputRequest) (bool, error) {
	appendRedis := func(ctx context.Context) (bool, error) {
		if h.logBuffer == nil {
			return false, errors.New("log storage is unavailable")
		}
		if req.Offset != nil {
			return h.logBuffer.AppendCappedAt(ctx, organization, run.ID, phase, req.Output, h.jobLogLimits(), run.Attempt, *req.Offset)
		}
		return h.logBuffer.AppendCapped(ctx, organization, run.ID, phase, req.Output, h.jobLogLimits())
	}
	if h.storageClient == nil {
		return appendRedis(ctx)
	}
	// A previous attempt's live buffer can outlast an outage. Only this
	// attempt's position can bypass store selection on a re-dispatch.
	retry := run.ClaimedPhase == phase && run.PhaseAttempt > 1
	redisAttempt := 0
	if retry {
		redisAttempt = run.Attempt
	}
	hasLiveRedis := func(ctx context.Context) bool {
		probe, cancel := context.WithTimeout(ctx, phaseLogStorageProbe)
		defer cancel()
		return h.logBuffer != nil && h.logBuffer.HasLiveLog(probe, run.ID, phase, redisAttempt)
	}
	if hasLiveRedis(ctx) {
		return appendRedis(ctx)
	}

	var firstDrop bool
	// A lost HTTP reply must not release the log lock during the first append
	// or a fallback write. Both can commit before the executor retries.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	err := logarchive.WithPhaseLock(writeCtx, h.db, run.ID, phase, func(tx *gorm.DB) error {
		var current models.Run
		if err := tx.Select("id", "status", "runner_id", "attempt").Take(&current, "id = ?", run.ID).Error; err != nil {
			return fmt.Errorf("checking the claim for log output: %w", err)
		}
		if current.Attempt != run.Attempt || current.Status != run.Status ||
			current.RunnerID == nil || run.RunnerID == nil || *current.RunnerID != *run.RunnerID {
			return errors.New("storing run output: the claim changed")
		}
		var err error
		toRedis := func() error {
			firstDrop, err = appendRedis(writeCtx)
			return err
		}
		if hasLiveRedis(writeCtx) {
			return toRedis()
		}

		key := models.RunLogKey(run.ID, phase)
		stat := func(key string) (storage.ObjectInfo, error) {
			probe, cancel := context.WithTimeout(writeCtx, phaseLogStorageProbe)
			defer cancel()
			return h.storageClient.Stat(probe, key)
		}
		info, statErr := stat(key)
		firstChunk := req.Offset == nil || *req.Offset == 0
		if statErr != nil && !errors.Is(statErr, storage.ErrNotFound) {
			if h.logBuffer != nil && firstChunk {
				logger.Warnf("starting the %s log of %s in Redis after a storage check error: %v", phase, run.ID, statErr)
				return toRedis()
			}
			return fmt.Errorf("checking the phase log backing store: %w", statErr)
		}

		appendStored := func() error {
			firstDrop, err = logbuffer.AppendStorageLogCappedAt(writeCtx, h.storageClient, run.ID, phase, req.Output, h.jobLogLimits(), run.Attempt, req.Offset)
			return err
		}
		if info.Size > 0 {
			return appendStored()
		}
		reservation := key
		if retry {
			reservation = models.RunStoragePrefix(run.ID) + fmt.Sprintf("logs/%s.redis-%d", phase, run.Attempt)
		}
		if h.logBuffer != nil {
			if h.logBuffer.Reachable(writeCtx) {
				// Keep the reservation when storage accepts it. Redis can take
				// the output even if the reservation times out or fails.
				if statErr != nil || retry {
					reserveCtx, cancel := context.WithTimeout(writeCtx, phaseLogStorageProbe)
					defer cancel()
					if err := h.storageClient.Put(reserveCtx, reservation, nil); err != nil {
						logger.Warnf("reserving the phase log for Redis: %v", err)
					}
				}
				return toRedis()
			}
			if !firstChunk || (statErr == nil && !retry) {
				return errors.New("storing run output: Redis is unavailable")
			}
			if retry {
				_, err := stat(reservation)
				if !errors.Is(err, storage.ErrNotFound) {
					return errors.New("checking the current attempt's Redis reservation")
				}
			}
		}
		if err := logarchive.TrackFallback(writeCtx, h.storageClient, run.ID, phase); err != nil {
			return err
		}
		if err := appendStored(); err != nil {
			return err
		}
		logger.Infof("Started the %s log of %s in object storage", phase, run.ID)
		return nil
	})
	return firstDrop, err
}

// inReportQueue runs store once the job's other reports are done, on a context that ends with the
// request or after the queue's timeout. store gets the handler over the one transaction of the report
// (AnsibleJobRepository.InAttempt): what it writes is stored whole or, when it fails, not at all.
//
// It answers the request itself, and reports so, when the report was not stored because that time was too
// short, too many reports wait or job's attempt is over. Otherwise it returns store's own error.
func (h *RunnerAgentHandler) inReportQueue(c *gin.Context, job *models.AnsibleJob, store func(reports *RunnerAgentHandler) error) (answered bool, stored error) {
	ctx := c.Request.Context()
	if timeout := h.reports.Timeout(); timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if err := h.reports.Do(ctx, job.ID.String(), func() {
		stored = h.ansibleJobRepo.InAttempt(ctx, job, func(jobs *repository.AnsibleJobRepository) error {
			scoped := *h
			scoped.db, scoped.ansibleJobRepo = jobs.DB(), jobs
			return store(&scoped)
		})
	}); err != nil {
		writeReportRefused(c)
		return true, nil
	}
	switch {
	case errors.Is(stored, repository.ErrClaimConflict):
		writeAttemptOver(c)
		return true, nil
	case stored != nil && ctx.Err() != nil:
		writeReportRefused(c)
		return true, nil
	default:
		return false, stored
	}
}

// writeReportRefused answers a report that was not stored in time, in the form of the rate limit's
// refusal. The executor does not send it again and carries on with the job.
func writeReportRefused(c *gin.Context) {
	apierror.QueueRefused(c, http.StatusTooManyRequests, "the job's earlier reports are still being stored")
}

func writeAttemptOver(c *gin.Context) {
	jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked, "Forbidden", "the attempt is over")
}

// storeOutputLine stores a line of the job's output as an event of the attempt job was authorized for:
// a line of stderr as it is, and one of stdout as the event the ansible.posix.jsonl callback wrote, if
// it is one.
func (h *RunnerAgentHandler) storeOutputLine(job *models.AnsibleJob, stream, line string) error {
	if stream == "stderr" {
		return h.ansibleJobRepo.CreateEventNextCounter(&models.AnsibleJobEvent{
			JobID:     job.ID,
			Event:     "runner_stderr",
			EventData: map[string]interface{}{"stderr": line},
			Stderr:    line,
		})
	}
	eventData, err := ansible.DecodeEventLine(line)
	if err != nil {
		// Not JSON - store as raw output event
		return h.ansibleJobRepo.CreateEventNextCounter(&models.AnsibleJobEvent{JobID: job.ID, Event: "runner_output", Stdout: line})
	}
	return h.storeCallbackEvent(job.ID, eventData, line)
}

// capAnsibleOutput accounts n bytes of a job's output against the job log cap. Once the output
// passes the cap's head it records one log_truncated event, and from then on keeps only the last
// TailBytes of output after that event, counting what it drops on the event and the job.
func (h *RunnerAgentHandler) capAnsibleOutput(jobID uuid.UUID, n int64) error {
	limits := h.jobLogLimits()
	total, truncatedAt, err := h.ansibleJobRepo.AddOutputBytes(jobID, n)
	if err != nil {
		return fmt.Errorf("accounting the output: %w", err)
	}
	if total <= limits.MaxBytes-limits.TailBytes {
		return nil
	}
	if truncatedAt == 0 {
		marker := &models.AnsibleJobEvent{
			JobID:     jobID,
			Event:     "log_truncated",
			EventData: map[string]interface{}{"dropped_bytes": 0, "max_bytes": limits.MaxBytes},
			Stdout:    "",
		}
		if err := h.ansibleJobRepo.CreateEventNextCounter(marker); err != nil {
			return fmt.Errorf("recording the truncation: %w", err)
		}
		if truncatedAt, err = h.ansibleJobRepo.MarkOutputTruncated(jobID, marker.Counter); err != nil {
			return fmt.Errorf("recording the truncation: %w", err)
		}
	}
	if _, err := h.ansibleJobRepo.TrimOutputTail(jobID, truncatedAt, limits.TailBytes); err != nil {
		return fmt.Errorf("trimming the output: %w", err)
	}
	return nil
}

// storePhaseState upserts a run's per-resource state for one phase from a phase_state event
// (#933, D2, AC8). It writes the error response and returns false when the event is invalid.
func (h *RunnerAgentHandler) storePhaseState(c *gin.Context, runID string, ps *runnercontract.PhaseState) bool {
	if ps.Phase != "plan" && ps.Phase != "apply" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "phase_state.phase must be plan or apply")
		return false
	}
	resources := ps.Resources
	if resources == nil {
		resources = models.ResourceStates{}
	}
	row := &models.RunPhaseState{RunID: runID, Phase: ps.Phase, Resources: resources, Summary: ps.Summary, ParsedAt: time.Now()}
	if err := repository.NewRunPhaseStateRepository(h.db).Upsert(row); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	return true
}

// JobEventRequest is runnercontract.JobEventRequest, the shared runner wire contract.
type JobEventRequest = runnercontract.JobEventRequest

// maxJobEventTaskLen is the width of AnsibleJobEvent.Task.
const maxJobEventTaskLen = 500

// JobEvents records an event of an Ansible job that is not one of its play, on behalf of the runner
// executing it. The row takes the job's next counter, so it stays
// in sequence with the output streamed through JobOutput.
// POST /api/v2/runner/jobs/:id/events
func (h *RunnerAgentHandler) JobEvents(c *gin.Context) {
	jobID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid job ID")
		return
	}

	var req JobEventRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	if h.ansibleJobRepo == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotImplemented, "Job events not configured")
		return
	}

	job, err := h.ansibleJobRepo.GetByID(jobID)
	if err != nil {
		writeRunnerJobReadError(c, err)
		return
	}
	// AUD-001: only the runner that owns the job may write its events.
	if !h.authorizeRunnerForAnsibleJobReport(c, job) {
		return
	}

	// The task column holds maxJobEventTaskLen characters; a longer one would fail the
	// insert and read as a server error when it is the caller's.
	if utf8.RuneCountInString(req.Task) > maxJobEventTaskLen {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			fmt.Sprintf("task is longer than %d characters", maxJobEventTaskLen))
		return
	}

	if !slices.Contains(runnercontract.JobEvents, req.Event) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request",
			fmt.Sprintf("event %q cannot be recorded by a launcher; allowed: %s", req.Event, strings.Join(runnercontract.JobEvents, ", ")))
		return
	}

	event := &models.AnsibleJobEvent{
		JobID:     jobID,
		Event:     req.Event,
		Task:      req.Task,
		Stdout:    req.Stdout,
		Stderr:    req.Stderr,
		Failed:    req.Failed,
		Timestamp: time.Now().UTC(),
	}
	answered, stored := h.inReportQueue(c, job, func(reports *RunnerAgentHandler) error {
		return reports.ansibleJobRepo.CreateEventNextCounter(event)
	})
	if answered {
		return
	}
	if stored != nil {
		logger.Errorf("Failed to store %s event for job %s: %v", req.Event, jobID, stored)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	response.Status(c, http.StatusOK, "received")
}

// storeCallbackEvent stores a JSONL event of the callback, and a recap's totals on the job.
func (h *RunnerAgentHandler) storeCallbackEvent(jobID uuid.UUID, eventData map[string]interface{}, rawLine string) error {
	event, stats, ok := ansible.ParseJSONLEvent(jobID, eventData, rawLine, time.Now())
	if !ok {
		return nil
	}
	if err := h.ansibleJobRepo.CreateEventNextCounter(event); err != nil {
		return err
	}
	if stats == nil {
		return nil
	}
	job := &models.AnsibleJob{ID: jobID}
	setRecapTotals(job, stats)
	return h.ansibleJobRepo.UpdateColumns(job, recapColumns...)
}

// recapColumns are the columns setRecapTotals sets.
var recapColumns = []string{
	"hosts_total", "hosts_ok", "hosts_changed", "hosts_failed",
	"hosts_skipped", "hosts_unreachable", "hosts_rescued", "hosts_ignored",
}

// setRecapTotals makes a recap's totals the job's stats; its host count is the authoritative one.
func setRecapTotals(job *models.AnsibleJob, stats *ansible.JobStats) {
	job.HostsTotal = stats.Hosts
	job.HostsOk = stats.OK
	job.HostsChanged = stats.Changed
	job.HostsFailed = stats.Failed
	job.HostsSkipped = stats.Skipped
	job.HostsUnreachable = stats.Unreachable
	job.HostsRescued = stats.Rescued
	job.HostsIgnored = stats.Ignored
}

// JobCompleteRequest is runnercontract.JobCompleteRequest, the shared runner wire contract.
type JobCompleteRequest = runnercontract.JobCompleteRequest

// JobComplete marks a job as completed
// POST /api/v2/runner/jobs/:id/complete
func (h *RunnerAgentHandler) JobComplete(c *gin.Context) {
	jobID := c.Param("id")
	var req JobCompleteRequest
	if !h.bindCompletion(c, jobID, &req) {
		return
	}
	if req.ImagePull != nil {
		if !h.authorizeImagePullReport(c) {
			return
		}
		if req.Status != "failed" || req.TimedOut || req.ImagePull.Reason == "" ||
			req.ImagePull.Reason == "no pull progress" || req.ImagePull.Reason == "image not ready" || !placement.ValidImagePull(*req.ImagePull) {
			jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid completion image pull report")
			return
		}
		req.ErrorMessage = req.ImagePull.Message(true)
	}
	principal, jobToken := callingJob(c)
	if !jobToken {
		h.completeStartupFailure(c, jobID, req)
		return
	}
	validStatus := req.Status == "completed" || req.Status == "failed" || req.Status == "canceled" || (isWorkItem(jobID) && req.Status == "successful")
	if !validStatus || req.Attempt < 0 || req.ArtifactsDropped < 0 || !validTimeoutReport(req) {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid completion")
		return
	}
	if h.refuseEndedJob(c, principal, &req) {
		return
	}
	effect, err := h.completeReportedClaim(c, jobID, req, principal)
	if errors.Is(err, errCompletionAnswered) {
		return
	}
	if errors.Is(err, errCompletionAfterEnd) {
		h.answerEndedJob(c, principal, &req)
		return
	}
	if errors.Is(err, errCompletionMissing) {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Job not found")
		return
	}
	if errors.Is(err, errCompletionDeleted) {
		// Final, so that the launcher stops repeating the report and frees the place it holds for the job.
		writeRunnerJobReadError(c, gorm.ErrRecordNotFound)
		return
	}
	if errors.Is(err, repository.ErrInvalidClaim) || errors.Is(err, errInvalidRunnerJobID) {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid completion identity")
		return
	}
	if err != nil {
		logger.Errorf("storing the completion of job %s: %v", jobID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	h.metrics.CountClaim(effect.kind, effect.outcome)
	h.releaseNextHeld(c.Request.Context(), effect.template)
	// The pool's next job does not wait for the log.
	h.wakeCallersPool(c)
	if effect.deleted {
		writeRunnerJobReadError(c, gorm.ErrRecordNotFound)
		return
	}
	if effect.stopping {
		response.Status(c, http.StatusOK, "stopping")
		return
	}
	if effect.freedWorkspace != "" {
		repository.NewRunRepository(h.db.WithContext(c.Request.Context())).WakeWaitingRuns(effect.freedWorkspace)
	}
	h.finalizeCompletedClaim(c.Request.Context(), effect)
	response.Status(c, http.StatusOK, "completed")
}

// completeStartupFailure is the completion-only launcher-key exception. It consumes the
// original candidate under the start lock before committing its failed outcome and cleanup.
func (h *RunnerAgentHandler) completeStartupFailure(c *gin.Context, id string, req JobCompleteRequest) {
	runner, ok := callingRunner(c)
	if !ok || req.RunnerID != runner.ID.String() {
		writeRunnerForbidden(c, "runner_id does not match the authenticated launcher")
		return
	}
	tofu := strings.HasPrefix(id, "run-")
	validPhase := req.Phase == ""
	if tofu {
		validPhase = req.Phase == "plan" || req.Phase == "apply"
	}
	if req.Attempt <= 0 || !validPhase || req.Status != "failed" || req.Output != "" || req.PlanJSON != "" ||
		req.ResourceAdditions != 0 || req.ResourceChanges != 0 || req.ResourceDestructions != 0 ||
		req.OutputChanges != 0 || req.HasChanges || req.WorkResult != nil || req.CacheManifest != nil || req.TimedOut || req.TimeoutPhase != "" ||
		len(req.Artifacts) != 0 || req.ArtifactsDropped != 0 || req.Recap != "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "launcher completion requires a bound failed startup without result data")
		return
	}
	if h.db == nil || (isWorkItem(id) && h.workItems == nil) {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	var template *uuid.UUID // of the Ansible job this report ends
	if jobID, err := uuid.Parse(id); err == nil {
		// Committed apart: the claim below is refused for a job that is over, which undoes what it did.
		var stopped metrics.ClaimOutcome
		var stoppedTemplate *uuid.UUID
		if err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
			var err error
			stopped, stoppedTemplate, err = settleStoppedExecution(tx, jobID, runner.ID, req)
			return err
		}); err != nil {
			logger.Errorf("settling the stopped job %s: %v", jobID, err)
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		h.metrics.CountClaim(models.JobTypeAnsibleJob, stopped)
		h.releaseNextHeld(c.Request.Context(), stoppedTemplate)
	}
	if tofu {
		// Committed apart for the same reason: the claim of a run that is over is refused below.
		var freed string
		var stopped metrics.ClaimOutcome
		if err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
			var err error
			freed, stopped, err = settleStoppedRun(tx, id, runner.ID, req)
			return err
		}); err != nil {
			logger.Warnf("Settling the stopped run %s failed: %v", id, err)
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		h.metrics.CountClaim(models.JobTypeTofuRun, stopped)
		if freed != "" {
			repository.NewRunRepository(h.db.WithContext(c.Request.Context())).WakeWaitingRuns(freed)
		}
	}
	var kind models.JobType
	var outcome metrics.ClaimOutcome
	var workspaceID string
	var started startedClaim
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		expected := runnercontract.JobStartRequest{RunnerID: req.RunnerID, Attempt: req.Attempt, Phase: req.Phase}
		scoped := *h
		scoped.db = tx
		if err := scoped.lockJobOrganization(id); err != nil {
			return err
		}
		// A failed start ends a work item through its terminal path, so the inventory's sync lock comes
		// before the claim's lock (#1166, D1).
		if isWorkItem(id) {
			if err := ansible.LockWorkItemInventory(tx, id); err != nil {
				return err
			}
			var err error
			workspaceID, err = ansible.LockWorkItemWorkspace(tx, id)
			if err != nil {
				return err
			}
		}
		if tofu {
			var run models.Run
			// ClaimAttempt locks the workspace before the run and rechecks the run type under
			// those locks. This read only builds the expected claim identity.
			if err := tx.Select("operation", "workspace_id").Take(&run, "id = ?", id).Error; err != nil {
				return err
			}
			workspaceID = run.WorkspaceID
			expected.RunType = runnercontract.ExecutableRunType(run.Operation, req.Phase)
			if expected.RunType == "" {
				return repository.ErrInvalidClaim
			}
		}
		scoped.apiKeyService = apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil)
		// The call below starts a claim that is still waiting; only a started one can be unplaced.
		if req.Unplaced && !slices.ContainsFunc(scoped.activeClaims(c.Request.Context(), runner.ID), func(claim runnercontract.ActiveClaim) bool {
			return claim.JobID == id && claim.Attempt == req.Attempt
		}) {
			return repository.ErrClaimConflict
		}
		claim, err := scoped.claimForFailure(c.Request.Context(), id, runner.ID, expected)
		if err != nil {
			return err
		}
		started = claim
		if req.Unplaced {
			requeuedKind, requeued, err := requeueUnplacedClaim(tx, id, req)
			if err != nil {
				return err
			}
			if requeued {
				kind, outcome = requeuedKind, metrics.ClaimRequeued
				keys := apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil)
				if err := keys.RevokeJobTokens(kind, id); err != nil {
					return err
				}
				return updateRunnerAfterClaim(tx, runner.ID)
			}
		}
		// An admitted attempt's executor may hold its token, so the launcher key settles nothing;
		// an unadmitted one is judged against its pool's policy as it stands now (#1276, D2).
		message, err := scoped.startupFailureRefusal(id, req.Attempt)
		if err != nil {
			return err
		}
		if message != "" {
			req.ErrorMessage = message
			if err := refusePreparation(tx, id, message); err != nil {
				return err
			}
		}
		kind, outcome, err = failStartedClaim(tx, id, req)
		if err != nil {
			return err
		}
		if kind == models.JobTypeAnsibleJob {
			var job models.AnsibleJob
			if err := tx.Select("template_id").First(&job, "id = ?", id).Error; err != nil {
				return fmt.Errorf("reading the template of job %s: %w", id, err)
			}
			template = job.TemplateID
		}
		keys := apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil)
		if err := keys.RevokeJobTokens(kind, id); err != nil {
			return err
		}
		return updateRunnerAfterClaim(tx, runner.ID)
	})
	if errors.Is(err, repository.ErrClaimConflict) {
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeJobTerminal, "Conflict", "the expected claim has settled or been superseded")
		return
	}
	if errors.Is(err, repository.ErrClaimForbidden) {
		// Final, so that the launcher stops repeating the report and frees the place it holds for the job.
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "this launcher no longer holds the job")
		return
	}
	if errors.Is(err, errJobAdmitted) {
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeJobAdmitted, "Conflict", "the attempt was admitted; report its failure with its job token")
		return
	}
	if err != nil {
		writeRunnerClaimError(c, err)
		return
	}
	h.metrics.ObserveClaimQueue(started.kind, started.queuedAt, started.claimedAt)
	h.releaseNextHeld(c.Request.Context(), template)
	h.metrics.CountClaim(kind, outcome)
	h.wakeCallersPool(c)
	if workspaceID != "" {
		repository.NewRunRepository(h.db.WithContext(c.Request.Context())).WakeWaitingRuns(workspaceID)
	}
	response.Status(c, http.StatusOK, "completed")
}

// wakeCallersPool wakes the launchers of the calling runner's pool once a job of theirs ended:
// its capacity is free, and for a run its workspace lock and for a hosted pool a slot of its cap.
func (h *RunnerAgentHandler) wakeCallersPool(c *gin.Context) {
	if runner, ok := callingRunner(c); ok {
		wakeup.Publish(c.Request.Context(), h.wakeRedis, wakeKey(runner))
	}
}

// wakeKey is the wakeup a runner's long poll waits on: its pool, or for a hosted runner every
// hosted pool (wakeup.KeyHosted), which is what publishers for a hosted pool publish.
func wakeKey(runner *models.Runner) string {
	if runner.IsHosted() {
		return wakeup.KeyHosted
	}
	return runner.PoolID().String()
}

// lockWorkspaceForRun takes the workspace state lock for a run's phase when the run writes state
// (plan-and-apply and destroy, as the queue runner does), with the run as holder and its resolved
// timeout as TTL. A saved plan only locks during its apply. An apply holds the state without expiry
// besides (Run.HoldsState). It reports false when another run holds the lock or a person locked the workspace.
func (h *RunnerAgentHandler) lockWorkspaceForRun(run *models.Run) (bool, error) {
	if run.SavePlan && run.ClaimedPhase == "plan" {
		return true, nil
	}
	// A run on a speculative configuration version only plans, so it waits for no lock and takes none.
	op, err := repository.NewRunRepository(h.db).LifecycleOperation(run)
	if err != nil {
		return false, fmt.Errorf("reading what run %s does: %w", run.ID, err)
	}
	if !op.WritesState() {
		return true, nil
	}
	ws, err := repository.NewWorkspaceRepository(h.db).GetByID(run.WorkspaceID)
	if err != nil {
		return false, fmt.Errorf("loading workspace %s: %w", run.WorkspaceID, err)
	}
	timeout := settings.EffectiveWorkspaceRunTimeout(ws, settings.RunTimeoutLimits(os.Getenv)).Value
	holder := run.ID
	err = repository.NewStateLockRepository(h.db).AcquireLock(&models.StateLock{
		WorkspaceID: run.WorkspaceID,
		LockID:      repository.RunStateLockID(run.ID),
		Operation:   string(run.Operation),
		LockedBy:    &holder,
		ExpiresAt:   time.Now().Add(time.Duration(timeout) * time.Second),
	})
	if errors.Is(err, repository.ErrStateAlreadyLocked) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("locking workspace %s: %w", run.WorkspaceID, err)
	}
	return true, nil
}

// MaxStateUploadBytes bounds one uploaded state.
const MaxStateUploadBytes = models.MaxStateUploadBytes

// readStateUpload reads an uploaded state: the raw state file when the body is
// application/octet-stream, otherwise the base64 state member of the JSON form. It writes the error
// response and returns false when the body is unusable.
func readStateUpload(c *gin.Context) ([]byte, bool) {
	if strings.HasPrefix(c.ContentType(), "application/octet-stream") {
		data, err := io.ReadAll(io.LimitReader(c.Request.Body, MaxStateUploadBytes+1))
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "reading the state")
			return nil, false
		}
		if len(data) > MaxStateUploadBytes {
			jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", "the state exceeds the size limit")
			return nil, false
		}
		if len(data) == 0 {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the state is empty")
			return nil, false
		}
		return data, true
	}
	var req struct {
		RunnerID string `json:"runner_id"`
		State    string `json:"state"` // base64-encoded terraform.tfstate
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return nil, false
	}
	if req.State == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "state field required")
		return nil, false
	}
	data, err := base64.StdEncoding.DecodeString(req.State)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "invalid base64 state data")
		return nil, false
	}
	return data, true
}

// readRunnerStateMetadata validates the legacy state document without building its resource and
// output values. Numeric tokens use the same float64 conversion as the legacy JSON map.
func readRunnerStateMetadata(raw []byte) (serial *int, lineage string, err error) {
	decoder := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	root, err := decoder.ReadToken()
	if err != nil {
		return nil, "", err
	}
	switch byte(root.Kind()) {
	case '{':
		for decoder.PeekKind() != '}' {
			key, err := decoder.ReadToken()
			if err != nil {
				return nil, "", err
			}
			name := key.String()
			switch name {
			case "serial":
				serial = nil
			case "lineage":
				lineage = ""
			}
			for {
				value, err := decoder.ReadToken()
				if err != nil {
					return nil, "", err
				}
				switch byte(value.Kind()) {
				case '0':
					n, err := value.Float()
					if err != nil {
						return nil, "", err
					}
					if name == "serial" {
						serial = new(int(n))
					}
				case '"':
					if name == "lineage" {
						lineage = value.String()
					}
				}
				if decoder.StackDepth() == 1 {
					break
				}
				name = "" // Only top-level members supply metadata.
			}
		}
		if _, err := decoder.ReadToken(); err != nil {
			return nil, "", err
		}
	case 'n':
		// A null document has no metadata.
	default:
		return nil, "", errors.New("expected a JSON object")
	}
	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, "", errors.New("expected one state document")
	}
	return serial, lineage, nil
}

// jobRegistryBlock replaces a job's private-registry credential under its current
// claim lock. Only a committed replacement is returned to the executor.
func (h *RunnerAgentHandler) jobRegistryBlock(c *gin.Context, run *models.Run, entries []repository.JobSecretEntry) (*runnercontract.RegistryBlock, bool) {
	// Only a job token reaches the artifacts (JobData, #1276 D4), so the caller is the job principal.
	principal, _ := callingJob(c)
	orgID := run.Workspace.Project.OrganizationID
	values, supplied := c.Request.Header[http.CanonicalHeaderKey(runnercontract.ArtifactSequenceHeader)]
	var sequence int64
	if supplied {
		var err error
		if len(values) == 1 {
			sequence, err = strconv.ParseInt(values[0], 10, 64)
		}
		if len(values) != 1 || err != nil || sequence <= 0 {
			jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid artifact sequence")
			return nil, false
		}
	}
	fixedClient := runnerCan(c, runnercontract.CapabilityClaimRecovery)
	if (run.ClaimRecovery || run.ArtifactSequence > 0 || fixedClient) && !supplied {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Artifact sequence required")
		return nil, false
	}
	if h.registryHost == "" {
		return nil, h.finalizeHandout(c, orgID, h.lockActiveRun(c, run, "UPDATE"), func(tx *gorm.DB) error {
			return repository.AppendRunSecretRecord(tx, h.cryptoService, run.ID, recordPhase(run), true, entries)
		})
	}
	if h.apiKeyService == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	var token string
	raw, _ := c.Get("api_key")
	presented, _ := raw.(*models.APIKey)
	if presented == nil {
		writeRunnerForbidden(c, "job token is unavailable")
		return nil, false
	}
	// This transaction is the run's final credential authorization (#1262, D1 and D3): the
	// organization row first, then the run, then the presenting job token.
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if !lockLiveOrganization(c, tx, orgID) {
			return errHandoutRefused
		}
		var current models.Run
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Omit("PlanOutput").Preload("Workspace.Project.Organization").First(&current, "id = ?", run.ID).Error; err != nil {
			writeRunnerJobReadError(c, err)
			return err
		}
		scoped := *h
		scoped.db = tx
		if !authorizeJobPrincipal(c, principal, models.JobTypeTofuRun, current.ID, current.RunnerID, current.Attempt, false) || !scoped.authorizeRunnerForRun(c, &current, true) {
			return errors.New("artifact claim authorization refused")
		}
		if !jobKeyStillAuthorizes(c, tx, presented, principal) {
			return errHandoutRefused
		}
		phase := current.ClaimedPhase
		if phase != "plan" && phase != "apply" {
			return errors.New("original artifact phase unavailable")
		}
		resolved := runnercontract.ExecutableRunType(current.Operation, phase)
		if resolved == "" || (current.ClaimedRunType != "" && current.ClaimedRunType != resolved) {
			return errors.New("original artifact operation unavailable")
		}
		active := current.DispatchedAt != nil && ((phase == "plan" && current.Status == models.RunStatusPlanning) || (phase == "apply" && current.Status == models.RunStatusApplying))
		if !active {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the original artifact claim has finished")
			return errors.New("artifact claim has finished")
		}
		ordered := current.ClaimRecovery || current.ArtifactSequence > 0 || fixedClient || supplied
		if ordered && !supplied {
			jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Artifact sequence required")
			return errors.New("artifact sequence required")
		}
		if ordered && sequence <= current.ArtifactSequence {
			c.Header(runnercontract.ArtifactSequenceHeader, strconv.FormatInt(current.ArtifactSequence, 10))
			jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeArtifactReadSuperseded, "Conflict", "a later artifact request has been accepted")
			return errors.New("artifact read superseded")
		}
		if ordered {
			if err := tx.Model(&models.Run{}).Where("id = ?", current.ID).UpdateColumn("artifact_sequence", sequence).Error; err != nil {
				return err
			}
		}
		keys := apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil)
		if err := keys.RevokeJobRegistryTokens(models.JobTypeTofuRun, current.ID); err != nil {
			return err
		}
		timeout := settings.EffectiveWorkspaceRunTimeout(&current.Workspace, settings.RunTimeoutLimits(os.Getenv)).Value
		expiresAt := time.Now().Add(time.Duration(timeout)*time.Second + apikey.JobTokenGrace)
		var err error
		pool := current.AgentPoolID
		if pool == nil {
			pool = current.Workspace.AgentPoolID
		}
		if pool == nil {
			return errors.New("original artifact pool unavailable")
		}
		token, err = keys.CreateJobRegistryToken(current.Workspace.Project.OrganizationID, *pool, models.JobTypeTofuRun, current.ID, expiresAt)
		if err != nil {
			return err
		}
		entries = append(entries, repository.JobSecretEntry{Name: runnercontract.TofuTokenEnvName(h.registryHost), Value: token, Class: repository.JobSecret})
		return repository.AppendRunSecretRecord(tx, h.cryptoService, current.ID, phase, true, entries)
	})
	if err != nil {
		if !c.Writer.Written() {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return nil, false
	}
	return &runnercontract.RegistryBlock{Hosts: []runnercontract.RegistryHostToken{{Host: h.registryHost, Token: token}}}, true
}

// lockActiveRun is the run's job check inside a final authorization (#1262, D3): it locks the run
// and refuses unless the calling claim still holds it and it has not finished.
func (h *RunnerAgentHandler) lockActiveRun(c *gin.Context, run *models.Run, strength string) func(tx *gorm.DB) bool {
	return func(tx *gorm.DB) bool {
		var current models.Run
		if err := tx.Clauses(clause.Locking{Strength: strength}).Omit("PlanOutput").Preload("Workspace.Project.Organization").First(&current, "id = ?", run.ID).Error; err != nil {
			writeRunnerJobReadError(c, err)
			return false
		}
		if runFinished(&current) {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the run has finished; its artifacts are no longer served")
			return false
		}
		// A claim that ended or changed hands after admission gets the coded refusal the executor
		// stops on (#1262, R-1 implementation F-02).
		if current.Status != run.Status || run.RunnerID != nil &&
			(current.Attempt != run.Attempt || current.RunnerID == nil || *current.RunnerID != *run.RunnerID) {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the run is no longer held by this attempt")
			return false
		}
		scoped := *h
		scoped.db = tx
		return scoped.authorizeRunnerForRun(c, &current, false)
	}
}

// authorizeImagePullReport checks launcher provenance in addition to the job's attempt checks.
func (h *RunnerAgentHandler) authorizeImagePullReport(c *gin.Context) bool {
	runner, ok := callingRunner(c)
	if ok && h.sentByLauncher(c, &runner.ID) {
		return true
	}
	writeRunnerForbidden(c, "the image pull report requires the launcher's key")
	return false
}

// recordImagePull writes the authenticated report only while its attempt is active. The
// executor's first placement ID can also clear a wait if the launcher's clear did not arrive.
func (h *RunnerAgentHandler) recordImagePull(ctx context.Context, table any, id string, runner *uuid.UUID, attempt int, report *runnercontract.Placement, active []string) error {
	if report == nil || (report.ImagePull == nil && report.PlacementID == "") || runner == nil {
		return nil
	}
	q := h.db.WithContext(ctx).Model(table).Where("id = ? AND runner_id = ? AND attempt = ? AND status IN ?", id, *runner, attempt, active)
	var pull *models.PlacementImagePull
	if report.ImagePull != nil && report.ImagePull.Reason != "" {
		pull = &models.PlacementImagePull{ImagePull: *report.ImagePull}
	} else if report.ImagePull == nil || report.ImageDigest == "" {
		q = q.Where("placement_identity->'image_pull' IS NOT NULL")
	}
	fields := map[string]any{"placement_identity": repository.PlacementImagePullColumn(pull)}
	if report.ImagePull != nil && report.ImageDigest != "" {
		fields["placement_image_digest"] = report.ImageDigest
	}
	return q.UpdateColumns(fields).Error
}

// recordCompletedImagePull runs under the lock on the claim being completed.
func (h *RunnerAgentHandler) recordCompletedImagePull(target any, current models.JobPlacement, report *models.ImagePull) error {
	var pull *models.PlacementImagePull
	if report != nil {
		pull = &models.PlacementImagePull{ImagePull: *report, Failed: true}
	} else if current.Identity == nil || current.Identity.ImagePull == nil {
		return nil
	}
	return h.db.Model(target).UpdateColumn("placement_identity", repository.PlacementImagePullColumn(pull)).Error
}

// recordPlacement merges a launcher's or executor's placement report into the job's placement
// record (#933, D4, AC77). A failure is logged: the record is informational and reconciliation
// also lists the driver's own labelled placements.
func (h *RunnerAgentHandler) recordPlacement(kind models.JobType, jobID string, report *runnercontract.Placement) {
	// A pull-only report has already been stored under its attempt fence.
	if report == nil || report.ImagePull != nil {
		return
	}
	var table any
	switch kind {
	case models.JobTypeTofuRun:
		table = &models.Run{}
	case models.JobTypeWorkItem:
		table = &models.WorkItem{}
	case models.JobTypeAnsibleJob:
		table = &models.AnsibleJob{}
	}
	// Only the placement columns are read, into a row of the job's own table.
	columns := []string{"id", "placement_driver", "placement_placement_id", "placement_image", "placement_image_digest", "placement_image_level", "placement_node"}
	var current models.JobPlacement
	switch kind {
	case models.JobTypeWorkItem:
		var item models.WorkItem
		if err := h.db.Select(columns).First(&item, "id = ?", jobID).Error; err != nil {
			return
		}
		current = item.Placement
	case models.JobTypeTofuRun:
		var run models.Run
		if err := h.db.Select(columns).First(&run, "id = ?", jobID).Error; err != nil {
			return
		}
		current = run.Placement
	case models.JobTypeAnsibleJob:
		var job models.AnsibleJob
		if err := h.db.Select(columns).First(&job, "id = ?", jobID).Error; err != nil {
			return
		}
		current = job.Placement
	}
	err := h.db.Model(table).Where("id = ?", jobID).Updates(placementColumns(current, report)).Error
	if err != nil {
		logger.Warnf("recording the placement of %s %s: %v", kind, jobID, err)
	}
}

// planFinishedStatus is the status a run takes when its plan job completes (TFE run states):
//
//   - a post_plan task stage runs first, whatever the plan holds; its continuation decides next;
//   - a plan-only run, and a plan-and-apply or destroy run whose plan has no changes, end at
//     planned_and_finished: there is nothing to apply, and the run is final;
//   - a saved plan with changes waits for confirmation at planned_and_saved;
//   - an ordinary plan with changes applies at once under auto-apply, or rests at planned.
//
// runtask.ContinueAfterStagePassed makes the same decision for a run resuming after its post_plan
// stage, so the two cannot disagree on what a finished plan leads to.
func planFinishedStatus(op models.RunOperation, hasChanges, hasPostPlanStage, autoApply, savePlan bool) models.RunStatus {
	switch {
	case hasPostPlanStage:
		return models.RunStatusPostPlanRunning
	case op == models.RunOperationPlanOnly || !hasChanges:
		return models.RunStatusPlannedAndFinished
	case savePlan:
		return models.RunStatusPlannedAndSaved
	case autoApply:
		return models.RunStatusApplying
	default:
		return models.RunStatusPlanned
	}
}

// Deregister removes a runner
// POST /api/v2/runner/deregister
func (h *RunnerAgentHandler) Deregister(c *gin.Context) {
	var req struct {
		RunnerID string `json:"runner_id"`
	}
	_ = c.ShouldBindJSON(&req)

	// AUD-001: a runner may only deregister itself. Ignore the body runner_id as an
	// authority and act on the authenticated runner; also revoke its tokens so the
	// credential cannot outlive the runner.
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return
	}
	if req.RunnerID != "" && req.RunnerID != runner.ID.String() {
		writeRunnerForbidden(c, "runner_id does not match the authenticated launcher")
		return
	}
	runnerID := runner.ID
	_ = h.apiKeyService.DeleteAPIKeysForRunner(runnerID)

	// Mark the runner offline rather than deleting it (admins delete through the management API),
	// and leave the jobs it stopped on its way out their grace to report before they are settled.
	if err := h.runnerRepo.Deregister(runnerID); err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Launcher not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}

	// Offline now, so nothing more is reserved for it: what it had not started is another launcher's.
	h.releaseUnstarted(c.Request.Context(), runnerID, 0)
	h.wakeCallersPool(c)

	response.Status(c, http.StatusOK, "deregistered")
}

// JobArtifactsResponse is runnercontract.AnsibleArtifacts, the shared runner wire contract.
type JobArtifactsResponse = runnercontract.AnsibleArtifacts

// PlaybookSourceArtifact is runnercontract.PlaybookSource, the shared runner wire contract.
type PlaybookSourceArtifact = runnercontract.PlaybookSource

// VaultArtifact is runnercontract.Vault, the shared runner wire contract.
type VaultArtifact = runnercontract.Vault

// VCSArtifact is runnercontract.VCS, the shared runner wire contract.
type VCSArtifact = runnercontract.VCS

// CredentialArtifact is runnercontract.Credential, the shared runner wire contract.
type CredentialArtifact = runnercontract.Credential

// AnsibleJobConfig is runnercontract.AnsibleJobConfig, the shared runner wire contract.
type AnsibleJobConfig = runnercontract.AnsibleJobConfig

// runnerCapabilitiesHeader is how a runner announces, on the artifacts request, what it
// can do: a comma-separated list of capability tokens. It is sent per request rather
// than stored at registration, so it is true for the exact binary making the call.
const runnerCapabilitiesHeader = runnercontract.CapabilitiesHeader

// runnerCapabilityPlaybookSnapshot is announced by a runner that honours playbook_source:
// it downloads a cached playbook's snapshot instead of cloning. A runner that does not
// announce it can only clone, so it is sent the clone URL and nothing else changes for it.
const runnerCapabilityPlaybookSnapshot = runnercontract.CapabilityPlaybookSnapshot

// runnerCapabilities returns the set of capabilities the calling runner announced.
func runnerCapabilities(c *gin.Context) map[string]bool {
	announced := map[string]bool{}
	for token := range strings.SplitSeq(c.GetHeader(runnerCapabilitiesHeader), ",") {
		if token = strings.ToLower(strings.TrimSpace(token)); token != "" {
			announced[token] = true
		}
	}
	return announced
}

// isVCSBacked reports whether a playbook's files come from a repository. Only such
// playbooks have a source mode.
func isVCSBacked(playbook *models.AnsiblePlaybook) bool {
	return playbook.VCSConnectionID != nil && playbook.VCSRepository != ""
}

// GetPlaybookSnapshot streams the cached snapshot of a job's playbook to the self-hosted
// runner executing it. A runner reaches nothing but this API, so the object is proxied
// from storage rather than handed out as a presigned storage URL.
// GET /api/v2/runner/jobs/:id/playbook-snapshot
func (h *RunnerAgentHandler) GetPlaybookSnapshot(c *gin.Context) {
	jobID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid job ID")
		return
	}
	if h.ansibleJobRepo == nil || h.playbookRepo == nil || h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotImplemented, "Playbook snapshots not configured")
		return
	}
	scoped := *h
	scoped.db = h.db.WithContext(c.Request.Context())
	h = &scoped

	job, err := h.ansibleJobRepo.WithContext(c.Request.Context()).GetByID(jobID)
	if err != nil {
		writeRunnerJobReadError(c, err)
		return
	}
	// Same binding as the artifacts endpoint (AUD-001): a runner in the job's
	// organization and pool, and once the job is claimed only the assignee.
	if !h.authorizeRunnerForAnsibleJob(c, job, false) {
		return
	}
	if refuseFinishedAnsibleJob(c, job) {
		return
	}

	if job.PlaybookID == nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "this job has no playbook")
		return
	}
	playbook, err := h.playbookRepo.WithContext(c.Request.Context()).GetByID(*job.PlaybookID)
	if err != nil {
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound) && job.PlaybookSnapshotUploadID != nil:
			writeAssignedSnapshotError(c, errAssignedSnapshotUnavailable)
		case errors.Is(err, gorm.ErrRecordNotFound):
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "playbook not found")
		default:
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	if !isVCSBacked(playbook) && job.PlaybookSnapshotUploadID == nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "the playbook has no VCS repository, so it has no snapshot")
		return
	}
	ctx := c.Request.Context()
	upload, err := h.assignedPlaybookSnapshot(ctx, job, playbook)
	if err != nil {
		writeAssignedSnapshotError(c, err)
		return
	}
	match := c.Request.Header.Values("If-Match")
	if runnerCapabilities(c)[runnercontract.CapabilityVerifiedPlaybookSnapshot] || len(match) != 0 {
		if len(match) != 1 || match[0] != assignedSnapshotValidator(upload.ID) {
			writeAssignedSnapshotError(c, errAssignedSnapshotUnavailable)
			return
		}
	}
	if !snapshotbudget.TryAcquire() {
		snapshotbudget.WriteBusy(c)
		return
	}
	defer snapshotbudget.Release()
	data, err := h.readAssignedPlaybookSnapshot(ctx, job, upload)
	if err != nil {
		writeAssignedSnapshotError(c, err)
		return
	}
	c.Header("Content-Length", strconv.Itoa(len(data)))
	c.Data(http.StatusOK, "application/gzip", data)
}

// GetJobStatus returns the current run/job status so the agent can poll for cancellation.
// GET /api/v2/runner/jobs/:id/status
func (h *RunnerAgentHandler) GetJobStatus(c *gin.Context) {
	if principal, isJob := callingJob(c); isJob && (!h.recordStopping(c, principal) || h.refuseEndedJob(c, principal, nil)) {
		return
	}
	jobIDStr := c.Param("id")
	if jobIDStr == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "job id required")
		return
	}
	if isWorkItem(jobIDStr) {
		h.workItemStatus(c, jobIDStr)
		return
	}
	// Terraform jobs use run ID (run-xxx)
	if strings.HasPrefix(jobIDStr, "run-") {
		// Select the fields the authorization check needs (AUD-001) in addition to status.
		var run models.Run
		if err := h.db.Select("id", "status", "workspace_id", "agent_pool_id", "runner_id", "attempt").First(&run, "id = ?", jobIDStr).Error; err != nil {
			writeRunnerJobReadError(c, err)
			return
		}
		if !h.authorizeRunnerForRun(c, &run, false) {
			return
		}
		response.Status(c, http.StatusOK, string(run.Status))
		return
	}
	// Ansible jobs use UUID
	if h.ansibleJobRepo == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Not Found")
		return
	}
	jobID, parseErr := uuid.Parse(jobIDStr)
	if parseErr != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid job ID")
		return
	}
	job, getErr := h.ansibleJobRepo.GetByID(jobID)
	if getErr != nil {
		writeRunnerJobReadError(c, getErr)
		return
	}
	if !h.authorizeRunnerForAnsibleJob(c, job, false) {
		return
	}
	response.Status(c, http.StatusOK, string(job.Status))
}

// ansibleJobCredentials returns the credentials a job's artifacts are built from. When it
// cannot, it answers the request and reports false; failure is then why the job cannot run, or empty.
//
// It reads the set through ansible.JobCredentials, the point-of-use check the platform runner
// makes too: a job whose stored set names a credential outside the job's organization gets none
// of them. Such a job fails and the runner is told 409 with the same sentence a missing
// credential gets, so that it neither receives another organization's secret nor runs the job
// without a credential the job names. A lookup that fails for any other reason answers 500 and
// leaves the job as it is.
func (h *RunnerAgentHandler) ansibleJobCredentials(c *gin.Context, job *models.AnsibleJob) (credentials []models.AnsibleCredential, failure string, ok bool) {
	if h.credentialRepo == nil {
		// No credential is ever decrypted without the repository, so there is no set to read.
		return nil, "", true
	}
	credentials, err := ansible.JobCredentials(c.Request.Context(), h.ansibleJobRepo, job.ID)
	if err == nil {
		return credentials, "", true
	}
	if !errors.Is(err, ansible.ErrInvalidInput) {
		logger.Errorf("Reading the credentials of job %s: %v", job.ID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, "", false
	}
	failure = "reading the job's credentials: " + err.Error()
	logger.Warnf("Job %s is not handed to runner: %s", job.ID, failure)
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", failure)
	return nil, failure, false
}

// wireJobType is the job type an executor is served: the stored one, except for an ad hoc command in
// check mode. That has a type of its own, so an executor from before check mode refuses the command
// and does not run it for real.
func wireJobType(job *models.AnsibleJob) string {
	if job.JobType == models.AnsibleJobTypeAdHoc && job.CheckMode {
		return runnercontract.AnsibleJobTypeAdHocCheck
	}
	return string(job.JobType)
}

// GetJobArtifacts returns all artifacts needed to execute a job
// GET /api/v2/runner/jobs/:id/artifacts
func (h *RunnerAgentHandler) GetJobArtifacts(c *gin.Context) {
	h = h.artifactReadContext(c.Request.Context())
	jobIDStr := c.Param("id")

	if isWorkItem(jobIDStr) {
		h.getWorkItemArtifacts(c, jobIDStr)
		return
	}

	// Determine if this is a Terraform run or Ansible job
	if strings.HasPrefix(jobIDStr, "run-") {
		h.getTerraformRunArtifacts(c, jobIDStr)
		return
	}

	h.getAnsibleJobArtifacts(c, jobIDStr)
}

// getAnsibleJobArtifacts prepares an Ansible job's artifacts, which carry decrypted credentials and
// minted identity tokens, into a held response and sends it, or any error it produced, only after
// the final authorization commits (#1262, D3): a deleted organization or an ended claim is refused
// there instead.
func (h *RunnerAgentHandler) getAnsibleJobArtifacts(c *gin.Context, jobIDStr string) {
	held := holdResponse(c)
	var prepared *models.AnsibleJob
	// jobFailure, when set, is why the job cannot run at all.
	var jobFailure string
	var identityMinted bool
	func() {
		jobID, err := uuid.Parse(jobIDStr)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid job ID")
			return
		}

		// Check if repos are available
		if h.ansibleJobRepo == nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotImplemented, "Job artifacts not configured")
			return
		}

		// Get the ansible job
		job, err := h.ansibleJobRepo.GetByID(jobID)
		if err != nil {
			writeRunnerJobReadError(c, err)
			return
		}
		prepared = job

		// AUD-001: artifacts contain decrypted credentials, vault passwords, and minted
		// OIDC tokens. Only a runner in the job's org+pool (and, once claimed, the
		// assignee) may fetch them. This is the crown-jewel disclosure the finding names.
		if !h.authorizeRunnerForAnsibleJob(c, job, false) {
			return
		}
		if refuseFinishedAnsibleJob(c, job) {
			return
		}
		// A provisioning callback's job runs on the host that called and on nothing else (#1647).
		if ansible.WaitsForCallbackHost(job) {
			jobFailure = ansible.CallbackHostChanged
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", jobFailure)
			return
		}

		// A runner that announces playbook-snapshot gets the playbook-source contract:
		// project_id, playbook_source, and a clone URL only when this run clones. One that
		// does not (a runner built before the capability existed) can only clone, so it gets
		// the response it has always got, with no new fields and no side effects.
		capabilities := runnerCapabilities(c)
		verifiedSnapshot := capabilities[runnercontract.CapabilityVerifiedPlaybookSnapshot]
		snapshotCapable := verifiedSnapshot || capabilities[runnerCapabilityPlaybookSnapshot]

		response := JobArtifactsResponse{
			JobID:           job.ID.String(),
			JobType:         "ansible_job",
			ContractVersion: runnercontract.Version,
			Mirror:          h.jobMirror(),
			JobConfig: &AnsibleJobConfig{
				JobType:        wireJobType(job),
				Limit:          job.Limit,
				Tags:           job.Tags,
				SkipTags:       job.SkipTags,
				Verbosity:      job.Verbosity,
				Forks:          job.Forks,
				BecomeEnabled:  job.BecomeEnabled,
				DiffMode:       job.DiffMode,
				TimeoutSeconds: settings.JobTimeLimit(job, settings.RunTimeoutLimits(os.Getenv)).Value,

				ProvisioningCallback: job.CallbackAddress != "",
			},
		}
		if snapshotCapable {
			response.ProjectID = job.ProjectID.String()
		}

		// Ad hoc jobs have no playbook: ship the generated transient playbook as
		// content; the agent writes it into the job workspace and runs it.
		if job.JobType == models.AnsibleJobTypeAdHoc {
			if content, adhocErr := ansible.BuildAdHocPlaybook(job.Module, job.ModuleArgs); adhocErr != nil {
				logger.Warnf("Failed to build ad hoc playbook for job %s: %v", job.ID, adhocErr)
			} else {
				response.PlaybookContent = string(content)
				response.PlaybookPath = "adhoc.yml"
			}
		}

		// Resolve the job's assigned capture before handing out any execution artifacts.
		if h.playbookRepo != nil && job.PlaybookID != nil {
			playbook, err := h.playbookRepo.GetByID(*job.PlaybookID)
			if errors.Is(err, gorm.ErrRecordNotFound) && job.PlaybookSnapshotUploadID != nil {
				writeAssignedSnapshotError(c, errAssignedSnapshotUnavailable)
				return
			}
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return
			}
			if err == nil {
				response.PlaybookPath = playbook.PlaybookPath
				// Only a job token reaches the artifacts (JobData), so a VCS-backed playbook is always
				// served from its assigned snapshot (#1276, D4).
				if isVCSBacked(playbook) || job.PlaybookSnapshotUploadID != nil {
					upload, err := h.assignedPlaybookSnapshot(c.Request.Context(), job, playbook)
					if err != nil {
						writeAssignedSnapshotError(c, err)
						return
					}
					response.PlaybookPath = job.PlaybookSnapshotPath
					response.PlaybookSource = &PlaybookSourceArtifact{
						Mode: job.PlaybookSnapshotMode, Commit: upload.Commit, CapturedAt: upload.StoredAt, SizeBytes: upload.SizeBytes,
					}
					if verifiedSnapshot {
						response.PlaybookSource.SHA256 = upload.SHA256
						response.PlaybookSource.Validator = assignedSnapshotValidator(upload.ID)
					}
				}
			}
		}

		// Resolve every credential attached to the job: the template's
		// multi-credential set plus the job's own credential (legacy single
		// machine credential; skipped when already in the set).
		//
		// The job's own credential set, snapshotted at launch - not the template's live set, so an
		// edit to the template cannot change what an already-dispatched job authenticates with.
		credentials, failure, ok := h.ansibleJobCredentials(c, job)
		if !ok {
			jobFailure = failure
			return
		}
		if job.JobType == models.AnsibleJobTypeAdHoc && slices.ContainsFunc(credentials, isCustom) {
			jobFailure = ansible.AdHocCustomCredential
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", jobFailure)
			return
		}
		if h.credentialRepo != nil {
			if err := h.openBuiltInCredentials(&response, credentials); err != nil {
				refuseJobArtifacts(c, jobIDStr, err)
				return
			}
		}

		if job.TriggerInventorySyncID != nil || h.inventoryService != nil {
			var inventoryJSON string
			var err error
			switch {
			case job.TriggerInventorySyncID != nil:
				var snapshot *string
				snapshot, err = h.ansibleJobRepo.InventorySnapshotForJob(job)
				if err == nil {
					if snapshot == nil {
						jobFailure = "The inventory snapshot for this launch is missing."
						jsonapi.WriteError(c, http.StatusConflict, "Conflict", jobFailure)
						return
					}
					inventoryJSON = *snapshot
				}
			case job.CallbackAddress == "":
				inventoryJSON, err = h.inventoryService.GenerateInventoryJSON(c.Request.Context(), job.InventoryID)
			default:
				var ok bool
				if inventoryJSON, ok, err = h.inventoryService.GenerateCallbackInventoryJSON(c.Request.Context(), job); err == nil && !ok {
					jobFailure = ansible.CallbackHostChanged
					jsonapi.WriteError(c, http.StatusConflict, "Conflict", jobFailure)
					return
				}
				// The inventory is the one host, and a limit would read the host's name as a pattern.
				response.JobConfig.Limit = ""
			}
			if err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return
			}
			// Job slicing: keep only this slice's modulo-partition of the hosts.
			if err == nil && job.SliceCount > 1 {
				inventoryJSON, err = ansible.FilterInventoryJSONForSlice(inventoryJSON, job.SliceNumber, job.SliceCount)
				if err != nil {
					// Fail the job rather than shipping no inventory (which would run
					// against zero hosts and report success) - mirrors the platform
					// runner, which hard-fails the same slice error.
					logger.Warnf("Failed to slice inventory for job %s: %v", job.ID, err)
					// The job's failure is written by the final authorization, only while this
					// request's attempt still holds the job (#1262, R-1 implementation F-01).
					jobFailure = fmt.Sprintf("failed to slice inventory: %v", err)
					jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "failed to slice inventory: "+err.Error())
					return
				}
			}
			if err == nil {
				response.InventoryContent = inventoryJSON
			}
		}

		// Get ansible.cfg for the job's project
		if h.ansibleConfigRepo != nil {
			// Get project to find workspace
			var project models.Project
			if err := h.db.First(&project, "id = ?", job.ProjectID).Error; err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return
			}
			// Try project config first, then org (no workspace for ansible jobs)
			// GetForWorkspace signature: (workspaceID string, projectID, orgID uuid.UUID)
			config, err := h.ansibleConfigRepo.GetForWorkspace("", job.ProjectID, project.OrganizationID)
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return
			}
			if err == nil && config != nil {
				response.AnsibleCfgLevel = runnercontract.AnsibleCfgLevelOrganization
				if config.ProjectID != nil {
					response.AnsibleCfgLevel = runnercontract.AnsibleCfgLevelProject
				}
				// The stored file itself stays here. One saved before its Galaxy part was checked can
				// break a rule, and then nothing of it is handed over.
				stored, err := ansible.SplitStoredCfg(string(config.ConfigContent))
				if err != nil {
					jobFailure = fmt.Sprintf("The %s's stored ansible.cfg has Galaxy settings that cannot be used: %v. Save the file again.", response.AnsibleCfgLevel, err)
					jsonapi.WriteError(c, http.StatusConflict, "Conflict", jobFailure)
					return
				}
				response.AnsibleCfg, response.StoredGalaxy = stored.General, stored.Galaxy
			}
		}

		// The job's extra vars, with its sensitive variables decrypted: the executor is the only
		// reader of those values.
		var secret map[string]any
		if len(job.SecretExtraVars) > 0 {
			// Only the job token of the job's current attempt, which authorizeRunnerForAnsibleJob has
			// bound above, reaches this route (JobData), so only it receives them.
			if h.cryptoService == nil {
				logger.Errorf("Job %s: its sensitive variables cannot be decrypted: no encryption key", job.ID)
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return
			}
			var err error
			if secret, err = ansible.OpenSecretVars(job.SecretExtraVars, h.cryptoService.Decrypt); err != nil {
				logger.Errorf("Job %s: %v", job.ID, err)
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return
			}
		}
		response.ExtraVars, response.SecretExtraVars = ansible.PlayVariables(job, secret)

		// Workload identity: the platform-minted per-run tokens for Azure, AWS, GCP and Vault, the same
		// four an OpenTofu run's artifacts carry (#933, D2, D8, AC37).
		// A job never starts without an identity its organization configured.
		builtIn := maps.Clone(response.EnvironmentVars)
		environment, minted, err := h.ansibleWorkloadIdentityEnv(job, response.EnvironmentVars)
		identityMinted = minted
		if err != nil {
			refuseJobArtifacts(c, jobIDStr, err)
			return
		}
		reserved := boundCloud(job.Placement, job.Attempt)
		if name := ownAzureCredentialOf(job.Placement, job.Attempt); name != "" {
			// The attempt was placed without its Azure binding because of this credential. Without its
			// secret the job would run as another identity than the one it was launched with.
			if builtIn["AZURE_CLIENT_ID"] == "" || builtIn["AZURE_SECRET"] == "" {
				jobFailure = fmt.Sprintf("the Azure credential %q was changed while the job started and has no client ID or no client secret any more; launch the job again", name)
				jsonapi.WriteError(c, http.StatusConflict, "Conflict", jobFailure)
				return
			}
			// A custom credential sets none of the binding's variables either: a token file would again
			// be used in place of the secret.
			reserved = cloudAzure
		}
		if response.CustomCredentials, err = customCredentials(credentials, environment, builtIn, reserved, h.openSecret); err != nil {
			logger.Warnf("Job %s is not handed to its runner: %v", job.ID, err)
			jobFailure = err.Error()
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", jobFailure)
			return
		}
		// A credential that sets the subscription wins over the binding's (#991, D5).
		subscription := job.Placement.AzureSubscription(job.Attempt)
		if setsVariable(credentials, "AZURE_SUBSCRIPTION_ID") {
			subscription = ""
		}
		response.EnvironmentVars = withSubscription(environment, "AZURE_SUBSCRIPTION_ID", subscription,
			"AZURE_SUBSCRIPTION_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "AZURE_TENANT_ID")
		response.AzureIdentity = azureJobIdentity(job, credentials, response.EnvironmentVars)
		if response.ImageCollections = attemptImageCollections(job.Placement, job.Attempt); len(response.ImageCollections) > 0 {
			response.JobImage = h.attemptImageName(job.Placement)
		}
		// A runner that cannot start from a snapshot predates the cache too, and gets neither.
		if snapshotCapable {
			response.Cache = h.ansibleCacheDescriptor(c.Request.Context(), job)
		}

		c.JSON(http.StatusOK, response)
	}()
	if prepared == nil {
		held.release()
		return
	}
	held.discard()
	if snapshotAdmissionCheckpoint != nil {
		snapshotAdmissionCheckpoint(c.Request.Context(), "artifacts")
	}
	if !h.finalizeHandout(c, prepared.Project.OrganizationID, func(tx *gorm.DB) bool {
		playbook, err := lockSnapshotPlaybook(tx, prepared)
		if err != nil {
			writeAssignedSnapshotError(c, err)
			return false
		}
		// A handout that fails the job writes to it below. It locks the job for that at once: two requests of
		// one claim that both held it FOR SHARE would wait for each other.
		strength := "SHARE"
		if jobFailure != "" {
			strength = "UPDATE"
		}
		var current models.AnsibleJob
		if err := tx.Clauses(clause.Locking{Strength: strength}).Preload("Project").First(&current, "id = ?", prepared.ID).Error; err != nil {
			writeRunnerJobReadError(c, err)
			return false
		}
		// A claim that ended or changed hands after admission gets the coded refusal the executor
		// stops on (#1262, R-1 implementation F-02).
		if prepared.RunnerID != nil && (current.Attempt != prepared.Attempt || current.RunnerID == nil || *current.RunnerID != *prepared.RunnerID) {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the job is no longer held by this attempt")
			return false
		}
		scoped := *h
		scoped.db = tx
		return scoped.authorizeRunnerForAnsibleJob(c, &current, false) && !refuseFinishedAnsibleJob(c, &current) &&
			!refuseUnavailableSnapshot(c, tx, &current, playbook) && (!identityMinted || !refuseChangedTemplate(c, prepared, &current))
	}, func(tx *gorm.DB) error {
		if jobFailure == "" {
			return nil
		}
		return failRunningAnsibleJob(tx, prepared.ID, jobFailure)
	}) {
		return
	}
	if jobFailure != "" {
		h.wakeCallersPool(c)
	}
	held.release()
}

// runConfigurationVersion loads the configuration version a run names, within the run's
// workspace (ConfigurationVersionRepository.GetByIDForWorkspace). A run row stored before the API
// checked may name one uploaded to another workspace; that one is gorm.ErrRecordNotFound here,
// exactly like one that does not exist. The run must name a configuration version.
func (h *RunnerAgentHandler) runConfigurationVersion(run *models.Run) (*models.ConfigurationVersion, error) {
	return repository.NewConfigurationVersionRepository(h.db).GetByIDForWorkspace(*run.ConfigurationVersionID, run.WorkspaceID)
}

// runVariablesWithMeta resolves the input layer shared by plans, ordinary applies and guarded
// mutation admission. Only these worker paths load the sealed values.
func (h *RunnerAgentHandler) runVariablesWithMeta(ctx context.Context, run *models.Run) (map[string]variable.RunVariable, error) {
	inputs, err := repository.NewRunRepository(h.db).WithContext(ctx).ListRunVariables(run.ID)
	if err != nil {
		return nil, fmt.Errorf("reading sealed run variables: %w", err)
	}
	run.Variables = inputs
	return h.variableService.GetVariablesWithMetaForStoredRun(ctx, run)
}

// writeRunInputError reports an input failure and says whether it ran final authorization.
func (h *RunnerAgentHandler) writeRunInputError(c *gin.Context, run *models.Run, err error) bool {
	var unreadable *variable.UnreadableVariableError
	var missing *state.MissingObjectError
	switch {
	case errors.As(err, &unreadable):
		h.refuseUnreadableRunInput(c, run, fmt.Sprintf("Variable %q cannot be opened with this installation's encryption key. %s", unreadable.Name, apierror.CheckEncryptionKey))
	case errors.Is(err, state.ErrUnreadableState):
		h.refuseUnreadableRunInput(c, run, apierror.UnreadableStateDetail)
	case errors.As(err, &missing):
		h.refuseMissingRunInput(c, run, http.StatusConflict, "state object", missing.Key)
	case errors.Is(err, errUnreadableSavedPlan):
		h.refuseUnreadableRunInput(c, run, "The saved plan cannot be opened with this installation's encryption key. "+apierror.CheckEncryptionKey)
	default:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	return true
}

func (h *RunnerAgentHandler) refuseUnreadableRunInput(c *gin.Context, run *models.Run, detail string) {
	if h.recordRunInputRefusal(c, run, detail) {
		refuseJobArtifacts(c, run.ID, errors.New(detail))
	}
}

func (h *RunnerAgentHandler) refuseMissingRunInput(c *gin.Context, run *models.Run, status int, kind, key string) {
	logger.Warnf("Missing %s for run %s, workspace %s, key %q", kind, run.ID, run.WorkspaceID, key)
	detail := "The " + kind + " is missing. " + apierror.RestoreObject
	if h.recordRunInputRefusal(c, run, detail) {
		jsonapi.WriteError(c, status, http.StatusText(status), detail)
	}
}

// Record the server's own reason before refusing a claimed run's input. Completion can then
// keep the executor's message private while the run resource displays the server's reason.
func (h *RunnerAgentHandler) recordRunInputRefusal(c *gin.Context, run *models.Run, detail string) bool {
	orgID := c.MustGet(runOrganizationKey).(uuid.UUID) //nolint:forcetypeassert // set by runner authorization
	return h.finalizeHandout(c, orgID, h.lockActiveRun(c, run, "NO KEY UPDATE"), func(tx *gorm.DB) error {
		return tx.Model(&models.Run{}).Scopes(repository.LiveScope("runs")).
			Where("id = ? AND attempt = ? AND status = ? AND dispatched_at IS NOT NULL", run.ID, run.Attempt, run.Status).
			UpdateColumn("status_detail", detail).Error
	})
}

// getTerraformRunArtifacts returns artifacts needed for a self-hosted Terraform runner
// to execute a run: configuration tarball, variables, environment variables, and workspace metadata.
func (h *RunnerAgentHandler) getTerraformRunArtifacts(c *gin.Context, runID string) {
	held := holdResponse(c)
	run, finalized := h.prepareTerraformRunArtifacts(c, runID)
	if run == nil || finalized {
		// Either no run was loaded or preparation already handled final authorization.
		held.release()
		return
	}
	// Preparation ended in an error before the final authorization: a deleted organization or an
	// ended claim is refused instead of the error (#1262, D3).
	held.discard()
	if !h.finalizeHandout(c, run.Workspace.Project.OrganizationID, h.lockActiveRun(c, run, "SHARE"), nil) {
		return
	}
	held.release()
}

// prepareTerraformRunArtifacts writes a run's artifacts, or the error that stopped them, to the held
// response. It returns the loaded run and whether preparation handled final authorization.
func (h *RunnerAgentHandler) prepareTerraformRunArtifacts(c *gin.Context, runID string) (prepared *models.Run, finalized bool) {
	scoped := *h
	scoped.db = h.db.WithContext(c.Request.Context())
	h = &scoped
	var run models.Run
	if err := h.db.Scopes(repository.LiveScope("runs")).Omit("PlanOutput").Preload("Workspace.Project.Organization").First(&run, "id = ?", runID).Error; err != nil {
		writeRunnerJobReadError(c, err)
		return
	}
	prepared = &run

	// AUD-001: this response embeds decrypted cloud credentials, a fresh VCS clone
	// token, minted OIDC workload-identity tokens, all variables (incl. sensitive),
	// and the config tarball. Only a runner in the run's org+pool may fetch it.
	if !h.authorizeRunnerForRun(c, &run, false) {
		return
	}
	// A finished run has nothing left to prepare, so its artifacts are served to no token
	// (#933, D1: the finished-job refusal of both engines).
	if runFinished(&run) {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the run has finished; its artifacts are no longer served")
		return
	}

	applying := run.Status == models.RunStatusApplying
	if applying {
		var stored models.Run
		err := h.db.Scopes(repository.LiveScope("runs")).Select("plan_output").
			Take(&stored, "id = ? AND attempt = ?", run.ID, run.Attempt).Error
		if errors.Is(err, models.ErrUnreadablePlanOutput) {
			h.refuseUnreadableRunInput(c, &run, "The saved plan output cannot be opened with this installation's encryption key. "+apierror.CheckEncryptionKey)
			return &run, true
		}
		if err != nil {
			writeRunnerJobReadError(c, err)
			return
		}
		run.PlanOutput = stored.PlanOutput
	}

	runs := repository.NewRunRepository(h.db)
	tfVersion, err := runs.EngineVersionForRun(c.Request.Context(), &run)
	if err != nil {
		logger.Warnf("Reading the OpenTofu version of run %s: %v", runID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if tfVersion == "" {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", repository.RunErrorNoMatchingEngineVersion)
		return
	}

	workingDirectory, _, err := repository.RunWorkingDirectory(c.Request.Context(), h.db, &run)
	if err != nil {
		logger.Errorf("Reading the working directory of run %s: %v", runID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	var assignment *runnercontract.ProviderLockAssignment
	plan, err := h.planDescriptor(c.Request.Context(), &run, &assignment)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	response := AgentJobArtifacts{
		JobID:            run.ID,
		JobType:          "tofu_run",
		ContractVersion:  runnercontract.Version,
		TofuVersion:      tfVersion,
		WorkingDirectory: workingDirectory,
		Plan:             plan,
		ProviderLock:     assignment,
		Mirror:           h.jobMirror(),
	}
	if !applying {
		operation, err := runs.LifecycleOperation(&run)
		if err != nil {
			logger.Errorf("Reading the lifecycle operation of run %s: %v", runID, err)
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		response.PlanOnly = operation == models.RunOperationPlanOnly
	}
	if !applying && (len(run.TargetAddrs) != 0 || len(run.ReplaceAddrs) != 0 || run.SkipRefresh || run.RefreshOnly) {
		response.PlanOptions = &runnercontract.TofuPlanOptions{
			TargetAddrs: run.TargetAddrs, ReplaceAddrs: run.ReplaceAddrs,
			SkipRefresh: run.SkipRefresh, RefreshOnly: run.RefreshOnly,
		}
	}
	if applying {
		// The launcher counts the timeout from the start of the container, which a slow host can delay past
		// the deadline its job token set. The workspace is kept for as long as this executor may work, and its
		// state can be delivered for as long after that as after a job token (issueJobToken).
		timeout := settings.EffectiveWorkspaceRunTimeout(&run.Workspace, settings.RunTimeoutLimits(os.Getenv)).Value
		deadline := time.Now().Add(time.Duration(timeout) * time.Second)
		if err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&models.Run{}).Where("id = ? AND status = ? AND attempt = ?", run.ID, models.RunStatusApplying, run.Attempt).
				UpdateColumn("apply_deadline", gorm.Expr("GREATEST(apply_deadline, ?)", deadline)).Error; err != nil {
				return err
			}
			_, err := repository.NewApplyAttemptRepository(tx).ExtendDeadline(c.Request.Context(), run.ID, run.Attempt, deadline.Add(models.ApplyStateGrace))
			return err
		}); err != nil {
			writeRunnerJobReadError(c, err)
			return
		}
		response.TimeLimitSeconds = timeout
	}
	guardedApply := applying && h.mutationAuthority != nil
	if guardedApply {
		c.Header("Cache-Control", "private, no-store")
		if err := guardedBindingRefusal(&run); err != nil {
			refuseJobArtifacts(c, runID, err)
			return
		}
		if c.GetHeader(runnercontract.MutationPreparationHeader) != "1" {
			writeMutationAdmissionConflict(c)
			return
		}
		claim, ok := h.mutationClaim(c, &run)
		if !ok || plan == nil || plan.StateInput == nil || plan.InvocationSHA256 == "" || plan.EngineSHA256 == "" {
			writeMutationAdmissionConflict(c)
			return
		}
		response.MutationClaim = &claim
	}

	// A run whose configuration is still being captured is refused rather than handed no
	// configuration (#938). A new replica never offers such a run; an older one during a rolling
	// deploy might, and the runner then retries or the run ends with the reason.
	if run.ConfigurationVersionID != nil {
		cv, err := h.runConfigurationVersion(&run)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if err == nil && cv.Status != models.ConfigurationVersionStatusUploaded {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "the run's configuration is not uploaded yet")
			return
		}
		run.ConfigurationVersion = cv
	}

	// Use the workspace-scoped version for both its archive and run metadata.
	var tarball []byte
	if run.ConfigurationVersionID != nil {
		if h.storageClient == nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if configVersion := run.ConfigurationVersion; configVersion != nil {
			storageKey := configVersion.TarballKey()
			ctx := c.Request.Context()
			data, err := h.storageClient.Get(ctx, storageKey)
			if errors.Is(err, storage.ErrNotFound) {
				h.refuseMissingRunInput(c, &run, http.StatusConflict, "configuration archive", storageKey)
				return &run, true
			}
			if err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return
			}
			tarball = data
			if len(data) > h.inlineLimit() && runnerCan(c, runnercontract.CapabilityBlob) {
				response.ConfigTarballBlob = blobRef(run.ID, blobConfigTarball, data)
			} else {
				response.ConfigTarball = base64.StdEncoding.EncodeToString(data)
			}
		}
	}
	response.Cache = h.runCacheDescriptor(c.Request.Context(), &run, tfVersion, tarball)
	stateInput := models.RunnerPlanInput{
		RunID: run.ID, Attempt: max(run.Attempt, 1), WorkspaceID: run.WorkspaceID, Generation: run.Workspace.StateGeneration,
	}
	if !h.prepareProviderLock(c, &run, tarball, &stateInput, &response) {
		return
	}

	var varsMeta, envMeta map[string]variable.RunVariable
	var entries []repository.JobSecretEntry
	// Get Terraform variables (category == "terraform")
	if !guardedApply && h.variableService != nil {
		ctx := c.Request.Context()
		varsMeta, err = h.runVariablesWithMeta(ctx, &run)
		if err != nil {
			return &run, h.writeRunInputError(c, &run, err)
		}
		if len(varsMeta) > 0 {
			vars := make(map[string]string, len(varsMeta))
			var hclKeys []string
			for k, v := range varsMeta {
				vars[k] = v.Value
				if v.HCL {
					hclKeys = append(hclKeys, k)
				}
				if v.RunOverride {
					response.RunVariableKeys = append(response.RunVariableKeys, k)
				}
			}
			response.Variables = vars
			// AUD-022: tell the self-hosted agent which variables are HCL-typed so it writes them
			// unquoted in tfvars. Sent as a separate optional field so older agents (which ignore
			// unknown fields) keep working with the plain string map.
			if len(hclKeys) > 0 {
				response.VariablesHCL = hclKeys
			}
		}
	}
	if h.variableService != nil {
		ctx := c.Request.Context()
		var saved map[string]string
		if applying {
			saved, err = savedTFCEnvironment(run.PlanOutput)
			if err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return
			}
		}
		if guardedApply && saved != nil {
			response.GeneratedTFCEnvironment = saved
		} else {
			if guardedApply {
				// For older plans, resolve defaults with the same precedence as planning.
				if err := h.loadRunInputNames(&run); err != nil {
					jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
					return
				}
			}
			env, generated, err := h.variableService.GetEnvironmentVariablesWithMetaForRun(ctx, &run)
			if err != nil {
				return &run, h.writeRunInputError(c, &run, err)
			}
			if !guardedApply {
				for key := range generated {
					delete(env, key)
				}
				envMeta = env
				response.EnvironmentVars = make(map[string]string, len(env))
				for key, input := range env {
					response.EnvironmentVars[key] = input.Value
				}
			}
			response.GeneratedTFCEnvironment = generated
			if applying && saved != nil {
				response.GeneratedTFCEnvironment = saved
			}
		}
	}

	// Workload identity: the platform-minted per-run tokens for Azure, AWS, GCP and Vault (#933, D8).
	// A run never starts without an identity its organization configured.
	if !guardedApply {
		environment, identityEntries, err := h.tofuWorkloadIdentityEnv(&run, response.EnvironmentVars, callerTokenExpiry(c))
		if err != nil {
			refuseJobArtifacts(c, runID, err)
			return
		}
		if !ownAzureIdentity(environment) {
			environment = withSubscription(environment, "ARM_SUBSCRIPTION_ID", run.Placement.AzureSubscription(run.Attempt),
				"ARM_SUBSCRIPTION_ID", "ARM_CLIENT_ID", "ARM_CLIENT_ID_FILE_PATH")
		}
		response.EnvironmentVars = environment
		entries = append(runInputSecretEntries(varsMeta, envMeta), identityEntries...)
	}
	for _, credential := range settings.MirrorURLCredentials(response.Mirror) {
		entries = append(entries, repository.JobSecretEntry{Name: credential.Name, Value: credential.Value, Class: repository.JobSecret})
	}
	var planned []repository.JobSecretEntry
	if applying && !guardedApply {
		// The guarded apply gets them with its admission, as every other secret input.
		if planned, err = h.planSecretEntries(c.Request.Context(), run.Workspace.Project.OrganizationID, run.ID); err != nil {
			logger.Errorf("preparing the apply of run %s: %v", run.ID, err)
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
	}
	response.SensitiveValues = sensitiveValues(slices.Concat(entries, planned))

	// TFE-compatible: Include latest state so the self-hosted runner can restore it.
	// Self-hosted runners use fresh temp dirs per job, so they need the current state
	// to know about existing resources and avoid re-creating them.
	if h.stateService != nil {
		// Find the latest state version for this workspace
		var latestState models.StateVersion
		if err := h.db.Where("workspace_id = ?", run.WorkspaceID).
			Order("version DESC").First(&latestState).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		} else if err == nil {
			// Read state from object storage (the authoritative copy), decrypting at rest
			// state to plaintext before base64-encoding it into the job payload.
			ctx := c.Request.Context()
			stateData, release, err := h.readRunnerState(ctx, run.Workspace.StatePublicationProfile, &latestState)
			if release != nil {
				defer release()
			}
			if apierror.StatePublication(c, err) {
				return
			}
			if err != nil || len(stateData) == 0 {
				return &run, h.writeRunInputError(c, &run, err)
			}
			digest := sha256.Sum256(stateData)
			stateInput.StateVersionID, stateInput.StateDigest, stateInput.StateSizeBytes = &latestState.ID, digest[:], int64(len(stateData))
			if len(stateData) > h.inlineLimit() && runnerCan(c, runnercontract.CapabilityBlob) {
				response.StateBlob = blobRef(run.ID, blobState, stateData)
			} else {
				response.StateJSON = base64.StdEncoding.EncodeToString(stateData)
			}
			logger.Infof("Including state version %d (%d bytes) in artifacts for run %s", latestState.Version, len(stateData), runID)
		}
	}
	if _, confirmed := callingJob(c); confirmed {
		response.StateInput = describeRunnerPlanInput(&stateInput)
		if run.Status == models.RunStatusPlanning {
			if err := repository.NewRunRepository(h.db).RecordRunnerPlanInput(c.Request.Context(), &run, &stateInput); err != nil {
				writeRunnerPlanError(c, err)
				return
			}
			response.ProviderLock = describeProviderLock(&stateInput)
			if !h.checkProviderLockCapability(c, &run, response.ProviderLock) {
				return
			}
		} else if plan != nil && plan.StateInput != nil {
			var stateErr error
			switch {
			case plan.StateInput.Generation != response.StateInput.Generation || plan.StateInput.VersionID != response.StateInput.VersionID:
				stateErr = repository.ErrStateGenerationMoved
			case *plan.StateInput != *response.StateInput:
				stateErr = repository.ErrClaimConflict
			default:
				stateErr = repository.NewRunRepository(h.db).VerifyRunnerPlanInput(c.Request.Context(), &stateInput)
			}
			if errors.Is(stateErr, repository.ErrStateGenerationMoved) {
				lockClaim := h.lockActiveRun(c, &run, "SHARE")
				finalized = true
				if !h.finalizeHandout(c, run.Workspace.Project.OrganizationID, func(tx *gorm.DB) bool {
					// Acquire the workspace lock before the run row, as admission and completion do.
					if err := repository.LockRunnerMutationWorkspace(tx, run.ID); err != nil {
						writeRunnerJobReadError(c, err)
						return false
					}
					return lockClaim(tx)
				}, func(tx *gorm.DB) error {
					return repository.NewRunRepository(tx).DiscardStaleFirstApply(c.Request.Context(), &run)
				}) {
					return
				}
				repository.NewRunRepository(h.db.WithContext(c.Request.Context())).WakeWaitingRuns(run.WorkspaceID)
			}
			if errors.Is(stateErr, repository.ErrClaimConflict) {
				jsonapi.WriteError(c, http.StatusConflict, "Saved Plan State Changed", repository.StalePlanRefusal)
				return
			}
			if stateErr != nil {
				writeRunnerPlanError(c, stateErr)
				return
			}
		}
	}

	// The registry block's transaction is the final authorization; its answer stands either way.
	finalized = true
	registry, ok := h.jobRegistryBlock(c, &run, entries)
	if !ok {
		return
	}
	response.Registry = registry
	c.JSON(http.StatusOK, response)
	return
}

// projectNameByID returns a project's name for display on offered jobs, or "" if
// it can't be resolved (best-effort - the agent only uses it for labelling).
func (h *RunnerAgentHandler) projectNameByID(projectID uuid.UUID) string {
	var project models.Project
	if err := h.db.Select("name").First(&project, "id = ?", projectID).Error; err != nil {
		return ""
	}
	return project.Name
}

// findPendingJobsForRunner reserves work for the runner's free places and returns the offers the
// runner may claim through JobStart.
func (h *RunnerAgentHandler) findPendingJobsForRunner(ctx context.Context, runner *models.Runner, free int) ([]PendingJob, error) {
	scoped := *h
	scoped.db = h.db.WithContext(ctx)
	if h.workItems != nil {
		scoped.workItems = ansible.NewWorkItemRuntime(scoped.db, nil, nil)
	}
	pending, err := scoped.reservePendingJobsForRunner(runner, free)
	if err != nil {
		return nil, err
	}
	offers := make([]PendingJob, 0, len(pending))
	repo := repository.NewRunnerRepository(scoped.db)
	for _, job := range pending {
		offer, eligible, err := repo.PrepareOffer(ctx, runner.ID, job)
		if errors.Is(err, repository.ErrClaimForbidden) || errors.Is(err, repository.ErrClaimConflict) {
			// Another launcher took it, or it is no longer this one's to run: its pool moved to another
			// placement group, say. The other offers stand.
			if errors.Is(err, repository.ErrClaimForbidden) {
				if err := repository.ReleaseReservation(scoped.db, models.JobType(job.JobType), job.JobID, runner.ID); err != nil {
					logger.Warnf("offering work to runner %s: %v", runner.ID, err)
				}
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if eligible {
			offers = append(offers, offer)
		}
	}
	return offers, nil
}

// unclaimedAfter is how long an online launcher may keep a reservation it does not claim. It claims
// an offer when it reads it, so an older one is work it has no place for or cannot start. A launcher
// that still retries a start by then is refused once another took the job, and so is its report that
// the start failed (completeStartupFailure).
const unclaimedAfter = time.Minute

// reservePendingJobsForRunner fills a runner's free places, one budget for work of every kind. The
// work it has reserved and not started comes first, so that an offer it dropped is made again; a
// duplicate offer is harmless, because JobStart claims a job once. New work takes the places left:
// the oldest of its pool, or for a hosted runner of every hosted pool of its placement group, fairly
// and under each pool's cap (#933, D2, D9). A reservation is released when its runner goes offline
// (services/runner/monitor.go) or leaves it unclaimed (unclaimedAfter).
func (h *RunnerAgentHandler) reservePendingJobsForRunner(runner *models.Runner, free int) ([]PendingJob, error) {
	if free <= 0 {
		return nil, nil
	}
	engines := repository.RunnerEngines{Tofu: runner.CanExecuteTerraform(), Ansible: runner.CanExecuteAnsible(), WorkItems: h.offersWorkItems(runner)}
	work, err := repository.HeldByRunner(h.db, runner.ID, free, engines)
	if err != nil {
		return nil, err
	}
	var reserved []repository.Reserved
	if left := free - len(work); runner.IsHosted() {
		reserved, err = repository.ReserveHosted(h.db, runner.ID, cmp.Or(runner.HostedGroup, "default"), left, settings.HostedDefaultMaxConcurrentJobs(os.Getenv), engines)
	} else {
		reserved, err = repository.ReserveFromPool(h.db, runner.ID, runner.PoolID(), left, engines)
	}
	if err != nil {
		return nil, err
	}
	offers := make([]PendingJob, 0, free)
	for _, w := range append(work, reserved...) {
		switch {
		case w.Run != nil:
			offers = append(offers, h.runOffer(w.Run))
		case w.Job != nil:
			offers = append(offers, PendingJob{JobID: w.Job.ID.String(), JobType: "ansible_job", WorkspaceName: h.projectNameByID(w.Job.ProjectID)})
		default:
			offers = append(offers, workItemOffer(w.WorkItem))
		}
	}
	return offers, nil
}

// runOffer is the offer of one OpenTofu run's next phase.
func (h *RunnerAgentHandler) runOffer(run *models.Run) PendingJob {
	runType := "plan"
	switch run.Operation {
	case models.RunOperationPlanOnly:
		runType = "plan"
	case models.RunOperationPlanAndApply:
		if run.Status == models.RunStatusApplying {
			runType = "apply"
		}
	case models.RunOperationDestroy:
		// TFE-compatible: destroy runs follow the same two-phase flow as plan-and-apply.
		runType = "plan-destroy"
		if run.Status == models.RunStatusApplying {
			runType = "apply-destroy"
		}
	}
	workspaceName := ""
	var ws models.Workspace
	if err := h.db.Select("name").First(&ws, "id = ?", run.WorkspaceID).Error; err == nil {
		workspaceName = ws.Name
	}
	return PendingJob{
		JobID:         run.ID,
		JobType:       "tofu_run",
		WorkspaceID:   run.WorkspaceID,
		WorkspaceName: workspaceName,
		RunType:       runType,
	}
}

// UploadState handles state file uploads from self-hosted runners.
// This is called after apply (both successful and cancelled) to persist Terraform state.
// POST /api/v2/runner/jobs/:id/state
// stateNeedsApplyClaim refuses a state from a job that was not claimed for its run's apply.
const stateNeedsApplyClaim = "a state is stored by the apply of a run"

// UploadState handles state file uploads from self-hosted runners.
// This is called after apply (both successful and cancelled) to persist Terraform state.
// POST /api/v2/runner/jobs/:id/state
func (h *RunnerAgentHandler) UploadState(c *gin.Context) {
	h = h.artifactReadContext(c.Request.Context())
	jobIDStr := c.Param("id")
	if jobIDStr == "" || !strings.HasPrefix(jobIDStr, "run-") {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "valid run ID required")
		return
	}

	// Look up the run to get workspace ID
	var run models.Run
	if err := h.db.First(&run, "id = ?", jobIDStr).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Run not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	// A state comes from the apply of a run. The claim records which phase it is for. The caller is
	// authorized first, so a job whose run has ended is told that, as on every other route.
	if run.ClaimedPhase != "apply" {
		if h.authorizeRunnerForRunReport(c, &run) {
			writeRunnerForbidden(c, stateNeedsApplyClaim)
		}
		return
	}
	attempt := max(run.Attempt, 1)
	if principal, isJob := callingJob(c); isJob && principal.JobID == run.ID {
		attempt = principal.Attempt
	}
	hold, guarded, err := repository.NewRunRepository(h.db).RunnerMutationReportHold(c.Request.Context(), run.WorkspaceID, run.ID, attempt)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "State publication is unavailable")
		return
	}
	if guarded || h.mutationAuthority != nil && run.ClaimedPhase == "apply" {
		h.publishRunnerState(c, hold, &run)
		return
	}

	// AUD-001: writing state to a workspace is the highest-impact write on this
	// plane (a poisoned state hijacks the next apply). Only the assigned runner in
	// the run's org+pool may upload it. The body runner_id is not trusted. A canceled run still takes
	// the state its interrupted apply saved (authorizeRunnerForRunReport).
	// A token that expired because the run ended or was claimed again still delivers the state of the
	// attempt it names, while that attempt is open: it is held to the attempt's record, not to the run.
	//
	// A request is late too when its token is still valid but the run stopped being this attempt's
	// live claim, as it does when the launcher settles the run while the executor is uploading. The
	// run is read again under the workspace's state write for that reason alone: what decides there is
	// the attempt's record, so a state that is on its way is never refused because its run just ended.
	late := c.GetBool(middleware.ExpiredJobTokenKey) || !liveApplyClaim(c, &run, attempt)
	if !late && !h.authorizeRunnerForRunReport(c, &run) {
		return
	}
	applyAttempt, ok := h.applyAttemptFor(c, &run, attempt, late)
	if !ok {
		return
	}
	if !authorizeStateDelivery(c, applyAttempt, &run) {
		return
	}
	// Legacy workers can send the raw state or use the base64 JSON form.
	stateData, ok := readStateUpload(c)
	if !ok {
		return
	}
	sequence, digest, ok := stateUploadIdentity(c, stateData)
	if !ok {
		return
	}
	// The same upload again, after its answer was lost: answered from the attempt's record, and no
	// object is written.
	if sequence > 0 && applyAttempt.LastSequence == sequence && applyAttempt.LastVersionID != nil && bytes.Equal(applyAttempt.LastDigest, digest) {
		h.answerStoredState(c, *applyAttempt.LastVersionID)
		return
	}
	serial, lineage, err := readRunnerStateMetadata(stateData)
	if err != nil {
		jsonapi.WriteCodedError(c, http.StatusBadRequest, runnercontract.ErrorCodeStateInvalid, "Bad Request", "invalid state JSON")
		return
	}

	// Extract commit info from configuration version if available
	commitHash := ""
	committer := ""
	if run.ConfigurationVersionID != nil {
		if configVersion, err := h.runConfigurationVersion(&run); err == nil {
			commitHash = configVersion.CommitHash
			committer = configVersion.Committer
		}
	}

	// The object is written first, under a key of its own: a failed write then leaves no version row
	// and does not raise the workspace's state generation. The version is inserted while holding the
	// same guard as first-start.
	runID := jobIDStr
	stateVersion := models.StateVersion{
		ResourcesProcessed: new(bool),
		Size:               int64(len(stateData)),
		WorkspaceID:        run.WorkspaceID,
		RunID:              &runID,
		Serial:             serial,
		Lineage:            lineage,
		CommitHash:         commitHash,
		Committer:          committer,
	}
	if h.stateService == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to persist state to object storage")
		return
	}
	staged, err := h.stateService.StageState(c.Request.Context(), run.WorkspaceID, stateData)
	if err != nil {
		logger.Errorf("Failed to save state to object storage for run %s: %v", jobIDStr, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to persist state to object storage")
		return
	}
	var nextVersion int
	var repeatedVersion string
	err = h.stateService.PublishStaged(c.Request.Context(), staged, func(tx *gorm.DB) (bool, error) {
		var current models.Run
		if err := tx.First(&current, "id = ?", run.ID).Error; err != nil {
			return false, err
		}
		now := time.Now()
		attempts := repository.NewApplyAttemptRepository(tx)
		row, accepted, decision, err := attempts.DecideStateUpload(c.Request.Context(), run.ID, attempt, sequence, digest, now)
		if err != nil {
			return false, err
		}
		if decision != repository.StateUploadAccept {
			repeatedVersion = refuseStateUpload(c, row, decision)
			return false, nil
		}
		staged.Bind(&stateVersion)
		if nextVersion, err = repository.NewStateVersionRepository(tx).CreateNextVersion(&stateVersion); err != nil {
			return false, err
		}
		final := c.GetHeader(runnercontract.StateFinalHeader) == "true"
		return true, attempts.RecordStateUpload(c.Request.Context(), row, accepted, digest, stateVersion.ID, final, now)
	})
	if repeatedVersion != "" {
		h.answerStoredState(c, repeatedVersion)
		return
	}
	if c.Writer.Written() {
		return
	}
	if err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		if errors.Is(err, repository.ErrStateSerialRegression) {
			jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeStateSuperseded, "Stale state", "incoming state serial is older than the current state version")
			return
		}
		logger.Warnf("Failed to store state version for run %s: %v", jobIDStr, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to save state version")
		return
	}

	h.freeDeliveredWorkspace(c.Request.Context(), run.ID)
	// Materialize outputs/resources for fast serving (State Storage Rework).
	// Best-effort: the raw state is already persisted in object storage authoritatively.
	h.stateService.ProcessStoredState(c.Request.Context(), stateVersion.ID)

	logger.Infof("State version %d saved for run %s (workspace %s, serial=%v)", nextVersion, jobIDStr, run.WorkspaceID, serial)
	c.JSON(http.StatusOK, StateVersionSavedResponse{Status: "ok", Version: nextVersion})
}

// answerStoredState answers a repeated state upload with the version that holds it. When that version
// was deleted since, the upload is superseded: its executor then has the state kept.
func (h *RunnerAgentHandler) answerStoredState(c *gin.Context, versionID string) {
	var version models.StateVersion
	if err := h.db.WithContext(c.Request.Context()).Select("version").Take(&version, "id = ?", versionID).Error; errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeStateSuperseded, "Conflict", "The state version this upload stored was deleted.")
		return
	} else if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	c.JSON(http.StatusOK, StateVersionSavedResponse{Status: "ok", Version: version.Version})
}

// RunnerReRegisterResponse answers a runner re-registering with an existing identity.
type RunnerReRegisterResponse struct {
	RunnerID     string       `json:"runner_id"`
	RunnerAPIKey string       `json:"runner_api_key"`
	Status       string       `json:"status"`
	PendingJobs  []PendingJob `json:"pending_jobs"`
	// Capabilities are the API's (runnercontract.APICapabilities).
	Capabilities []string                     `json:"capabilities,omitempty"`
	ActiveClaims []runnercontract.ActiveClaim `json:"active_claims"`
	// ToolchainDigests follows runnercontract.RegisterResponse's ToolchainDigests.
	ToolchainDigests []string `json:"toolchain_digests,omitzero"`
}

// RunnerRegisterResponse answers a first-time runner registration.
type RunnerRegisterResponse struct {
	RunnerID            string `json:"runner_id"`
	RunnerAPIKey        string `json:"runner_api_key"`
	PollIntervalSeconds int    `json:"poll_interval_seconds"`
	// Capabilities are the API's (runnercontract.APICapabilities).
	Capabilities []string                     `json:"capabilities,omitempty"`
	ActiveClaims []runnercontract.ActiveClaim `json:"active_claims"`
	// ToolchainDigests follows runnercontract.RegisterResponse's ToolchainDigests.
	ToolchainDigests []string `json:"toolchain_digests,omitzero"`
}

// PendingJobsResponse is the runner poll response.
type PendingJobsResponse struct {
	PendingJobs []PendingJob `json:"pending_jobs"`
}

// StateVersionSavedResponse acknowledges a state version upload.
type StateVersionSavedResponse struct {
	Status  string `json:"status"`
	Version int    `json:"version"`
}

// applyLauncherSettings copies the launcher's reported deployment-level settings onto its runner
// row (#933, D0, D15).
func applyLauncherSettings(r *models.Runner, req runnercontract.RegisterRequest) {
	r.HostedStrict, r.CacheVerification = req.HostedStrict, req.CacheVerification
	r.LocalCache, r.LocalCacheSizeLimit = req.LocalCache, req.LocalCacheSizeLimit
}
