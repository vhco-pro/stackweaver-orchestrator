// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	ansibleHandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	terraformHandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/cachejanitor"
	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/backend/internal/services/logtoken"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/profile"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/services/notification"
	"github.com/michielvha/stackweaver/core/services/oidc"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/wakeup"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// Option configures SetupV2Routes beyond what every caller passes.
type Option func(*setupConfig)

type setupConfig struct {
	profileService *profile.Service
	platformAdmin  *platformadmin.Service
	// verifyMaxOpenConns and verifyWriteTimeout size the audit verify routes' budget, as the API
	// loaded them, an explicit zero or negative value included; verifyLimitsSet is false only for a
	// caller that omitted WithAuditVerifyLimits, which gets the API's defaults.
	verifyMaxOpenConns     int
	verifyWriteTimeout     time.Duration
	verifyLimitsSet        bool
	auditProtection        handlers.AuditProtectionMode
	redisConfig            *queue.Prepared
	startupCtx             context.Context
	stateDisposalContext   context.Context
	runnerIsolation        terraformHandlers.RunnerIsolationAuthority
	mutationAuthority      handlers.MutationAdmissionAuthority
	publicationCapacity    *state.PublicationCapacity
	keyQueues              KeyQueues
	metrics                *metrics.Metrics
	registryPublishLimiter *handlers.RegistryPublishLimiter
	vcsPollingEnabled      bool
	storageClient          storage.Client
}

// WithStorage supplies the object storage client the API's routes use. It may still be connecting.
func WithStorage(client storage.Client) Option {
	return func(c *setupConfig) { c.storageClient = client }
}

// StorageConnected is the readiness of the client opts pass with WithStorage, or nil when that
// client does not connect on its own.
func StorageConnected(opts ...Option) func() bool {
	cfg := &setupConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	if c, ok := cfg.storageClient.(interface{ Connected() bool }); ok {
		return c.Connected
	}
	return nil
}

// WithVCSPollingEnabled tells the VCS health routes the operator's polling setting.
func WithVCSPollingEnabled(enabled bool) Option {
	return func(c *setupConfig) { c.vcsPollingEnabled = enabled }
}

// WithRegistryPublishLimiter gives the registry publish routes their shared replica limit.
func WithRegistryPublishLimiter(limiter *handlers.RegistryPublishLimiter) Option {
	return func(c *setupConfig) { c.registryPublishLimiter = limiter }
}

// WithAuditVerifyLimits gives the audit verify routes the API's pool size and server write timeout,
// which bound how many verifications run at once and how long each may take.
func WithAuditVerifyLimits(maxOpenConns int, writeTimeout time.Duration) Option {
	return func(c *setupConfig) {
		c.verifyMaxOpenConns, c.verifyWriteTimeout, c.verifyLimitsSet = maxOpenConns, writeTimeout, true
	}
}

// WithAuditProtection tells the protection route the mode the API verified when it started. Without it the
// route answers trigger-only, which claims nothing.
func WithAuditProtection(mode handlers.AuditProtectionMode) Option {
	return func(c *setupConfig) { c.auditProtection = mode }
}

// WithRedisConfig gives the routes' Redis consumers the configuration the API prepared at
// startup, so every client presents the certificate material read then. Without it the routes
// prepare their own from the environment, which is what the route-level tests use.
func WithRedisConfig(p queue.Prepared) Option {
	return func(c *setupConfig) { c.redisConfig = &p }
}

// WithStartupContext makes ctx, the API's signal context, the parent of every Redis consumer's
// connection attempt during route setup, so a stop signal ends a pending attempt at once and no
// later consumer dials. A client already returned keeps its own contexts. Without it the attempts
// run on context.Background(), which is what the route-level tests use.
func WithStartupContext(ctx context.Context) Option {
	return func(c *setupConfig) { c.startupCtx = ctx }
}

// redisClientDeadline bounds each Redis consumer's single connection attempt during route setup,
// so a stalled Redis delays startup by at most this much per consumer; tests shorten it.
var redisClientDeadline = 10 * time.Second

// redisConnector returns the function each Redis consumer calls for its own client: one attempt
// on the prepared configuration, bounded by redisClientDeadline and ended by the startup context. A configuration that cannot be
// prepared makes every consumer degrade with that error.
func (c *setupConfig) redisConnector() func() (*queue.RedisQueue, error) {
	var (
		prepared queue.Prepared
		err      error
	)
	if c.redisConfig != nil {
		prepared = *c.redisConfig
	} else {
		prepared, err = queue.Prepare(queue.ConfigFromEnv())
	}
	return func() (*queue.RedisQueue, error) {
		if err != nil {
			return nil, err
		}
		parent := c.startupCtx
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithTimeout(parent, redisClientDeadline)
		defer cancel()
		q, _, waitErr := queue.WaitFor(ctx, prepared, 0)
		return q, waitErr
	}
}

// WithRunnerIsolationAuthority supplies the independent runtime trust for operator recovery.
func WithRunnerIsolationAuthority(a terraformHandlers.RunnerIsolationAuthority) Option {
	return func(cfg *setupConfig) { cfg.runnerIsolation = a }
}

// WithMutationAdmissionAuthority installs the original prepared runner trust.
func WithMutationAdmissionAuthority(authority handlers.MutationAdmissionAuthority) Option {
	return func(cfg *setupConfig) { cfg.mutationAuthority = authority }
}

// WithStatePublicationCapacity supplies the shared, installed limits for all publication paths.
func WithStatePublicationCapacity(capacity *state.PublicationCapacity) Option {
	return func(cfg *setupConfig) { cfg.publicationCapacity = capacity }
}

// WithStateDisposal starts the state disposal sweep for the API process lifetime.
func WithStateDisposal(ctx context.Context) Option {
	return func(c *setupConfig) { c.stateDisposalContext = ctx }
}

// WithPlatformAdmin gives the install-wide routes the platform administrator the API started
// with, the same one that applies the declared list at sign-in. Without it the routes build their
// own from the environment, which is what the route-level tests use.
func WithPlatformAdmin(s *platformadmin.Service) Option {
	return func(c *setupConfig) { c.platformAdmin = s }
}

// WithProfileService gives the account routes the identity provider's profile API, so that an
// account update keeps the name and email there in step. Without it the account is the stored
// row alone.
func WithProfileService(s *profile.Service) Option {
	return func(c *setupConfig) { c.profileService = s }
}

// WithMetrics makes the runner routes count the claims that reports end. Nil is metrics that are off.
func WithMetrics(m *metrics.Metrics) Option {
	return func(c *setupConfig) { c.metrics = m }
}

// SetupV2Routes registers the /api/v2 routes on r and returns the Ansible services they built,
// whose scheduler the API starts.
func SetupV2Routes(
	r *gin.Engine,
	db *gorm.DB,
	authService *auth.Service,
	githubAppManager *vcs.GitHubAppManager,
	opts ...Option,
) *AnsibleRouteServices {
	cfg := setupConfig{keyQueues: NewKeyQueues(), vcsPollingEnabled: true}
	for _, o := range opts {
		o(&cfg)
	}
	connectRedis := cfg.redisConnector()
	// OIDC Discovery Endpoints (unauthenticated - Azure AD calls these to verify tokens)
	// These must be on the root router, not under /api/v2/, and without auth middleware
	oidcSigningKey, err := oidc.NewSigningKey()
	if err != nil {
		logger.Fatalf("Failed to initialize OIDC signing key: %v", err)
	}
	oidcWellKnownHandler := handlers.NewOIDCWellKnownHandler(oidcSigningKey)
	r.GET("/.well-known/openid-configuration", oidcWellKnownHandler.OpenIDConfiguration)
	r.GET("/.well-known/jwks", oidcWellKnownHandler.JWKS)

	// OpenAPI document (unauthenticated). Registered on the ROOT router beside the discovery
	// endpoints rather than under /api/v2: routes there pass the org-resolution wall, which
	// fails closed and would 403 every API-key caller until the route were classified, and a
	// public API description has no organization to resolve. The path matches what
	// hashicorp/go-tfe v2 fetches from a TFE server.
	openapi.RegisterRoutes(r)

	// API v2
	v2 := r.Group("/api/v2")
	v2.Use(middleware.RunnerReadResponse())
	v2.Use(middleware.AuthMiddleware(authService))
	// A read-only request's permission checks share their lookups for the request's lifetime.
	v2.Use(middleware.RBACLookupMemo())
	// Tenant-isolation wall: for api-key tokens, resolve the request's
	// target organization and enforce that an org-bound token may only act
	// within its bound org, and a user-bound token only within orgs the
	// user belongs to. JWT/session identities pass straight through.
	// One resolver instance, shared by the wall and by the handlers behind
	// agnostic() routes whose target org arrives in the body rather than the URL
	// and which therefore owe the same check themselves (#806).
	orgResolver := middleware.NewDBOrgResolver(db)
	v2.Use(middleware.OrgResolutionWall(orgResolver))

	// Shared AES-256-GCM service for encryption at rest (#95): state objects, sensitive
	// output values, and VCS connection tokens all encrypt under the single ENCRYPTION_KEY.
	// nil when no valid key is configured (dev/legacy) - every consumer treats nil as
	// "store plaintext", preserving backward compatibility with pre-encryption data.
	var atRestCrypto *crypto.CryptoService
	if keyBytes := encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY")); len(keyBytes) > 0 {
		if cs, cErr := crypto.NewCryptoService(keyBytes); cErr == nil {
			atRestCrypto = cs
		} else {
			logger.Warnf("Encryption at rest disabled: %v", cErr)
		}
	}

	// AUD-045: sign run-scoped log-read tokens with the deployment's ENCRYPTION_KEY (stable across
	// restarts). When unset, the log-read-url is emitted without a token and the CLI authenticates
	// with its Authorization header.
	logtoken.SetSecret(encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY")))
	if authService != nil && db != nil {
		authService.SetRunLogLookup(func(ctx context.Context, runID string) (*models.Run, error) {
			var run models.Run
			if err := db.WithContext(ctx).Select("status", "completed_at").Take(&run, "id = ?", runID).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return nil, auth.ErrRunNotFound
				}
				return nil, fmt.Errorf("looking up run %s for log token: %w", runID, err)
			}
			return &run, nil
		})
	}
	// Run-task access tokens (webhook access_token → callback / plan-json / config download) use the
	// same key; the orchestrator (which mints them at delivery) resolves the identical key.
	terraformHandlers.SetTaskTokenSecret(encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY")))
	// AUD-155: sign the Azure DevOps OAuth `state` with the same key so the callback can prove it
	// minted the state (the flow is stateless - no session store). An unset key fails state
	// verification closed rather than trusting a forgeable state.
	handlers.SetOAuthStateSecret(encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY")))

	// VCS Provider Registry (multi-provider support)
	azureDevOpsManager, err := vcs.NewAzureDevOpsManager()
	if err != nil {
		logger.Warnf("Failed to initialize Azure DevOps manager: %v (ADO features will be disabled)", err)
		azureDevOpsManager = nil
	}
	if azureDevOpsManager != nil && azureDevOpsManager.IsEnabled() {
		logger.Infof("Azure DevOps VCS integration enabled (client_id=%s)", azureDevOpsManager.GetClientID())
		if os.Getenv(vcs.WebhookBaseURLEnv) == "" {
			logger.Warnf("Azure DevOps is enabled, but %v", vcs.ErrWebhookBaseURLUnset)
		}
	} else {
		logger.Infof("Azure DevOps VCS integration disabled (AZURE_DEVOPS_CLIENT_ID/SECRET not set)")
	}
	// The provider calls the API makes for a connection show in the connection's health.
	vcsObserver := vcs.NewObserver(repository.NewVCSConnectionHealthRepository(db).RecordCall)
	if githubAppManager != nil {
		githubAppManager.SetObserver(vcsObserver)
	}
	if azureDevOpsManager != nil {
		azureDevOpsManager.SetObserver(vcsObserver)
	}
	vcsRegistry := vcs.NewProviderRegistry(githubAppManager, azureDevOpsManager, func(ctx context.Context, conn *models.VCSConnection) error {
		return repository.NewVCSConnectionRepository(db).WithContext(ctx).UpdateTokens(conn)
	}, atRestCrypto)
	gitRemoteRepo := repository.NewGitRemoteRepository(db, atRestCrypto)
	if err := vcsRegistry.ConfigureGit(gitRemoteRepo, vcsObserver); err != nil {
		logger.Fatalf("Configuring Generic Git: %v", err)
	}

	// Repositories
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	workspaceRepo := repository.NewWorkspaceRepository(db)
	runRepo := repository.NewRunRepository(db)
	vcsConnectionRepo := repository.NewVCSConnectionRepository(db, svcaudit.New(db))

	// Activity Service (for activity tracking)
	auditLogRepo := repository.NewAuditLogRepository(db)
	activityService := activity.NewService(auditLogRepo)

	// The platform administrator (#132): the one check every install-wide route calls.
	platformAdmin := cfg.platformAdmin
	if platformAdmin == nil {
		paConfig, paErr := platformadmin.ConfigFromEnv()
		if paErr != nil {
			logger.Fatalf("Invalid platform administration settings: %v", paErr)
		}
		platformAdmin = platformadmin.NewService(repository.NewUserRepository(db), authService, svcaudit.New(db), paConfig)
	}

	// Team repository (needed for RBAC service)
	teamRepo := repository.NewTeamRepository(db)

	// RBAC Service (with team support)
	rbacService := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)

	// Handlers
	agentPoolRepo := repository.NewAgentPoolRepository(db)
	orgHandler := handlers.NewOrganizationHandlerV2(orgRepo, teamRepo, projectRepo, agentPoolRepo, authService, activityService, rbacService, db)
	orgHandler.SetPlatformAdmin(platformAdmin)
	usageHandler := handlers.NewUsageHandler(db, orgRepo, platformAdmin)
	tagBindingRepo := repository.NewTagBindingRepository(db)
	projectHandler := handlers.NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, agentPoolRepo, tagBindingRepo, authService, activityService, rbacService)
	projectHandler.SetLevelRefs(levelrefs.New(db))
	projectHandler.SetRecorder(svcaudit.New(db))
	tagBindingHandler := handlers.NewTagBindingHandlerV2(tagBindingRepo, projectRepo, workspaceRepo, orgRepo, authService, rbacService)
	teamHandler := handlers.NewTeamHandlerV2(teamRepo, orgRepo, authService, rbacService)
	teamWorkspaceAccessHandler := handlers.NewTeamWorkspaceAccessHandlerV2(teamRepo, workspaceRepo, projectRepo, orgRepo, authService, rbacService, orgResolver)
	teamProjectAccessHandler := handlers.NewTeamProjectAccessHandlerV2(teamRepo, projectRepo, orgRepo, authService, rbacService, orgResolver)
	workspaceHandler := terraformHandlers.NewWorkspaceHandlerV2(workspaceRepo, projectRepo, orgRepo, vcsConnectionRepo, teamRepo, agentPoolRepo, runRepo, authService, activityService, rbacService, vcsRegistry, db)
	workspaceHandler.SetRunnerIsolationAuthority(cfg.runnerIsolation)
	handlers.NewDeletedResourcesHandler(db, orgRepo, projectRepo, workspaceRepo, authService, rbacService, orgResolver, platformAdmin).Register(v2)

	orgMembershipHandler := handlers.NewOrganizationMembershipHandlerV2(orgRepo, teamRepo, authService, rbacService)

	// Declare run handler variable - will be initialized after storage is set up
	var runHandler *terraformHandlers.RunHandlerV2

	// Ping endpoint (TFE-compatible)
	// Note: TFE System API uses /api/v1/ping, but Terraform remote backend may call /api/v2/ping
	v2.GET("/ping", handlers.Ping)

	// Organizations
	orgs := v2.Group("/organizations")
	{
		orgs.GET("", orgHandler.List)
		orgs.POST("", orgHandler.Create)
		orgs.GET("/:name", orgHandler.Get)
		orgs.PATCH("/:name", orgHandler.Update)
		orgs.DELETE("/:name", orgHandler.Delete)
		// TFE-compatible entitlement-set endpoint
		orgs.GET("/:name/entitlement-set", orgHandler.GetEntitlementSet)

		// Organization Memberships (TFE-compatible)
		// TFE uses /api/v2/organizations/:organization/organization-memberships
		// Reference: go-tfe/organization_membership.go - OrganizationMemberships.List/Create
		// Note: Using :name instead of :organization to match existing route pattern
		orgs.GET("/:name/organization-memberships", orgMembershipHandler.List)
		orgs.POST("/:name/organization-memberships", orgMembershipHandler.Create)
	}

	// Organization Memberships by ID (TFE-compatible)
	// TFE uses /api/v2/organization-memberships/:id for Get/Update/Delete
	// Reference: go-tfe/organization_membership.go - OrganizationMemberships.Read/Update/Delete
	orgMemberships := v2.Group("/organization-memberships")
	{
		orgMemberships.GET("/:id", orgMembershipHandler.GetByID)
		orgMemberships.PATCH("/:id", orgMembershipHandler.Update)
		orgMemberships.DELETE("/:id", orgMembershipHandler.Delete)
	}

	// Teams (nested under organizations)
	teams := v2.Group("/organizations/:name/teams")
	{
		teams.GET("", teamHandler.List)
		teams.POST("", teamHandler.Create)
		teams.GET("/:teamName", teamHandler.Get)
		teams.PATCH("/:teamName", teamHandler.Update)
		teams.DELETE("/:teamName", teamHandler.Delete)
	}

	// Teams by ID (TFE-compatible - provider reads teams by ID after creation)
	teamsById := v2.Group("/teams")
	{
		teamsById.GET("/:id", teamHandler.GetByID)
		teamsById.PATCH("/:id", teamHandler.UpdateByID)
		teamsById.DELETE("/:id", teamHandler.DeleteByID)

		// Team Organization Memberships (TFE-compatible)
		// TFE uses /api/v2/teams/:id/relationships/organization-memberships
		// Reference: go-tfe/team_member.go - TeamMembers.Add with OrganizationMembershipIDs
		teamMemberHandler := handlers.NewTeamMemberHandlerV2(teamRepo, orgRepo, authService, rbacService)
		// GET endpoint for listing organization memberships (frontend-specific)
		teamsById.GET("/:id/relationships/organization-memberships", teamMemberHandler.ListOrganizationMemberships)
		teamsById.POST("/:id/relationships/organization-memberships", teamMemberHandler.AddOrganizationMemberships)
		teamsById.DELETE("/:id/relationships/organization-memberships", teamMemberHandler.RemoveOrganizationMemberships)

		// Team Members by username (TFE-compatible: tfe_team_members).
		// TFE uses /api/v2/teams/:id/relationships/users. go-tfe TeamMembers.Add/Remove with Usernames.
		// Stackweaver resolves each username as an email (users have no populated username); read
		// round-trips via GET /teams/:id?include=users.
		teamsById.POST("/:id/relationships/users", teamMemberHandler.AddUsers)
		teamsById.DELETE("/:id/relationships/users", teamMemberHandler.RemoveUsers)
	}

	// Effective permissions (returns union of all team permissions for the authenticated user)
	v2.GET("/organizations/:name/effective-permissions", orgHandler.GetEffectivePermissions)

	// Projects (nested under organizations)
	projects := v2.Group("/organizations/:name/projects")
	{
		projects.GET("", projectHandler.List)
		projects.POST("", projectHandler.Create)
		projects.GET("/:project_name", projectHandler.Get)
		projects.PATCH("/:project_name", projectHandler.Update)
		projects.DELETE("/:project_name", projectHandler.Delete)
	}

	// Projects by ID (TFE-compatible - provider reads projects by ID after creation)
	// TFE-compatible: GET /api/v2/projects/:id (for go-tfe Read)
	v2.GET("/projects/:id", projectHandler.GetByID)
	// TFE-compatible: PATCH /api/v2/projects/:id (go-tfe Projects.Update - tfe_project + tfe_project_settings)
	v2.PATCH("/projects/:id", projectHandler.UpdateByID)
	// TFE-compatible: project tag bindings (tfe_project tags, data.tfe_project effective_tags)
	v2.GET("/projects/:id/tag-bindings", tagBindingHandler.GetProjectTagBindings)
	v2.PATCH("/projects/:id/tag-bindings", tagBindingHandler.PatchProjectTagBindings)
	v2.GET("/projects/:id/effective-tag-bindings", tagBindingHandler.GetProjectEffectiveTagBindings)
	// TFE-compatible: DELETE /api/v2/projects/:id (for go-tfe Delete)
	v2.DELETE("/projects/:id", projectHandler.DeleteByID)

	// Agent Pools (TFE-compatible)
	// Reference: go-tfe/agent_pool.go, terraform-provider-tfe agent_pool resources
	runnerRepo := repository.NewRunnerRepository(db)
	agentPoolHandler := handlers.NewAgentPoolHandlerV2(agentPoolRepo, runnerRepo, orgRepo, authService, rbacService)
	agentPoolHandler.SetOrgResolver(orgResolver)
	hostedCapacityHandler := handlers.NewHostedCapacityHandler(orgRepo, agentPoolRepo, repository.NewRunRepository(db), authService, rbacService, platformAdmin)
	v2.GET("/organizations/:name/hosted-capacity", hostedCapacityHandler.Get)
	// The syncs of the platform's control plane (#933, D2, D15).
	workItemHandler := handlers.NewWorkItemHandler(orgRepo, repository.NewWorkItemRepository(db), authService, rbacService)
	v2.GET("/organizations/:name/work-items", workItemHandler.List)
	v2.GET("/work-items/:id", workItemHandler.Get)
	orgAgentPools := v2.Group("/organizations/:name/agent-pools")
	{
		orgAgentPools.GET("", agentPoolHandler.List)
		orgAgentPools.POST("", agentPoolHandler.Create)
	}
	agentPools := v2.Group("/agent-pools")
	{
		agentPools.GET("/:id/agents", agentPoolHandler.ListAgents)
		// Queue depth for the Kubernetes runner operator's KEDA external scaler
		// (polled every 10-15s). Authorized for an org-scoped runner:register key -
		// what the operator holds - or a user with manage-agent-pools; it cannot use
		// middleware.RunnerAuth, which requires a token bound to one runner and
		// rejects registration keys outright.
		agentPools.GET("/:id/queue-depth", agentPoolHandler.QueueDepth)
		// A one-time, short-lived registration token for a single-job launcher (#933, D11),
		// authorized like the queue depth: the pool's own operator credential.
		agentPools.POST("/:id/jit-token", agentPoolHandler.JITToken)
		agentPools.GET("/:id", agentPoolHandler.GetByID)
		agentPools.PATCH("/:id", agentPoolHandler.Update)
		agentPools.DELETE("/:id", agentPoolHandler.Delete)
	}

	// OIDC Configurations (TFE-compatible, keyless cloud auth). terraform-provider-tfe uses one set of
	// URLs for every provider and distinguishes them by data.type (create) / ID prefix (by-id), so a
	// dispatcher owns the routes and delegates to the per-provider handlers.
	// Reference: go-tfe/{azure,aws}_oidc_configuration.go
	azureOIDCRepo := repository.NewAzureOIDCConfigurationRepository(db)
	azureOIDCHandler := handlers.NewAzureOIDCConfigurationHandlerV2(azureOIDCRepo, orgRepo, authService, rbacService)
	awsOIDCRepo := repository.NewAWSOIDCConfigurationRepository(db)
	awsOIDCHandler := handlers.NewAWSOIDCConfigurationHandlerV2(awsOIDCRepo, orgRepo, authService, rbacService)
	gcpOIDCRepo := repository.NewGCPOIDCConfigurationRepository(db)
	gcpOIDCHandler := handlers.NewGCPOIDCConfigurationHandlerV2(gcpOIDCRepo, orgRepo, authService, rbacService)
	vaultOIDCRepo := repository.NewVaultOIDCConfigurationRepository(db)
	vaultOIDCHandler := handlers.NewVaultOIDCConfigurationHandlerV2(vaultOIDCRepo, orgRepo, authService, rbacService)
	oidcDispatch := handlers.NewOIDCConfigDispatchHandler(azureOIDCHandler, awsOIDCHandler, gcpOIDCHandler, vaultOIDCHandler, orgRepo, authService, rbacService)
	oidcDispatch.SetRecorder(svcaudit.New(db))
	// Create + List: org-scoped
	v2.POST("/organizations/:name/oidc-configurations", oidcDispatch.Create)
	v2.GET("/organizations/:name/oidc-configurations", oidcDispatch.List)
	// Read/Update/Delete: by ID (shared path across Azure/AWS/GCP/Vault, dispatched by ID prefix)
	oidcConfigs := v2.Group("/oidc-configurations")
	{
		oidcConfigs.GET("/:id", oidcDispatch.Read)
		oidcConfigs.PATCH("/:id", oidcDispatch.Update)
		oidcConfigs.DELETE("/:id", oidcDispatch.Delete)
	}

	// Admin: Terraform Versions (TFE-compatible)
	// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/admin/terraform-versions
	adminTFVersionHandler := handlers.NewAdminTofuVersionsHandler(db, platformAdmin)
	adminTFVersions := v2.Group("/admin/terraform-versions")
	{
		adminTFVersions.GET("", adminTFVersionHandler.List)
		adminTFVersions.POST("", adminTFVersionHandler.Create)
		adminTFVersions.GET("/:id", adminTFVersionHandler.Read)
		adminTFVersions.PATCH("/:id", adminTFVersionHandler.Update)
		adminTFVersions.DELETE("/:id", adminTFVersionHandler.Delete)
	}

	// Public: List enabled Terraform versions (any authenticated user)
	// Used by workspace create/edit to populate the version dropdown
	v2.GET("/terraform-versions", adminTFVersionHandler.ListEnabled)

	// TFE GitHub App installations (#938): what tfe_github_app_installation reads. Organization-bound;
	// the handler scopes the answer to the caller's organizations.
	githubAppInstallations := handlers.NewGitHubAppInstallationsHandler(db, authService)
	v2.GET("/github-app/installations", githubAppInstallations.List)
	v2.GET("/github-app/installation/:id", githubAppInstallations.Get)

	// Platform administration (#132): the TFE admin users lookup and actions, the admin
	// organizations listing, and the deployment's platform settings. Every admin route is
	// reserved to a platform administrator (platformadmin.Service.Require) and answers 404 to
	// everyone else; the settings read answers every authenticated identity.
	adminUsersHandler := handlers.NewAdminUsersHandlerV2(repository.NewUserRepository(db), platformAdmin)
	v2.GET("/admin/users", adminUsersHandler.List)
	v2.POST("/admin/users/:id/actions/grant_admin", adminUsersHandler.GrantAdmin)
	v2.POST("/admin/users/:id/actions/revoke_admin", adminUsersHandler.RevokeAdmin)
	adminOrgsHandler := handlers.NewAdminOrganizationsHandlerV2(db, platformAdmin)
	v2.GET("/admin/organizations", adminOrgsHandler.List)
	v2.GET("/admin/organizations/:name", adminOrgsHandler.Show)
	v2.PATCH("/admin/organizations/:name", adminOrgsHandler.Update)
	v2.GET("/admin/organizations/:name/hosted-capacity", hostedCapacityHandler.AdminGet)
	v2.GET("/admin/organizations/:name/usage", usageHandler.AdminGet)
	v2.GET("/admin/usage-organizations", usageHandler.AdminOrganizations)
	// Audit chain verification (audit feature 1a, D4): an organization's owners in a browser
	// session, and platform administrators for the platform chain or any organization's.
	verifyConns, verifyWrite := cfg.verifyMaxOpenConns, cfg.verifyWriteTimeout
	if !cfg.verifyLimitsSet {
		verifyConns, verifyWrite = 25, 30*time.Second
	}
	auditVerifyHandler := handlers.NewAuditVerifyHandler(db, orgRepo, rbacService, platformAdmin, verifyConns, verifyWrite, cfg.auditProtection)
	v2.POST("/admin/audit-events/actions/verify", auditVerifyHandler.VerifyPlatform)
	v2.POST("/organizations/:name/audit-events/actions/verify", auditVerifyHandler.VerifyOrganization)
	v2.GET("/admin/audit-protection", handlers.NewAuditProtectionHandler(platformAdmin, cmp.Or(cfg.auditProtection, handlers.AuditProtectionTriggerOnly)).Show)
	platformSettingsHandler := handlers.NewPlatformSettingsHandlerV2(platformAdmin, authService)
	v2.GET("/platform/settings", platformSettingsHandler.Show)

	// Runners (Self-Hosted Runners Management)
	// Reference: SELF_HOSTED_RUNNERS_DESIGN.md
	runnerJobExecRepo := repository.NewRunnerJobExecutionRepository(db)
	runnerHandler := handlers.NewRunnerHandlerV2(runnerRepo, runnerJobExecRepo, agentPoolRepo, orgRepo, rbacService)

	// Runners by organization (management API)
	orgRunners := v2.Group("/organizations/:name/runners")
	{
		orgRunners.GET("", runnerHandler.List)
		orgRunners.GET("/stats", runnerHandler.GetStats)
	}

	// Runners by ID
	runners := v2.Group("/runners")
	{
		runners.GET("/:id", runnerHandler.GetByID)
		runners.PATCH("/:id", runnerHandler.Update)
		runners.DELETE("/:id", runnerHandler.Delete)
		// Ask the runner's launcher to drain (#933, D11).
		runners.POST("/:id/actions/drain", runnerHandler.Drain)
	}

	// Ansible Config (ansible.cfg management at org/project scope)
	ansibleConfigHandlerRepo := repository.NewAnsibleConfigRepository(db)
	ansibleConfigHandler := handlers.NewAnsibleConfigHandler(ansibleConfigHandlerRepo, orgRepo, projectRepo, rbacService, db)

	// Organization-level ansible config
	v2.GET("/organizations/:name/ansible-config", ansibleConfigHandler.GetByOrganization)
	v2.PUT("/organizations/:name/ansible-config", ansibleConfigHandler.UpsertByOrganization)
	v2.DELETE("/organizations/:name/ansible-config", ansibleConfigHandler.DeleteByOrganization)
	v2.GET("/organizations/:name/ansible-config/effective", ansibleConfigHandler.GetEffective)

	// Project-level ansible config
	v2.GET("/projects/:id/ansible-config", ansibleConfigHandler.GetByProject)
	v2.PUT("/projects/:id/ansible-config", ansibleConfigHandler.UpsertByProject)
	v2.DELETE("/projects/:id/ansible-config", ansibleConfigHandler.DeleteByProject)

	// Webhook Events (for debugging webhook deliveries)
	webhookEventRepo := repository.NewWebhookEventRepository(db)
	webhookEventHandler := handlers.NewWebhookEventHandlerV2(webhookEventRepo, orgRepo, authService, rbacService)
	orgWebhookEvents := v2.Group("/organizations/:name/webhook-events")
	{
		orgWebhookEvents.GET("", webhookEventHandler.List)
	}

	// Terraform Workspaces (TFE-compatible)
	// TFE expects: /api/v2/organizations/:name/workspaces/:name
	tfWorkspaces := v2.Group("/organizations/:name/workspaces")
	{
		tfWorkspaces.GET("", workspaceHandler.ListByOrganization)
		tfWorkspaces.POST("", workspaceHandler.Create)
		tfWorkspaces.GET("/:workspace_name", workspaceHandler.GetByOrganizationAndName)
		tfWorkspaces.PATCH("/:workspace_name", workspaceHandler.Update)
		tfWorkspaces.DELETE("/:workspace_name", workspaceHandler.Delete)
		tfWorkspaces.POST("/:workspace_name/actions/safe-delete", workspaceHandler.SafeDelete)
	}

	v2.GET("/organizations/:name/workspace-tag-values", workspaceHandler.ListTagValues)

	// Terraform Workspaces (internal API using UUIDs)
	tfWorkspacesInternal := v2.Group("/terraform/workspaces")
	{
		tfWorkspacesInternal.GET("/:id", workspaceHandler.GetByID)
	}

	// TFE-compatible: GET /api/v2/workspaces/:id (for go-tfe ReadByID)
	// This endpoint is required by tfe_team_access and other resources that need to read workspaces by ID
	v2.GET("/workspaces/:id", workspaceHandler.GetByID)
	v2.GET("/workspaces/:id/project-move", workspaceHandler.PreviewProjectMove)
	// TFE-compatible: PATCH /api/v2/workspaces/:id (for go-tfe UpdateByID, used by tfe_workspace_settings)
	v2.PATCH("/workspaces/:id", workspaceHandler.UpdateByID)

	// TFE-compatible: DELETE /api/v2/workspaces/:id (force delete by ID)
	v2.DELETE("/workspaces/:id", workspaceHandler.DeleteByID)
	// TFE-compatible: workspace tag bindings (tfe_workspace tags, data.tfe_workspace effective_tags)
	v2.GET("/workspaces/:id/tag-bindings", tagBindingHandler.GetWorkspaceTagBindings)
	v2.PATCH("/workspaces/:id/tag-bindings", tagBindingHandler.PatchWorkspaceTagBindings)
	v2.GET("/workspaces/:id/effective-tag-bindings", tagBindingHandler.GetWorkspaceEffectiveTagBindings)

	// Effective settings (#933, D0): every multi-level setting of a launching object, resolved by the
	// level rule, with the level each value came from.
	effectiveSettingsHandler := handlers.NewEffectiveSettingsHandlerV2(
		workspaceRepo,
		repository.NewAnsibleJobTemplateRepository(db),
		repository.NewAnsibleInventorySourceRepository(db),
		repository.NewAnsibleInventoryRepository(db),
		projectRepo, orgRepo, authService, rbacService,
	)
	v2.GET("/workspaces/:id/effective-settings", effectiveSettingsHandler.GetWorkspace)
	v2.GET("/ansible/job-templates/:id/effective-settings", effectiveSettingsHandler.GetJobTemplate)
	v2.GET("/ansible/inventory-sources/:source_id/effective-settings", effectiveSettingsHandler.GetInventorySource)
	v2.GET("/ansible/inventories/:id/effective-settings", effectiveSettingsHandler.GetInventory)

	// Notification configurations (tfe_notification_configuration): workspace run-notifications with
	// real delivery (generic HMAC webhook / Slack / Teams). Delivery fires from the orchestrator poll.
	notificationCfgRepo := repository.NewNotificationConfigurationRepository(db)
	notificationSvc := notification.NewService(notificationCfgRepo, atRestCrypto, os.Getenv("STACKWEAVER_APP_URL"))
	notificationHandler := terraformHandlers.NewNotificationConfigurationHandlerV2(notificationCfgRepo, workspaceRepo, projectRepo, orgRepo, teamRepo, authService, rbacService, atRestCrypto, notificationSvc)
	v2.POST("/workspaces/:id/notification-configurations", notificationHandler.Create)
	v2.GET("/workspaces/:id/notification-configurations", notificationHandler.List)
	v2.POST("/projects/:id/notification-configurations", notificationHandler.CreateForProject)
	v2.GET("/projects/:id/notification-configurations", notificationHandler.ListForProject)
	// Team notifications (tfe_team_notification_configuration): fire on change_request:created for any
	// workspace the team can reach.
	v2.POST("/teams/:id/notification-configurations", notificationHandler.CreateForTeam)
	v2.GET("/teams/:id/notification-configurations", notificationHandler.ListForTeam)
	v2.GET("/notification-configurations/:id", notificationHandler.Read)
	v2.PATCH("/notification-configurations/:id", notificationHandler.Update)
	v2.DELETE("/notification-configurations/:id", notificationHandler.Delete)
	v2.POST("/notification-configurations/:id/actions/verify", notificationHandler.Verify)

	// Run tasks (tfe_organization_run_task / tfe_workspace_run_task /
	// tfe_organization_run_task_global_settings): external services hooked into run stage
	// boundaries via signed webhooks. Global settings live on the task document itself
	// (global-configuration attribute), so no extra endpoint exists. TFE-exact paths.
	runTaskRepo := repository.NewRunTaskRepository(db)
	workspaceTaskRepo := repository.NewWorkspaceTaskRepository(db)
	runTaskService := runtask.NewService(atRestCrypto)
	runTaskHandler := terraformHandlers.NewRunTaskHandlerV2(runTaskRepo, workspaceTaskRepo, orgRepo, authService, rbacService, atRestCrypto, runTaskService)
	workspaceRunTaskHandler := terraformHandlers.NewWorkspaceRunTaskHandlerV2(workspaceTaskRepo, runTaskRepo, workspaceRepo, authService, rbacService)
	v2.POST("/organizations/:name/tasks", runTaskHandler.Create)
	v2.GET("/organizations/:name/tasks", runTaskHandler.List)
	v2.GET("/tasks/:id", runTaskHandler.Read)
	v2.PATCH("/tasks/:id", runTaskHandler.Update)
	v2.DELETE("/tasks/:id", runTaskHandler.Delete)
	v2.GET("/tasks/:id/plan-data", runTaskHandler.PlanData)
	v2.PATCH("/tasks/:id/plan-data", runTaskHandler.PlanData)
	v2.POST("/workspaces/:id/tasks", workspaceRunTaskHandler.Create)
	v2.GET("/workspaces/:id/tasks", workspaceRunTaskHandler.List)
	v2.GET("/workspaces/:id/tasks/:tid", workspaceRunTaskHandler.Read)
	v2.PATCH("/workspaces/:id/tasks/:tid", workspaceRunTaskHandler.Update)
	v2.DELETE("/workspaces/:id/tasks/:tid", workspaceRunTaskHandler.Delete)
	v2.GET("/workspaces/:id/run-tasks/:task_id/plan-access", workspaceRunTaskHandler.PlanAccess)
	v2.PUT("/workspaces/:id/run-tasks/:task_id/plan-access", workspaceRunTaskHandler.PlanAccess)
	v2.DELETE("/workspaces/:id/run-tasks/:task_id/plan-access", workspaceRunTaskHandler.PlanAccess)
	// Task stage/result READ routes are registered further down, after runHandler is constructed
	// (they are RunHandlerV2 methods; binding them here would capture a nil receiver).

	// Change requests (HCP Terraform's workspace_change_requests): action items an admin files against
	// workspaces and the owning team archives. Filing goes through the TFE bulk-action endpoint, which
	// is TFE's only documented create path (one subject/message, many target_ids).
	//
	// The show/archive paths put a static "change-requests" segment exactly where /workspaces/:id
	// already binds a wildcard. Gin allows this and gives the static segment priority, so these are
	// TFE's literal paths (see TestChangeRequestRoutesMatchTFE for the routing proof). Workspace routes
	// key on ID, never name, so a workspace named "change-requests" cannot shadow them.
	//
	// Archive accepts POST and PATCH because TFE's own docs disagree: the endpoint spec says POST while
	// the curl sample uses PATCH. Accepting both means either client works.
	changeRequestRepo := repository.NewChangeRequestRepository(db)
	changeRequestHandler := terraformHandlers.NewChangeRequestHandlerV2(changeRequestRepo, workspaceRepo, orgRepo, authService, rbacService)
	v2.POST("/organizations/:name/explorer/bulk-actions", changeRequestHandler.BulkActions)
	v2.GET("/organizations/:name/change-requests", changeRequestHandler.ListByOrganization)
	v2.GET("/workspaces/:id/change-requests", changeRequestHandler.ListByWorkspace)
	v2.GET("/workspaces/change-requests/:id", changeRequestHandler.Read)
	v2.PATCH("/workspaces/change-requests/:id", changeRequestHandler.Archive)
	v2.POST("/workspaces/change-requests/:id", changeRequestHandler.Archive)
	v2.DELETE("/workspaces/change-requests/:id", changeRequestHandler.Delete)

	// Workspace actions (using workspace ID - must use :id to match other workspace routes)
	workspaceActions := v2.Group("/workspaces/:id")
	{
		workspaceActions.POST("/actions/lock", workspaceHandler.Lock)
		workspaceActions.POST("/actions/unlock", workspaceHandler.Unlock)
		workspaceActions.POST("/actions/force-unlock", workspaceHandler.ForceUnlock)
		workspaceActions.POST("/actions/verify-runner-isolation", middleware.MaxBodyBytes(runnercontract.MaxMutationIsolationBodyBytes), workspaceHandler.VerifyRunnerIsolation)
		workspaceActions.POST("/actions/authorize-state-recovery", middleware.MaxBodyBytes(runnercontract.MaxMutationIsolationBodyBytes), workspaceHandler.AuthorizeStateRecovery)
		workspaceActions.POST("/actions/settle-state-recovery", workspaceHandler.SettleStateRecovery)
		workspaceActions.POST("/actions/safe-delete", workspaceHandler.SafeDeleteByID)
	}

	// Team Workspace Access (TFE-compatible)
	// TFE uses /api/v2/team-workspaces (not workspace-scoped)
	// Reference: go-tfe/team_access.go - TeamAccess.Add uses "team-workspaces"
	teamWorkspaceAccess := v2.Group("/team-workspaces")
	{
		teamWorkspaceAccess.GET("", teamWorkspaceAccessHandler.List)          // With filter[workspace][id] query param
		teamWorkspaceAccess.POST("", teamWorkspaceAccessHandler.Create)       // Team and workspace in relationships
		teamWorkspaceAccess.GET("/:id", teamWorkspaceAccessHandler.Get)       // Reuse Get method (it accepts ID in URL)
		teamWorkspaceAccess.PATCH("/:id", teamWorkspaceAccessHandler.Update)  // Reuse Update method (it accepts ID in URL)
		teamWorkspaceAccess.DELETE("/:id", teamWorkspaceAccessHandler.Delete) // Reuse Delete method (it accepts ID in URL)
	}

	v2.GET("/workspaces/:id/effective-team-access", teamWorkspaceAccessHandler.ListEffective)

	// Legacy workspace-scoped endpoints (for backward compatibility if needed)
	// These are NOT used by go-tfe, but kept for potential future use
	teamWorkspaceAccessLegacy := v2.Group("/workspaces/:id/relationships/team-access")
	{
		teamWorkspaceAccessLegacy.GET("", teamWorkspaceAccessHandler.List)
		teamWorkspaceAccessLegacy.POST("", teamWorkspaceAccessHandler.Create)
		teamWorkspaceAccessLegacy.GET("/:access_id", teamWorkspaceAccessHandler.Get)
		teamWorkspaceAccessLegacy.PATCH("/:access_id", teamWorkspaceAccessHandler.Update)
		teamWorkspaceAccessLegacy.DELETE("/:access_id", teamWorkspaceAccessHandler.Delete)
	}

	// Team Project Access (TFE-compatible)
	// TFE uses /api/v2/team-projects (not project-scoped)
	// Reference: go-tfe/team_project_access.go - TeamProjectAccesses.Add uses "team-projects"
	teamProjectAccess := v2.Group("/team-projects")
	{
		teamProjectAccess.GET("", teamProjectAccessHandler.List)          // With filter[project][id] query param
		teamProjectAccess.POST("", teamProjectAccessHandler.Create)       // Team and project in relationships
		teamProjectAccess.GET("/:id", teamProjectAccessHandler.Get)       // Reuse Get method (it accepts ID in URL)
		teamProjectAccess.PATCH("/:id", teamProjectAccessHandler.Update)  // Reuse Update method (it accepts ID in URL)
		teamProjectAccess.DELETE("/:id", teamProjectAccessHandler.Delete) // Reuse Delete method (it accepts ID in URL)
	}

	v2.GET("/projects/:id/effective-team-access", teamProjectAccessHandler.ListEffective)

	// Legacy project-scoped endpoints (for backward compatibility if needed)
	// These are NOT used by go-tfe, but kept for potential future use
	teamProjectAccessLegacy := v2.Group("/projects/:id/relationships/team-access")
	{
		teamProjectAccessLegacy.GET("", teamProjectAccessHandler.List)
		teamProjectAccessLegacy.POST("", teamProjectAccessHandler.Create)
		teamProjectAccessLegacy.GET("/:access_id", teamProjectAccessHandler.Get)
		teamProjectAccessLegacy.PATCH("/:access_id", teamProjectAccessHandler.Update)
		teamProjectAccessLegacy.DELETE("/:access_id", teamProjectAccessHandler.Delete)
	}

	// Configuration Versions Repository and Handler
	configVersionRepo := repository.NewConfigurationVersionRepository(db)

	// One client for all storage operations. The API passes WithStorage a client that keeps
	// connecting until the store answers; without the option, as in tests, one attempt is made.
	storageClient := cfg.storageClient
	if storageClient == nil {
		opened, err := storage.NewClient(context.Background(), storage.ConfigFromEnv())
		if err != nil {
			logger.Warnf("Failed to initialize storage: %v", err)
		}
		storageClient = opened
	}
	// Configuration tarballs and playbook snapshots are sealed at rest by the one encrypting
	// helper, whichever handler writes or reads them (#933, D2, AC73).
	if storageClient != nil {
		storageClient = storage.NewSealed(storageClient, atRestCrypto, storage.ArtifactSealRules()...)
	}
	configVersionHandler := terraformHandlers.NewConfigurationVersionHandlerV2(configVersionRepo, workspaceRepo, authService, storageClient, rbacService)

	// Initialize Redis log buffer service for log streaming
	// Initialize Redis connection for log streaming (reuse same config as Ansible queue)
	var logBufferService *logbuffer.RedisLogBuffer
	redisLogQueue, logQueueErr := connectRedis()
	if logQueueErr != nil {
		logger.Warnf("Failed to initialize Redis queue for log streaming: %v (log streaming will fall back to MinIO)", logQueueErr)
	} else {
		logBufferService = logbuffer.NewRedisLogBuffer(redisLogQueue.Client())
		// Every run this API creates wakes its pool's launchers once committed (#933, AC19).
		repository.SetRunWaker(wakeup.PoolWaker(redisLogQueue.Client()))
	}

	// Initialize run handler with storage client (for logs endpoint)
	// Use the same storage client as configuration versions
	// Add VCS connection repository and GitHub app manager for automatic configuration version creation from VCS
	phaseStateRepo := repository.NewRunPhaseStateRepository(db)
	stateVersionRepo := repository.NewStateVersionRepository(db)
	stateOutputRepo := repository.NewStateVersionOutputRepository(db)
	stateResourceRepo := repository.NewStateVersionResourceRepository(db)
	taskStageRepo := repository.NewTaskStageRepository(db)
	taskResultRepo := repository.NewTaskResultRepository(db)
	runHandler = terraformHandlers.NewRunHandlerV2(runRepo, workspaceRepo, orgRepo, authService, storageClient, configVersionRepo, vcsConnectionRepo, vcsRegistry, logBufferService, phaseStateRepo, rbacService, stateVersionRepo, stateOutputRepo, atRestCrypto, taskStageRepo, taskResultRepo, orgResolver)
	runHandler.SetTaskPlanAccessRepo(runTaskRepo)

	// Terraform Runs (TFE-compatible)
	// TFE expects: /api/v2/runs/:id
	tfRuns := v2.Group("/runs")
	{
		tfRuns.POST("", runHandler.Create)
		tfRuns.GET("/:id", runHandler.Get)
		tfRuns.GET("/:id/placement", runHandler.GetPlacement)
		tfRuns.GET("/:id/provider-lock", runHandler.GetProviderLock)
		tfRuns.GET("/:id/plan", runHandler.GetPlan)
		tfRuns.GET("/:id/outputs", runHandler.GetOutputs)
		tfRuns.GET("/:id/logs", runHandler.GetLogs)            // Generic endpoint (backward compatible)
		tfRuns.GET("/:id/logs/plan", runHandler.GetPlanLogs)   // Explicit plan logs endpoint
		tfRuns.GET("/:id/logs/apply", runHandler.GetApplyLogs) // Explicit apply logs endpoint
		tfRuns.GET("/:id/diagnostics/:phase", runHandler.GetPrivateDiagnostics)
		// The log-read-url of a plan or apply: the same logs, authorized by the run-bound log token
		// in the path (buildLogReadURL), which go-tfe's log reader keeps when it rewrites the query.
		tfRuns.GET("/:id/logs/plan/:token", runHandler.GetPlanLogs)
		tfRuns.GET("/:id/logs/apply/:token", runHandler.GetApplyLogs)
		tfRuns.GET("/:id/task-stages", runHandler.ListTaskStages) // real stages from taskStageRepo since #556
		tfRuns.GET("/:id/run-events", runHandler.ListRunEvents)   // read by the CLI's cloud block before each plan
		tfRuns.POST("/:id/actions/apply", runHandler.Apply)
		tfRuns.POST("/:id/actions/cancel", runHandler.Cancel)
		tfRuns.POST("/:id/actions/discard", runHandler.Discard)
		tfRuns.POST("/:id/actions/force-cancel", runHandler.ForceCancel)
		tfRuns.POST("/:id/actions/force-execute", runHandler.ForceExecute)
	}

	// Task stages/results: a run's gate state at each boundary (read + the override action). The
	// callback the external service PATCHes lives on the ROOT router (token-authenticated), not here.
	v2.GET("/task-stages/:id", runHandler.GetTaskStage)
	v2.POST("/task-stages/:id/actions/override", runHandler.OverrideTaskStage)
	v2.GET("/task-results/:id", runHandler.GetTaskResult)
	v2.GET("/task-results/:id/outcomes", runHandler.ListTaskResultOutcomes)
	v2.GET("/task-result-outcomes/:id", runHandler.GetTaskResultOutcome)

	// Plans endpoint (TFE-compatible)
	// TFE supports both /api/v2/runs/:id/plan AND /api/v2/plans/:id
	// For plan operations, plan ID = run ID
	v2.GET("/plans/:id", runHandler.GetPlan)
	// Value-free change list (#1387): addresses and actions only, for any run reader.
	v2.GET("/plans/:id/changes", runHandler.GetPlanChanges)
	// A finished scheduled drift check under TFE's assessment-result names (#1387).
	v2.GET("/assessment-results/:id", workspaceHandler.GetAssessmentResult)

	// Plan JSON output + configuration archive download: dual-auth routes on the ROOT router.
	// External run-task services fetch them with the webhook's `access_token` (a stateless
	// run-scoped bearer the TaskTokenGate verifies and serves directly); every other caller falls
	// through the gate into the normal AuthMiddleware + OrgResolutionWall chain, then the same
	// handler with its own RBAC checks. json-output also fixes the links.json-output URL the plan
	// document has always advertised but never served; download closes the standing
	// ConfigurationVersions.Download gap.
	rootChainWall := middleware.OrgResolutionWall(middleware.NewDBOrgResolver(db))
	r.GET("/api/v2/plans/:id/json-output",
		terraformHandlers.TaskTokenGate(terraformHandlers.MatchTaskPlan, runHandler.GetPlanJSONOutput),
		middleware.AuthMiddleware(authService),
		rootChainWall,
		runHandler.GetPlanJSONOutput)
	r.GET("/api/v2/configuration-versions/:id/download",
		terraformHandlers.TaskTokenGate(
			runHandler.MatchTaskConfigurationVersion(runRepo, configVersionRepo),
			configVersionHandler.DownloadConfigurationVersion),
		middleware.AuthMiddleware(authService),
		rootChainWall,
		configVersionHandler.DownloadConfigurationVersion)

	// Run-task result callback: the external service PATCHes its verdict here with the webhook's
	// access_token. ROOT router (outside the auth middleware, like the ansible provisioning
	// callback); the handler verifies the stateless token itself. Body capped BEFORE any read
	// (CRIT-1 lesson) - 8MiB leaves room for outcome payloads (each outcome body ≤ 1MB).
	r.PATCH("/api/v2/task-results/:id/callback",
		middleware.MaxBodyBytes(8<<20),
		runHandler.TaskResultCallback)

	// Applies endpoint (TFE-compatible)
	// TFE expects: /api/v2/applies/:id
	// For plan-and-apply runs, apply ID = run ID
	v2.GET("/applies/:id", runHandler.GetApply)

	// Workspace Runs (list runs by workspace ID)
	workspaceRuns := v2.Group("/workspaces/:id/runs")
	{
		workspaceRuns.GET("", runHandler.ListByWorkspace)
	}

	// Run Triggers (TFE-compatible: tfe_run_trigger). A run trigger links a source workspace to a
	// target workspace so a successful apply in the source auto-queues a run in the target (fired by
	// the orchestrator's run-trigger worker). Create/list are under the TARGET workspace; read/delete
	// are by run-trigger id.
	runTriggerRepo := repository.NewRunTriggerRepository(db)
	runTriggerHandler := terraformHandlers.NewRunTriggerHandlerV2(runTriggerRepo, workspaceRepo, authService, rbacService)
	v2.POST("/workspaces/:id/run-triggers", runTriggerHandler.Create)
	v2.GET("/workspaces/:id/run-triggers", runTriggerHandler.ListByWorkspace)
	runTriggersByID := v2.Group("/run-triggers")
	{
		runTriggersByID.GET("/:id", runTriggerHandler.GetByID)
		runTriggersByID.DELETE("/:id", runTriggerHandler.Delete)
	}

	// Organization Runs (TFE-compatible)
	// TFE expects: /api/v2/organizations/:name/runs
	orgRuns := v2.Group("/organizations/:name/runs")
	{
		orgRuns.GET("", runHandler.ListByOrganization)
		orgRuns.GET("/queue", runHandler.GetQueue)
	}

	// Configuration Versions (TFE-compatible)
	// TFE expects: /api/v2/workspaces/:id/configuration-versions
	workspaceConfigVersions := v2.Group("/workspaces/:id/configuration-versions")
	{
		workspaceConfigVersions.GET("", configVersionHandler.ListByWorkspace)
		workspaceConfigVersions.POST("", configVersionHandler.Create)
	}

	// Configuration Versions by ID (TFE-compatible)
	// TFE expects: /api/v2/configuration-versions/:id
	configVersionsById := v2.Group("/configuration-versions")
	{
		configVersionsById.GET("/:id", configVersionHandler.Get)
	}

	// Upload endpoint (no auth middleware - uses token in query parameter)
	// This must be registered separately because it uses token-based auth, not Authorization header
	//
	// AUD-156: cap the upload body. The handler reads the whole body into memory (GetRawData), so
	// without a cap a multi-GB stream is a memory-exhaustion DoS. Terraform config tarballs are
	// small; the 500MB default is generous (a ContentLength above it is rejected 413 before any
	// read) and overridable via STACKWEAVER_MAX_CONFIG_UPLOAD_MB for outsized monorepos.
	uploadEndpoint := r.Group("/api/v2/configuration-versions")
	uploadEndpoint.Use(middleware.MaxBodyBytes(maxConfigurationUploadBytes()))
	uploadEndpoint.PUT("/:id/upload", configVersionHandler.Upload)

	// Repositories for state versions, variables, and tokens
	// stateVersionRepo, stateOutputRepo, stateResourceRepo created earlier for runHandler
	stateLockRepo := repository.NewStateLockRepository(db)
	variableRepo := repository.NewVariableRepository(db)

	// Materializer keeps the state_version_outputs / state_version_resources tables in
	// sync on every state write (State Storage Rework). Shared by the state service and
	// the state-write handlers.
	stateMaterializer := state.NewMaterializer(stateOutputRepo, stateResourceRepo, atRestCrypto)

	// State Service (for lock checking and state management)
	// Use same storage client as configuration versions (state stored in same bucket, different paths)
	stateService := state.NewService(stateVersionRepo, stateLockRepo, workspaceRepo, storageClient, stateMaterializer, atRestCrypto)
	stateService.SetPublicationCapacity(cfg.publicationCapacity)
	stateService.SetKeptStates(repository.NewKeptStateRepository(db))
	workspaceHandler.SetStateRecoveryService(stateService)
	runHandler.SetStateService(stateService)
	if cfg.stateDisposalContext != nil {
		go stateService.RunObjectDisposal(cfg.stateDisposalContext)
		go repository.RunObjectDisposals(cfg.stateDisposalContext, db, storageClient)
		go stateService.RunTombstonePurge(cfg.stateDisposalContext, svcaudit.New(db))
	}

	// State Versions Handlers (reuse same storage client as configuration versions)
	stateVersionHandler := terraformHandlers.NewStateVersionHandlerV2(stateVersionRepo, workspaceRepo, projectRepo, authService, rbacService, stateService, storageClient, stateOutputRepo, stateResourceRepo)

	// State Versions (TFE-compatible)
	// TFE expects: /api/v2/workspaces/:id/state-versions
	// IMPORTANT: Register remove-resource BEFORE the group to ensure proper route matching
	v2.POST("/workspaces/:id/state-versions/remove-resource", stateVersionHandler.RemoveResource)
	// TFE: GET /workspaces/:id/current-state-version - latest state version + hosted-state-download-url (fixes tfe_* drift)
	v2.GET("/workspaces/:id/current-state-version", stateVersionHandler.CurrentStateVersion)
	// Current state version outputs/resources served from the materialized tables (State Storage Rework).
	v2.GET("/workspaces/:id/current-state-version-outputs", stateVersionHandler.CurrentStateVersionOutputs)
	v2.GET("/workspaces/:id/current-state-version-resources", stateVersionHandler.CurrentStateVersionResources)

	v2.GET("/workspaces/:id/diagram-availability", stateVersionHandler.DiagramAvailability)
	v2.GET("/workspaces/:id/diagram", stateVersionHandler.Diagram)

	stateVersions := v2.Group("/workspaces/:id/state-versions")
	{
		stateVersions.GET("", stateVersionHandler.ListByWorkspace)
		stateVersions.POST("", middleware.MaxBodyBytes(maxStateVersionBodyBytes), stateVersionHandler.Create)
	}

	// State Versions by ID (TFE-compatible)
	// TFE expects: /api/v2/state-versions/:id
	stateVersionsById := v2.Group("/state-versions")
	{
		stateVersionsById.GET("/:id", stateVersionHandler.Get)
		stateVersionsById.GET("/:id/download", stateVersionHandler.Download) // TFE hosted-state-download-url target
		stateVersionsById.GET("/:id/outputs", stateVersionHandler.GetOutputs)
		// Delete state version (StackWeaver-specific feature)
		stateVersionsById.DELETE("/:id", stateVersionHandler.Delete)
	}

	v2.GET("/state-version-outputs/:id", stateVersionHandler.GetOutput)

	// States an apply left that did not become current. The routes that name one judge the caller
	// themselves, so that a refusal is the answer an unknown ID gets.
	keptStateHandler := terraformHandlers.NewKeptStateHandler(db, workspaceRepo, authService, rbacService, storageClient, atRestCrypto, orgResolver)
	v2.GET("/workspaces/:id/kept-states", keptStateHandler.List)
	v2.GET("/kept-states/:id", keptStateHandler.Get)
	v2.GET("/kept-states/:id/download", keptStateHandler.Download)
	v2.DELETE("/kept-states/:id", keptStateHandler.Delete)

	// Get encryption key for variables. Fails loud on a missing/insecure key
	// (AUD-013); DEV_INSECURE_KEY=1 is the local-dev escape hatch.
	variableEncryptionKeyBytes := encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY"))
	workspaceHandler.SetProjectMoveVariableKey(variableEncryptionKeyBytes)
	// Create variable service with workspace support for platform variables
	// Note: variableSetRepo is created later, but we can still use workspace repo for platform vars
	variableService := variable.NewServiceWithVariableSetsAndWorkspace(variableRepo, nil, workspaceRepo, variableEncryptionKeyBytes)

	// Variables Handlers
	variableHandler := terraformHandlers.NewVariableHandlerV2(variableRepo, workspaceRepo, authService, rbacService, variableService)
	// Set repositories for building TFE-compatible links
	variableHandler.SetRepositories(orgRepo, projectRepo)

	// Variables (TFE-compatible)
	// TFE spec: /api/v2/workspaces/:workspace_id/vars
	// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/workspace-variables
	variables := v2.Group("/workspaces/:id/vars")
	{
		variables.GET("", variableHandler.ListByWorkspace)
		variables.GET("/:variable_id", variableHandler.Get) // TFE: Show variable - provider Read/refresh
		variables.POST("", variableHandler.Create)
		variables.PATCH("/:variable_id", variableHandler.Update)
		variables.DELETE("/:variable_id", variableHandler.Delete)
	}

	// Platform Variables (StackWeaver-specific endpoint for frontend warnings)
	// GET /api/v2/workspaces/:id/platform-variables
	v2.GET("/workspaces/:id/platform-variables", variableHandler.GetPlatformVariableKeys)

	// Variable Sets Handlers
	variableSetRepo := repository.NewVariableSetRepository(db)
	variableSetVariableRepo := repository.NewVariableSetVariableRepository(db)
	jobTemplateRepo := repository.NewAnsibleJobTemplateRepository(db)
	// projectRepo already declared above, reuse it
	variableSetHandler := handlers.NewVariableSetHandlerV2(variableSetRepo, variableSetVariableRepo, orgRepo, projectRepo, workspaceRepo, jobTemplateRepo, authService, rbacService, variableService)
	v2.GET("/projects/:id/varsets", variableSetHandler.ListProjectVariableSets)
	v2.GET("/workspaces/:id/varsets", variableSetHandler.ListWorkspaceVariableSets)

	// Update variable service to include variable set repo (for variable set support in GetVariablesForRun)
	// This allows platform variables + variable sets to work together
	variableService = variable.NewServiceWithVariableSetsAndWorkspace(variableRepo, variableSetRepo, workspaceRepo, variableEncryptionKeyBytes)
	// Update the handler with the new service
	variableHandler = terraformHandlers.NewVariableHandlerV2(variableRepo, workspaceRepo, authService, rbacService, variableService)
	variableHandler.SetRepositories(orgRepo, projectRepo)
	v2.GET("/workspaces/:id/all-vars", variableHandler.ListAllByWorkspace)

	// Variable Sets (TFE-compatible)
	// TFE spec: /api/v2/organizations/:organization_name/varsets
	// Reference: https://developer.hashicorp.com/terraform/enterprise/api-docs/variable-sets
	variableSets := v2.Group("/organizations/:name/varsets")
	{
		variableSets.GET("", variableSetHandler.ListVariableSets)
		variableSets.POST("", variableSetHandler.CreateVariableSet)
		variableSets.GET("/:id", variableSetHandler.GetVariableSet)
		variableSets.PATCH("/:id", variableSetHandler.UpdateVariableSet)
		variableSets.DELETE("/:id", variableSetHandler.DeleteVariableSet)

		// TFE spec: /api/v2/varsets/:varset_id/relationships/workspaces
		variableSets.POST("/:id/relationships/workspaces", variableSetHandler.AssignWorkspace)
		variableSets.DELETE("/:id/relationships/workspaces", variableSetHandler.UnassignWorkspace)
		variableSets.POST("/:id/relationships/projects", variableSetHandler.AssignProject)
		variableSets.DELETE("/:id/relationships/projects", variableSetHandler.UnassignProject)
		// Note: Job templates inherit variable sets from projects automatically (TFE-compatible)
		// No explicit assignment endpoints needed - managed via project assignment

		// TFE spec: /api/v2/varsets/:varset_id/relationships/vars
		variableSetVars := variableSets.Group("/:id/relationships/vars")
		{
			variableSetVars.GET("", variableSetHandler.ListVariableSetVariables)
			variableSetVars.GET("/:variable_id", variableSetHandler.GetVariableSetVariable) // TFE: Show var - provider Read/refresh
			variableSetVars.POST("", variableSetHandler.CreateVariableSetVariable)
			variableSetVars.PATCH("/:variable_id", variableSetHandler.UpdateVariableSetVariable)
			variableSetVars.DELETE("/:variable_id", variableSetHandler.DeleteVariableSetVariable)
		}
	}

	// Git credentials for private git module sources (#1384): native routes; TFE's ssh-keys routes
	// serve the ssh-key kind of the same records.
	gitCredentialRepo := repository.NewGitCredentialRepository(db)
	gitCredentialHandler := handlers.NewGitCredentialHandler(gitCredentialRepo, orgRepo, vcsConnectionRepo, authService, rbacService, variableService, svcaudit.New(db))
	v2.GET("/organizations/:name/git-credentials", gitCredentialHandler.List)
	v2.POST("/organizations/:name/git-credentials", gitCredentialHandler.Create)
	v2.GET("/organizations/:name/ssh-keys", gitCredentialHandler.ListSSHKeys)
	v2.POST("/organizations/:name/ssh-keys", gitCredentialHandler.CreateSSHKey)
	v2.GET("/ssh-keys/:id", gitCredentialHandler.GetSSHKey)
	v2.PATCH("/ssh-keys/:id", gitCredentialHandler.UpdateSSHKey)
	v2.DELETE("/ssh-keys/:id", gitCredentialHandler.DeleteSSHKey)
	// TFE: PATCH /api/v2/workspaces/:id/relationships/ssh-key (go-tfe AssignSSHKey / UnassignSSHKey)
	v2.PATCH("/workspaces/:id/relationships/ssh-key", workspaceHandler.AssignSSHKey)
	gitCredentials := v2.Group("/git-credentials")
	{
		gitCredentials.GET("/:id", gitCredentialHandler.Get)
		gitCredentials.PATCH("/:id", gitCredentialHandler.Update)
		gitCredentials.DELETE("/:id", gitCredentialHandler.Delete)
		gitCredentials.POST("/:id/relationships/workspaces", gitCredentialHandler.GrantWorkspaces)
		gitCredentials.DELETE("/:id/relationships/workspaces", gitCredentialHandler.RevokeWorkspaces)
		gitCredentials.POST("/:id/relationships/projects", gitCredentialHandler.GrantProjects)
		gitCredentials.DELETE("/:id/relationships/projects", gitCredentialHandler.RevokeProjects)
	}

	// TFE spec: /api/v2/varsets/:varset_id (direct access without organization prefix)
	varsetsById := v2.Group("/varsets")
	{
		varsetsById.GET("/:id", variableSetHandler.GetVariableSet)
		varsetsById.PATCH("/:id", variableSetHandler.UpdateVariableSet)
		varsetsById.DELETE("/:id", variableSetHandler.DeleteVariableSet)
		varsetsById.POST("/:id/relationships/workspaces", variableSetHandler.AssignWorkspace)
		varsetsById.DELETE("/:id/relationships/workspaces", variableSetHandler.UnassignWorkspace)
		varsetsById.POST("/:id/relationships/projects", variableSetHandler.AssignProject)
		varsetsById.DELETE("/:id/relationships/projects", variableSetHandler.UnassignProject)
		// Note: Job templates inherit variable sets from projects automatically (TFE-compatible)
		varsetsById.GET("/:id/relationships/vars", variableSetHandler.ListVariableSetVariables)
		varsetsById.GET("/:id/relationships/vars/:variable_id", variableSetHandler.GetVariableSetVariable) // TFE: Show var - provider Read/refresh
		varsetsById.POST("/:id/relationships/vars", variableSetHandler.CreateVariableSetVariable)
		varsetsById.PATCH("/:id/relationships/vars/:variable_id", variableSetHandler.UpdateVariableSetVariable)
		varsetsById.DELETE("/:id/relationships/vars/:variable_id", variableSetHandler.DeleteVariableSetVariable)
	}

	// TFE Token Management - user-bound tokens (`terraform login` / PATs).
	// Backed by the unified api_keys table (kind="user") via the apikey service.
	apiKeyRepo := repository.NewAPIKeyRepository(db)
	tokenAPIKeyService := apikey.NewService(apiKeyRepo, orgRepo, projectRepo, teamRepo)
	// Agent-token pool binding for GET /agent-pools/:id/queue-depth. Wired here rather
	// than through the constructor because the service is built after the agent-pool
	// handler; the route resolves it per request.
	agentPoolHandler.SetAPIKeyService(tokenAPIKeyService)
	// A launcher delete removes the launcher's own tokens with it (#856).
	runnerHandler.SetAPIKeyService(tokenAPIKeyService)
	tokenHandler := handlers.NewTokenHandlerV2(tokenAPIKeyService, authService)
	tokenHandler.SetPlatformAdmin(platformAdmin)
	// A user-bound token acts as its owner in every organization they belong to, and these
	// handlers mint, list and revoke on behalf of whoever AuthMiddleware resolved. The wall
	// passes the group as agnostic (no target org), so InteractiveOnly is the authorization
	// here: without it an org-bound key could mint itself a token for all of its owner's orgs.
	tokens := v2.Group("/tokens")
	tokens.Use(middleware.InteractiveOnly())
	{
		tokens.GET("", tokenHandler.List)
		tokens.POST("", tokenHandler.Create)
		tokens.DELETE("/:id", tokenHandler.Delete)
	}

	// Current account (tfe_current_user / go-tfe Users.ReadCurrent): the authenticated caller.
	// Reading it answers a token, as tfe_current_user needs. Updating it acts on the signed-in
	// person, so it carries InteractiveOnly, the rule the settings surface and /tokens follow.
	accountHandler := handlers.NewAccountHandlerV2(authService, repository.NewUserRepository(db), cfg.profileService)
	accountHandler.SetPlatformAdmin(platformAdmin)
	v2.GET("/account/details", accountHandler.Details)
	v2.PATCH("/account/update", middleware.InteractiveOnly(), accountHandler.Update)

	accountInvitations := handlers.NewAccountInvitationsHandler(orgRepo, authService, svcaudit.New(db))
	v2.GET("/account/organization-invitations", middleware.InteractiveOnly(), accountInvitations.List)
	v2.POST("/account/organization-invitations/:id/actions/accept", middleware.InteractiveOnly(), accountInvitations.Accept)
	v2.POST("/account/organization-invitations/:id/actions/decline", middleware.InteractiveOnly(), accountInvitations.Decline)

	// The welcome page of a person without an organization (#1685).
	accountWelcome := handlers.NewAccountWelcomeHandler(repository.NewAccountWelcomeRepository(db), authService, platformAdmin)
	v2.GET("/account/welcome", middleware.InteractiveOnly(), accountWelcome.Show)
	v2.POST("/account/welcome", middleware.InteractiveOnly(), accountWelcome.Start)
	v2.PATCH("/account/welcome", middleware.InteractiveOnly(), accountWelcome.Update)
	v2.GET("/account/organization-name-check", middleware.InteractiveOnly(), orgHandler.CheckName)
	v2.GET("/admin/welcome-results", accountWelcome.Results)

	// Organization authentication token: one per org (tfe_organization_token). Org-owner only.
	orgTokenHandler := handlers.NewOrganizationTokenHandlerV2(tokenAPIKeyService, authService, rbacService, orgRepo)
	v2.POST("/organizations/:name/authentication-token", orgTokenHandler.Create)
	v2.GET("/organizations/:name/authentication-token", orgTokenHandler.Read)
	v2.DELETE("/organizations/:name/authentication-token", orgTokenHandler.Delete)

	// Team authentication token: one per team (tfe_team_token), legacy descriptionless path. Owner of
	// the team's org only. Backed by a team-scoped api_key flagged IsTeamToken.
	teamTokenHandler := handlers.NewTeamTokenHandlerV2(tokenAPIKeyService, authService, rbacService, teamRepo)
	v2.POST("/teams/:id/authentication-token", teamTokenHandler.Create)
	v2.GET("/teams/:id/authentication-token", teamTokenHandler.Read)
	v2.DELETE("/teams/:id/authentication-token", teamTokenHandler.Delete)

	// Agent (pool) tokens: many per pool (tfe_agent_token), the credential an agent presents to register
	// into the pool. Manage-agent-pools RBAC. Backed by a pool-bound api_key flagged IsAgentToken; the
	// runner registration handler enforces the pool binding. Create/List are pool-scoped; Read/Delete
	// are by token id at the top-level /authentication-tokens/:id (go-tfe AgentTokens.Read/Delete).
	agentTokenHandler := handlers.NewAgentTokenHandlerV2(tokenAPIKeyService, authService, rbacService, agentPoolRepo)
	// Identity bindings a customer pool offers its job pods (#933, D8).
	identityBindingHandler := handlers.NewIdentityBindingHandler(agentPoolRepo, repository.NewIdentityBindingRepository(db), authService, rbacService)
	identityBindingHandler.SetOrganizations(orgRepo)
	v2.GET("/agent-pools/:id/identity-bindings", identityBindingHandler.List)
	v2.GET("/organizations/:name/identity-bindings", identityBindingHandler.ListOrganization)
	v2.POST("/agent-pools/:id/identity-bindings", identityBindingHandler.Create)
	v2.GET("/identity-bindings/:id", identityBindingHandler.Get)
	v2.PATCH("/identity-bindings/:id", identityBindingHandler.Update)
	v2.DELETE("/identity-bindings/:id", identityBindingHandler.Delete)
	// Registry pull Secrets per customer pool (#933, D8, D15): created by the pool's launcher or
	// referenced by name, under the same clash and hand-over rule as identity bindings.
	pullSecretHandler := handlers.NewPullSecretHandler(agentPoolRepo, repository.NewPullSecretRepository(db), db, authService, rbacService)
	v2.GET("/agent-pools/:id/pull-secrets", pullSecretHandler.List)
	v2.POST("/agent-pools/:id/pull-secrets", pullSecretHandler.Create)
	v2.GET("/pull-secrets/:id", pullSecretHandler.Get)
	v2.PATCH("/pull-secrets/:id", pullSecretHandler.Update)
	v2.DELETE("/pull-secrets/:id", pullSecretHandler.Delete)

	// An organization's run images (#933, D6, D15).
	runImageHandler := handlers.NewRunImageHandler(db, repository.NewOrganizationRepository(db), authService, rbacService)
	v2.GET("/organizations/:name/run-images", runImageHandler.List)
	v2.POST("/organizations/:name/run-images", runImageHandler.Create)
	v2.GET("/run-images/:id", runImageHandler.Get)
	v2.PATCH("/run-images/:id", runImageHandler.Update)
	v2.DELETE("/run-images/:id", runImageHandler.Delete)
	v2.POST("/agent-pools/:id/authentication-tokens", agentTokenHandler.Create)
	v2.GET("/agent-pools/:id/authentication-tokens", agentTokenHandler.List)
	v2.GET("/authentication-tokens/:id", agentTokenHandler.ReadByID)
	v2.DELETE("/authentication-tokens/:id", agentTokenHandler.DeleteByID)
	// Stackweaver extension (TFE has no agent-token rotate): mint a replacement and keep the old
	// token valid for a grace window so running agents switch over without a registration gap.
	v2.POST("/authentication-tokens/:id/actions/rotate", agentTokenHandler.Rotate)

	// VCS Connections
	vcsConnectionHandler := handlers.NewVCSConnectionHandlerV2(vcsConnectionRepo, orgRepo, authService, vcsRegistry, rbacService)
	vcsConnectionHandler.SetRemovalQueue(cfg.keyQueues.ConnectionRemovals)
	vcsConnectionHandler.SetHealth(repository.NewVCSConnectionHealthRepository(db), repository.NewVCSPollRepository(db), cfg.vcsPollingEnabled)
	vcsConnectionHandler.SetGenericGit(gitRemoteRepo, svcaudit.New(db))

	// Initialize Registry Components (needed for webhook handler and publishing routes)
	moduleRepo := repository.NewModuleRepository(db)
	moduleVersionRepo := repository.NewModuleVersionRepository(db)
	moduleDownloadRepo := repository.NewModuleDownloadRepository(db)

	// Module Publisher (reuses unified storage client)
	modulePublisher := registry.NewModulePublisher(
		moduleRepo,
		moduleVersionRepo,
		orgRepo,
		vcsConnectionRepo,
		storageClient,
	)

	// Registry Publishing Handler
	registryPublishingHandler := handlers.NewRegistryPublishingHandler(
		moduleRepo,
		moduleVersionRepo,
		orgRepo,
		vcsConnectionRepo,
		authService,
		rbacService,
		githubAppManager,
		modulePublisher,
	)
	if cfg.registryPublishLimiter == nil {
		cfg.registryPublishLimiter = handlers.NewRegistryPublishLimiter()
	}
	registryPublishingHandler.SetRegistryPublishLimiter(cfg.registryPublishLimiter)
	registryPublishingHandler.SetVCSConnections(vcsConnectionHandler)

	// VCS Connections (organization-scoped)
	orgVCSConnections := v2.Group("/organizations/:name/vcs-connections")
	{
		orgVCSConnections.GET("", vcsConnectionHandler.List)
		orgVCSConnections.POST("", vcsConnectionHandler.Create)
		orgVCSConnections.POST("/actions/scan-host-keys", vcsConnectionHandler.ScanGitHostKeys)
		// GitHub App installation initiation routes are added later
	}

	// VCS Connections (by ID)
	vcsConnections := v2.Group("/vcs-connections")
	{
		vcsConnections.GET("/:id", vcsConnectionHandler.Get)
		vcsConnections.GET("/:id/branches", vcsConnectionHandler.ListGenericGitBranches)
		vcsConnections.POST("/:id/actions/test", vcsConnectionHandler.TestGenericGit)
		vcsConnections.PATCH("/:id", vcsConnectionHandler.UpdateConnection)
		vcsConnections.POST("/:id/actions/activate-key", vcsConnectionHandler.ActivateGitKey)
		vcsConnections.POST("/:id/relationships/allowed-projects", vcsConnectionHandler.AddAllowedProjects)
		vcsConnections.DELETE("/:id/relationships/allowed-projects", vcsConnectionHandler.RemoveAllowedProjects)
		vcsConnections.DELETE("/:id", vcsConnectionHandler.Delete)
		// How provider calls, webhooks and polls go
		vcsConnections.GET("/:id/health", vcsConnectionHandler.GetHealth)
		vcsConnections.GET("/:id/poll-states", vcsConnectionHandler.ListPollStates)
		// Repository and branch listing
		vcsConnections.GET("/:id/repositories", vcsConnectionHandler.ListRepositories)
		// Project listing (Azure DevOps only; 501 for providers without a project layer)
		vcsConnections.GET("/:id/projects", vcsConnectionHandler.ListProjects)
		vcsConnections.GET("/:id/repositories/:owner/:repo/branches", vcsConnectionHandler.ListBranches)
		// File content retrieval
		vcsConnections.GET("/:id/repositories/:owner/:repo/contents/*path", vcsConnectionHandler.GetFileContent)
		// List YAML files
		vcsConnections.GET("/:id/repositories/:owner/:repo/yaml-files", vcsConnectionHandler.ListYamlFiles)
		// List inventory files (.ini, .yaml, .yml, .json)
		vcsConnections.GET("/:id/repositories/:owner/:repo/inventory-files", vcsConnectionHandler.ListInventoryFiles)
	}

	// Registry Publishing Routes (Authenticated)
	orgRegistry := v2.Group("/organizations/:name/registry")
	{
		modules := orgRegistry.Group("/modules")
		{
			modules.POST("", registryPublishingHandler.CreateModule)
			modules.GET("", registryPublishingHandler.ListModules)
			modules.DELETE("", registryPublishingHandler.DeleteAllModules)
			modules.GET("/:module_name/:provider", registryPublishingHandler.GetModule)
			modules.PATCH("/:module_name/:provider", registryPublishingHandler.UpdateModule)
			modules.DELETE("/:module_name/:provider", registryPublishingHandler.DeleteModule)
			modules.GET("/:module_name/:provider/versions", registryPublishingHandler.ListModuleVersions)
			modules.POST("/:module_name/:provider/versions", middleware.MaxBodyBytes(handlers.MaxModuleUploadBytes), registryPublishingHandler.PublishVersion)
			modules.DELETE("/:module_name/:provider/versions/:version", registryPublishingHandler.DeleteModuleVersion)
		}
	}

	// GitHub App Webhook (public endpoint - GitHub sends webhooks here)
	// This endpoint is outside the authenticated v2 group because GitHub needs to access it
	if githubAppManager != nil && githubAppManager.IsEnabled() {
		vcsWebhook := r.Group("/api/v2/vcs-connections/github")
		{
			// Get Ansible inventory repo for inventory sync
			ansibleInventoryRepoForWebhook := repository.NewAnsibleInventoryRepository(db)

			// Get Ansible playbook repo for playbook sync
			ansiblePlaybookRepoForWebhook := repository.NewAnsiblePlaybookRepository(db)

			// Initialize Ansible Redis queue for inventory sync (reuse same config as SetupAnsibleRoutes)
			//
			// Assign on success only: a nil *RedisQueue stored in a queue.Queue is
			// a typed-nil that passes != nil checks and panics on Enqueue.
			var ansibleQueueForWebhook queue.Queue
			if q, qErr := connectRedis(); qErr != nil {
				logger.Warnf("Failed to initialize Redis queue for inventory sync: %v", qErr)
			} else {
				ansibleQueueForWebhook = q
			}

			webhookEventRepoForHandler := repository.NewWebhookEventRepository(db)
			appHandler := handlers.NewVCSAppInstallationHandlerV2(
				vcsConnectionRepo,
				orgRepo,
				moduleRepo,
				workspaceRepo,
				runRepo,
				configVersionRepo,
				ansibleInventoryRepoForWebhook,
				ansiblePlaybookRepoForWebhook,
				webhookEventRepoForHandler,
				authService,
				rbacService,
				githubAppManager,
				azureDevOpsManager,
				vcsRegistry,
				registryPublishingHandler,
				storageClient,
				workItemService(db, ansibleQueueForWebhook),
			)
			appHandler.SetCaptureQueue(cfg.keyQueues.WebhookCaptures, cfg.keyQueues.WaitingDeliveries)
			appHandler.SetPolling(repository.NewVCSPollRepository(db), repository.NewVCSConnectionHealthRepository(db))
			// Push events also launch templates that opted into webhook launches
			appHandler.SetTemplateLauncher(
				repository.NewAnsibleJobTemplateRepository(db),
				newWebhookTemplateLaunchService(db, ansibleQueueForWebhook, vcsRegistry, vcsConnectionRepo),
			)
			// GitHub sends no delivery above 25 MB, so a larger body is refused before it is read
			// and before the signature check.
			vcsWebhook.POST("/webhook", middleware.MaxBodyBytes(maxGitHubWebhookBytes), appHandler.HandleInstallationWebhook)
		}
	}

	// VCS install routes (authenticated) - registered unconditionally so the handler
	// can return an actionable error when GitHub App is not configured, instead of a bare 404.
	// The Azure DevOps install route must also not depend on GitHub App status.
	{
		orgVCSConnections := v2.Group("/organizations/:name/vcs-connections")
		{
			// Get Ansible inventory repo for inventory sync
			ansibleInventoryRepoForInstall := repository.NewAnsibleInventoryRepository(db)

			// Get Ansible playbook repo for playbook sync
			ansiblePlaybookRepoForInstall := repository.NewAnsiblePlaybookRepository(db)

			// Initialize Ansible Redis queue for inventory sync (reuse same config)
			var ansibleQueueForInstall queue.Queue
			if q, qErr := connectRedis(); qErr != nil {
				logger.Warnf("Failed to initialize Redis queue for inventory sync: %v", qErr)
			} else {
				ansibleQueueForInstall = q
			}

			webhookEventRepoForInstall := repository.NewWebhookEventRepository(db)
			appHandler := handlers.NewVCSAppInstallationHandlerV2(
				vcsConnectionRepo,
				orgRepo,
				moduleRepo,
				workspaceRepo,
				runRepo,
				configVersionRepo,
				ansibleInventoryRepoForInstall,
				ansiblePlaybookRepoForInstall,
				webhookEventRepoForInstall,
				authService,
				rbacService,
				githubAppManager,
				azureDevOpsManager,
				vcsRegistry,
				registryPublishingHandler,
				storageClient,
				workItemService(db, ansibleQueueForInstall),
			)
			// The App's user authorization returns to the SPA's /vcs/github/authorized page.
			appHandler.SetAppURL(os.Getenv("STACKWEAVER_APP_URL"))
			appHandler.SetOrgResolver(orgResolver)
			orgVCSConnections.GET("/github/install", appHandler.InitiateInstallation)
			orgVCSConnections.GET("/github/installations/:installation_id/authorize", appHandler.AuthorizeInstallation)
			orgVCSConnections.POST("/github/installations/:installation_id", appHandler.CreateConnectionFromInstallation)

			// Azure DevOps OAuth2 installation flow (authenticated)
			orgVCSConnections.GET("/azure-devops/install", appHandler.InitiateAzureDevOpsInstallation)
			// The SPA posts this for the signed-in person after Microsoft returns them; the
			// organization is in the signed state, so the handler does the org enforcement.
			v2.POST("/vcs-connections/azure-devops/callback", appHandler.CompleteAzureDevOpsInstallation)
		}
	}

	// Azure DevOps service hook receiver (no user auth: the delivery carries its own credential)
	{
		adoWebhook := r.Group("/api/v2/vcs-connections/azure-devops")
		{
			// Reuse same repos/services from outer scope
			ansibleInventoryRepoForADO := repository.NewAnsibleInventoryRepository(db)
			ansiblePlaybookRepoForADO := repository.NewAnsiblePlaybookRepository(db)
			webhookEventRepoForADO := repository.NewWebhookEventRepository(db)

			// Assign on success only: a nil *RedisQueue stored in a queue.Queue is
			// a typed-nil that passes != nil checks and panics on Enqueue.
			var ansibleQueueForADO queue.Queue
			if q, adoQueueErr := connectRedis(); adoQueueErr != nil {
				logger.Warnf("Failed to initialize Redis queue for ADO webhook: %v", adoQueueErr)
			} else {
				ansibleQueueForADO = q
			}

			adoHandler := handlers.NewVCSAppInstallationHandlerV2(
				vcsConnectionRepo,
				orgRepo,
				moduleRepo,
				workspaceRepo,
				runRepo,
				configVersionRepo,
				ansibleInventoryRepoForADO,
				ansiblePlaybookRepoForADO,
				webhookEventRepoForADO,
				authService,
				rbacService,
				githubAppManager,
				azureDevOpsManager,
				vcsRegistry,
				registryPublishingHandler,
				storageClient,
				workItemService(db, ansibleQueueForADO),
			)
			adoHandler.SetCaptureQueue(cfg.keyQueues.WebhookCaptures, cfg.keyQueues.WaitingDeliveries)
			adoHandler.SetPolling(repository.NewVCSPollRepository(db), repository.NewVCSConnectionHealthRepository(db))
			// Push events also launch templates that opted into webhook launches
			adoHandler.SetTemplateLauncher(
				repository.NewAnsibleJobTemplateRepository(db),
				newWebhookTemplateLaunchService(db, ansibleQueueForADO, vcsRegistry, vcsConnectionRepo),
			)

			// Service Hook receiver (Azure DevOps sends push/PR events here)
			adoWebhook.POST("/webhook", middleware.MaxBodyBytes(maxAzureDevOpsWebhookBytes), adoHandler.HandleAzureDevOpsWebhook)
		}
	}

	// Registry Routes (Public - No Auth Required for Terraform CLI)
	// These endpoints are outside the authenticated v2 group
	moduleService := registry.NewModuleService(moduleRepo, moduleVersionRepo, moduleDownloadRepo, orgRepo, storageClient)
	moduleHandler := handlers.NewRegistryModuleHandler(moduleService, authService, orgRepo, orgResolver)

	// Initialize provider repositories and services
	providerRepo := repository.NewProviderRepository(db)
	providerVersionRepo := repository.NewProviderVersionRepository(db)
	providerPlatformRepo := repository.NewProviderPlatformRepository(db)
	providerDownloadRepo := repository.NewProviderDownloadRepository(db)
	providerService := registry.NewProviderService(providerRepo, providerVersionRepo, providerPlatformRepo, providerDownloadRepo, orgRepo, storageClient)

	// GPG Key Repository and Handler (declared before the provider handlers, which need the repo
	// to advertise signing keys and validate publish requests).
	gpgKeyRepo := repository.NewGPGKeyRepository(db)
	gpgKeyHandler := handlers.NewGPGKeyHandler(gpgKeyRepo, orgRepo, authService, rbacService, orgResolver)

	// v1 provider-install protocol handler (public download/discovery + signed SHA256SUMS streaming).
	// authService + orgRepo let it gate PRIVATE providers on org membership (AUD-123).
	providerHandler := handlers.NewRegistryProviderHandler(providerService, gpgKeyRepo, authService, orgRepo, storageClient, orgResolver)
	providerHandler.SetPublicURL(os.Getenv("STACKWEAVER_PUBLIC_URL"))

	// AUD-147: sign short-TTL provider-artifact capability URLs so `terraform init` can fetch a
	// private provider's binary/SHA256SUMS/.sig (Terraform sends no credentials to those URLs, which
	// AUD-123 gated on membership). Prefer the deployment's ENCRYPTION_KEY (stable across restarts and
	// instances, like the AUD-045 log token); fall back to an ephemeral per-process key when unset so
	// the capability URLs still work in dev.
	if artifactKey := encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY")); len(artifactKey) > 0 {
		handlers.SetArtifactTokenSecret(artifactKey)
	} else {
		ephemeral := make([]byte, 32)
		if _, err := rand.Read(ephemeral); err != nil {
			logger.Warnf("registry: could not generate an ephemeral artifact-URL signing key: %v", err)
		} else {
			handlers.SetArtifactTokenSecret(ephemeral)
			logger.Warnf("registry: ENCRYPTION_KEY unset - signing provider-artifact capability URLs with an ephemeral per-process key (set ENCRYPTION_KEY for stability across restarts/instances)")
		}
	}

	// tfe_registry_provider resource CRUD (go-tfe registry-providers surface).
	providerResourceHandler := handlers.NewRegistryProviderResourceHandler(providerRepo, providerVersionRepo, orgRepo, authService, rbacService)

	// Provider Publishing Handler (version/platform uploads with publisher-signed SHA256SUMS)
	providerPublishingHandler := handlers.NewRegistryProviderPublishingHandler(
		providerRepo,
		providerVersionRepo,
		orgRepo,
		gpgKeyRepo,
		authService,
		rbacService,
		storageClient,
	)

	providerPublishingHandler.SetRegistryPublishLimiter(cfg.registryPublishLimiter)

	// Module Registry (v1) - Public endpoints
	registryV1Modules := r.Group("/v1/modules")
	{
		registryV1Modules.GET("", moduleHandler.ListModules)
		registryV1Modules.GET("/search", moduleHandler.SearchModules)
		registryV1Modules.GET("/:namespace", moduleHandler.ListModules)
		registryV1Modules.GET("/:namespace/:name/:provider/versions", moduleHandler.GetModuleVersions)
		registryV1Modules.GET("/:namespace/:name/:provider", moduleHandler.GetModule)
		registryV1Modules.GET("/:namespace/:name/:provider/:version", moduleHandler.GetModuleVersion)
		registryV1Modules.GET("/:namespace/:name/:provider/:version/download", moduleHandler.DownloadModule)
		registryV1Modules.GET("/:namespace/:name/:provider/:version/archive.tar.gz", moduleHandler.DownloadModuleArchive)
		registryV1Modules.GET("/:namespace/:name/:provider/download", moduleHandler.DownloadModule)
	}

	// Provider Registry (v1) - Public endpoints
	registryV1Providers := r.Group("/v1/providers")
	{
		registryV1Providers.GET("", providerHandler.ListProviders)
		registryV1Providers.GET("/search", providerHandler.SearchProviders)
		registryV1Providers.GET("/:namespace", providerHandler.ListProviders)
		registryV1Providers.GET("/:namespace/:name/versions", providerHandler.GetProviderVersions)
		registryV1Providers.GET("/:namespace/:name", providerHandler.GetProvider)
		registryV1Providers.GET("/:namespace/:name/:version", providerHandler.GetProviderVersion)
		registryV1Providers.GET("/:namespace/:name/:version/download/:os/:arch", providerHandler.DownloadProvider)
		registryV1Providers.GET("/:namespace/:name/download/:os/:arch", providerHandler.DownloadProvider)
		// Terraform provider-install byte streams (referenced by the download JSON above).
		registryV1Providers.GET("/:namespace/:name/:version/binary/:os/:arch", providerHandler.DownloadBinary)
		registryV1Providers.GET("/:namespace/:name/:version/sha256sums", providerHandler.DownloadShasums)
		registryV1Providers.GET("/:namespace/:name/:version/sha256sums.sig", providerHandler.DownloadShasumsSig)
	}

	// Module Registry (v2) - Metrics endpoints
	registryV2Modules := r.Group("/v2/modules")
	{
		registryV2Modules.GET("/:namespace/:name/:provider/downloads/summary", moduleHandler.GetModuleDownloadsSummary)
	}

	// Provider Registry (v2) - Metrics endpoints
	registryV2Providers := r.Group("/v2/providers")
	{
		registryV2Providers.GET("/:namespace/:name/downloads/summary", providerHandler.GetProviderDownloadsSummary)
	}

	// tfe_registry_provider resource CRUD (Authenticated) - go-tfe registry-providers surface.
	// List/Create on the org collection; Read/Delete by the composite :registry_name/:namespace/:name;
	// version/platform publishing hangs off the composite provider address.
	registryStorageHandler := handlers.NewRegistryStorageHandler(orgRepo, authService, rbacService)
	v2.GET("/organizations/:name/registry/storage", registryStorageHandler.Show)
	orgRegistryProviders := v2.Group("/organizations/:name/registry-providers")
	{
		orgRegistryProviders.POST("", providerResourceHandler.CreateProvider)
		orgRegistryProviders.GET("", providerResourceHandler.ListProviders)
		orgRegistryProviders.GET("/:registry_name/:namespace/:provider_name", providerResourceHandler.GetProvider)
		orgRegistryProviders.DELETE("/:registry_name/:namespace/:provider_name", providerResourceHandler.DeleteProvider)
		orgRegistryProviders.GET("/:registry_name/:namespace/:provider_name/versions", providerResourceHandler.ListProviderVersions)
		orgRegistryProviders.DELETE("/:registry_name/:namespace/:provider_name/versions/:version", providerResourceHandler.DeleteProviderVersion)
		orgRegistryProviders.POST("/:registry_name/:namespace/:provider_name/versions/:version/platforms", middleware.MaxBodyBytes(handlers.MaxProviderUploadBytes), providerPublishingHandler.PublishProviderPlatform)
	}
	// go-tfe read/delete-by-id form.
	registryProvidersByID := v2.Group("/registry-providers")
	{
		registryProvidersByID.GET("/:id", providerResourceHandler.GetProviderByID)
		registryProvidersByID.DELETE("/:id", providerResourceHandler.DeleteProviderByID)
	}

	// GPG Key Management Routes (Authenticated) - TFE-compatible private-registry paths.
	// go-tfe hardcodes /api/registry/{registry}/v2/gpg-keys (registry is always "private";
	// namespace is the org name), so these live on the engine root rather than under /api/v2.
	registryGPGKeys := r.Group("/api/registry/:registry/v2/gpg-keys")
	registryGPGKeys.Use(middleware.AuthMiddleware(authService))
	{
		registryGPGKeys.POST("", gpgKeyHandler.CreateGPGKey)
		registryGPGKeys.GET("", gpgKeyHandler.ListGPGKeys)
		registryGPGKeys.GET("/:namespace/:key_id", gpgKeyHandler.GetGPGKey)
		registryGPGKeys.PATCH("/:namespace/:key_id", gpgKeyHandler.UpdateGPGKey)
		registryGPGKeys.DELETE("/:namespace/:key_id", gpgKeyHandler.DeleteGPGKey)
	}

	// Activity/Audit Log Routes (activityService already created above)
	activityHandler := handlers.NewActivityHandlerV2(activityService, authService, orgRepo, workspaceRepo, projectRepo, orgResolver, rbacService)

	activities := v2.Group("/activities")
	{
		activities.GET("", activityHandler.ListActivities)
		activities.GET("/recent", activityHandler.GetRecentActivities)
	}

	// ==========================================
	// Dashboard Routes
	// ==========================================
	// Initialize Ansible repositories for dashboard (needed for stats)
	ansibleInventoryRepo := repository.NewAnsibleInventoryRepository(db)
	ansiblePlaybookRepo := repository.NewAnsiblePlaybookRepository(db)
	// Playbook snapshot readers use the attached store.
	if storageClient != nil {
		ansiblePlaybookRepo.SetStorage(storageClient)
	}
	ansibleJobTemplateRepo := repository.NewAnsibleJobTemplateRepository(db)
	ansibleJobRepo := repository.NewAnsibleJobRepository(db)
	ansibleCredentialRepo := repository.NewAnsibleCredentialRepository(db)

	// Dashboard handler. Reads through a purpose-built cross-organization repository rather than the
	// per-resource ones: the dashboard asks every question for every organization at once, which
	// per-organization repositories can only answer with N queries per metric.
	dashboardHandler := handlers.NewDashboardHandler(
		orgRepo,
		repository.NewDashboardRepository(db),
		authService,
		rbacService,
		workspaceRepo,
		projectRepo,
		orgResolver,
	)

	dashboard := v2.Group("/dashboard")
	{
		dashboard.GET("/stats", dashboardHandler.GetStats)
		dashboard.GET("/operations", dashboardHandler.GetOperations)
	}

	// Usage & Analytics: one aggregated payload per organization, replacing the per-workspace fetch
	// cascade the page used to run in the browser.
	analyticsHandler := handlers.NewAnalyticsHandler(
		orgRepo,
		projectRepo,
		workspaceRepo,
		runRepo,
		ansibleJobRepo,
		ansiblePlaybookRepo,
		ansibleJobTemplateRepo,
		ansibleInventoryRepo,
		auditLogRepo,
		authService,
		rbacService,
	)
	v2.GET("/organizations/:name/analytics", analyticsHandler.GetOrganizationAnalytics)
	v2.GET("/organizations/:name/analytics/executions", analyticsHandler.GetOrganizationExecutions)
	v2.GET("/organizations/:name/usage", usageHandler.Get)

	// ==========================================
	// Ansible Routes Setup
	// ==========================================

	// Initialize Redis queue for Ansible jobs. When Redis is unavailable the services get no queue
	// at all: a nil *queue.RedisQueue in the interface would read as present and panic on use.
	var ansibleRedisQueue queue.Queue
	if rq, qErr := connectRedis(); qErr != nil {
		logger.Warnf("Failed to initialize Redis queue for Ansible: %v (launcher wakeups will be skipped)", qErr)
	} else {
		ansibleRedisQueue = rq
	}

	// Get encryption key for Ansible credentials. Fails loud on a missing/insecure
	// key (AUD-013); DEV_INSECURE_KEY=1 is the local-dev escape hatch.
	encryptionKeyBytes := encryptionkey.Resolve(encryptionkey.AnsibleKey(os.Getenv))

	// Setup Ansible routes
	ansibleServices := SetupAnsibleRoutes(
		v2,
		db,
		ansibleInventoryRepo,
		ansiblePlaybookRepo,
		ansibleJobTemplateRepo,
		ansibleJobRepo,
		ansibleCredentialRepo,
		projectRepo,
		orgRepo,
		authService,
		rbacService,
		ansibleRedisQueue,
		encryptionKeyBytes,
		vcsRegistry,
		vcsConnectionRepo,
		cfg.keyQueues.InventoryDeletes,
	)

	// Initialize Ansible Workflow repository and routes
	ansibleWorkflowRepo := repository.NewAnsibleWorkflowRepository(db)
	SetupAnsibleWorkflowRoutes(
		v2,
		ansibleWorkflowRepo,
		orgRepo,
		projectRepo,
		authService,
		rbacService,
		ansibleServices.WorkflowEngine,
	)

	// Provisioning callbacks: public, key-authenticated endpoint a provisioned
	// host calls to request its own configuration. Registered on the root
	// router (outside the auth middleware), like the VCS webhooks.
	provisioningCallbackHandler := ansibleHandlers.NewProvisioningCallbackHandler(
		repository.NewAnsibleJobTemplateRepository(db),
		ansibleServices.JobService,
	)
	// The body is one short key, so anything past 64 KiB is refused before it is read.
	r.POST("/api/v2/ansible/job-templates/:id/callback", middleware.MaxBodyBytes(64<<10), provisioningCallbackHandler.Handle)

	// ==========================================
	// Runner Agent API (for self-hosted runners)
	// ==========================================
	// These endpoints are used by runner agents to register, heartbeat, and report job status.
	// They use API key authentication (same as the rest of v2).
	// Reference: SELF_HOSTED_RUNNERS_DESIGN.md
	// Initialize ansible config repo (not already created above)
	ansibleConfigRepo := repository.NewAnsibleConfigRepository(db)

	// Use the same encryption key as Ansible credentials so we can decrypt for self-hosted runner artifacts
	var runnerCryptoSvc *crypto.CryptoService
	if len(encryptionKeyBytes) > 0 {
		runnerCryptoSvc, _ = crypto.NewCryptoService(encryptionKeyBytes)
	}

	// Initialize inventory service for generating proper Ansible inventory content
	runnerInventoryService := ansible.NewInventoryService(ansibleInventoryRepo, orgRepo)

	runnerAgentHandler := handlers.NewRunnerAgentHandlerWithRepos(
		runnerRepo, runnerJobExecRepo, agentPoolRepo, tokenAPIKeyService,
		ansibleJobRepo, ansiblePlaybookRepo, ansibleInventoryRepo,
		ansibleCredentialRepo, ansibleConfigRepo, runnerInventoryService, vcsRegistry, runnerCryptoSvc,
		variableService, storageClient, db,
	)
	runnerAgentHandler.SetRBACService(rbacService)
	runnerAgentHandler.SetReportQueue(cfg.keyQueues.JobReports)
	runnerAgentHandler.SetMetrics(cfg.metrics)
	runnerAgentHandler.SetWorkItems(ansible.NewWorkItemRuntime(db, runnerInventoryService, ansibleServices.InventorySources))
	runnerAgentHandler.SetHeldJobReleaser(ansibleServices.JobService)
	// A module version from a tag is captured by a module_tag_snapshot work item and published
	// from the snapshot it uploads (#938).
	registryPublishingHandler.SetWorkItems(ansibleServices.WorkItems)
	runnerAgentHandler.SetModulePublisher(modulePublisher)
	runnerAgentHandler.SetRegistryPublishLimiter(cfg.registryPublishLimiter)

	// Wire OIDC workload identity services for self-hosted runners
	// This allows the artifacts endpoint to generate OIDC tokens for runners
	{
		issuerURL := os.Getenv("OIDC_ISSUER_URL")
		if issuerURL == "" {
			issuerURL = os.Getenv("API_URL")
		}
		if issuerURL == "" {
			issuerURL = "http://localhost:8022"
		}
		oidcTokenService := oidc.NewTokenService(oidcSigningKey, issuerURL)
		runnerAgentHandler.SetOIDCServices(azureOIDCRepo, awsOIDCRepo, gcpOIDCRepo, vaultOIDCRepo, oidcTokenService)
	}

	// Route self-hosted-runner state reads/writes through the encryption-at-rest chokepoint (#95).
	runnerAgentHandler.SetStateService(stateService)
	// AUD-028: stream agent job output through the shared Redis log buffer (O(1) APPEND) when
	// available, copied to MinIO once at completion, instead of the O(n²) object-storage append.
	runnerAgentHandler.SetLogBuffer(logBufferService)
	// The platform's private module registry, addressed by the API's public host: a job token's
	// artifacts carry a per-job token for it (#933, D2).
	if host := registryHostFromEnv(); host != "" {
		runnerAgentHandler.SetRegistryHost(host)
	}
	// The deployment's mirror, proxy and CA block, served to every job (#933, D2).
	runnerAgentHandler.SetMirror(settings.DeploymentMirror())
	runnerAgentHandler.SetPublicationCapacity(cfg.publicationCapacity)
	runnerAgentHandler.SetMutationAdmissionAuthority(cfg.mutationAuthority)
	// images.allowed_registries, checked at job start as it is when a run image is saved (#933, D6).
	runnerAgentHandler.SetAllowedRegistries(settings.AllowedRegistries(os.Getenv))
	// The per-organization caches stay under their cache_size_limit (#933, D7, AC36). Every API
	// replica sweeps; a sweep that races another deletes nothing twice. A router built without a
	// database, as some tests build one, starts no sweep.
	sweeps := storageClient != nil && db != nil
	if sweeps {
		ansible.StartPlaybookSnapshotCleanup(context.Background(), db, storageClient)
	}
	// A run log that its completion did not archive is archived here. Every API replica sweeps: two
	// that copy one log write the same bytes.
	if sweeps && logBufferService != nil {
		(&logarchive.Sweeper{DB: db, Logs: logBufferService, Store: storageClient}).Start(context.Background())
	}
	if sweeps && os.Getenv("CACHE_JANITOR") != "off" {
		(&cachejanitor.Janitor{DB: db, Store: storageClient, DefaultLimit: settings.DeploymentCacheSizeLimit(os.Getenv), PromotionRetention: 7 * 24 * time.Hour}).Start(context.Background(), time.Hour)
	}
	// The long-poll heartbeat, woken across replicas through Redis (#933, D3, D10).
	if redisLogQueue != nil {
		hub := wakeup.NewHub(redisLogQueue.Client())
		hub.Start(context.Background())
		runnerAgentHandler.SetWakeup(hub, redisLogQueue.Client(), longPollMaxFromEnv())
	}

	runnerAgent := v2.Group("/runner")
	runnerRateLimit := middleware.RunnerPrincipalRateLimit(middleware.RunnerRateBudgetsFromEnv())
	{
		// Registration bootstraps the runner identity, so it stays on the org-scoped
		// runner:register key path (the runner has no per-runner token yet).
		runnerAgent.POST("/register", runnerRateLimit, runnerAgentHandler.Register)

		// AUD-001: every other runner control-plane route requires a runner-scoped
		// token (minted at registration). RunnerAuth authenticates the caller as one
		// specific runner and rejects JWT/browser identities outright; the handlers
		// then bind each job to that runner's org/pool/assignment. Registered after
		// /register so the middleware does not apply to it.
		runnerAuthed := runnerAgent.Group("")
		runnerAuthed.Use(middleware.RunnerAuth(runnerRepo, &middleware.LauncherTrust{Permissions: rbacService}), runnerRateLimit)
		{
			// A job token (#933, D1) reaches one job's data and nothing that acts for the runner.
			runnerAuthed.POST("/heartbeat", middleware.RequireRunnerToken(), middleware.RequireJobTokenLauncher(), runnerAgentHandler.Heartbeat)
			runnerAuthed.GET("/queue-depth", middleware.RequireRunnerToken(), runnerAgentHandler.HostedQueueDepth)
			runnerAuthed.POST("/deregister", middleware.RequireRunnerToken(), runnerAgentHandler.Deregister)
			// The runner's own token asks for its drain, as SIGTERM would (#933, D11).
			runnerAuthed.POST("/drain", middleware.RequireRunnerToken(), runnerAgentHandler.Drain)
			runnerAuthed.POST("/jobs/:id/start", middleware.RequireRunnerToken(), middleware.RequireJobTokenLauncher(), runnerAgentHandler.JobStart)
			runnerAuthed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), middleware.RequireJobTokenLauncher(), runnerAgentHandler.JobToken)
			runnerAuthed.POST("/jobs/:id/output", runnerAgentHandler.JobOutput)
			// Playbook-preparation events (Galaxy install, source banner). The body is
			// capped so a runner cannot push arbitrarily large stdout/stderr into the
			// events table.
			runnerAuthed.POST("/jobs/:id/events", middleware.MaxBodyBytes(1<<20), runnerAgentHandler.JobEvents)
			// JobComplete admits only bound failed-start reports from launcher keys.
			// A plan's JSON, of up to 128 MiB, comes with its completion, and escaping makes it larger.
			runnerAuthed.POST("/jobs/:id/complete", middleware.MaxBodyBytes(maxJobCompleteBytes), runnerAgentHandler.JobComplete)
			runnerAuthed.POST("/jobs/:id/state", middleware.JobData(), runnerAgentHandler.UploadState)
			runnerAuthed.POST("/jobs/:id/kept-state", middleware.JobData(), runnerAgentHandler.KeepState)
			// Git credentials for private module sources during tofu init (#1384); DELETE closes the window.
			runnerAuthed.POST("/jobs/:id/git-credential", middleware.JobData(), middleware.MaxBodyBytes(16<<10), runnerAgentHandler.GitCredential)
			runnerAuthed.DELETE("/jobs/:id/git-credential", middleware.JobData(), runnerAgentHandler.CloseGitCredentialWindow)
			// The token of one submodule's repository, for the capture that clones it (#1628).
			runnerAuthed.POST("/work-items/:id/submodule-tokens", middleware.JobData(), middleware.MaxBodyBytes(16<<10), runnerAgentHandler.SubmoduleToken)
			runnerAuthed.POST("/jobs/:id/admit-mutation", middleware.JobData(), middleware.MaxBodyBytes(runnercontract.MaxMutationAdmissionBodyBytes), runnerAgentHandler.AdmitMutation)
			runnerAuthed.POST("/jobs/:id/reattach", middleware.RequireRunnerToken(), middleware.MaxBodyBytes(runnercontract.MaxMutationIsolationBodyBytes), runnerAgentHandler.ReattachMutation)
			runnerAuthed.POST("/jobs/:id/settle-failure", middleware.RequireRunnerToken(), middleware.MaxBodyBytes(runnercontract.MaxMutationIsolationBodyBytes), runnerAgentHandler.SettleMutationFailure)
			// The saved plan of a run's plan phase, applied as is by its apply phase (#933, D2).
			runnerAuthed.POST("/jobs/:id/plan", middleware.JobData(), runnerAgentHandler.UploadPlan)
			runnerAuthed.GET("/jobs/:id/plan", middleware.JobData(), runnerAgentHandler.DownloadPlan)
			// The modules a plan phase installed, bound to its saved plan for guarded apply (#1384).
			runnerAuthed.POST("/jobs/:id/plan-modules", middleware.JobData(), runnerAgentHandler.UploadPlanModules)
			runnerAuthed.GET("/jobs/:id/plan-modules", middleware.JobData(), runnerAgentHandler.DownloadPlanModules)
			// Large artifacts use claim-scoped replay with validators or legacy one-fetch delivery.
			runnerAuthed.GET("/jobs/:id/blob/*name", middleware.JobData(), runnerAgentHandler.GetJobBlob)
			runnerAuthed.GET("/jobs/:id/artifacts", middleware.JobData(), runnerAgentHandler.GetJobArtifacts)
			// The cached snapshot of the job's playbook, streamed from object storage.
			runnerAuthed.GET("/jobs/:id/playbook-snapshot", middleware.JobData(), runnerAgentHandler.GetPlaybookSnapshot)
			// The snapshot a playbook_snapshot work item captured (#933, D2, decision 18).
			runnerAuthed.POST("/jobs/:id/snapshot", middleware.JobData(), runnerAgentHandler.UploadSnapshot)
			runnerAuthed.GET("/jobs/:id/status", runnerAgentHandler.GetJobStatus)
			// The per-organization cache (#933, D7): a launcher reads entries into its node-local copy
			// and its populator writes verified ones; a job token reaches neither route, and reads its
			// own organization's entries through its blob route.
			runnerAuthed.GET("/cache/:kind/:sha256", middleware.RequireRunnerToken(), runnerAgentHandler.GetCacheEntry)
			runnerAuthed.PUT("/cache/:kind/:sha256", middleware.RequireRunnerToken(), runnerAgentHandler.PutCacheEntry)
			runnerAuthed.POST("/cache/promotions/:id/drop", middleware.RequireRunnerToken(), middleware.MaxBodyBytes(64<<10), runnerAgentHandler.DropCachePromotion)
			// A run image's registry credential, for the launcher's pull and never a job (#933, D6).
			runnerAuthed.GET("/jobs/:id/pull-credential", middleware.RequireRunnerToken(), runnerAgentHandler.GetJobPullCredential)
		}
	}

	// Zitadel Actions V2 Webhooks (unauthenticated - Zitadel calls these directly)
	// The two actions behind them are retired: groups reach team sync from the identity provider's
	// answer at the identity provider check. The routes stay for a Zitadel that still calls them,
	// verify the HMAC signature as before, and change nothing.
	// See: https://zitadel.com/docs/guides/integrate/actions/usage
	//
	// Round 26 Wave 9 (CRIT-1): MaxBodyBytes(64KiB) is REQUIRED here.
	// `HandleIDPSync` and `HandleComplementToken` both call
	// `io.ReadAll(c.Request.Body)` BEFORE signature verification, so an
	// unauthenticated attacker streaming a multi-GB body can OOM the API
	// regardless of the HMAC gate. The Wave 1 body cap was wired only on
	// `/auth/*` and missed this surface - closes the gap.
	zitadelWebhookHandler := handlers.NewZitadelWebhookHandler()
	zitadelActions := r.Group("/api/v2/zitadel/actions")
	zitadelActions.Use(middleware.MaxBodyBytes(64 * 1024))
	{
		// Response webhook for RetrieveIdentityProviderIntent: returns the response unchanged.
		zitadelActions.POST("/idp-sync", zitadelWebhookHandler.HandleIDPSync)

		// Function webhook for preaccesstoken: adds no claim.
		zitadelActions.POST("/complement-token", zitadelWebhookHandler.HandleComplementToken)
	}
	return ansibleServices
}

// ansibleEncryptionKeyBytes derives the 32-byte AES key from
// ANSIBLE_ENCRYPTION_KEY / ENCRYPTION_KEY, failing loud on a missing/insecure
// key (AUD-013) unless DEV_INSECURE_KEY=1 is set.
func ansibleEncryptionKeyBytes() []byte {
	return encryptionkey.Resolve(encryptionkey.AnsibleKey(os.Getenv))
}

// newWebhookTemplateLaunchService builds the job service used by VCS push
// webhooks to launch templates with launch_on_webhook: full variable-set
// merging, update-on-launch gating, and server-side clone-URL resolution -
// identical semantics to UI launches.
func newWebhookTemplateLaunchService(db *gorm.DB, q queue.Queue, vcsRegistry *vcs.ProviderRegistry, vcsConnectionRepo *repository.VCSConnectionRepository) *ansible.JobService {
	encryptionKey := ansibleEncryptionKeyBytes()
	variableService := variable.NewServiceWithTemplateVariables(
		repository.NewVariableRepository(db),
		repository.NewVariableSetRepository(db),
		repository.NewWorkspaceRepository(db),
		repository.NewAnsibleJobTemplateVariableRepository(db),
		encryptionKey,
	)
	jobService := ansible.NewJobServiceWithVariables(
		repository.NewAnsibleJobRepository(db),
		repository.NewAnsiblePlaybookRepository(db),
		repository.NewAnsibleInventoryRepository(db),
		repository.NewAnsibleJobTemplateRepository(db),
		repository.NewProjectRepository(db),
		variableService,
		q,
	)
	jobService.SetAllowedRegistries(settings.AllowedRegistries(os.Getenv))
	jobService.SetInventorySourceRepo(repository.NewAnsibleInventorySourceRepository(db))
	jobService.SetWorkItems(workItemService(db, q))
	return jobService
}

// workItemService builds the service the sync work items are created through (#933, D2), waking
// launchers through q's Redis client when q is a Redis queue.
func workItemService(db *gorm.DB, q queue.Queue) *ansible.WorkItemService {
	var rdb *redis.Client
	if rq, ok := q.(*queue.RedisQueue); ok && rq != nil {
		rdb = rq.Client()
	}
	return ansible.NewWorkItemService(db, rdb)
}

// longPollMaxFromEnv caps a launcher heartbeat's wait: RUNNER_LONG_POLL_MAX_SECONDS, below the
// idle timeout of every proxy between the launchers and the API; unset means the handler's default.
func longPollMaxFromEnv() time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("RUNNER_LONG_POLL_MAX_SECONDS"))); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return 0
}

// registryHostFromEnv is the host module sources name the platform's private registry by.
func registryHostFromEnv() string { return registryHostFrom(os.Getenv) }

// registryHostFrom reads the registry host: STACKWEAVER_REGISTRY_HOST (a host or a URL), which the
// chart sets from the API's public URL, else the host of STACKWEAVER_PUBLIC_URL or API_URL, else
// that of STACKWEAVER_APP_URL, where a single-origin install serves the registry beside the SPA.
// A job's registry token is minted for this host (#933, D2); with none, jobs get no token.
func registryHostFrom(getenv func(string) string) string {
	if v := strings.TrimSpace(getenv("STACKWEAVER_REGISTRY_HOST")); v != "" {
		if !strings.Contains(v, "://") {
			return strings.TrimSuffix(v, "/")
		}
		if u, err := url.Parse(v); err == nil && u.Host != "" {
			return u.Host
		}
	}
	for _, name := range []string{"STACKWEAVER_PUBLIC_URL", "API_URL", "STACKWEAVER_APP_URL"} {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			if u, err := url.Parse(v); err == nil && u.Host != "" {
				return u.Host
			}
		}
	}
	return ""
}
