// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/health"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	v2handlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/response"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/profile"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/sessions"
	"github.com/michielvha/stackweaver/backend/internal/services/totp"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// SetupRoutes builds the API's router. probe is the database connection /readyz pings, which nothing
// else gets; nil makes readiness fail. redisQueue is the client the API's Redis startup wait
// verified, which serves the terraform login exchange; nil registers no exchange route. redisConfig
// is the configuration the API prepared at startup, from which the other Redis consumers build their
// clients.
func SetupRoutes(
	db *gorm.DB,
	probe health.Pinger,
	redisQueue *queue.RedisQueue,
	redisConfig queue.Prepared,
	authService *auth.Service,
	totpService *totp.Service,
	profileService *profile.Service,
	sessionsService *sessions.Service,
	apiKeyService *apikey.Service,
	githubAppManager *vcs.GitHubAppManager,
	authProxy *v2handlers.AuthProxy,
	signingKeys crypto.SigningKeys,
	v2opts ...v2routes.Option,
) (*gin.Engine, *v2routes.AnsibleRouteServices) {
	if probe == nil {
		probe = failingPinger{err: errNoProbe}
	}
	origins := middleware.OriginPolicyFromEnv()
	if authService != nil {
		authService.SetSessionRequestCheck(origins.CheckBrowserRequest)
	}
	r := newBaseRouter(baseRouterConfig{
		Origins:   origins,
		Limiter:   middleware.NewIPRateLimiter(rateLimitFromEnv("RATE_LIMIT", 100, 200)),
		Readiness: probe,
	})

	// ==========================================
	// Terraform CLI login (login.v1) - OAuth2 authorization-code + PKCE.
	// Registered on the ROOT router (not the /api/v2 group) so it bypasses the
	// org-resolution wall: the flow is org-agnostic and mints a user-bound
	// token. MintCode is Bearer-authed (the SPA session); Token is public (the
	// CLI has no session yet - PKCE + the one-time code are the authentication).
	// ==========================================
	setupOAuthLoginRoutes(r, redisQueue, authService, apiKeyService, os.Getenv("ENCRYPTION_KEY"), signingKeys)

	// ==========================================
	// Auth Proxy Routes (unauthenticated - login flow, /auth/* at root per DR-5)
	// These routes proxy requests to Zitadel for the custom login UI.
	// NOT under /api/v2/* - responses use Zitadel's v2 API shape, not JSON:API.
	// ==========================================
	if authProxy != nil {
		setupAuthProxyRoutes(r, authProxy, origins)
	}

	// Setup v2 API routes
	ansibleServices := v2routes.SetupV2Routes(r, db, authService, githubAppManager, append([]v2routes.Option{
		v2routes.WithProfileService(profileService),
		v2routes.WithRedisConfig(redisConfig),
		v2routes.WithEncryptionSigningKeys(signingKeys),
	}, v2opts...)...)

	// Settings endpoints (v2). This is the signed-in person's own account: every handler below
	// acts on whoever AuthMiddleware resolved, and a token resolves to its owner with none of
	// its own limits. The group sits outside the org wall, so InteractiveOnly is what keeps a
	// token from minting itself wider keys here.
	settings := r.Group("/api/v2/settings")
	settings.Use(middleware.AuthMiddleware(authService), middleware.InteractiveOnly())
	{
		// 2FA Settings (only if TOTP service is available)
		if totpService != nil {
			totpHandler := handlers.NewTOTPHandler(totpService, authService)
			twoFA := settings.Group("/2fa")
			{
				twoFA.GET("/status", totpHandler.GetTOTPStatus)
				twoFA.POST("/start", totpHandler.StartTOTPRegistration)
				twoFA.POST("/verify", totpHandler.VerifyTOTP)
				twoFA.DELETE("", totpHandler.RemoveTOTP)
			}
			settings.POST("/password", totpHandler.ChangePassword)
			settings.GET("/mfa-devices", totpHandler.ListMFADevices)
		}

		// The profile is part of the account: GET /api/v2/account/details and
		// PATCH /api/v2/account/update on the v2 router.

		// Sessions Settings (only if sessions service is available)
		if sessionsService != nil {
			sessionsHandler := handlers.NewSessionsHandler(sessionsService, authService, repository.NewBrowserSessionRepository(db))
			settings.GET("/sessions", sessionsHandler.ListSessions)
			settings.DELETE("/sessions/:sessionId", sessionsHandler.RevokeSession)
		}

		// API Keys Settings
		if apiKeyService != nil {
			orgRepo := repository.NewOrganizationRepository(db)
			rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))
			apiKeyHandler := handlers.NewAPIKeyHandler(apiKeyService, authService, svcaudit.New(db), rbacService)
			settings.GET("/api-keys", apiKeyHandler.ListAPIKeys)
			settings.POST("/api-keys", apiKeyHandler.CreateAPIKey)
			settings.DELETE("/api-keys/:id", apiKeyHandler.DeleteAPIKey)
		}
	}

	return r, ansibleServices
}

// setupOAuthLoginRoutes wires the Terraform CLI login.v1 endpoints on redisQueue, the client the
// API's Redis startup wait verified, which holds the short-lived one-time authorization codes. With
// no client the feature is disabled (discovery still advertises login.v1, but no exchange endpoint
// is registered) rather than blocking startup - mirroring how log streaming degrades. A client that
// later loses its connection reconnects. A code is signed with the installation's active key.
func setupOAuthLoginRoutes(r *gin.Engine, redisQueue *queue.RedisQueue, authService *auth.Service, apiKeyService *apikey.Service, encryptionKey string, signingKeys crypto.SigningKeys) {
	if redisQueue == nil {
		logger.Warn("Redis was not reachable at startup: terraform login (login.v1) is disabled until the API restarts")
		return
	}

	var fixedKey []byte
	if signingKeys == nil {
		fixedKey = encryptionkey.Resolve(encryptionKey)
	}
	oauthHandler := v2handlers.NewOAuthLoginHandler(apiKeyService, authService, redisQueue.Client(), fixedKey, signingKeys)

	// MintCode requires the SPA Bearer session; Token is public (PKCE + code). InteractiveOnly
	// is what makes "requires the SPA session" true: the code MintCode stores becomes a
	// user-bound token at Token, so a caller holding only an org-bound key must not get one.
	r.POST("/api/v2/oauth/authorize", middleware.AuthMiddleware(authService), middleware.InteractiveOnly(), oauthHandler.MintCode)
	r.POST("/api/v2/oauth/token", oauthHandler.Token)
}

// setupAuthProxyRoutes registers all /auth/* routes for the custom login UI proxy.
// These routes are unauthenticated (the user hasn't logged in yet) and proxy
// requests to Zitadel using the service account PAT (server-side only).
// CSRF protection is applied to mutating methods via Origin/Referer validation.
func setupAuthProxyRoutes(r *gin.Engine, proxy *v2handlers.AuthProxy, origins middleware.OriginPolicy) {
	// Auth-specific rate limiter: stricter than the global one (10 req/s, burst 20)
	authRateLimiter := middleware.NewIPRateLimiter(rateLimitFromEnv("AUTH_RATE_LIMIT", 10, 20))

	auth := r.Group("/auth")
	// SecurityHeaders() is applied globally (see r.Use above), so the /auth
	// group no longer registers it here.
	// Round 25c Finding C-2 (CRITICAL): cap request bodies on the
	// unauth /auth/* surface. Every legitimate auth body is small
	// (loginName, password, TOTP, passkey assertion); 64KiB is
	// generous enough that no real flow trips it but tight enough
	// to bound memory under flood.
	auth.Use(middleware.MaxBodyBytes(64 * 1024))
	auth.Use(authRateLimiter.Middleware())
	auth.Use(middleware.CSRFProtection(origins))
	auth.Use(middleware.RequireIdentifierParams())
	{
		// OIDC proxy endpoints (A2)
		oidc := auth.Group("/oidc")
		{
			oidc.GET("/authorize", proxy.Authorize)
			oidc.GET("/keys", proxy.JWKSProxy)
			oidc.POST("/end-session", proxy.EndSession)
			oidc.GET("/end-session", proxy.EndSession) // OIDC RP-Initiated Logout uses GET
			oidc.GET("/discovery", proxy.OIDCDiscovery)
		}

		// Auth request endpoints (A3)
		oidc.GET("/auth-requests/:id", proxy.GetAuthRequest)
		auth.POST("/oidc/finalize", proxy.FinalizeAuthRequest)

		// Browser session (backend-for-frontend): redeem the sign-in code into a server-side
		// session behind an httpOnly cookie, and read the signed-in profile.
		// They act on the session cookie, so they carry its CSRF defence too.
		browser := middleware.RequireBrowserRequest(origins)
		auth.POST("/session", browser, proxy.CreateBrowserSession)
		auth.GET("/session", browser, proxy.GetBrowserSession)
		auth.POST("/session/touch", browser, proxy.TouchBrowserSession)
		// Sign-out is a top-level form POST, which cannot carry a custom header, so it must come from
		// a trusted origin instead: no other site, and no sibling host of the same site, can sign a
		// browser out.
		auth.POST("/session/end", middleware.RequireBrowserNavigation(origins), proxy.EndBrowserSession)

		// Session API proxy (A4)
		auth.POST("/sessions", proxy.CreateSession)
		auth.PATCH("/sessions/:id", proxy.UpdateSession)
		auth.GET("/sessions/:id", proxy.GetSession)
		auth.DELETE("/sessions/:id", proxy.DeleteSession)
		auth.POST("/sessions/search", proxy.SearchSessions)

		// IdP proxy (A5)
		idp := auth.Group("/idp")
		{
			idp.POST("/start", proxy.StartIdP)
			idp.POST("/complete/:intentId", proxy.CompleteIdP)
			idp.GET("/providers", proxy.ListIdpProviders)
		}

		// User management proxy (A6)
		users := auth.Group("/users")
		{
			users.POST("", proxy.CreateUser)
			users.GET("/:id", proxy.GetUserByID)
			users.POST("/:id/password-reset", proxy.PasswordReset)
			users.POST("/:id/password", proxy.ChangePassword)
			users.POST("/:id/totp", proxy.RegisterTOTP)
			users.POST("/:id/totp/verify", proxy.VerifyTOTP)
			users.POST("/:id/passkeys", proxy.RegisterPasskey)
			users.POST("/:id/passkeys/:pkId", proxy.VerifyPasskey)
			users.POST("/:id/u2f", proxy.RegisterU2F)
			users.POST("/:id/u2f/:u2fId", proxy.VerifyU2F)
			users.POST("/:id/otp-email", proxy.EnableOTPEmail)
			users.POST("/:id/otp-sms", proxy.EnableOTPSMS)
			users.POST("/:id/email", proxy.VerifyEmail)
			users.POST("/:id/email/resend", proxy.ResendEmailCode)
			users.POST("/:id/invite-code/verify", proxy.VerifyInviteCode)
			users.GET("/:id/authentication_methods", proxy.ListAuthMethods)
		}

		// Settings proxy (A7)
		settings := auth.Group("/settings")
		{
			settings.GET("/login", proxy.GetLoginSettings)
			settings.GET("/password-complexity", proxy.GetPasswordComplexity)
			settings.GET("/branding", proxy.GetBrandingSettings)
			settings.GET("/password-expiry", proxy.GetPasswordExpiry)
			settings.GET("/lockout", proxy.GetLockoutSettings)
			settings.GET("/legal", proxy.GetLegalSettings)
			settings.GET("/security", proxy.GetSecuritySettings)
		}

		// Org discovery (A7.1, AC-36) - maps an email domain to its org so the
		// SPA can scope subsequent auth when allowDomainDiscovery is enabled.
		auth.GET("/orgs/by-domain", proxy.LookupOrgByDomain)

		// Round 27 Wave 15 - runtime probe of auth-proxy config state
		// (backchannel binding, production_mode). Lets the E2E suite
		// assert R24-8 without scraping container logs.
		auth.GET("/health/auth-proxy", proxy.HealthAuthProxy)
	}
}

// rateLimitFromEnv resolves a limiter's rps/burst from <PREFIX>_RPS /
// <PREFIX>_BURST, falling back to the given defaults. Per-IP limits assume
// distinct clients have distinct IPs; deployments where many users share one
// attributed IP (an office NATing through a single egress, or an ingress
// without TRUSTED_PROXIES) need a bigger bucket, and test harnesses drive
// everything from one IP by construction (#597). Invalid or non-positive
// values are rejected loudly rather than silently weakening a security limit.
// probePaths are the root probe endpoints: exempt from the per-address limiter and the request log.
var probePaths = []string{"/livez", "/readyz", "/health"}

// baseRouterConfig is what the router's base needs: the origin allowlist, the per-address limiter,
// the connection /readyz pings, and where the request log goes (nil means gin's default writer).
type baseRouterConfig struct {
	Origins   middleware.OriginPolicy
	Limiter   *middleware.IPRateLimiter
	Readiness health.Pinger
	LogOutput io.Writer
}

// newBaseRouter builds the engine with its global middleware in order (request log, recovery, CORS,
// the per-address limiter, security headers) and the root probe endpoints.
func newBaseRouter(cfg baseRouterConfig) *gin.Engine {
	gin.DebugPrintFunc = debugLog
	r := gin.New()
	// The client address is resolved once, here, from TRUSTED_PROXIES and TRUSTED_PROXY_HOPS
	// (middleware.ClientAddressPolicy), and gin's own proxy trust is off, so c.ClientIP() hands every
	// reader that address. The API checks both settings at startup; a router built with settings that
	// do not parse trusts no proxy.
	clientAddress, err := middleware.ClientAddressPolicyFromEnv()
	if err != nil {
		logger.Errorf("Trusting no proxy for client addresses: %v", err)
		clientAddress = middleware.ClientAddressPolicy{}
	}
	_ = r.SetTrustedProxies(nil)
	r.Use(clientAddress.Middleware())
	// The request log skips the probe paths, which the kubelet and Compose call every few seconds.
	// The origin mark comes first: it is the start that work bounded by the write deadline counts from.
	r.Use(middleware.MarkRequestOrigin(), keepRoute, requestLog(cfg.LogOutput), recovery(cfg.LogOutput))

	// Middleware
	r.Use(middleware.CORSMiddleware(cfg.Origins))
	// The runner control plane is limited per runner and per job instead (#933, D3, AC74), so
	// launchers behind one address never share one budget.
	// The probe paths are exempt by exact path, so a monitor or kubelet never sees 429.
	r.Use(cfg.Limiter.MiddlewareExempt(probePaths, "/api/v2/runner/"))
	// Security headers on every response (JSON API + auth proxy). CSP is inert on
	// JSON but nosniff/HSTS/etc. are real defense-in-depth. Applied globally after
	// CORS so preflight (OPTIONS) short-circuits before it, and so the /auth group
	// no longer needs its own SecurityHeaders() registration.
	r.Use(middleware.SecurityHeaders())
	r.Use(middleware.DefaultBodyLimit(v2routes.LargeBodyLimits()))

	// Health check (supports both GET and HEAD for healthchecks)
	r.GET("/health", func(c *gin.Context) {
		response.Status(c, 200, "ok")
	})
	r.HEAD("/health", func(c *gin.Context) {
		c.Status(200)
	})
	probes := probeHandlers{livez: health.Livez(), readiness: health.NewReadiness(cfg.Readiness)}
	r.GET("/livez", probes.serveLivez)
	r.HEAD("/livez", probes.serveLivez)
	r.GET("/readyz", probes.serveReadyz)
	r.HEAD("/readyz", probes.serveReadyz)

	// Terraform Service Discovery (public endpoint - no auth required)
	// GET /.well-known/terraform.json
	r.GET("/.well-known/terraform.json", v2handlers.HandleServiceDiscovery)

	return r
}

// Measured is the router with every request but the probes' counted and timed in m, or the router
// itself without m.
func Measured(r *gin.Engine, m *metrics.Metrics) http.Handler {
	if m == nil {
		return r
	}
	return m.MeasureHTTP(r, probePaths...)
}

// probeHandlers adapts the health package's handlers to gin as named methods, so the route
// inventory resolves each probe route to a function.
type probeHandlers struct {
	livez     http.Handler
	readiness *health.Readiness
}

func (p probeHandlers) serveLivez(c *gin.Context)  { p.livez.ServeHTTP(c.Writer, c.Request) }
func (p probeHandlers) serveReadyz(c *gin.Context) { p.readiness.ServeHTTP(c.Writer, c.Request) }

var errNoProbe = errors.New("no database connection for the readiness probe")

// failingPinger stands in for a probe connection that could not be prepared.
type failingPinger struct{ err error }

func (f failingPinger) PingContext(context.Context) error { return f.err }

func rateLimitFromEnv(prefix string, defRPS, defBurst int) (int, int) {
	rps, burst := defRPS, defBurst
	if v := os.Getenv(prefix + "_RPS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			rps = n
		} else {
			logger.Warnf("%s_RPS=%q is not a positive integer - keeping default %d", prefix, v, defRPS)
		}
	}
	if v := os.Getenv(prefix + "_BURST"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			burst = n
		} else {
			logger.Warnf("%s_BURST=%q is not a positive integer - keeping default %d", prefix, v, defBurst)
		}
	}
	return rps, burst
}
