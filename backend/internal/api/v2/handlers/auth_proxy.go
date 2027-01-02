// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"github.com/michielvha/stackweaver/core/crypto"
)

// NotificationMode controls how verification/OTP codes are delivered.
type NotificationMode string

const (
	NotificationModeReturnCode NotificationMode = "return_code"
	NotificationModeEmail      NotificationMode = "email"
)

// AllowReturnCodeVar is the development-only opt-in without which return_code is refused.
const AllowReturnCodeVar = "STACKWEAVER_ALLOW_RETURN_CODE"

// AllowReturnCode reports whether the opt-in is set. Only the exact value "true" counts, so a
// typo or a leftover "1" fails closed.
func AllowReturnCode(raw string) bool {
	return strings.TrimSpace(raw) == "true"
}

// ParseNotificationMode reads STACKWEAVER_NOTIFICATION_MODE and fails closed. Unset or empty
// means email in every mode, so no deployment hands auth codes to the browser by accident.
//
// return_code returns verification and reset codes to whoever asked, which is safe on a
// developer machine and nowhere else. It is therefore refused in production (release true), and
// outside production it needs the explicit opt-in (allowReturnCode): a Docker Compose install
// does not run in release mode, so release alone would not protect it.
func ParseNotificationMode(raw string, allowReturnCode, release bool) (NotificationMode, error) {
	switch strings.TrimSpace(raw) {
	case "", string(NotificationModeEmail):
		return NotificationModeEmail, nil
	case string(NotificationModeReturnCode):
		if release {
			return "", fmt.Errorf("STACKWEAVER_NOTIFICATION_MODE %q is not allowed with GIN_MODE=release: it returns auth codes to anonymous callers; configure SMTP and use \"email\" (see the self-hosting email documentation)", raw)
		}
		if !allowReturnCode {
			return "", fmt.Errorf("STACKWEAVER_NOTIFICATION_MODE %q needs %s=true, a development-only switch: it returns auth codes to anonymous callers; on anything but a development machine configure SMTP and use \"email\" (see the self-hosting email documentation)", raw, AllowReturnCodeVar)
		}
		return NotificationModeReturnCode, nil
	default:
		return "", fmt.Errorf("STACKWEAVER_NOTIFICATION_MODE %q is not a valid mode: use \"email\" or, on a development machine only, \"return_code\"", raw)
	}
}

// SessionCookieName is the name of the httpOnly cookie that stores Zitadel session entries.
const SessionCookieName = "sessions"

// SessionCookieMaxBytes is the size of the sessions cookie (2KB, with 4KB browser limit as hard cap).
const SessionCookieMaxBytes = 2048

// sessionEntry represents a single session stored in the sessions cookie array.
type sessionEntry struct {
	ID    string `json:"id"`
	Token string `json:"token"`
	// UserID is the Zitadel internal user id this session is bound to.
	// `userScopedProxyWithMethod` checks this against URL :id params to
	// enforce DR-4: a cookie minted for user A must NOT be usable to
	// register / read user B's authenticators. Populated post-createSession
	// via `populateUserIDFromZitadel` (one extra GET /v2/sessions/{id}
	// round-trip - F-sec-9 caught the gap on 2026-04-28). Preserved across
	// `UpdateSession` so password/MFA checks don't lose the binding.
	UserID       string `json:"userId,omitempty"`
	LoginName    string `json:"loginName,omitempty"`
	Organization string `json:"organization,omitempty"`
	CreationTs   string `json:"creationTs,omitempty"`
	ExpirationTs string `json:"expirationTs,omitempty"`
	ChangeTs     string `json:"changeTs,omitempty"`
	RequestID    string `json:"requestId,omitempty"`
	// Decoy marks an F-sec-7 anti-enumeration session: CreateSession
	// returned a fake success for an unknown loginName when the org's
	// login policy has `ignoreUnknownUsernames: true`. UpdateSession
	// short-circuits with a canonical password-invalid response for
	// these so the decoy never leaves the proxy. Internal-only: the
	// cookie is encrypted, and its length does not depend on its content.
	Decoy bool `json:"decoy,omitempty"`
	// GroupsKey names the groups answer this sign-in left in Redis because the user still had to
	// verify their email address (applyKeptGroups).
	GroupsKey string `json:"groupsKey,omitempty"`
}

// AuthProxyConfig holds configuration for the auth proxy.
type AuthProxyConfig struct {
	// ZitadelInternalURL is the internal URL for Zitadel (e.g. http://localhost:8080).
	ZitadelInternalURL string
	// ZitadelIssuer is the external issuer URL Zitadel puts in the `iss` claim of
	// tokens (e.g. https://zitadel.example.com). Used by the backchannel-logout
	// verifier to accept logout_tokens and by the Host: override when fetching
	// JWKS via the internal address.
	ZitadelIssuer string
	// PAT is the service account personal access token for Zitadel Session API calls.
	PAT string
	// ClientID is the OIDC client_id this RP is registered under at Zitadel.
	// Used by the backchannel-logout verifier to enforce that incoming
	// logout_tokens carry our client_id in their `aud` claim per OIDC
	// Back-Channel Logout 1.0 §2.6 step 4 (Round 23 Finding 1). Empty value
	// disables audience binding - production callers MUST set this.
	ClientID string
	// NotificationMode controls code delivery (return_code or email).
	NotificationMode NotificationMode
	// DefaultRedirectURI is the fallback redirect URI when none is specified.
	DefaultRedirectURI string
	// AutoSubmitCode enables auto-submit UX for OTP fields.
	AutoSubmitCode bool
	// CustomRequestHeaders is a comma-separated list of key:value headers to add to Zitadel requests.
	// Parsed from the CUSTOM_REQUEST_HEADERS env var (same format as the old login-ui).
	CustomRequestHeaders string
	// ServerWriteTimeout is the API server's effective write timeout, zero or negative for none. Team
	// sync at the IdP check keeps its added work inside it (syncBudget).
	ServerWriteTimeout time.Duration
	// IsProduction controls the Secure flag on cookies.
	IsProduction bool
	// PublicFrontendURL is the browser-visible base URL of the SPA (e.g.
	// "https://app.example.com"). Used by IdP success/failure URL construction
	// in StartIdP - the SPA frequently lives on a different host than the api
	// (split-domain deployments: api.example.com vs app.example.com), and
	// without this the IdP-intent callback lands on the wrong host and 404s.
	// Empty → fall back to the api's own publicBaseURL (correct for
	// same-origin deployments like network_mode: host on localhost). Read from
	// STACKWEAVER_APP_URL in main.go.
	PublicFrontendURL string
	// PublicAPIBaseURL is the browser/client-visible base URL of THIS api
	// (e.g. "https://api.example.com"), used unconditionally for the OIDC
	// discovery document's issuer + endpoint URLs so they can never be
	// steered by a forged X-Forwarded-Host / X-Zitadel-* header (AUD-113).
	// Empty → fall back to the header-derived host (dev / same-origin only).
	// Read from STACKWEAVER_PUBLIC_URL in main.go.
	PublicAPIBaseURL string
	// TrustedForwardHosts is the allowlist of hosts the proxy will honor when
	// they arrive in an X-Zitadel-Public-Host / X-Zitadel-Forward-Host /
	// X-Forwarded-Host header (AUD-113/AUD-071). A header host not on the list
	// is ignored and the configured canonical host is used instead, so a direct
	// attacker request cannot poison the discovery doc or IdP redirect URLs.
	// The hosts of PublicAPIBaseURL, PublicFrontendURL and ZitadelIssuer are
	// added automatically. Ports count: an entry with a port matches only that
	// port, one without matches no port or its scheme's default (80 or 443 for a
	// bare host). Empty derived set → trust all (legacy dev behavior).
	// Extra entries read from STACKWEAVER_TRUSTED_HOSTS in main.go.
	TrustedForwardHosts []string
	// PostLogoutAllowedHosts is a list of host names that the
	// EndSession redirect-host allowlist will accept on top of
	// PublicFrontendURL's host. Round 25 Wave 5 (item 5 / Round 23
	// Finding 5): defense-in-depth against a misconfigured Zitadel
	// `post_logout_redirect_uri` allowlist. The browser sees us as
	// the redirect issuer (same origin) so we don't want to forward
	// a Zitadel-supplied redirect to an attacker-controlled host
	// even if Zitadel itself accepts it. Empty list → only
	// PublicFrontendURL's host is allowed (relative paths always
	// allowed). Read from STACKWEAVER_POST_LOGOUT_HOSTS in main.go.
	PostLogoutAllowedHosts []string
	// DecoySecret is the HMAC key used by the F-sec-7 decoy-id
	// derivation (Round 21 Finding 1). Round 25 Wave 6 (item 6 /
	// Round 22 OOS): in HA deployments, every replica MUST share the
	// same secret so decoy ids are stable across replicas - otherwise
	// an attacker round-robin'd across replicas sees divergent fake
	// ids while a real user's ids stay stable, distinguishing real
	// vs decoy. When nil, `NewAuthProxy` derives the decoy key from
	// EncryptionKey instead. Read from `STACKWEAVER_DECOY_SECRET`
	// (base64-encoded ≥32 bytes) in main.go.
	DecoySecret []byte
	// StoredDecoySecret supplies the installation's stored decoy secret, which every replica shares
	// and which keys reset-decoy-secret replaces while they run. DecoySecret wins over it.
	StoredDecoySecret func() []byte
	// SigningKeys supplies the installation keys trusted for login-page cookies.
	SigningKeys crypto.SigningKeys

	// BFFClientID and BFFClientSecret are the confidential client the API completes browser
	// sign-in with. Without them browser sign-in is unavailable.
	BFFClientID     string
	BFFClientSecret string

	// LoginTransactions keeps each sign-in's state, nonce and PKCE verifier between the authorize
	// request and the redemption of its code.
	LoginTransactions loginTransactionStore

	// MethodChanges lets one change to how a user signs in run at a time. Without it none runs.
	MethodChanges methodChangeLock

	// SignIn provisions the user a verified browser sign-in names, and BrowserSessions starts and
	// looks up the server-side session the browser's cookie points at.
	SignIn          browserSignIn
	BrowserSessions *auth.Sessions

	// EncryptionKey is the installation's resolved ENCRYPTION_KEY. It supplies
	// the decoy key when neither DecoySecret nor StoredDecoySecret is set.
	EncryptionKey []byte
	// LoginNameLockoutThreshold is the number of failed password
	// attempts per loginName within `LoginNameLockoutWindow` that
	// triggers a per-user lockout (defense against password-spraying
	// across rotating IPs that the per-IP `IPRateLimiter` doesn't
	// catch on its own - F-sec-5/6). 0 disables the limiter (useful
	// for dev). Read from STACKWEAVER_LOGINNAME_LOCKOUT_THRESHOLD in
	// main.go; default 5.
	LoginNameLockoutThreshold int
	// LoginNameLockoutWindow is the sliding-window duration over which
	// `LoginNameLockoutThreshold` failures must accumulate to trigger
	// a lockout. Read from STACKWEAVER_LOGINNAME_LOCKOUT_WINDOW in
	// main.go; default 15 minutes.
	LoginNameLockoutWindow time.Duration
}

// AuthProxy handles proxying authentication requests to Zitadel.
// It sits between the SPA frontend and Zitadel, adding the service account PAT
// to every request so the PAT never reaches the browser.
type AuthProxy struct {
	config        AuthProxyConfig
	client        *http.Client
	headers       map[string]string // parsed custom headers
	headerOnce    sync.Once
	settingsCache *settingsCache

	backchannelVerifier     *backchannelVerifier
	backchannelVerifierOnce sync.Once

	// LoginNameLimiter is the per-loginName lockout the password endpoints claim a slot from.
	LoginNameLimiter *middleware.LoginNameRateLimiter

	// warnf logs a warning; tests replace it to observe what the proxy reports.
	warnf func(format string, args ...any)

	// teamSync is set by EnableTeamSync; nil leaves the session routes as they are without it.
	teamSync *teamSyncState

	// decoySecret is the HMAC key used to derive deterministic
	// fake user/org ids for F-sec-7 anti-enumeration responses (Round 21
	// Finding 1). The same loginName probed twice MUST produce the same
	// fake `factors.user.id` and `organizationId` - random ids per call
	// would diverge across two probes for the same unknown user, while
	// a real user always returns the same ids. Keyed on a
	// secret the attacker does not hold (STACKWEAVER_DECOY_SECRET, or a key derived from
	// ENCRYPTION_KEY; see proxySecrets), so the fake-id space can't be precomputed. Every
	// replica shares it, so the same loginName yields the same fake ids on any replica, as a
	// real user's ids do.
	decoySecret []byte

	// sessionCookieKeys sign the login UI's cookies, and the key that encrypts the sign-in cookie is
	// derived from them.
	sessionCookieKeys crypto.SigningKeys

	// decoyOrgIDs tracks every fake organization id the proxy has
	// issued via `deriveDecoySnowflake(secret, "org:"+loginName)` in
	// a CreateSession decoy response. Round 22 Finding 3:
	// `GetLoginSettings ?ctx.orgId=<decoyOrgId>` would otherwise
	// forward to Zitadel and either 404 or fall back to the
	// instance-default - both of which are wire-distinguishable from
	// a real org's custom policy response, recreating the F-sec-7
	// enumeration leak from a different angle. When this map
	// contains the requested orgId, the settings proxy strips
	// `ctx.orgId` and serves the unscoped (instance-default)
	// response instead.
	//
	// Round 25 hardening (item 24 / R25c H-3): formerly a `sync.Map`
	// pruned opportunistically on lookup. Entries that were never
	// touched again - the common case for an attacker probing once
	// then moving on - accumulated forever. Now stored as a bounded
	// LRU map (cap `defaultDecoyOrgIDsCap`) with a background sweeper
	// goroutine that prunes expired entries every `decoyOrgTTL/2`.
	decoyOrgIDsMu        sync.Mutex
	decoyOrgIDsEntries   map[string]*list.Element // orgId → list element holding *decoyOrgIDEntry
	decoyOrgIDsLRU       *list.List               // MRU at front
	decoyOrgIDsCap       int
	decoyOrgIDsStop      chan struct{}
	decoyOrgIDsSweepOnce sync.Once

	// trustedHosts is the allowlist of authorities honored from forwarding
	// headers (AUD-113/AUD-071). Built once at construction from
	// PublicAPIBaseURL/PublicFrontendURL/ZitadelIssuer + TrustedForwardHosts,
	// in that order. Empty → trust all (unconfigured dev behavior).
	trustedHosts []trustedHost

	// userReadyTimeout bounds how long CreateUser waits for Zitadel's read
	// side to report a freshly created user as active. See waitForUserActive.
	userReadyTimeout time.Duration
}

// NewAuthProxy creates a new AuthProxy instance.
func NewAuthProxy(config AuthProxyConfig) *AuthProxy {
	// Resolve loginName-lockout defaults. Threshold 0 disables the
	// limiter entirely (helpful for dev / unit-test setups that want
	// deterministic behavior). Sane production defaults: 5 attempts
	// per 15 minutes - same shape as common bank / SaaS lockout
	// policies, well above the typing-mistake threshold but
	// uncomfortably tight for a brute-force attempt.
	lockoutThreshold := config.LoginNameLockoutThreshold
	if lockoutThreshold == 0 {
		lockoutThreshold = 5
	}
	lockoutWindow := config.LoginNameLockoutWindow
	if lockoutWindow == 0 {
		lockoutWindow = 15 * time.Minute
	}

	// Decoy-id and session-cookie HMAC keys (Round 21 Finding 1): STACKWEAVER_DECOY_SECRET when
	// set, otherwise derived from ENCRYPTION_KEY so every replica shares them (proxySecrets).
	secret, cookieKey := proxySecrets(config)
	sessionKeys := deriveSigningKeys(config.SigningKeys, sessionCookieKeyLabel, cookieKey)

	p := &AuthProxy{
		config: config,
		client: &http.Client{
			Timeout: 30 * time.Second,
			// Don't follow redirects - we intercept 302s from Zitadel (DR-2).
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		settingsCache:      newSettingsCache(),
		userReadyTimeout:   defaultUserReadyTimeout,
		LoginNameLimiter:   middleware.NewLoginNameRateLimiter(lockoutThreshold, lockoutWindow),
		decoySecret:        secret,
		sessionCookieKeys:  sessionKeys,
		decoyOrgIDsEntries: make(map[string]*list.Element),
		decoyOrgIDsLRU:     list.New(),
		decoyOrgIDsCap:     defaultDecoyOrgIDsCap,
		warnf:              logger.Warnf,
	}
	// AUD-113/AUD-071: build the trusted-host allowlist from the configured
	// public URLs. A forwarding-header host outside this set is ignored so it
	// can't poison the discovery doc / IdP redirect URLs.
	seen := map[trustedHost]bool{}
	addHost := func(raw string) {
		if strings.TrimSpace(raw) == "" {
			return
		}
		t, ok := parseTrustedHost(raw)
		if !ok {
			logger.Warnf("auth proxy: ignoring trusted-host entry %q - not a valid host[:port] or URL", raw)
			return
		}
		if !seen[t] {
			seen[t] = true
			p.trustedHosts = append(p.trustedHosts, t)
		}
	}
	addHost(config.PublicAPIBaseURL)
	addHost(config.PublicFrontendURL)
	addHost(config.ZitadelIssuer)
	for _, h := range config.TrustedForwardHosts {
		addHost(h)
	}
	p.startDecoyOrgIDsSweeper()
	return p
}

// getBackchannelVerifier returns the lazily-constructed backchannel-logout
// verifier for this proxy. Lazy construction keeps NewAuthProxy cheap and
// lets tests inject their own verifier by setting p.backchannelVerifier
// before calling the handler.
//
// Round 24 Finding 8: emit a WARN log on first use when `ClientID` is
// empty. Round 23 Finding 1 added the audience-binding check to
// `verifyLogoutToken` but kept an empty-string fallback (legacy
// compat for existing test fixtures that don't know an `aud`). That
// fallback silently disables the cross-RP forced-logout DoS guard -
// any Zitadel-signed `logout_token` from another RP on the same
// instance terminates sessions in this app. The warning makes the
// degraded mode operationally visible so a misconfigured deployment
// doesn't ship undetected.
func (p *AuthProxy) getBackchannelVerifier() *backchannelVerifier {
	p.backchannelVerifierOnce.Do(func() {
		if p.backchannelVerifier != nil {
			return
		}
		jwksURL := strings.TrimRight(p.config.ZitadelInternalURL, "/") + "/oauth/v2/keys"
		hostOverride := ""
		if u, err := url.Parse(p.config.ZitadelIssuer); err == nil && u.Host != "" {
			hostOverride = u.Host
		}
		if p.config.ClientID == "" {
			// Round 25 hardening (item 15): in production, an empty
			// ClientID is a fatal misconfiguration - the backchannel-
			// logout audience binding silently disables and any
			// Zitadel-signed logout_token from any other RP on the
			// same instance can terminate sessions in this app. Fail
			// loudly at first use rather than ship the degraded mode.
			// Dev keeps the WARN so test fixtures that don't know an
			// `aud` need not be rewritten.
			if p.config.IsProduction {
				logger.Errorf("auth proxy: ZITADEL_API_CLIENT_ID is empty in production - refusing to construct backchannel verifier. Set ZITADEL_API_CLIENT_ID to the OIDC client_id this RP is registered under at Zitadel.")
				panic("auth proxy: ZITADEL_API_CLIENT_ID required in production (Round 25 item 15 / Round 23 Finding 1)")
			}
			logger.Warn("auth proxy: ZITADEL_API_CLIENT_ID is empty - backchannel-logout audience binding is DISABLED. Any Zitadel-signed logout_token (including from other RPs on the same instance) will terminate sessions. Set ZITADEL_API_CLIENT_ID to enable cross-RP forced-logout DoS protection (Round 23 Finding 1).")
		}
		p.backchannelVerifier = newBackchannelVerifier(jwksURL, hostOverride, p.config.ClientID, p.client, p.config.ZitadelIssuer)
		// Zitadel addresses the logout tokens for browser sessions to the BFF client.
		if bff := strings.TrimSpace(p.config.BFFClientID); bff != "" {
			p.backchannelVerifier.alsoAccepted = append(p.backchannelVerifier.alsoAccepted, bff)
		}
	})
	return p.backchannelVerifier
}

// HealthAuthProxy exposes a small JSON probe of safety-critical auth-proxy
// configuration toggles so the E2E suite (and any external uptime probe)
// can verify them at runtime without scraping container logs. Round 27
// Wave 15: replaces the `docker logs | grep ZITADEL_API_CLIENT_ID` flow
// the Round 24 Finding 8 verification used to require.
//
// Response shape (stable contract - bump a field rather than change shape):
//
//	{
//	  "backchannel_binding_active": bool,  // true iff p.config.ClientID is non-empty (R24-8)
//	  "production_mode": bool,             // mirrors p.config.IsProduction
//	  "notification_mode": string          // "email" or "return_code" (#829)
//	}
//
// Intentionally NOT a health check in the liveness/readiness sense - it
// reports CONFIG state, not service availability. Returns 200 always so
// uptime probes don't get confused; the consumer reads the JSON to make
// a verdict.
func (p *AuthProxy) HealthAuthProxy(c *gin.Context) {
	c.JSON(http.StatusOK, BackchannelStatusResponse{
		BackchannelBindingActive: p.config.ClientID != "",
		ProductionMode:           p.config.IsProduction,
		NotificationMode:         p.config.NotificationMode,
	})
}

// --- Helper methods ---

// parsedHeaders returns the parsed custom request headers (lazy-init, thread-safe).
func (p *AuthProxy) parsedHeaders() map[string]string {
	p.headerOnce.Do(func() {
		p.headers = parseCustomHeaders(p.config.CustomRequestHeaders)
		addIssuerPublicHost(p.headers, p.config.ZitadelIssuer)
	})
	return p.headers
}

const (
	zitadelInstanceHostHeader = "x-zitadel-instance-host"
	zitadelPublicHostHeader   = "x-zitadel-public-host"
)

// equalHeaderName compares HTTP header names, which are case-insensitive.
func equalHeaderName(a, b string) bool {
	return strings.EqualFold(a, b)
}

// addIssuerPublicHost tells Zitadel the public host, taken from the issuer the API validates
// tokens against, whenever the operator names the instance by header.
//
// The proxy reaches Zitadel at an internal address, so the operator sets
// x-zitadel-instance-host to pick the instance. Zitadel then also builds the issuer of the
// tokens it mints from that header, and the header carries the external domain without a port:
// on http://localhost:8080 it issued "http://localhost", and the API rejected every token for
// an issuer mismatch. With the public host stated, the issuer Zitadel uses is the one in
// ZITADEL_ISSUER. Where the two already agree (a domain on the default port) this changes
// nothing, and an operator's own x-zitadel-public-host is left alone.
func addIssuerPublicHost(headers map[string]string, issuer string) {
	instanceHost := ""
	for name, value := range headers {
		if equalHeaderName(name, zitadelPublicHostHeader) {
			return
		}
		if equalHeaderName(name, zitadelInstanceHostHeader) {
			instanceHost = value
		}
	}
	if instanceHost == "" {
		return
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return
	}
	headers[zitadelPublicHostHeader] = u.Host
}

// parseCustomHeaders parses a comma-separated "key:value,key2:value2" string.
//
// Defense-in-depth: rejects pairs whose name or value contain CR/LF/NUL to
// prevent header-injection if the env var source is ever compromised. Go's
// net/http already validates on Set() in recent versions, but stopping bad
// input at the parse boundary keeps the logic obvious.
func parseCustomHeaders(raw string) map[string]string {
	result := make(map[string]string)
	if raw == "" {
		return result
	}
	for pair := range strings.SplitSeq(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if name == "" || strings.ContainsAny(name, "\r\n\x00") || strings.ContainsAny(value, "\r\n\x00") {
			logger.Warnf("parseCustomHeaders: rejecting header %q - contains control characters", name)
			continue
		}
		result[name] = value
	}
	return result
}

// zitadelURL builds a full URL to the internal Zitadel instance.
func (p *AuthProxy) zitadelURL(path string) string {
	return strings.TrimRight(p.config.ZitadelInternalURL, "/") + path
}

// zitadelUserPath is the path of one user's resources in Zitadel's user API. The id is escaped, so
// it stays one path segment whatever it holds.
func zitadelUserPath(userID string) string {
	return "/v2/users/" + url.PathEscape(userID)
}

// plainUpstreamPath reports whether every segment of path stands unescaped (middleware.IsIdentifier).
// The proxy's fixed paths and Zitadel's identifiers do, so any other segment means a value that is
// not an identifier was placed in the path, wherever it came from.
func plainUpstreamPath(path string) bool {
	path, _, _ = strings.Cut(path, "?")
	for segment := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if !middleware.IsIdentifier(segment) {
			return false
		}
	}
	return true
}

// proxyRequest makes an HTTP request to Zitadel with the service account PAT.
// It returns the response body and status code, or an error that holds nothing of the address or the
// answer, because callers log it.
func (p *AuthProxy) proxyRequest(ctx context.Context, method, path string, body io.Reader, contentType string) ([]byte, int, http.Header, error) {
	return p.proxyRequestWithin(ctx, method, path, body, contentType, 0)
}

// errUpstreamResponseTooLarge means an upstream response was longer than its caller allows.
var errUpstreamResponseTooLarge = failure.New("the response is larger than allowed")

// proxyRequestWithin is proxyRequest with a bound on the response: when limit is positive, reading
// stops one byte past it and the call fails with errUpstreamResponseTooLarge, so a caller that will
// decode the response never holds or decodes more than it allows.
func (p *AuthProxy) proxyRequestWithin(ctx context.Context, method, path string, body io.Reader, contentType string, limit int64) ([]byte, int, http.Header, error) {
	if !plainUpstreamPath(path) {
		return nil, 0, nil, failure.New("the request path holds something that is not an identifier")
	}
	reqURL := p.zitadelURL(path)
	req, err := http.NewRequestWithContext(ctx, method, reqURL, body)
	if err != nil {
		return nil, 0, nil, failure.Wrap("creating the request", err)
	}

	// Add PAT authorization
	req.Header.Set("Authorization", "Bearer "+p.config.PAT)

	// Set content type
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	// Add custom headers (multi-header support per D4)
	for k, v := range p.parsedHeaders() {
		req.Header.Set(k, v)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, nil, failure.Wrap("sending the request", err)
	}
	defer func() { _ = resp.Body.Close() }()

	reader := io.Reader(resp.Body)
	if limit > 0 {
		reader = io.LimitReader(resp.Body, limit+1)
	}
	respBody, err := io.ReadAll(reader)
	if err != nil {
		return nil, resp.StatusCode, resp.Header, failure.Wrap("reading the response", err)
	}
	if limit > 0 && int64(len(respBody)) > limit {
		return nil, resp.StatusCode, resp.Header, errUpstreamResponseTooLarge
	}

	return respBody, resp.StatusCode, resp.Header, nil
}

// proxyJSON makes a JSON request to Zitadel and returns the parsed response.
func (p *AuthProxy) proxyJSON(ctx context.Context, method, path string, requestBody any) (json.RawMessage, int, error) {
	var bodyReader io.Reader
	contentType := "application/json"

	if requestBody != nil {
		bodyBytes, err := json.Marshal(requestBody)
		if err != nil {
			return nil, 0, failure.Wrap("failed to marshal request body", err)
		}
		bodyReader = bytes.NewReader(bodyBytes)
	}

	respBody, statusCode, _, err := p.proxyRequest(ctx, method, path, bodyReader, contentType)
	if err != nil {
		return nil, 0, err
	}

	return json.RawMessage(respBody), statusCode, nil
}

// CallZitadel makes a request to Zitadel's API as the login service account (auth.ZitadelCaller),
// for the checks and deletes the API makes on browser sessions.
func (p *AuthProxy) CallZitadel(ctx context.Context, method, path string, body any) (int, []byte, error) {
	resp, status, err := p.proxyJSON(ctx, method, path, body)
	return status, resp, err
}

// The proxy is the API's connection to Zitadel for the browser-session checks.
var _ auth.ZitadelCaller = (*AuthProxy)(nil)

// respondError sends a JSON error response matching Zitadel's error shape.
func respondError(c *gin.Context, status int, message string) {
	jsonapi.WriteError(c, status, http.StatusText(status), message)
}

// BackchannelStatusResponse reports the back-channel logout binding state.
type BackchannelStatusResponse struct {
	BackchannelBindingActive bool             `json:"backchannel_binding_active"`
	ProductionMode           bool             `json:"production_mode"`
	NotificationMode         NotificationMode `json:"notification_mode"`
}

// LoggedOutResponse acknowledges a logout.
type LoggedOutResponse struct {
	LoggedOut bool `json:"loggedOut"`
}

// SessionsPassthroughResponse wraps sessions proxied from Zitadel.
//
// Sessions is `any` because this endpoint forwards Zitadel's own payload unaltered; giving it
// a concrete type here would be inventing a contract Stackweaver does not own.
type SessionsPassthroughResponse struct {
	Sessions any `json:"sessions"`
}

// ResultPassthroughResponse wraps a proxied Zitadel result, for the same reason.
type ResultPassthroughResponse struct {
	Result any `json:"result"`
}
