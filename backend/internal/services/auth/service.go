// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"github.com/michielvha/stackweaver/backend/internal/services/logtoken"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// shortTokenID returns a 16-hex-char SHA-256 prefix of the token, suitable
// for opaque correlation in debug logs without revealing token bytes.
// Round 25 hardening (item 16): the previous implementation logged the
// first 10 raw chars of the token at Debug, leaking enough entropy to
// be useful in a log-correlation attack on TFE-style tokens. SHA-256 is
// one-way; the hex prefix is enough to match an audit-log record back to
// a Debug breadcrumb but cannot be back-walked to the source token.
func shortTokenID(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:16]
}

// rejectedTokenLog is the log line of a refused API token: its short id, never the token, with the
// route, the client address and the User-Agent, so a client retrying with a revoked token can be
// traced to where it runs. The User-Agent is the caller's, so it is quoted and cut, which keeps it
// from forging a line or flooding the log.
func rejectedTokenLog(c *gin.Context, token string) string {
	method, path, client, agent := "", "", "", ""
	if c != nil && c.Request != nil {
		method, path, client, agent = c.Request.Method, c.FullPath(), c.ClientIP(), c.Request.UserAgent()
	}
	if len(agent) > 120 {
		agent = agent[:120] + "..."
	}
	return fmt.Sprintf("auth: api token rejected: unknown or revoked (id: %s) on %s %s from %s, user agent %q",
		shortTokenID(token), method, path, client, agent)
}

// APIKeyVerifier interface for API key verification
type APIKeyVerifier interface {
	VerifyAPIKey(key string) (*models.APIKey, error)
	UpdateLastUsed(id uuid.UUID) error
	// IsTeamMember reports whether a user belongs to a team, which decides whether a key
	// scoped to that team acts as it.
	IsTeamMember(teamID, userID uuid.UUID) (bool, error)
	// ActiveAPIKey returns the key with this id while it exists and has not expired.
	ActiveAPIKey(id uuid.UUID) (*models.APIKey, error)
}

// PlatformAdminSeeder applies the deployment's declared platform administrators to a user at
// sign-in (#132, D2). It is handed the user row and the identity the sign-in verified, so it
// matches on the email the identity provider verified now and never on the stored column.
// Declared here, where it is used: the implementation lives in the platformadmin package, which
// imports this one.
type PlatformAdminSeeder interface {
	ApplyDeclared(ctx context.Context, user *models.User, id BrowserIdentity) error
}

// UserLookup is the subset of `repository.UserRepository` the auth
// service depends on. Defined as an interface so unit tests can pass
// a mock without a live database. The concrete repo satisfies it
// implicitly.
type UserLookup interface {
	GetByID(id uuid.UUID) (*models.User, error)
	GetOrCreateByZitadelSubject(subject, email, name string) (*models.User, error)
}

// ErrRunNotFound means no run matches the run ID of a log-read-url token.
var ErrRunNotFound = failure.New("run not found")

// RunLogLookup returns the run (at minimum its status and completed_at) for log-token verification,
// or ErrRunNotFound when no such run exists.
type RunLogLookup func(ctx context.Context, runID string) (*models.Run, error)

type Service struct {
	userRepo      UserLookup
	apiKeyService APIKeyVerifier
	adminSeeder   PlatformAdminSeeder
	verifier      *ZitadelVerifier
	issuer        string
	clientID      string
	sessions      *Sessions
	sessionCheck  func(*http.Request) error
	runnerLookups chan struct{} // slots for /api/v2/runner/ credential checks; nil means uncapped
	runLogLookup  RunLogLookup
	now           func() time.Time
	identity      IdentityStore // the identity sweep's verdicts; nil skips the check (tests only)
	maxStaleness  time.Duration // how long Zitadel may give no answer about a key's owner; 0 for no limit
}

// IdentityStore answers what the identity sweep recorded for a user (#1128, D2, D4). An error means
// that it is unknown.
type IdentityStore interface {
	Standing(ctx context.Context, userID uuid.UUID) (repository.IdentityStanding, error)
}

// PersonalKeyClassifier reports whether an API key is personal (#1128, D1); apikey.Service is one. An
// error means the key's class could not be read.
type PersonalKeyClassifier interface {
	KeyIsPersonal(ctx context.Context, key *models.APIKey) (bool, error)
}

// SetIdentityStore makes token checks refuse a personal key whose owner the identity sweep recorded
// as deactivated, about whom Zitadel has given no answer for longer than maxStaleness (0 for no
// limit), or whose identity cannot be read (#1128, D4). The server always sets it.
func (s *Service) SetIdentityStore(store IdentityStore, maxStaleness time.Duration) {
	s.identity, s.maxStaleness = store, maxStaleness
}

// CodeAuthenticationRequired is the JSON:API error `code` of a 401 that means the browser has no
// usable session. The SPA signs out on it, and only on it, so a 401 passed through from another
// service does not end the user's session.
const CodeAuthenticationRequired = "authentication-required"

// CodeEmailNotVerified is the JSON:API error `code` of the 403 a sign-in gets for an account whose
// email address is not verified, so the SPA can tell it from any other refusal.
const CodeEmailNotVerified = "email-not-verified"

// SetSessionRequestCheck sets the CSRF defence every cookie-authenticated request must pass (the
// custom header and the origin allowlist; see middleware.OriginPolicy.CheckBrowserRequest). The
// cookie is sent by the browser on its own, so without a check it would be accepted from any
// page; with none set, the cookie credential is refused.
func (s *Service) SetSessionRequestCheck(check func(*http.Request) error) {
	s.sessionCheck = check
}

// SetBrowserSessions enables the session-cookie credential: a request with no Authorization
// header is authenticated by its __Host-sw_session cookie.
func (s *Service) SetBrowserSessions(ss *Sessions) {
	s.sessions = ss
}

// SetRunLogLookup installs the run lookup that lets a log-read-url token keep working past its
// embedded window while its run is unfinished and for logtoken.Grace after completed_at.
func (s *Service) SetRunLogLookup(lookup RunLogLookup) {
	s.runLogLookup = lookup
}

func (s *Service) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// runAllowsLogToken reports whether run keeps an older log-read-url token alive at now: true
// while the run is in a known non-final status, or in a known final status within logtoken.Grace
// after completed_at. Unknown statuses and final runs without completed_at are refused once the
// token's own window has passed.
func runAllowsLogToken(run *models.Run, now time.Time) bool {
	if run == nil {
		return false
	}
	if run.Status.IsNonFinal() {
		return true
	}
	if !run.Status.IsFinal() || run.CompletedAt == nil {
		return false
	}
	return !now.After(run.CompletedAt.Add(logtoken.Grace))
}

func (s *Service) verifyLogToken(ctx context.Context, token, runID string) (logtoken.Credential, bool, error) {
	now := s.currentTime()
	var runAlive func() (bool, error)
	if s.runLogLookup != nil {
		runAlive = func() (bool, error) {
			run, err := s.runLogLookup(ctx, runID)
			if err != nil {
				if errors.Is(err, ErrRunNotFound) || errors.Is(err, gorm.ErrRecordNotFound) {
					return false, nil
				}
				return false, err
			}
			return runAllowsLogToken(run, now), nil
		}
	}
	cred, ok, err := logtoken.VerifyWithRun(token, runID, now, runAlive)
	if err != nil {
		logger.Errorf("auth: looking up run %s for log token: %s", failure.ID(runID), failure.Class(err))
		return logtoken.Credential{}, false, &AuthError{
			Status: http.StatusServiceUnavailable,
			Title:  "Service Unavailable",
			Detail: "temporarily unable to verify log token; retry shortly",
		}
	}
	return cred, ok, nil
}

// ErrEmailNotVerified means the account has an email address Zitadel has not verified. Such an
// account does not reach the platform (#829 D5): it gets no users row and claims no invitation.
var ErrEmailNotVerified = failure.New("the account's email address is not verified")

// NewService constructs the auth service with the production repos.
// The signature accepts the concrete `*repository.UserRepository` so
// production callers stay simple - Go's structural typing means the
// concrete repo satisfies the `UserLookup` interface automatically.
func NewService(userRepo *repository.UserRepository) *Service {
	return &Service{
		userRepo: userRepo,
	}
}

// SetAPIKeyService sets the API key service for authentication
func (s *Service) SetAPIKeyService(apiKeyService APIKeyVerifier) {
	s.apiKeyService = apiKeyService
}

// SetPlatformAdminSeeder sets the service that applies the declared platform administrators at
// sign-in.
func (s *Service) SetPlatformAdminSeeder(seeder PlatformAdminSeeder) {
	s.adminSeeder = seeder
}

// InitializeZitadel initializes the Zitadel verifier with configuration.
// internalAddr (e.g. "localhost:8080") is used to fetch JWKS keys internally
// when the issuer is an external domain, avoiding public internet round-trips.
func (s *Service) InitializeZitadel(issuer, clientID, clientSecret, internalAddr string) error {
	verifier, err := NewZitadelVerifier(issuer, clientID, clientSecret, internalAddr)
	if err != nil {
		return failure.Wrap("failed to create Zitadel verifier", err)
	}
	s.verifier = verifier
	s.issuer = issuer
	s.clientID = clientID
	return nil
}

// RegisterAudience adds a client_id the Zitadel verifier will accept in an access token's
// `aud` (AUD-012). The access token verified at sign-in is issued to the BFF client, so that
// client is registered; tokens for other clients are rejected.
func (s *Service) RegisterAudience(clientID string) {
	if s.verifier != nil {
		s.verifier.AcceptAudience(clientID)
	}
}

func (s *Service) GetUserFromContext(c *gin.Context) (*models.User, error) {
	userID, exists := c.Get("user_id")
	if !exists {
		return nil, failure.New("user not authenticated")
	}

	id, ok := userID.(uuid.UUID)
	if !ok {
		return nil, failure.New("invalid user ID in context")
	}

	user, err := s.userRepo.GetByID(id)
	if err != nil {
		return nil, failure.Wrap("failed to get user", err)
	}

	return user, nil
}

// AuthError is an authentication failure and the response it calls for.
type AuthError struct {
	Status int
	Title  string
	Detail string
	// Code is the JSON:API error code, set where a client must act on the refusal.
	Code string
}

func (e *AuthError) Error() string { return e.Detail }

// errJobTokenRevoked answers an executor whose job token was revoked: the job completed, turned
// terminal or was dispatched again. It carries the job-token-revoked code, the one answer that
// makes an executor stop (#933, D2, AC67, AC72); every other token that does not verify stays 401.
var errJobTokenRevoked = &AuthError{Status: http.StatusForbidden, Title: "Forbidden", Detail: "this job token was revoked: the job ended or another attempt holds it"}

// ExpiredJobTokenKey marks a request that was authenticated with an expired job token, which only
// the state delivery routes accept, and the two routes that take note of an ended apply and refuse it.
const ExpiredJobTokenKey = "job_token_expired"

// expiredJobTokens is implemented by a verifier that can return an expired job token (apikey.Service).
type expiredJobTokens interface {
	ExpiredJobToken(key string) (*models.APIKey, bool)
}

// isStateDeliveryRoute reports whether the request delivers the state an apply left: the only two
// routes an expired job token is accepted on.
func isStateDeliveryRoute(c *gin.Context) bool {
	if c.Request.Method != http.MethodPost {
		return false
	}
	switch c.FullPath() {
	case "/api/v2/runner/jobs/:id/state", "/api/v2/runner/jobs/:id/kept-state":
		return true
	}
	return false
}

// isEndedJobRoute reports whether the request is one an executor still makes when its job is over: it asks
// for its job's status and reports its end. The handlers refuse an expired token like every other route, and
// note that the executor of an ended apply was told to stop, or has stopped.
func isEndedJobRoute(c *gin.Context) bool {
	return c.Request.Method == http.MethodGet && c.FullPath() == "/api/v2/runner/jobs/:id/status" ||
		c.Request.Method == http.MethodPost && c.FullPath() == "/api/v2/runner/jobs/:id/complete"
}

// revokedJobTokens is implemented by a verifier that can tell a revoked job token from an unknown
// one (apikey.Service).
type revokedJobTokens interface {
	IsRevokedJobToken(key string) bool
}

// writeAuthError answers a failed authentication with its error document.
func writeAuthError(c *gin.Context, err error) {
	if errors.Is(err, errJobTokenRevoked) {
		jsonapi.WriteCodedError(c, errJobTokenRevoked.Status, runnercontract.ErrorCodeJobTokenRevoked, errJobTokenRevoked.Title, errJobTokenRevoked.Detail)
		return
	}
	var authErr *AuthError
	if !errors.As(err, &authErr) {
		authErr = &AuthError{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: "invalid token"}
	}
	jsonapi.WriteError(c, authErr.Status, authErr.Title, authErr.Detail)
}

// Authenticate verifies a `tfe-` API token and establishes the caller on the request: the user, and for an API token its kind, its organization and the
// subject it is judged as (rbac.Subject). Every place that accepts a credential, whether from the
// Authorization header or elsewhere, goes through it, so a token is the same token wherever it
// arrives. It sets nothing on failure and returns an *AuthError.
func (s *Service) Authenticate(c *gin.Context, tokenString string) error {
	logger.Debugf("auth: received token (id: %s) for %s %s", shortTokenID(tokenString), c.Request.Method, c.FullPath())

	// Programmatic tokens carry the "tfe-" prefix (Terraform Cloud compatible). Both org-bound and
	// user-bound tokens are api_keys, so a single api-key lookup resolves them.
	if strings.HasPrefix(tokenString, "tfe-") {
		return s.authenticateAPIKey(c, tokenString)
	}

	// Any other value is refused. A Zitadel access token is not a credential for the API: the
	// browser authenticates with its session cookie (backend-for-frontend-session-plan.md, AC32).
	return &AuthError{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: "invalid token"}
}

func (s *Service) authenticateAPIKey(c *gin.Context, tokenString string) error {
	// The "tfe-" prefix is authoritative (#503): an API token is never a JWT, so a lookup miss is
	// terminal. Falling through to JWT verification surfaced revoked/unknown keys as "token is not
	// a JWT (got opaque token)" - misdirecting operators toward Zitadel configuration instead of
	// the token's lifecycle.
	rejected := &AuthError{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: "invalid or revoked API token"}
	if s.apiKeyService == nil {
		return rejected
	}
	apiKey, err := s.apiKeyService.VerifyAPIKey(tokenString)
	if err != nil || apiKey == nil {
		// An apply that timed out, was canceled or lost its launcher delivers its state after its run
		// ended, when its job token has expired. The two state routes take that token; their handlers
		// hold it to the apply attempt it names and to that attempt's deadline.
		if e, ok := s.apiKeyService.(expiredJobTokens); ok && (isStateDeliveryRoute(c) || isEndedJobRoute(c)) {
			if expired, ok := e.ExpiredJobToken(tokenString); ok {
				c.Set(ExpiredJobTokenKey, true)
				return s.establishAPIKey(c, expired)
			}
		}
		if r, ok := s.apiKeyService.(revokedJobTokens); ok && r.IsRevokedJobToken(tokenString) {
			logger.Infof("auth: revoked job token presented (id: %s)", shortTokenID(tokenString))
			return errJobTokenRevoked
		}
		logger.Warnf("%s", rejectedTokenLog(c, tokenString))
		return rejected
	}
	return s.establishAPIKey(c, apiKey)
}

// establishAPIKey establishes a verified API key as the request's caller: its user, its kind, its
// organization and the subject it is judged as.
func (s *Service) establishAPIKey(c *gin.Context, apiKey *models.APIKey) error {
	rejected := &AuthError{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: "invalid or revoked API token"}
	if apiKey.Kind == models.APIKeyKindStateRecovery {
		if _, ok := apikey.ParseStateRecoveryPrincipal(apiKey); !ok || !isStateRecoveryTokenRoute(c) {
			return rejected
		}
		c.Header("Cache-Control", "private, no-store")
	}
	// A key the platform minted for itself (the hosted registration secret, a hosted runner token,
	// a job token) has no owner: it authenticates as itself and establishes no user.
	var user *models.User
	if apiKey.UserID != nil {
		u, err := s.userRepo.GetByID(*apiKey.UserID)
		if err != nil {
			return rejected
		}
		user = u
		// The identity read is the decision point (#1128, D4): it comes before the subject, so a
		// team-scoped key's membership lookup cannot fail first, and before the last use is
		// recorded or anything is set on the request.
		if reason := s.identityRefusal(c.Request.Context(), apiKey, u.ID); reason != "" {
			logger.Infof("auth: refusing api token %s: %s", apiKey.KeyPrefix, reason)
			return rejected
		}
	}
	// Audit credentials cannot establish an identity outside the activity reads, including
	// routes that authenticate the bearer directly rather than running the org wall.
	if apiKey.IsAuditToken {
		read := c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead
		path := c.FullPath()
		if !read || (path != "/api/v2/activities" && path != "/api/v2/activities/recent") {
			return &AuthError{Status: http.StatusForbidden, Title: "Forbidden", Detail: "An audit trail token may only read the organization's audit trail"}
		}
	}
	// The subject is resolved before anything is set, so a failure leaves the request untouched.
	subj, scoped, err := rbac.SubjectForAPIKey(apiKey, s.apiKeyService.IsTeamMember)
	if err != nil {
		logger.Errorf("auth: resolving the scope of api token %s: %s", apiKey.ID, failure.Class(err))
		return &AuthError{Status: http.StatusInternalServerError, Title: "Internal Server Error", Detail: "failed to resolve the token's scope"}
	}
	_ = s.apiKeyService.UpdateLastUsed(apiKey.ID)

	if user != nil {
		c.Set("user_id", user.ID)
		c.Set("user_email", user.Email)
		c.Set("user_name", user.Name)
	}
	c.Set("auth_method", "api_key")
	// Store API key details for runner registration and scope checks
	c.Set("api_key_id", apiKey.ID)
	c.Set("api_key_scopes", []string(apiKey.Scopes))
	c.Set("api_key", apiKey)
	// Org-resolution wall inputs: the token's kind drives how the target org is authorized. An
	// org-bound token also carries its bound org id; a user-bound token carries none (authorized
	// by the user's memberships at the wall instead).
	c.Set("token_kind", apiKey.Kind)
	if apiKey.OrganizationID != nil {
		c.Set("token_org_id", *apiKey.OrganizationID)
	}
	// A token scoped to a team or a project is judged as that team or project by every permission
	// check, not as its owner, whose id stays in user_id for attribution only. See rbac.Subject.
	ctx := c.Request.Context()
	if scoped {
		ctx = rbac.WithSubject(ctx, subj)
	}
	// The key's level goes with every key, also one that is judged as its owner.
	c.Request = c.Request.WithContext(rbac.WithRequestKey(ctx, rbac.RequestKey{
		ID:                apiKey.ID,
		OrganizationToken: apiKey.IsOrgToken,
		Level:             rbac.KeyLevel(apiKey),
		Route:             c.Request.Method + " " + c.FullPath(),
		Changes:           apikey.CoarseLevelForMethod(c.Request.Method) != "read",
	}))
	return nil
}

// identityRefusal is why a key owned by userID is refused for its owner's identity, or "" (#1128, D1,
// D4): a personal key whose owner is recorded deactivated, about whose owner Zitadel has given no
// answer for longer than the limit, or whose class or identity cannot be read, is refused, as a failed user lookup is. Organization credentials are never refused here.
func (s *Service) identityRefusal(ctx context.Context, key *models.APIKey, userID uuid.UUID) string {
	if s.identity == nil {
		return ""
	}
	classifier, ok := s.apiKeyService.(PersonalKeyClassifier)
	if !ok {
		return "the key's class cannot be read"
	}
	personal, err := classifier.KeyIsPersonal(ctx, key)
	if err != nil {
		return "reading the key's class: " + failure.Class(err)
	}
	if !personal {
		return ""
	}
	standing, err := s.identity.Standing(ctx, userID)
	if err != nil {
		return "reading the owner's identity: " + failure.Class(err)
	}
	if standing.State == models.IdentityStateDeactivated {
		return "its owner is deactivated"
	}
	if s.maxStaleness > 0 && standing.Unanswered > s.maxStaleness {
		return "Zitadel has given no answer about its owner for more than " + s.maxStaleness.String()
	}
	return ""
}

// authenticateLogToken establishes the credential a run-bound log token was minted for, as it
// stands now: the API key while it exists and has not expired, judged with its current scope and
// subject, or the user of the browser session that minted it while that session is live. The token itself grants nothing, so a
// revoked key reads no more logs, and the org wall and the run's authorization judge the
// credential exactly as they would judge it in the Authorization header.
func (s *Service) authenticateLogToken(c *gin.Context, cred logtoken.Credential) error {
	rejected := &AuthError{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: "invalid or revoked log token"}
	if cred.APIKeyID != uuid.Nil {
		if s.apiKeyService == nil {
			return rejected
		}
		apiKey, err := s.apiKeyService.ActiveAPIKey(cred.APIKeyID)
		if err != nil || apiKey == nil {
			return rejected
		}
		if err := s.establishAPIKey(c, apiKey); err != nil {
			return rejected
		}
		return nil
	}
	if cred.BrowserSessionID == uuid.Nil || s.sessions == nil {
		return rejected
	}
	session, err := s.sessions.ResolveID(c.Request.Context(), cred.BrowserSessionID)
	if err != nil {
		return rejected
	}
	user, err := s.userRepo.GetByID(session.UserID)
	if err != nil {
		return rejected
	}
	c.Set("user_id", user.ID)
	c.Set("user_email", user.Email)
	c.Set("user_name", user.Name)
	c.Set("auth_method", "log_token")
	return nil
}

// authenticateSession establishes the user of the request's browser session: the
// __Host-sw_session cookie, looked up by its hash and checked against Zitadel when a check is due.
// The request is an interactive user's, so it carries no token kind and the org wall judges it by
// the user's memberships. It sets nothing on failure.
func (s *Service) authenticateSession(c *gin.Context) error {
	required := func(detail string) error {
		return &AuthError{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: detail, Code: CodeAuthenticationRequired}
	}
	raw, err := c.Cookie(SessionCookieName)
	if err != nil || raw == "" {
		logger.Debugf("auth: no credential for path: %s", c.FullPath())
		return required("not signed in")
	}
	if s.sessions == nil {
		return required("not signed in")
	}
	// The CSRF defence comes before the lookup, so a forged request costs no database read and
	// triggers no liveness check.
	if s.sessionCheck == nil {
		return &AuthError{Status: http.StatusForbidden, Title: "Forbidden", Detail: "browser sessions are not accepted here"}
	}
	if err := s.sessionCheck(c.Request); err != nil {
		logger.Warnf("auth: refusing a session request to %s %s: %s", c.Request.Method, c.FullPath(), failure.Class(err))
		return &AuthError{Status: http.StatusForbidden, Title: "Forbidden", Detail: err.Error()}
	}
	session, err := s.sessions.Resolve(c.Request.Context(), raw)
	switch {
	case errors.Is(err, ErrSessionNotFound):
		return required("not signed in")
	case errors.Is(err, ErrSessionExpired):
		return required("the session has expired; sign in again")
	case errors.Is(err, ErrSessionEnded):
		return required("the session has ended; sign in again")
	case err != nil:
		logger.Errorf("auth: %s", failure.Class(err))
		return &AuthError{Status: http.StatusInternalServerError, Title: "Internal Server Error", Detail: "failed to look up the session"}
	}
	user, err := s.userRepo.GetByID(session.UserID)
	if err != nil {
		return required("not signed in")
	}

	c.Set("user_id", user.ID)
	c.Set("user_email", user.Email)
	c.Set("user_name", user.Name)
	c.Set("user_subject", session.ZitadelSubject)
	c.Set("auth_method", "session")
	c.Set(BrowserSessionContextKey, session)

	// A state-changing request is the person acting, so it counts as activity; a GET does not,
	// so background polling cannot keep a forgotten tab signed in.
	if m := c.Request.Method; m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions {
		if err := s.sessions.Touch(session); err != nil {
			logger.Warnf("auth: %s", failure.Class(err))
		}
	}
	return nil
}

// BrowserSessionContextKey holds the *models.BrowserSession of a cookie-authenticated request.
const BrowserSessionContextKey = "browser_session"

// runIDFromLogPath returns the run id of a run log route.
func runIDFromLogPath(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "/api/v2/runs/"), "/")
	return parts[0]
}

// isRunLogPath reports whether path is one of the run log routes, which also accept a credential
// in ?token= (the TFE log-read-url the Terraform CLI fetches without its Authorization header).
func isRunLogPath(path string) bool {
	if !strings.HasPrefix(path, "/api/v2/runs/") {
		return false
	}
	return strings.HasSuffix(path, "/logs") || strings.HasSuffix(path, "/logs/plan") || strings.HasSuffix(path, "/logs/apply")
}

// logTokenFromPath returns the run-bound log token of a log-read-url that carries it in its path,
// /api/v2/runs/:id/logs/{plan,apply}/:token, or "" for any other path. go-tfe's log reader replaces
// the query string of a log-read-url with its own limit and offset and sends no Authorization
// header, so a token in the query never reaches the API from the Terraform CLI.
func logTokenFromPath(path string) string {
	rest, ok := strings.CutPrefix(path, "/api/v2/runs/")
	if !ok {
		return ""
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 4 || parts[0] == "" || parts[1] != "logs" || (parts[2] != "plan" && parts[2] != "apply") {
		return ""
	}
	return parts[3]
}

// RunnerLookupWait is how long a /api/v2/runner/ request waits for a free credential lookup slot
// before it is answered 503.
const RunnerLookupWait = time.Second

// LimitRunnerLookups caps the credential lookups that /api/v2/runner/ requests run at once, so
// requests with unknown credentials cannot hold more database connections than the cap however many
// addresses send them. A slot is held only while the credential is checked, never while the handler
// runs, so a long-polled heartbeat keeps none. A non-positive n leaves the lookups uncapped.
func (s *Service) LimitRunnerLookups(n int) {
	if n > 0 {
		s.runnerLookups = make(chan struct{}, n)
	}
}

// RunnerLookupCap is the cap for a database pool of maxOpen connections: a quarter of the pool, at
// least one, so runner credential checks leave most connections to other requests.
func RunnerLookupCap(maxOpen int) int {
	return max(1, maxOpen/4)
}

// acquireRunnerLookup takes a credential lookup slot for a /api/v2/runner/ request. It waits up to
// RunnerLookupWait; with no free slot it answers 503 with Retry-After and reports false.
func (s *Service) acquireRunnerLookup(c *gin.Context) (release func(), ok bool) {
	if s.runnerLookups == nil || !strings.HasPrefix(c.Request.URL.Path, "/api/v2/runner/") {
		return func() {}, true
	}
	t := time.NewTimer(RunnerLookupWait)
	defer t.Stop()
	select {
	case s.runnerLookups <- struct{}{}:
		return func() { <-s.runnerLookups }, true
	case <-t.C:
	case <-c.Request.Context().Done():
	}
	c.Header("Retry-After", "1")
	jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "too many credential checks in progress; retry shortly")
	c.Abort()
	return nil, false
}

func (s *Service) AuthenticateMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Skip authentication for OPTIONS requests (CORS preflight)
		if c.Request.Method == "OPTIONS" {
			c.Next()
			return
		}
		release, ok := s.acquireRunnerLookup(c)
		if !ok {
			return
		}
		ok = s.authenticate(c)
		release()
		if ok {
			c.Next()
		}
	}
}

// authenticate checks the request's credential and reports whether it may proceed; on false it has
// written the refusal and aborted.
func (s *Service) authenticate(c *gin.Context) bool {
	// TFE-compatible: the run log routes also take a credential in ?token=, either a credential
	// itself or the run-bound log token of a log-read-url. Both are authenticated here exactly as
	// a header credential is, so the org wall and every permission check judge them the same
	// way; a log token re-establishes the credential it was minted for, as that credential
	// stands now.
	// The log-read-url's own form carries the log token in its path. Only a log token is
	// accepted there, never a credential itself.
	if pathToken := logTokenFromPath(c.Request.URL.Path); pathToken != "" {
		err := error(&AuthError{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: "invalid or revoked log token"})
		cred, ok, verifyErr := s.verifyLogToken(c.Request.Context(), pathToken, runIDFromLogPath(c.Request.URL.Path))
		switch {
		case verifyErr != nil:
			err = verifyErr
		case ok:
			err = s.authenticateLogToken(c, cred)
		}
		if err != nil {
			writeAuthError(c, err)
			c.Abort()
			return false
		}
		return true
	}

	if isRunLogPath(c.Request.URL.Path) && c.Query("token") != "" {
		tokenFromQuery := c.Query("token")
		err := s.Authenticate(c, tokenFromQuery)
		if err != nil {
			cred, ok, verifyErr := s.verifyLogToken(c.Request.Context(), tokenFromQuery, runIDFromLogPath(c.Request.URL.Path))
			switch {
			case verifyErr != nil:
				err = verifyErr
			case ok:
				err = s.authenticateLogToken(c, cred)
			}
		}
		if err == nil {
			return true
		}
		if c.GetHeader("Authorization") == "" {
			writeAuthError(c, err)
			c.Abort()
			return false
		}
	}

	// Extract token from Authorization header (standard TFE authentication)
	authHeader := c.GetHeader("Authorization")
	if authHeader == "" {
		// A request with no Authorization header is the browser's: its credential is the session
		// cookie, and with none it has no credential at all. Both refusals carry the code the
		// SPA signs out on. A request that does carry a header is judged by that header alone,
		// so a valid cookie never rescues an invalid bearer token.
		if err := s.authenticateSession(c); err != nil {
			var authErr *AuthError
			if !errors.As(err, &authErr) {
				authErr = &AuthError{Status: http.StatusUnauthorized, Title: "Unauthorized", Detail: "not signed in"}
			}
			jsonapi.WriteCodedError(c, authErr.Status, authErr.Code, authErr.Title, authErr.Detail)
			c.Abort()
			return false
		}
		return true
	}

	// Check for Bearer token
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || parts[0] != "Bearer" {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "invalid authorization header format")
		c.Abort()
		return false
	}

	if err := s.Authenticate(c, parts[1]); err != nil {
		writeAuthError(c, err)
		c.Abort()
		return false
	}
	return true
}

func (s *Service) GetUserID(ctx context.Context) (uuid.UUID, error) {
	// Try to get from gin context if available
	if c, ok := ctx.(*gin.Context); ok {
		userID, exists := c.Get("user_id")
		if exists {
			if idStr, ok := userID.(string); ok {
				// Try to parse as UUID
				if id, err := uuid.Parse(idStr); err == nil {
					return id, nil
				}
				// If not a UUID, return error
				return uuid.Nil, fmt.Errorf("user_id is not a valid UUID: %s", idStr)
			}
		}
	}
	return uuid.Nil, failure.New("user not authenticated")
}

// GetUserSubject returns the Zitadel subject (user ID) from context
func (s *Service) GetUserSubject(c *gin.Context) (string, error) {
	subject, exists := c.Get("user_subject")
	if !exists {
		return "", failure.New("user not authenticated")
	}
	subjectStr, ok := subject.(string)
	if !ok {
		return "", failure.New("invalid subject type")
	}
	return subjectStr, nil
}

// SessionPicture is the signed-in browser user's avatar, read from the session record (set at
// sign-in and refreshed by the liveness check). Other callers have none.
func (s *Service) SessionPicture(c *gin.Context) string {
	if session, ok := c.Get(BrowserSessionContextKey); ok {
		if bs, ok := session.(*models.BrowserSession); ok {
			return bs.Picture
		}
	}
	return ""
}
