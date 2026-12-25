// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apikey

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type Service struct {
	apiKeyRepo  *repository.APIKeyRepository
	orgRepo     *repository.OrganizationRepository
	projectRepo *repository.ProjectRepository
	teamRepo    *repository.TeamRepository
}

func NewService(apiKeyRepo *repository.APIKeyRepository, orgRepo *repository.OrganizationRepository, projectRepo *repository.ProjectRepository, teamRepo *repository.TeamRepository) *Service {
	return &Service{
		apiKeyRepo:  apiKeyRepo,
		orgRepo:     orgRepo,
		projectRepo: projectRepo,
		teamRepo:    teamRepo,
	}
}

// GenerateAPIKey generates a new API key string
// Format: tfe-<random_base64> (Terraform Cloud compatible)
func GenerateAPIKey() (string, error) {
	// Generate 32 random bytes (256 bits)
	randomBytes := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}

	// Encode to base64 URL-safe (no padding) - matching Terraform Cloud format
	keySuffix := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(randomBytes)

	// Format: tfe-<suffix> (Terraform Cloud compatible)
	return fmt.Sprintf("tfe-%s", keySuffix), nil
}

// HashKey hashes an API key using bcrypt
func HashKey(key string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(key), hashCost)
	if err != nil {
		return "", fmt.Errorf("failed to hash API key: %w", err)
	}
	return string(hash), nil
}

// VerifyKey verifies an API key against its hash
func VerifyKey(key, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(key))
	return err == nil
}

// GetKeyPrefix extracts the first 12 characters of a key for display
// Format: tfe-<first 8 chars of suffix>
func GetKeyPrefix(key string) string {
	// Key format is "tfe-<suffix>"
	// We want to show "tfe-<first 8 chars>"
	if len(key) <= 12 {
		return key
	}
	// Show first 12 characters (tfe- + first 8 chars of suffix)
	return key[:12]
}

// CreateAPIKey creates a new API key for a user.
//
// Every API key MUST be bound to exactly one organization (single-org token
// invariant). A key with no scopes, or whose scopes do not resolve to an
// organization, is rejected - there is no instance-wide token for non-admins.
// ErrInvalidScope is a refusal of the scopes a caller asked a key to carry: something the caller
// corrects, unlike a failure to store the key. errors.Is matches it on every such refusal, and the
// refusal's own text says what is wrong without repeating what the caller sent.
var ErrInvalidScope = errors.New("invalid API key scope")

type scopeRefusal struct{ msg string }

func (e *scopeRefusal) Error() string        { return e.msg }
func (e *scopeRefusal) Is(target error) bool { return target == ErrInvalidScope }

func invalidScope(msg string) error { return &scopeRefusal{msg: msg} }

func (s *Service) CreateAPIKey(userID uuid.UUID, name string, scopes []string, expiresAt *time.Time) (*models.APIKey, string, error) {
	// Reject empty/nil scopes outright. Under the single-org token model an
	// empty scope means "deny", not "full access" - the caller must declare a
	// scope that binds the key to an organization.
	if len(scopes) == 0 {
		return nil, "", invalidScope("API key must declare at least one scope bound to an organization")
	}

	// Generate the API key
	key, err := GenerateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate API key: %w", err)
	}

	// Hash the key
	keyHash, err := HashKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("failed to hash API key: %w", err)
	}

	// Validate and parse scopes
	parsedScopes, err := ParseScopes(scopes)
	if err != nil {
		// The parser's error quotes the scope it could not read; the refusal names the form instead.
		return nil, "", invalidScope("a scope must be of the form type:id:permission, with a valid id")
	}

	// Reject wildcard scopes outright: a `*` scope (or a `*` permission such as `org:<id>:*`)
	// would grant unbounded access and defeat the single-org token model. Install-wide rights
	// are the platform administrator's (#132), carried by the explicit platform:admin scope on a
	// user token, never by a wildcard and never on an organization-bound key.
	for _, scope := range parsedScopes {
		if scope.Type == "*" || scope.Permission == "*" {
			return nil, "", invalidScope("wildcard scopes are not permitted")
		}
	}
	for _, scope := range parsedScopes {
		if scope.Type == ScopeTypePlatform {
			return nil, "", invalidScope("platform scopes are only valid on user tokens")
		}
		// A runner scope makes the key that launcher's identity on the control plane, so it is
		// issued only by CreateRunnerToken when a launcher registers, never on request.
		if scope.Type == "runner" {
			return nil, "", invalidScope("launcher scopes are only issued at launcher registration")
		}
		if scope.Permission == "runner:register" && scope.Type != "org" {
			return nil, "", invalidScope("runner:register is an organization permission")
		}
	}

	// Validate organization, project, and team access
	var orgID *uuid.UUID
	var projectID *uuid.UUID
	var teamID *uuid.UUID

	for _, scope := range parsedScopes {
		if scope.Type == "team" && scope.ResourceID != nil {
			// Validate that the team exists
			team, err := s.teamRepo.GetByID(*scope.ResourceID)
			if err != nil {
				return nil, "", fmt.Errorf("team not found: %w", err)
			}

			// The team is one of an organization the user is in. One of another organization is
			// answered as a team that does not exist.
			if err := s.requireMember(userID, team.OrganizationID); err != nil {
				if errors.Is(err, repository.ErrNotOrganizationMember) {
					return nil, "", fmt.Errorf("team not found: %w", gorm.ErrRecordNotFound)
				}
				return nil, "", err
			}

			// If multiple team scopes, they must all be for the same team
			if teamID != nil && *teamID != *scope.ResourceID {
				return nil, "", invalidScope("API key cannot be scoped to multiple teams")
			}
			teamID = scope.ResourceID

			// If team is scoped, set org ID from team
			if orgID == nil {
				orgID = &team.OrganizationID
			} else if *orgID != team.OrganizationID {
				return nil, "", invalidScope("team does not belong to the specified organization")
			}
		}

		if scope.Type == "org" && scope.ResourceID != nil {
			// Validate that the organization exists and user is a member
			org, err := s.orgRepo.GetByID(*scope.ResourceID)
			if err != nil {
				return nil, "", fmt.Errorf("organization not found: %w", err)
			}

			// Check if user has access to the organization (team-based)
			if err := s.requireMember(userID, *scope.ResourceID); err != nil {
				return nil, "", err
			}
			_ = org // org exists

			// If multiple org scopes, they must all be for the same org
			if orgID != nil && *orgID != *scope.ResourceID {
				return nil, "", invalidScope("API key cannot be scoped to multiple organizations")
			}
			orgID = scope.ResourceID
		}

		if scope.Type == "project" && scope.ResourceID != nil {
			// Validate that the project exists
			project, err := s.projectRepo.GetByID(*scope.ResourceID)
			if err != nil {
				return nil, "", fmt.Errorf("project not found: %w", err)
			}

			// Check if user has access to the project's organization (team-based)
			if err := s.requireMember(userID, project.OrganizationID); err != nil {
				return nil, "", err
			}

			// If multiple project scopes, they must all be for the same project
			if projectID != nil && *projectID != *scope.ResourceID {
				return nil, "", invalidScope("API key cannot be scoped to multiple projects")
			}
			projectID = scope.ResourceID

			// If project is scoped, set org ID from project
			if orgID == nil {
				orgID = &project.OrganizationID
			} else if *orgID != project.OrganizationID {
				return nil, "", invalidScope("project does not belong to the specified organization")
			}
		}
	}

	// Enforce the single-org token invariant: the scopes must resolve to exactly
	// one organization. A key that binds to no org (e.g. only legacy/user/wildcard
	// scopes) is rejected - there is no instance-wide token for non-admins.
	if orgID == nil {
		return nil, "", invalidScope("API key must be scoped to exactly one organization (use an org, project, or team scope)")
	}

	// Create the API key record
	apiKey := &models.APIKey{
		UserID:         &userID,
		Name:           name,
		Kind:           models.APIKeyKindOrg,
		KeyHash:        keyHash,
		KeyPrefix:      GetKeyPrefix(key),
		Scopes:         models.StringArray(scopes),
		OrganizationID: orgID,
		ProjectID:      projectID,
		TeamID:         teamID,
		ExpiresAt:      expiresAt,
	}

	if err := s.apiKeyRepo.CreateForMember(apiKey); err != nil {
		// A membership that ended between the check above and the insert: for a team's key the
		// answer stays the one for a team that does not exist.
		if teamID != nil && errors.Is(err, repository.ErrNotOrganizationMember) {
			return nil, "", fmt.Errorf("team not found: %w", gorm.ErrRecordNotFound)
		}
		return nil, "", fmt.Errorf("failed to create API key: %w", err)
	}

	// Return the API key (plaintext) and the record
	// The plaintext key is only shown once during creation
	return apiKey, key, nil
}

// requireMember returns repository.ErrNotOrganizationMember when the user does not belong to the
// organization.
func (s *Service) requireMember(userID, orgID uuid.UUID) error {
	in, err := s.orgRepo.UserInOrg(userID, orgID)
	if err != nil {
		return fmt.Errorf("checking membership of organization %s: %w", orgID, err)
	}
	if !in {
		return fmt.Errorf("creating a key for organization %s: %w", orgID, repository.ErrNotOrganizationMember)
	}
	return nil
}

// CreateUserToken creates a user-bound (acts-as-user) token - the personal
// access / `terraform login` token. Unlike an org-bound API key it is NOT
// pinned to a single organization: it is authorized by the owning user's
// organization memberships at the request boundary. It therefore carries no
// scopes and a nil OrganizationID.
//
// This is the unified successor to the legacy `tfe_tokens` table: user tokens
// are now kind="user" rows in api_keys so there is a single token subsystem.
func (s *Service) CreateUserToken(userID uuid.UUID, name string, expiresAt *time.Time) (*models.APIKey, string, error) {
	return s.CreateUserTokenWithScopes(userID, name, expiresAt, nil)
}

// CreateUserTokenWithScopes mints a user token carrying the given platform scopes (#132): a
// platform administrator's token for the install-wide admin routes carries platform:admin.
// Only platform:<permission> scopes are accepted, so a user token never carries an organization
// scope; with none it is a plain user token. The caller decides who may mint one.
func (s *Service) CreateUserTokenWithScopes(userID uuid.UUID, name string, expiresAt *time.Time, scopes []string) (*models.APIKey, string, error) {
	stored := models.StringArray{}
	for _, raw := range scopes {
		scope, err := ParseScope(raw)
		if err != nil {
			return nil, "", fmt.Errorf("invalid scope %q: %w", raw, err)
		}
		if scope.Type != ScopeTypePlatform || scope.Permission == "" || scope.Permission == "*" {
			return nil, "", fmt.Errorf("a user token carries platform scopes only, got %q", raw)
		}
		stored = append(stored, scope.Type+":"+scope.Permission)
	}

	key, err := GenerateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate user token: %w", err)
	}

	keyHash, err := HashKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("failed to hash user token: %w", err)
	}

	apiKey := &models.APIKey{
		UserID:    &userID,
		Name:      name,
		Kind:      models.APIKeyKindUser,
		KeyHash:   keyHash,
		KeyPrefix: GetKeyPrefix(key),
		Scopes:    stored,
		ExpiresAt: expiresAt,
	}

	if err := s.apiKeyRepo.Create(apiKey); err != nil {
		return nil, "", fmt.Errorf("failed to create user token: %w", err)
	}

	return apiKey, key, nil
}

// CreateRunnerToken mints a runner-scoped automation token bound to a single
// runner and its organization. It is the credential a self-hosted runner uses
// to authenticate on the /runner/* control plane after registration; the runner
// id is recoverable from the token's scopes (see ScopeChecker.GetScopedRunners).
//
// Unlike CreateAPIKey it does NOT require the user to be an org member and does
// not go through the generic single-org scope validation: a runner is a machine
// identity minted by an already-authorized registration (the caller presented an
// org-scoped key carrying runner:register). The token is org-bound so every
// downstream authorization check can compare the runner's org to the target job.
//
// poolID is the agent pool the launcher registered into. It is stored as the token's AgentPoolID,
// which marks the token as issued through registration as it now works, where the registration
// credential was checked for agent pool permission (RunnerAuth trusts a token with this mark; one
// without it predates the check and stands only while its owner still holds that permission).
func (s *Service) CreateRunnerToken(userID, runnerID, orgID, poolID uuid.UUID, name string) (*models.APIKey, string, error) {
	key, err := GenerateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("generating the launcher token: %w", err)
	}

	keyHash, err := HashKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("hashing the launcher token: %w", err)
	}

	// Explicit per-permission runner scopes (no wildcards - those are rejected by
	// the scope validator). GetScopedRunners keys off the "runner" scope type, so
	// any of these lets the runner-auth middleware recover this runner's id.
	scopes := models.StringArray{
		"runner:" + runnerID.String() + ":heartbeat",
		"runner:" + runnerID.String() + ":jobs",
	}

	expiresAt := time.Now().Add(RunnerTokenTTL)
	apiKey := &models.APIKey{
		UserID:         &userID,
		Name:           name,
		Kind:           models.APIKeyKindOrg,
		KeyHash:        keyHash,
		KeyPrefix:      GetKeyPrefix(key),
		Scopes:         scopes,
		OrganizationID: &orgID,
		AgentPoolID:    &poolID,
		ExpiresAt:      &expiresAt,
	}

	if err := s.apiKeyRepo.Create(apiKey); err != nil {
		return nil, "", fmt.Errorf("creating the launcher token: %w", err)
	}

	return apiKey, key, nil
}

// RunnerTokenTTL is how long a runner token lives without a heartbeat (#933, D1). Every heartbeat
// past half of it renews it (RenewRunnerToken), so a running launcher never sees it expire, while
// the token of a runner that stopped calling dies on its own.
const RunnerTokenTTL = 24 * time.Hour

// RenewRunnerToken extends a runner token to RunnerTokenTTL from now once less than half of that
// remains, so a heartbeat costs a write at most twice a day.
func (s *Service) RenewRunnerToken(key *models.APIKey) error {
	if key == nil || key.ID == uuid.Nil {
		return nil
	}
	if key.ExpiresAt != nil && time.Until(*key.ExpiresAt) > RunnerTokenTTL/2 {
		return nil
	}
	if err := s.apiKeyRepo.SetExpiresAt(key.ID, time.Now().Add(RunnerTokenTTL)); err != nil {
		return fmt.Errorf("renewing launcher token %s: %w", key.ID, err)
	}
	return nil
}

// orgTokenName is the display name given to every organization authentication token
// (tfe_organization_token). The token is identified as a singleton by APIKey.IsOrgToken, not this name.
const orgTokenName = "Organization Token"

// CreateOrganizationToken mints (or regenerates) THE single authentication token for an organization:
// the credential CI/automation uses to act on the org, matching tfe_organization_token. There is at
// most one per org: any existing org token is revoked first, so regenerating invalidates the old value.
//
// The token is a real org-bound automation key (Kind=org, OrganizationID, scope org:<id>:admin) flagged
// IsOrgToken, so it authenticates through the normal api-key path with org-admin access. userID is the
// creating org owner (for ownership/audit); the token authorizes via its scope, not the user's teams.
func (s *Service) CreateOrganizationToken(userID, orgID uuid.UUID, expiresAt *time.Time) (*models.APIKey, string, error) {
	key, err := GenerateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate organization token: %w", err)
	}

	keyHash, err := HashKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("failed to hash organization token: %w", err)
	}

	// Revoke any existing org token so there is only ever one (regenerate semantics).
	if err := s.apiKeyRepo.DeleteOrgToken(orgID); err != nil {
		return nil, "", fmt.Errorf("failed to revoke existing organization token: %w", err)
	}

	apiKey := &models.APIKey{
		UserID:         &userID,
		Name:           orgTokenName,
		Kind:           models.APIKeyKindOrg,
		KeyHash:        keyHash,
		KeyPrefix:      GetKeyPrefix(key),
		Scopes:         models.StringArray{"org:" + orgID.String() + ":admin"},
		OrganizationID: &orgID,
		IsOrgToken:     true,
		ExpiresAt:      expiresAt,
	}

	if err := s.apiKeyRepo.Create(apiKey); err != nil {
		return nil, "", fmt.Errorf("failed to create organization token: %w", err)
	}

	return apiKey, key, nil
}

// GetOrganizationToken returns an org's authentication token metadata (no plaintext), or
// gorm.ErrRecordNotFound if the org has none.
func (s *Service) GetOrganizationToken(orgID uuid.UUID) (*models.APIKey, error) {
	return s.apiKeyRepo.GetOrgToken(orgID)
}

// DeleteOrganizationToken revokes an org's authentication token (no-op if none exists).
func (s *Service) DeleteOrganizationToken(orgID uuid.UUID) error {
	return s.apiKeyRepo.DeleteOrgToken(orgID)
}

// auditTokenName is the display name given to every audit-trail token (tfe_audit_trail_token). The
// token is identified as a singleton by APIKey.IsAuditToken, not this name.
const auditTokenName = "Audit Trail Token" //nolint:gosec // display name, not a credential

// CreateAuditTrailToken mints (or regenerates) THE single audit-trail token for an organization: a
// read-only credential for the org's audit surface, matching tfe_audit_trail_token. It is a distinct
// per-org singleton from the regular org token (an org may hold both); any existing audit token is
// revoked first, so regenerating invalidates the old value.
//
// Unlike the org token it carries a read-only scope (org:<id>:read), so the org-wall permits reads but
// rejects mutations - the closest faithful mapping of TFE's audit-read-only semantics. userID is the
// creating org owner (for ownership/audit).
func (s *Service) CreateAuditTrailToken(userID, orgID uuid.UUID, expiresAt *time.Time) (*models.APIKey, string, error) {
	key, err := GenerateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate audit trail token: %w", err)
	}

	keyHash, err := HashKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("failed to hash audit trail token: %w", err)
	}

	// Revoke any existing audit token so there is only ever one (regenerate semantics).
	if err := s.apiKeyRepo.DeleteAuditToken(orgID); err != nil {
		return nil, "", fmt.Errorf("failed to revoke existing audit trail token: %w", err)
	}

	apiKey := &models.APIKey{
		UserID:         &userID,
		Name:           auditTokenName,
		Kind:           models.APIKeyKindOrg,
		KeyHash:        keyHash,
		KeyPrefix:      GetKeyPrefix(key),
		Scopes:         models.StringArray{"org:" + orgID.String() + ":read"},
		OrganizationID: &orgID,
		IsAuditToken:   true,
		ExpiresAt:      expiresAt,
	}

	if err := s.apiKeyRepo.Create(apiKey); err != nil {
		return nil, "", fmt.Errorf("failed to create audit trail token: %w", err)
	}

	return apiKey, key, nil
}

// GetAuditTrailToken returns an org's audit-trail token metadata (no plaintext), or
// gorm.ErrRecordNotFound if the org has none.
func (s *Service) GetAuditTrailToken(orgID uuid.UUID) (*models.APIKey, error) {
	return s.apiKeyRepo.GetAuditToken(orgID)
}

// DeleteAuditTrailToken revokes an org's audit-trail token (no-op if none exists).
func (s *Service) DeleteAuditTrailToken(orgID uuid.UUID) error {
	return s.apiKeyRepo.DeleteAuditToken(orgID)
}

// teamTokenName is the display name given to every team authentication token (tfe_team_token). The
// token is identified as a singleton by APIKey.IsTeamToken, not this name.
const teamTokenName = "Team Token"

// CreateTeamToken mints (or regenerates) THE single (legacy, descriptionless) authentication token
// for a team: the credential CI/automation uses to act as the team, matching tfe_team_token. There is
// at most one per team: any existing team token is revoked first, so regenerating invalidates the old
// value.
//
// The token is a real team-scoped automation key (Kind=org so it flows through the normal api-key
// path, OrganizationID = the team's org, TeamID, scope team:<id>:admin) flagged IsTeamToken. The
// org-wall binds it to the team's org and defers its team scope to per-handler authorization. userID
// is the creating org owner (for ownership/audit); the token authorizes via its scope, not the user's
// teams.
func (s *Service) CreateTeamToken(userID, teamID, orgID uuid.UUID, expiresAt *time.Time) (*models.APIKey, string, error) {
	key, err := GenerateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate team token: %w", err)
	}

	keyHash, err := HashKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("failed to hash team token: %w", err)
	}

	// Revoke any existing team token so there is only ever one (regenerate semantics).
	if err := s.apiKeyRepo.DeleteTeamToken(teamID); err != nil {
		return nil, "", fmt.Errorf("failed to revoke existing team token: %w", err)
	}

	apiKey := &models.APIKey{
		UserID:         &userID,
		Name:           teamTokenName,
		Kind:           models.APIKeyKindOrg,
		KeyHash:        keyHash,
		KeyPrefix:      GetKeyPrefix(key),
		Scopes:         models.StringArray{"team:" + teamID.String() + ":admin"},
		OrganizationID: &orgID,
		TeamID:         &teamID,
		IsTeamToken:    true,
		ExpiresAt:      expiresAt,
	}

	if err := s.apiKeyRepo.Create(apiKey); err != nil {
		return nil, "", fmt.Errorf("failed to create team token: %w", err)
	}

	return apiKey, key, nil
}

// GetTeamToken returns a team's authentication token metadata (no plaintext), or
// gorm.ErrRecordNotFound if the team has none.
func (s *Service) GetTeamToken(teamID uuid.UUID) (*models.APIKey, error) {
	return s.apiKeyRepo.GetTeamToken(teamID)
}

// DeleteTeamToken revokes a team's authentication token (no-op if none exists).
func (s *Service) DeleteTeamToken(teamID uuid.UUID) error {
	return s.apiKeyRepo.DeleteTeamToken(teamID)
}

// CreateAgentToken mints an agent registration token (tfe_agent_token) bound to a single agent pool:
// the credential an agent presents to register into that pool. Unlike the org/team tokens a pool may
// have many, so this always creates a new one (no regenerate/singleton semantics).
//
// The token is a real org-bound automation key (Kind=org, OrganizationID = the pool's org, scope
// org:<org>:runner:register) additionally bound to AgentPoolID and flagged IsAgentToken. It flows
// through the normal api-key path; the runner registration handler enforces that a runner presenting
// it may only join AgentPoolID. description (required by the provider) is stored as the key name.
func (s *Service) CreateAgentToken(userID, poolID, orgID uuid.UUID, description string) (*models.APIKey, string, error) {
	apiKey, key, err := newAgentToken(userID, poolID, orgID, description)
	if err != nil {
		return nil, "", err
	}

	if err := s.apiKeyRepo.Create(apiKey); err != nil {
		return nil, "", fmt.Errorf("failed to create agent token: %w", err)
	}

	return apiKey, key, nil
}

// JIT registration token lifetimes (#933, D11): long enough for an operator to start the pod that
// presents it, short enough that a leaked one is worth little.
const (
	DefaultJITTokenTTL = 10 * time.Minute
	MaxJITTokenTTL     = time.Hour
)

// CreateJITToken mints a just-in-time registration token for one pool: an agent token that
// registers one launcher once (IsJITToken) and expires after ttl, clamped to MaxJITTokenTTL.
// It returns the stored key and the plaintext, shown once.
func (s *Service) CreateJITToken(userID, poolID, orgID uuid.UUID, ttl time.Duration) (*models.APIKey, string, error) {
	if ttl <= 0 {
		ttl = DefaultJITTokenTTL
	}
	ttl = min(ttl, MaxJITTokenTTL)
	apiKey, key, err := newAgentToken(userID, poolID, orgID, "just-in-time registration")
	if err != nil {
		return nil, "", err
	}
	expires := time.Now().UTC().Add(ttl)
	apiKey.IsJITToken, apiKey.ExpiresAt = true, &expires
	if err := s.apiKeyRepo.Create(apiKey); err != nil {
		return nil, "", fmt.Errorf("storing the just-in-time token: %w", err)
	}
	return apiKey, key, nil
}

// UseJITToken uses a just-in-time registration token up, reporting whether it was still unused.
func (s *Service) UseJITToken(id uuid.UUID) (bool, error) {
	return s.apiKeyRepo.UseJITToken(id)
}

// newAgentToken builds (but does not store) an agent token record and returns it with its plaintext.
func newAgentToken(userID, poolID, orgID uuid.UUID, description string) (*models.APIKey, string, error) {
	key, err := GenerateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("generating agent token: %w", err)
	}

	keyHash, err := HashKey(key)
	if err != nil {
		return nil, "", fmt.Errorf("hashing agent token: %w", err)
	}

	return &models.APIKey{
		UserID:         &userID,
		Name:           description,
		Kind:           models.APIKeyKindOrg,
		KeyHash:        keyHash,
		KeyPrefix:      GetKeyPrefix(key),
		Scopes:         models.StringArray{"org:" + orgID.String() + ":runner:register"},
		OrganizationID: &orgID,
		AgentPoolID:    &poolID,
		IsAgentToken:   true,
	}, key, nil
}

// Agent token rotation grace window bounds. The default gives an operator a working day to roll
// the new token out to every agent; the cap keeps a "rotated" credential from living on for
// weeks, which would defeat the point of rotating it.
const (
	DefaultAgentTokenRotationGrace = 24 * time.Hour
	MaxAgentTokenRotationGrace     = 7 * 24 * time.Hour
)

// RotateAgentToken replaces the agent token old with a new token for the same pool and
// description, returning the new record and its plaintext (shown once). The old token keeps
// authenticating for grace, so agents can be moved to the new token without a registration gap,
// and is rejected afterwards; a zero grace retires it immediately. The old token's expiry is
// never extended, so rotating an already-rotated token does not prolong it.
//
// Rotation is a Stackweaver extension: the TFE agent-token API has no rotate action.
func (s *Service) RotateAgentToken(userID uuid.UUID, old *models.APIKey, grace time.Duration) (*models.APIKey, string, error) {
	if !old.IsAgentToken || old.AgentPoolID == nil || old.OrganizationID == nil {
		return nil, "", fmt.Errorf("rotating key %s: not an agent token", old.ID)
	}
	if grace < 0 || grace > MaxAgentTokenRotationGrace {
		return nil, "", fmt.Errorf("rotating agent token %s: grace period %s outside 0..%s", old.ID, grace, MaxAgentTokenRotationGrace)
	}

	replacement, key, err := newAgentToken(userID, *old.AgentPoolID, *old.OrganizationID, old.Name)
	if err != nil {
		return nil, "", err
	}
	// UTC because expires_at is a timestamp without time zone; every writer must agree on the
	// zone for the VerifyAPIKey comparison to mean anything.
	if err := s.apiKeyRepo.RotateAgentToken(old.ID, replacement, time.Now().UTC().Add(grace)); err != nil {
		return nil, "", fmt.Errorf("rotating agent token %s: %w", old.ID, err)
	}
	return replacement, key, nil
}

// ListAgentTokens returns a pool's agent registration tokens (metadata only, no plaintext).
func (s *Service) ListAgentTokens(poolID uuid.UUID) ([]*models.APIKey, error) {
	return s.apiKeyRepo.ListAgentTokens(poolID)
}

// GetAgentToken returns a single agent token by id (metadata only), or gorm.ErrRecordNotFound if the
// id is not an agent token.
func (s *Service) GetAgentToken(id uuid.UUID) (*models.APIKey, error) {
	return s.apiKeyRepo.GetAgentToken(id)
}

// DeleteAgentToken revokes a single agent token by id. Returns whether a row was deleted so the
// handler can 404 an unknown id.
func (s *Service) DeleteAgentToken(id uuid.UUID) (bool, error) {
	n, err := s.apiKeyRepo.DeleteAgentToken(id)
	return n > 0, err
}

// AgentPoolBindingForKey returns the pool an api key is bound to when it is an agent token, or nil
// when the key is not an agent token (an ordinary org-level runner:register key with no pool
// restriction). The runner registration handler uses this to confine a pool token to its own pool.
func (s *Service) AgentPoolBindingForKey(apiKeyID uuid.UUID) (*uuid.UUID, error) {
	apiKey, err := s.apiKeyRepo.GetByID(apiKeyID)
	if err != nil {
		return nil, err
	}
	if !apiKey.IsAgentToken {
		// Not an agent token: no pool binding and no error - the caller treats a nil pool as
		// "unrestricted" (an ordinary org-level runner:register key).
		return nil, nil //nolint:nilnil // (nil, nil) is the documented "no binding" signal
	}
	return apiKey.AgentPoolID, nil
}

// DeleteAPIKeysForRunner removes every token minted for a runner (by its
// runner:<id>:* scopes). Called when a runner is deregistered/deleted so its
// credentials cannot outlive it.
func (s *Service) DeleteAPIKeysForRunner(runnerID uuid.UUID) error {
	return s.apiKeyRepo.DeleteByScopePrefix("runner:" + runnerID.String() + ":")
}

// ListAPIKeys lists a user's org-bound automation keys (kind="org").
// User-bound tokens are listed separately via ListUserTokens.
func (s *Service) ListAPIKeys(userID uuid.UUID) ([]*models.APIKey, error) {
	return s.apiKeyRepo.GetByUserIDAndKind(userID, models.APIKeyKindOrg)
}

// ListUserTokens lists a user's user-bound (acts-as-user) tokens (kind="user").
func (s *Service) ListUserTokens(userID uuid.UUID) ([]*models.APIKey, error) {
	return s.apiKeyRepo.GetByUserIDAndKind(userID, models.APIKeyKindUser)
}

// GetAPIKey gets a single API key by ID (for the owner)
func (s *Service) GetAPIKey(id uuid.UUID, userID uuid.UUID) (*models.APIKey, error) {
	apiKey, err := s.apiKeyRepo.GetByID(id)
	if err != nil {
		return nil, err
	}

	// Verify ownership
	if apiKey.UserID == nil || *apiKey.UserID != userID {
		return nil, fmt.Errorf("API key not found")
	}

	return apiKey, nil
}

// DeleteAPIKey deletes an API key
func (s *Service) DeleteAPIKey(id uuid.UUID, userID uuid.UUID) error {
	_, err := s.RemoveAPIKey(id, userID)
	return err
}

// RemoveAPIKey deletes the owner's key as DeleteAPIKey does and reports whether the DELETE removed
// it: false for a key another request removed after the ownership read.
func (s *Service) RemoveAPIKey(id uuid.UUID, userID uuid.UUID) (removed bool, err error) {
	// Verify ownership
	apiKey, err := s.apiKeyRepo.GetByID(id)
	if err != nil {
		return false, err
	}

	if apiKey.UserID == nil || *apiKey.UserID != userID {
		return false, fmt.Errorf("API key not found")
	}

	return s.apiKeyRepo.Remove(id)
}

// VerifyAPIKey verifies an API key and returns the associated API key record
// Uses the key prefix for fast lookup, then verifies with bcrypt
func (s *Service) VerifyAPIKey(key string) (*models.APIKey, error) {
	// Extract prefix for fast lookup
	keyPrefix := GetKeyPrefix(key)

	// Get API keys with matching prefix (much faster than checking all keys)
	apiKeys, err := s.apiKeyRepo.GetByPrefix(keyPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to lookup API keys: %w", err)
	}

	// Verify each key with matching prefix
	for _, apiKey := range apiKeys {
		// Verify the full key against the hash
		if VerifyKey(key, apiKey.KeyHash) {
			// Check if expired
			if apiKey.ExpiresAt != nil && apiKey.ExpiresAt.Before(time.Now()) {
				return nil, fmt.Errorf("API key has expired")
			}
			return apiKey, nil
		}
	}

	return nil, fmt.Errorf("invalid API key")
}

// UpdateLastUsed updates the last used timestamp for an API key
func (s *Service) UpdateLastUsed(id uuid.UUID) error {
	return s.apiKeyRepo.UpdateLastUsed(id)
}

// ActiveAPIKey returns the key with this id while it exists and has not expired.
func (s *Service) ActiveAPIKey(id uuid.UUID) (*models.APIKey, error) {
	apiKey, err := s.apiKeyRepo.GetByID(id)
	if err != nil {
		return nil, fmt.Errorf("getting API key %s: %w", id, err)
	}
	if apiKey.ExpiresAt != nil && apiKey.ExpiresAt.Before(time.Now()) {
		return nil, fmt.Errorf("API key %s has expired", id)
	}
	return apiKey, nil
}

// IsTeamMember reports whether userID belongs to teamID.
func (s *Service) IsTeamMember(teamID, userID uuid.UUID) (bool, error) {
	return s.teamRepo.IsMember(teamID, userID)
}

// CheckPermission checks if an API key has permission for a specific resource
// Returns true if the key has the requested permission
func (s *Service) CheckPermission(apiKey *models.APIKey, resourceType string, resourceID *uuid.UUID, permission string) (bool, error) {
	checker, err := NewScopeChecker(apiKey.Scopes)
	if err != nil {
		return false, fmt.Errorf("failed to parse scopes: %w", err)
	}

	// Check if key is scoped to a specific organization/project
	if apiKey.OrganizationID != nil {
		// If resource is organization-scoped, verify it matches
		if resourceType == "org" && resourceID != nil {
			if *apiKey.OrganizationID != *resourceID {
				return false, nil
			}
		}
		// If resource is project-scoped, verify it belongs to the org
		if resourceType == "project" && resourceID != nil {
			project, err := s.projectRepo.GetByID(*resourceID)
			if err != nil {
				return false, nil
			}
			if project.OrganizationID != *apiKey.OrganizationID {
				return false, nil
			}
		}
	}

	if apiKey.ProjectID != nil {
		// If resource is project-scoped, verify it matches
		if resourceType == "project" && resourceID != nil {
			if *apiKey.ProjectID != *resourceID {
				return false, nil
			}
		}
	}

	return checker.HasPermission(resourceType, resourceID, permission), nil
}

// CheckOrgPermission checks if an API key has permission for an organization
func (s *Service) CheckOrgPermission(apiKey *models.APIKey, orgID uuid.UUID, permission string) (bool, error) {
	return s.CheckPermission(apiKey, "org", &orgID, permission)
}

// CheckProjectPermission checks if an API key has permission for a project
func (s *Service) CheckProjectPermission(apiKey *models.APIKey, projectID uuid.UUID, permission string) (bool, error) {
	return s.CheckPermission(apiKey, "project", &projectID, permission)
}

// CheckUserPermission checks if an API key has permission for user operations
func (s *Service) CheckUserPermission(apiKey *models.APIKey, permission string) (bool, error) {
	return s.CheckPermission(apiKey, "user", nil, permission)
}

// GetScopeChecker returns a scope checker for an API key
func (s *Service) GetScopeChecker(apiKey *models.APIKey) (*ScopeChecker, error) {
	return NewScopeChecker(apiKey.Scopes)
}
