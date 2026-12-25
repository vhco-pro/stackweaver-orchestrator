// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apikey

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

// coarseRank ranks the coarse access levels so the hierarchy
// read < write < admin can be compared. A higher level grants every lower
// level (an `admin` scope satisfies a `read` requirement).
var coarseRank = map[string]int{"read": 1, "write": 2, "admin": 3}

// CoarseLevelForMethod maps an HTTP method to the minimum coarse access level
// a token must hold to perform it. Safe (read-only) methods require `read`;
// every mutating method requires `write`.
func CoarseLevelForMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return "read"
	default:
		return "write"
	}
}

// Scope represents a parsed API key scope
type Scope struct {
	Type       string     // "org", "project", "team", "runner", "user", "platform", or "*" for all
	ResourceID *uuid.UUID // Organization, Project, or Team ID (nil for user scopes or wildcard)
	Permission string     // "read", "write", "admin", etc.
}

// ParseScope parses a scope string into a Scope struct
// Formats:
//   - "*" - all permissions
//   - "org:<org_id>:<permission>" - organization-scoped (e.g., "org:123:read")
//   - "project:<project_id>:<permission>" - project-scoped (e.g., "project:456:write")
//   - "team:<team_id>:<permission>" - team-scoped (e.g., "team:789:read")
//   - "runner:<runner_id>:<permission>" - runner-scoped (e.g., "runner:abc:heartbeat")
//   - "user:<permission>" - user-scoped (e.g., "user:read")
//   - "platform:<permission>" - install-wide, on user tokens only (#132); the one permission is
//     "admin", which lets a platform administrator's token call the install-wide admin routes.
//     It is evaluated by ScopeChecker.HasPlatformAdmin alone and is invisible to every
//     organization-level check.
//   - "<permission>" - legacy format, treated as user scope (e.g., "read")
//
// Runner-specific permissions:
//   - "org:<org_id>:runner:register" - allows registering a runner for the organization
//   - "org:<org_id>:runner:terraform" - runner can execute Terraform jobs
//   - "org:<org_id>:runner:ansible" - runner can execute Ansible jobs
//   - "org:<org_id>:runner:combined" - runner can execute both Terraform and Ansible jobs
//   - "runner:<runner_id>:heartbeat" - runner can send heartbeats
//   - "runner:<runner_id>:jobs" - runner can receive and report job status
func ParseScope(scopeStr string) (*Scope, error) {
	scopeStr = strings.TrimSpace(scopeStr)

	// Wildcard scope
	if scopeStr == "*" {
		return &Scope{
			Type:       "*",
			ResourceID: nil,
			Permission: "*",
		}, nil
	}

	parts := strings.Split(scopeStr, ":")

	// Legacy format: just permission (e.g., "read", "write")
	if len(parts) == 1 {
		return &Scope{
			Type:       "user",
			ResourceID: nil,
			Permission: parts[0],
		}, nil
	}

	// Format: "type:resource_id:permission" or "type:permission"
	if len(parts) == 2 {
		// Format: "user:read" or "org:read" (without resource ID - invalid for org/project)
		if parts[0] == "user" {
			return &Scope{
				Type:       "user",
				ResourceID: nil,
				Permission: parts[1],
			}, nil
		}
		if parts[0] == ScopeTypePlatform {
			return &Scope{
				Type:       ScopeTypePlatform,
				ResourceID: nil,
				Permission: parts[1],
			}, nil
		}
		// For org/project/team, resource ID is required
		return nil, fmt.Errorf("invalid scope format: %s (resource ID required for %s scopes)", scopeStr, parts[0])
	}

	if len(parts) >= 3 {
		scopeType := parts[0]
		resourceIDStr := parts[1]
		// Join remaining parts as the permission to support compound permissions
		// e.g., "org:<org_id>:runner:register" -> permission = "runner:register"
		permission := strings.Join(parts[2:], ":")

		if scopeType != "org" && scopeType != "project" && scopeType != "team" && scopeType != "runner" {
			return nil, fmt.Errorf("invalid scope type: %s (must be 'org', 'project', 'team', 'runner', or 'user')", scopeType)
		}

		resourceID, err := uuid.Parse(resourceIDStr)
		if err != nil {
			return nil, fmt.Errorf("invalid resource ID in scope: %s", resourceIDStr)
		}

		return &Scope{
			Type:       scopeType,
			ResourceID: &resourceID,
			Permission: permission,
		}, nil
	}

	return nil, fmt.Errorf("invalid scope format: %s", scopeStr)
}

// ParseScopes parses multiple scope strings
func ParseScopes(scopeStrs []string) ([]*Scope, error) {
	scopes := make([]*Scope, 0, len(scopeStrs))
	for _, scopeStr := range scopeStrs {
		scope, err := ParseScope(scopeStr)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, scope)
	}
	return scopes, nil
}

// HasPermission checks if a scope grants a specific permission
func (s *Scope) HasPermission(permission string) bool {
	if s.Permission == "*" {
		return true
	}
	return s.Permission == permission
}

// MatchesResource checks if a scope matches a specific resource
func (s *Scope) MatchesResource(resourceType string, resourceID *uuid.UUID) bool {
	// Wildcard matches everything
	if s.Type == "*" {
		return true
	}

	// Type must match
	if s.Type != resourceType {
		return false
	}

	// For user scopes, resourceID is nil and matches any user context
	if s.Type == "user" {
		return true
	}

	// For org/project scopes, resource ID must match
	if s.ResourceID == nil {
		return false
	}
	if resourceID == nil {
		return false
	}
	return s.ResourceID.String() == resourceID.String()
}

// ScopeTypePlatform is the scope type of the install-wide platform scopes (#132).
const ScopeTypePlatform = "platform"

// PlatformAdminScope is the scope a platform administrator's user token carries to call the
// install-wide admin routes.
const PlatformAdminScope = "platform:admin"

// ScopeChecker provides methods to check permissions for API keys
type ScopeChecker struct {
	// scopes holds every scope but the platform ones, so each organization-level method sees
	// exactly what it sees for the same token without them.
	scopes []*Scope
	// platform holds the platform scopes, read by HasPlatformAdmin only.
	platform []*Scope
}

// NewScopeChecker creates a new scope checker from scope strings
func NewScopeChecker(scopeStrs []string) (*ScopeChecker, error) {
	scopes, err := ParseScopes(scopeStrs)
	if err != nil {
		return nil, err
	}
	sc := &ScopeChecker{}
	for _, s := range scopes {
		if s.Type == ScopeTypePlatform {
			sc.platform = append(sc.platform, s)
			continue
		}
		sc.scopes = append(sc.scopes, s)
	}
	return sc, nil
}

// HasPlatformAdmin reports whether the token carries the platform:admin scope. It says nothing
// about the token's owner: the platform administrator check also requires the owner's flag.
func (sc *ScopeChecker) HasPlatformAdmin() bool {
	for _, s := range sc.platform {
		if s.Permission == "admin" {
			return true
		}
	}
	return false
}

// HasPermission checks if any scope grants the requested permission
// resourceType: "org", "project", or "user"
// resourceID: Organization or Project ID (nil for user scopes)
// permission: "read", "write", "admin", etc.
func (sc *ScopeChecker) HasPermission(resourceType string, resourceID *uuid.UUID, permission string) bool {
	// Empty scopes means full access (backward compatibility)
	if len(sc.scopes) == 0 {
		return true
	}

	for _, scope := range sc.scopes {
		// Check if scope matches resource
		if !scope.MatchesResource(resourceType, resourceID) {
			continue
		}

		// Check if scope grants permission
		if scope.HasPermission(permission) {
			return true
		}
	}

	return false
}

// HasOrgPermission checks if the scopes grant permission for an organization
func (sc *ScopeChecker) HasOrgPermission(orgID uuid.UUID, permission string) bool {
	return sc.HasPermission("org", &orgID, permission)
}

// GrantsOrgLevel reports whether the token's org-typed scopes grant at least
// the requested coarse access level (read < write < admin) for orgID. It
// honors the hierarchy, so an `admin` scope satisfies a `write` or `read`
// requirement and a `write` scope satisfies a `read` requirement.
//
// hasOrgScope reports whether the token carries any org-typed scope for orgID
// at all. The caller uses it to decide whether to enforce: a token scoped only
// to a project or team within the org (no org-level scope) cannot be evaluated
// at the org granularity, so the wall defers those to per-handler checks rather
// than wrongly denying them.
func (sc *ScopeChecker) GrantsOrgLevel(orgID uuid.UUID, required string) (granted, hasOrgScope bool) {
	reqRank, ok := coarseRank[required]
	if !ok {
		return false, false
	}
	for _, scope := range sc.scopes {
		if scope.Type != "org" || scope.ResourceID == nil || *scope.ResourceID != orgID {
			continue
		}
		hasOrgScope = true
		if coarseRank[scope.Permission] >= reqRank {
			granted = true
		}
	}
	return granted, hasOrgScope
}

// GrantsTeamLevel reports whether the token's team-typed scopes for teamID grant at least the
// requested coarse access level (read < write < admin), honoring the hierarchy.
func (sc *ScopeChecker) GrantsTeamLevel(teamID uuid.UUID, required string) bool {
	reqRank, ok := coarseRank[required]
	if !ok {
		return false
	}
	for _, scope := range sc.scopes {
		if scope.Type == "team" && scope.ResourceID != nil && *scope.ResourceID == teamID && coarseRank[scope.Permission] >= reqRank {
			return true
		}
	}
	return false
}

// GrantsScopedLevel reports whether any of the token's project or team scopes grants at least
// the requested coarse access level (read < write < admin).
func (sc *ScopeChecker) GrantsScopedLevel(required string) bool {
	reqRank, ok := coarseRank[required]
	if !ok {
		return false
	}
	for _, scope := range sc.scopes {
		if (scope.Type == "project" || scope.Type == "team") && scope.ResourceID != nil && coarseRank[scope.Permission] >= reqRank {
			return true
		}
	}
	return false
}

// HasProjectPermission checks if the scopes grant permission for a project
func (sc *ScopeChecker) HasProjectPermission(projectID uuid.UUID, permission string) bool {
	return sc.HasPermission("project", &projectID, permission)
}

// HasUserPermission checks if the scopes grant permission for user operations
func (sc *ScopeChecker) HasUserPermission(permission string) bool {
	return sc.HasPermission("user", nil, permission)
}

// GetScopedOrganizations returns all organization IDs that are explicitly scoped
func (sc *ScopeChecker) GetScopedOrganizations() []uuid.UUID {
	orgIDs := make([]uuid.UUID, 0)
	for _, scope := range sc.scopes {
		if scope.Type == "org" && scope.ResourceID != nil {
			orgIDs = append(orgIDs, *scope.ResourceID)
		}
	}
	return orgIDs
}

// GetScopedProjects returns all project IDs that are explicitly scoped
func (sc *ScopeChecker) GetScopedProjects() []uuid.UUID {
	projectIDs := make([]uuid.UUID, 0)
	for _, scope := range sc.scopes {
		if scope.Type == "project" && scope.ResourceID != nil {
			projectIDs = append(projectIDs, *scope.ResourceID)
		}
	}
	return projectIDs
}

// GetScopedTeams returns all team IDs that are explicitly scoped
func (sc *ScopeChecker) GetScopedTeams() []uuid.UUID {
	teamIDs := make([]uuid.UUID, 0)
	for _, scope := range sc.scopes {
		if scope.Type == "team" && scope.ResourceID != nil {
			teamIDs = append(teamIDs, *scope.ResourceID)
		}
	}
	return teamIDs
}

// GetScopedRunners returns all runner IDs that are explicitly scoped
func (sc *ScopeChecker) GetScopedRunners() []uuid.UUID {
	runnerIDs := make([]uuid.UUID, 0)
	for _, scope := range sc.scopes {
		if scope.Type == "runner" && scope.ResourceID != nil {
			runnerIDs = append(runnerIDs, *scope.ResourceID)
		}
	}
	return runnerIDs
}

// HasRunnerRegisterPermission checks if the scopes grant runner:register for an organization
func (sc *ScopeChecker) HasRunnerRegisterPermission(orgID uuid.UUID) bool {
	return sc.HasOrgPermission(orgID, "runner:register")
}

// HasTeamPermission checks if the scopes grant permission for a team
func (sc *ScopeChecker) HasTeamPermission(teamID uuid.UUID, permission string) bool {
	return sc.HasPermission("team", &teamID, permission)
}

// HasRunnerPermission checks if the scopes grant permission for a runner
func (sc *ScopeChecker) HasRunnerPermission(runnerID uuid.UUID, permission string) bool {
	return sc.HasPermission("runner", &runnerID, permission)
}

// IsUnrestricted returns true if the scopes allow unrestricted access (empty or wildcard)
func (sc *ScopeChecker) IsUnrestricted() bool {
	if len(sc.scopes) == 0 {
		return true
	}
	for _, scope := range sc.scopes {
		if scope.Type == "*" {
			return true
		}
	}
	return false
}
