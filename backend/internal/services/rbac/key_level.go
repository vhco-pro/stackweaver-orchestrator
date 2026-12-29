// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
)

// RequestKey is what the permission checks know of the API key a request is made with, beside the
// Subject the key is judged as.
type RequestKey struct {
	ID uuid.UUID
	// OrganizationToken identifies the singleton organization authentication token.
	OrganizationToken bool
	// Level is the key's KeyLevel: "read", "write", "admin", LevelUnrestricted, or empty for a key that
	// names none, which reaches no level.
	Level string
	// Route is the method and route pattern of the request, for the log.
	Route string
	// Changes reports whether the request makes a change, by its HTTP method or by AsChange.
	Changes bool
	// describes marks a check whose answer is only shown (see DescribingChange).
	describes bool
}

// LevelUnrestricted is the level of a key that no level limits. It is stated, never the absence of a
// level, so that a scope nobody recognises limits a key instead of freeing it.
const LevelUnrestricted = "unrestricted"

// LevelReaches reports whether a key at level may do what needs required: "read", "write" or "admin".
func LevelReaches(level, required string) bool {
	return level == LevelUnrestricted || levelRank[required] > 0 && levelRank[level] >= levelRank[required]
}

type requestKeyKey struct{}

// WithRequestKey returns a context whose request is made with key.
func WithRequestKey(ctx context.Context, key RequestKey) context.Context {
	return context.WithValue(ctx, requestKeyKey{}, key)
}

// WithoutKeyLevel returns ctx without the level of the request's key. A check on it answers for the
// key's owner: whether a launcher credential still stands is a question about the person, and what
// admits the credential itself is its own scope.
func WithoutKeyLevel(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestKeyKey{}, nil)
}

// AsChange returns ctx with its request counted as a change whatever its method, for a read that hands
// out what a later request accepts as authority to make one.
func AsChange(ctx context.Context) context.Context {
	key, ok := requestKeyFrom(ctx)
	if !ok {
		return ctx
	}
	key.Changes = true
	return WithRequestKey(ctx, key)
}

// DescribingChange is AsChange for a response that tells the caller whether they could make a change. Nobody
// asked for the change, so a key below the level it needs is not logged as refused.
func DescribingChange(ctx context.Context) context.Context {
	key, ok := requestKeyFrom(ctx)
	if !ok {
		return ctx
	}
	key.Changes, key.describes = true, true
	return WithRequestKey(ctx, key)
}

func requestKeyFrom(ctx context.Context) (RequestKey, bool) {
	key, ok := ctx.Value(requestKeyKey{}).(RequestKey)
	return key, ok
}

// IsOrganizationToken distinguishes the organization authentication token from scoped API keys.
func IsOrganizationToken(ctx context.Context) bool {
	key, _ := requestKeyFrom(ctx)
	return key.OrganizationToken
}

// heldToKeyLevel is the answer of a check that administers an organization: who has access to it, and
// which outside systems and machines it trusts. may is what the caller holds without regard to the
// key. A change needs a key at admin, so a key below it is refused and the refusal logged, for an
// operator to find the key to replace. A caller who may not make the change anyway logs nothing.
func heldToKeyLevel(ctx context.Context, check string, may bool) bool {
	key, ok := requestKeyFrom(ctx)
	if !may || !ok || !key.Changes || LevelReaches(key.Level, "admin") {
		return may
	}
	if key.describes {
		return false
	}
	logger.Warn("An API key below the admin level was refused a change that administers its organization",
		"key_id", key.ID.String(), "key_level", key.Level, "route", key.Route, "check", check)
	return false
}

// KeyLevel is the level a key carries, for the org wall and the permission checks alike. It comes from
// the scopes the key is judged by (SubjectForAPIKey): its organization's when it has an organization
// scope of any kind, otherwise its team's, otherwise its projects'. The highest of those counts.
//
// Only a personal token, and an organization's key without scopes or with the wildcard, are
// LevelUnrestricted. Every other key without a recognised level carries none and is empty here: one
// that only registers launchers, one with a permission or a scope this does not know, and one of
// another kind. A project key's level counts within its project; Subject keeps it out of the rest.
func KeyLevel(key *models.APIKey) string {
	if key == nil {
		return ""
	}
	scopes, err := apikey.ParseScopes([]string(key.Scopes))
	if err != nil {
		return ""
	}
	if key.Kind == models.APIKeyKindUser {
		// A personal token acts as its owner. Platform scopes are all it is ever given.
		if slices.ContainsFunc(scopes, func(sc *apikey.Scope) bool { return sc.Type != apikey.ScopeTypePlatform }) {
			return ""
		}
		return LevelUnrestricted
	}
	if key.Kind != models.APIKeyKindOrg || key.OrganizationID == nil {
		return ""
	}
	if len(scopes) == 0 {
		return LevelUnrestricted
	}
	var orgLevel, teamLevel, projectLevel string
	var orgScoped, teamScoped bool
	var team uuid.UUID
	for _, sc := range scopes {
		switch sc.Type {
		case "*":
			return LevelUnrestricted
		case "org":
			orgScoped = true
			if *sc.ResourceID == *key.OrganizationID {
				orgLevel = higherLevel(orgLevel, sc.Permission)
			}
		case "team":
			teamScoped = true
			if key.IsTeamToken && key.TeamID != nil && *sc.ResourceID != *key.TeamID {
				continue // a team token is its own team, whatever else it names
			}
			// Any other key is judged as the last team it names.
			if *sc.ResourceID != team {
				team, teamLevel = *sc.ResourceID, ""
			}
			teamLevel = higherLevel(teamLevel, sc.Permission)
		case "project":
			projectLevel = higherLevel(projectLevel, sc.Permission)
		}
	}
	switch {
	case orgScoped:
		return orgLevel
	case teamScoped || key.IsTeamToken:
		return teamLevel
	default:
		return projectLevel
	}
}

func higherLevel(a, b string) string {
	if levelRank[b] > levelRank[a] {
		return b
	}
	return a
}
