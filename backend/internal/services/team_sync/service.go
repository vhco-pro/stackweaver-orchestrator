// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package team_sync makes team and organization memberships follow what an external identity
// provider (Entra ID, Okta, Cognito, Keycloak and others) says about a user's groups. At each
// sign-in through a provider, the auth proxy hands the provider's answer for that sign-in to Apply,
// which maps its groups to teams through their sso_team_id and the provider that manages them.
package team_sync

import (
	"os"
	"strings"

	"github.com/google/uuid"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"gorm.io/gorm"
)

// Config holds the configuration for the TeamSyncService.
type Config struct {
	// Enabled controls whether automatic team sync is active.
	// Set via ENABLE_OIDC_TEAM_SYNC environment variable.
	Enabled bool

	// RemoveFromNonSSOTeams controls whether an authoritative answer removes the user from the
	// teams its provider manages whose sso_team_id is not among the groups, and then from the
	// organization memberships sync created that are left without a team. It never touches a team
	// without an sso_team_id or the owners team.
	// Set via OIDC_REMOVE_FROM_NON_SSO_TEAMS environment variable.
	RemoveFromNonSSOTeams bool

	// FollowSoleProvider lets a team that has an sso_team_id and names no provider follow the one
	// login provider of the signing-in user's Zitadel organization. It is for an installation with
	// one tenant. Off, such a team follows no provider: the user's sign-in context says nothing
	// about the organization that owns the team, so on an installation with several tenants one
	// tenant's provider could otherwise reach another tenant's team.
	// Set via OIDC_TEAMS_FOLLOW_SOLE_PROVIDER environment variable.
	FollowSoleProvider bool

	// GroupOrganizations limits the organizations each answering provider can change.
	// A nil map allows every organization. A provider absent from a configured map
	// can change none. Set via OIDC_GROUP_ORGANIZATIONS.
	GroupOrganizations map[string][]uuid.UUID
}

// ConfigFromEnv loads TeamSync configuration from environment variables.
func ConfigFromEnv() (Config, error) {
	organizations, err := parseGroupOrganizations(os.LookupEnv(groupOrganizationsEnv))
	if err != nil {
		return Config{}, err
	}
	return Config{
		Enabled:               strings.EqualFold(os.Getenv("ENABLE_OIDC_TEAM_SYNC"), "true"),
		RemoveFromNonSSOTeams: strings.EqualFold(os.Getenv("OIDC_REMOVE_FROM_NON_SSO_TEAMS"), "true"),
		FollowSoleProvider:    strings.EqualFold(os.Getenv("OIDC_TEAMS_FOLLOW_SOLE_PROVIDER"), "true"),
		GroupOrganizations:    organizations,
	}, nil
}

// Service makes team and organization memberships follow what identity providers say about a
// user's groups.
type Service struct {
	config    Config
	db        *gorm.DB
	recorder  coreaudit.Recorder
	providers LoginProviders
	hooks     hooks
}

// NewService returns the team sync service. recorder stores the removal events inside the apply
// transaction, and providers answers which login providers a user's sign-in context offers.
func NewService(config Config, db *gorm.DB, recorder coreaudit.Recorder, providers LoginProviders) *Service {
	return &Service{
		config:    config,
		db:        db,
		recorder:  recorder,
		providers: providers,
	}
}

// IsEnabled returns whether the team sync service is enabled.
func (s *Service) IsEnabled() bool {
	return s.config.Enabled
}
