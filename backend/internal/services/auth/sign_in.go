// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"github.com/michielvha/stackweaver/core/models"
)

// BrowserIdentity is who a verified browser sign-in names, read from its ID token.
type BrowserIdentity struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	GivenName     string
	FamilyName    string
	Picture       string
	// OrganizationID is the Zitadel organization the user belongs to, which decides the login
	// providers offered to them.
	OrganizationID string
}

// errNoVerifier means Zitadel verification is not initialized, so a sign-in cannot be checked.
var errNoVerifier = failure.New("zitadel verification is not initialized")

// ssoGroups reads the normalized sso_groups claim the complement-token action puts in the access
// token.
func ssoGroups(claimsMap map[string]any) []string {
	raw, ok := claimsMap["sso_groups"].([]any)
	if !ok {
		return nil
	}
	var groups []string
	for _, g := range raw {
		if s, ok := g.(string); ok && s != "" {
			groups = append(groups, s)
		}
	}
	return groups
}

// loginProviderTimeout bounds the login provider read, which a sign-in waits for.
const loginProviderTimeout = 5 * time.Second

// oneLoginProvider returns nil when the login settings of Zitadel organization orgID list exactly
// one identity provider. The sso_groups claim does not name the provider the groups came from, so
// they are only usable where there is no other provider they could have come from. Anything else,
// including a listing that cannot be read, is an error that says why.
func (s *Service) oneLoginProvider(ctx context.Context, orgID string) error {
	if s.zitadel == nil {
		return failure.New("no connection to Zitadel to read the login providers")
	}
	if orgID == "" {
		return failure.New("the ID token names no organization")
	}
	ctx, cancel := context.WithTimeout(ctx, loginProviderTimeout)
	defer cancel()
	status, body, err := s.zitadel.CallZitadel(ctx, http.MethodGet, "/v2/settings/login/idps?ctx.orgId="+url.QueryEscape(orgID), nil)
	if err != nil {
		return failure.Wrap("reading the login providers", err)
	}
	if status != http.StatusOK {
		return failure.Status("reading the login providers: Zitadel answered", status)
	}
	var listed struct {
		IdentityProviders []struct {
			ID string `json:"id"`
		} `json:"identityProviders"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		return failure.Wrap("decoding the login providers", err)
	}
	if n := len(listed.IdentityProviders); n != 1 {
		return failure.Status("groups are matched to teams only when the user's organization is offered exactly one login provider; offered:", n)
	}
	if listed.IdentityProviders[0].ID == "" {
		return failure.New("the login provider offered to the user's organization has no id")
	}
	return nil
}

// ProvisionBrowserUser turns a verified browser sign-in into the platform user. It refuses an
// account whose email is not verified (ErrEmailNotVerified), verifies the access token received at
// sign-in (signature, issuer, audience, and the same subject as the ID token) so its sso_groups claim
// can be trusted, provisions the user, and syncs SSO-driven team membership. The access token is used only here and never stored.
func (s *Service) ProvisionBrowserUser(ctx context.Context, id BrowserIdentity, accessToken string) (*models.User, error) {
	if !id.EmailVerified {
		return nil, ErrEmailNotVerified
	}
	if s.verifier == nil {
		return nil, errNoVerifier
	}
	claims, claimsMap, err := s.verifier.VerifyToken(ctx, accessToken)
	if err != nil {
		return nil, failure.Wrap("verifying the sign-in access token", err)
	}
	if id.Subject == "" || claims.GetSubject() != id.Subject {
		return nil, failure.New("the sign-in tokens must identify the same user")
	}

	name := id.Name
	if name == "" {
		name = id.Email
	}
	user, err := s.userRepo.GetOrCreateByZitadelSubject(id.Subject, id.Email, name)
	if err != nil {
		return nil, failure.Wrap("getting or creating the user", err)
	}

	// The seeder sees exactly what this sign-in established. A seeder failure does not block
	// sign-in, as a team sync failure does not.
	if s.adminSeeder != nil {
		if err := s.adminSeeder.ApplyDeclared(ctx, user, id); err != nil {
			logger.Errorf("auth: applying the declared platform administrators to user %s: %s", user.ID, failure.Class(err))
		}
	}

	if s.teamSyncer != nil && s.teamSyncer.IsEnabled() {
		if groups := ssoGroups(claimsMap); len(groups) > 0 {
			if err := s.oneLoginProvider(ctx, id.OrganizationID); err != nil {
				logger.Warnf("auth: team sync skipped at sign-in for user %s: %s", user.ID, failure.Class(err))
				return user, nil
			}
			if err := s.teamSyncer.SyncUserTeams(ctx, user.ID, groups); err != nil {
				// Team sync never blocks sign-in, as on the token path.
				logger.Errorf("auth: team sync at sign-in failed for user %s: %s", user.ID, failure.Class(err))
			}
		}
	}
	return user, nil
}
