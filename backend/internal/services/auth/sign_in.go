// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"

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

// ProvisionBrowserUser turns a verified browser sign-in into the platform user. It refuses an
// account whose email is not verified (ErrEmailNotVerified), verifies the access token received at
// sign-in (signature, issuer, audience and the same subject as the ID token), and provisions the
// user. SSO group membership comes from the provider's answer at the auth proxy's IdP check.
func (s *Service) ProvisionBrowserUser(ctx context.Context, id BrowserIdentity, accessToken string) (*models.User, error) {
	if !id.EmailVerified {
		return nil, ErrEmailNotVerified
	}
	if s.verifier == nil {
		return nil, errNoVerifier
	}
	claims, _, err := s.verifier.VerifyToken(ctx, accessToken)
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
	// sign-in.
	if s.adminSeeder != nil {
		if err := s.adminSeeder.ApplyDeclared(ctx, user, id); err != nil {
			logger.Errorf("auth: applying the declared platform administrators to user %s: %s", user.ID, failure.Class(err))
		}
	}

	return user, nil
}
