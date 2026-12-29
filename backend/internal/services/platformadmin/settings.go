// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package platformadmin

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/core/models"
)

// OrganizationCreation is who may create an organization on this installation.
type OrganizationCreation string

const (
	// OrganizationCreationEveryone lets every signed-in user create organizations (the default).
	OrganizationCreationEveryone OrganizationCreation = "everyone"
	// OrganizationCreationPlatformAdmins limits organization creation to platform administrators.
	OrganizationCreationPlatformAdmins OrganizationCreation = "platform-admins"
)

// ParseOrganizationCreation reads a STACKWEAVER_ORGANIZATION_CREATION value. Empty means the
// default, everyone; any value other than everyone or platform-admins is an error.
func ParseOrganizationCreation(v string) (OrganizationCreation, error) {
	switch OrganizationCreation(strings.TrimSpace(v)) {
	case "", OrganizationCreationEveryone:
		return OrganizationCreationEveryone, nil
	case OrganizationCreationPlatformAdmins:
		return OrganizationCreationPlatformAdmins, nil
	}
	return "", fmt.Errorf("STACKWEAVER_ORGANIZATION_CREATION must be %q or %q, got %q",
		OrganizationCreationEveryone, OrganizationCreationPlatformAdmins, v)
}

// ConfigFromEnv reads the deployment's platform administration settings:
// STACKWEAVER_PLATFORM_ADMINS (see DeclaredFromEnv), STACKWEAVER_ORGANIZATION_CREATION and
// STACKWEAVER_WELCOME_VARIANT.
func ConfigFromEnv() (Config, error) {
	creation, err := ParseOrganizationCreation(os.Getenv("STACKWEAVER_ORGANIZATION_CREATION"))
	if err != nil {
		return Config{}, err
	}
	welcome, err := ParseWelcomeVariant(os.Getenv("STACKWEAVER_WELCOME_VARIANT"))
	if err != nil {
		return Config{}, err
	}
	return Config{Declared: DeclaredFromEnv(), OrganizationCreation: creation, WelcomeVariant: welcome}, nil
}

// OrganizationCreation reports the installation's organization-creation setting.
func (s *Service) OrganizationCreation() OrganizationCreation {
	if s.cfg.OrganizationCreation == "" {
		return OrganizationCreationEveryone
	}
	return s.cfg.OrganizationCreation
}

// WelcomeVariant is the presentation of the welcome page new people get (#1685, D6): one of
// models.WelcomeVariants, or WelcomeVariantRotate.
type WelcomeVariant string

// WelcomeVariantRotate spreads new people over the presentations by chance (the default).
const WelcomeVariantRotate WelcomeVariant = "rotate"

// ParseWelcomeVariant reads a STACKWEAVER_WELCOME_VARIANT value. Empty means the default, rotate; a
// value that names no presentation is an error.
func ParseWelcomeVariant(v string) (WelcomeVariant, error) {
	v = strings.TrimSpace(v)
	if v == "" || v == string(WelcomeVariantRotate) {
		return WelcomeVariantRotate, nil
	}
	if !slices.Contains(models.WelcomeVariants(), v) {
		return "", fmt.Errorf("STACKWEAVER_WELCOME_VARIANT must be %q or one of %q, got %q", WelcomeVariantRotate, models.WelcomeVariants(), v)
	}
	return WelcomeVariant(v), nil
}

// WelcomeVariant reports the installation's setting for the welcome page.
func (s *Service) WelcomeVariant() WelcomeVariant {
	if s.cfg.WelcomeVariant == "" {
		return WelcomeVariantRotate
	}
	return s.cfg.WelcomeVariant
}

// CanCreateOrganizations reports whether the user may create an organization under the
// installation's setting.
func (s *Service) CanCreateOrganizations(_ context.Context, user *models.User) bool {
	admin, _ := Status(user)
	return s.canCreate(admin)
}

func (s *Service) canCreate(isAdmin bool) bool {
	return s.OrganizationCreation() == OrganizationCreationEveryone || isAdmin
}
