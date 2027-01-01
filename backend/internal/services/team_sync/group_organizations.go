// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package team_sync

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
)

const groupOrganizationsEnv = "OIDC_GROUP_ORGANIZATIONS"

func parseGroupOrganizations(value string, present bool) (map[string][]uuid.UUID, error) {
	if !present {
		return nil, nil //nolint:nilnil // A nil policy means there is no organization limit.
	}
	allowed := make(map[string][]uuid.UUID)
	for entry := range strings.SplitSeq(value, ",") {
		provider, organization, found := strings.Cut(entry, "=")
		provider = strings.TrimSpace(provider)
		organization = strings.TrimSpace(organization)
		id, err := uuid.Parse(organization)
		// Parse accepts any two wrapper characters around a UUID. Validate the format as well.
		if !found || provider == "" || err != nil || uuid.Validate(organization) != nil {
			return nil, fmt.Errorf("parsing %s entry %q: want a provider ID and organization UUID separated by =", groupOrganizationsEnv, entry)
		}
		allowed[provider] = append(allowed[provider], id)
	}
	return allowed, nil
}
