// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apikey

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestIsPersonal names the class of every key shape D1 distinguishes (#1128, D1, AC-04): a personal
// token stops working when its owner is deactivated, an organization credential does not.
func TestIsPersonal(t *testing.T) {
	owner := uuid.New()
	org := uuid.New()
	pool := uuid.New()
	runner := uuid.New()
	agentOrigin := &models.JITTokenOrigin{MintedWith: models.JITMintedWithAgentToken}
	personalOrigin := &models.JITTokenOrigin{MintedWith: models.JITMintedWithPersonal}
	jit := func() *models.APIKey {
		return &models.APIKey{
			UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, AgentPoolID: &pool,
			IsAgentToken: true, IsJITToken: true, Scopes: models.StringArray{"org:" + org.String() + ":runner:register"},
		}
	}
	cases := []struct {
		name     string
		key      *models.APIKey
		origin   *models.JITTokenOrigin
		personal bool
	}{
		{"no key", nil, nil, false},
		{"ownerless key", &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &org}, nil, false},
		{"hosted launcher token", &models.APIKey{Kind: models.APIKeyKindHosted, Scopes: models.StringArray{"runner:" + runner.String() + ":heartbeat"}}, nil, false},
		{"job token", &models.APIKey{Kind: models.APIKeyKindJob, OrganizationID: &org}, nil, false},
		{"state-recovery token", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindStateRecovery, OrganizationID: &org, Scopes: models.StringArray{"state-recovery:ws-x:" + uuid.NewString()}}, nil, true},
		{"user token", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindUser}, nil, true},
		{"Settings key", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, Scopes: models.StringArray{"org:" + org.String() + ":read"}}, nil, true},
		{"Settings key with runner:register", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, Scopes: models.StringArray{"org:" + org.String() + ":runner:register"}}, nil, true},
		{"organization token", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, IsOrgToken: true}, nil, false},
		{"team token", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, IsTeamToken: true}, nil, false},
		{"audit-trail token", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, IsAuditToken: true}, nil, false},
		{"agent token", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, AgentPoolID: &pool, IsAgentToken: true}, nil, false},
		{"pool-bound launcher token", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, AgentPoolID: &pool, Scopes: models.StringArray{"runner:" + runner.String() + ":heartbeat"}}, nil, false},
		{"pool-less launcher token", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, Scopes: models.StringArray{"runner:" + runner.String() + ":heartbeat", "runner:" + runner.String() + ":jobs"}}, nil, false},
		{"key that mixes a launcher and an organization scope", &models.APIKey{UserID: &owner, Kind: models.APIKeyKindOrg, OrganizationID: &org, Scopes: models.StringArray{"org:" + org.String() + ":write", "runner:" + runner.String() + ":heartbeat"}}, nil, true},
		{"just-in-time token minted with an agent token", jit(), agentOrigin, false},
		{"just-in-time token minted with a personal key", jit(), personalOrigin, true},
		{"just-in-time token without an origin row", jit(), nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := IsPersonal(c.key, c.origin); got != c.personal {
				t.Errorf("IsPersonal = %v, want %v", got, c.personal)
			}
		})
	}
}
