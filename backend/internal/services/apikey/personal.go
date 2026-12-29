// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apikey

import (
	"context"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// IsPersonal reports whether key acts for one person and so stops working when that person is
// deactivated (#1128, D1). origin is the key's just-in-time origin row, or nil when it has none; it is
// read only for a just-in-time token. The rules, in order:
//
//  1. a key with no owner (hosted, job and other platform keys) is not personal;
//  2. a just-in-time token is personal unless its origin says an agent token minted it: a token with
//     no origin row predates origins and counts as personal. This comes before rule 3, because a
//     just-in-time token is also an agent token bound to a pool;
//  3. organization, team and audit-trail tokens, agent tokens, pool-bound keys and launcher tokens
//     (models.APIKey.IsLauncherToken) are organization credentials, not personal;
//  4. every other key, a user token or a Settings key, is personal.
//
// A caller whose origin lookup failed does not call IsPersonal: it refuses the token, as it refuses a
// key whose identity it cannot read.
func IsPersonal(key *models.APIKey, origin *models.JITTokenOrigin) bool {
	if key == nil || key.UserID == nil {
		return false
	}
	if key.IsJITToken {
		return origin == nil || origin.MintedWith != models.JITMintedWithAgentToken
	}
	if key.IsOrgToken || key.IsTeamToken || key.IsAuditToken || key.IsAgentToken || key.AgentPoolID != nil {
		return false
	}
	return !key.IsLauncherToken()
}

// PersonalKeyCondition is IsPersonal as a SQL condition on a row of api_keys, which the query must
// name api_keys. Its one parameter is models.JITMintedWithAgentToken.
const PersonalKeyCondition = `api_keys.user_id IS NOT NULL AND (
		(api_keys.is_jit_token AND NOT EXISTS (
			SELECT 1 FROM jit_token_origins o WHERE o.api_key_id = api_keys.id AND o.minted_with = ?))
		OR (NOT api_keys.is_jit_token
			AND NOT api_keys.is_org_token AND NOT api_keys.is_team_token AND NOT api_keys.is_audit_token
			AND NOT api_keys.is_agent_token AND api_keys.agent_pool_id IS NULL
			AND NOT ` + models.LauncherTokenCondition + `))`

// PersonalKeyScope narrows a query on api_keys to the keys IsPersonal marks personal: the same rules
// in SQL, joining jit_token_origins.
func PersonalKeyScope(db *gorm.DB) *gorm.DB {
	return db.Where(PersonalKeyCondition, models.JITMintedWithAgentToken)
}

// JITOrigin returns the origin row of a just-in-time token, or nil when it has none. An error means
// the origin is unknown, and the caller refuses the token.
func JITOrigin(ctx context.Context, db *gorm.DB, keyID uuid.UUID) (*models.JITTokenOrigin, error) {
	return repository.NewAPIKeyRepository(db).JITOrigin(ctx, keyID)
}

// KeyIsPersonal is IsPersonal with the origin read for a just-in-time token. An error means the
// origin could not be read; the caller refuses the key.
func (s *Service) KeyIsPersonal(ctx context.Context, key *models.APIKey) (bool, error) {
	var origin *models.JITTokenOrigin
	if key != nil && key.IsJITToken && key.UserID != nil {
		o, err := s.apiKeyRepo.JITOrigin(ctx, key.ID)
		if err != nil {
			return false, err
		}
		origin = o
	}
	return IsPersonal(key, origin), nil
}
