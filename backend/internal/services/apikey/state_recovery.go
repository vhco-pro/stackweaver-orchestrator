// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apikey

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

const stateRecoveryScope = "state-recovery"

type StateRecoveryPrincipal struct {
	WorkspaceID    string
	OperationID    uuid.UUID
	OperatorID     uuid.UUID
	OrganizationID uuid.UUID
}

func ParseStateRecoveryPrincipal(key *models.APIKey) (StateRecoveryPrincipal, bool) {
	if key == nil || key.Kind != models.APIKeyKindStateRecovery || key.UserID == nil ||
		key.OrganizationID == nil || key.ExpiresAt == nil || len(key.Scopes) != 1 {
		return StateRecoveryPrincipal{}, false
	}
	parts := strings.Split(key.Scopes[0], ":")
	if len(parts) != 3 || parts[0] != stateRecoveryScope || !strings.HasPrefix(parts[1], "ws-") || len(parts[1]) > 20 {
		return StateRecoveryPrincipal{}, false
	}
	operation, err := uuid.Parse(parts[2])
	if err != nil || operation == uuid.Nil {
		return StateRecoveryPrincipal{}, false
	}
	return StateRecoveryPrincipal{
		WorkspaceID: parts[1], OperationID: operation, OperatorID: *key.UserID, OrganizationID: *key.OrganizationID,
	}, true
}

// PrepareStateRecoveryToken mints a credential in memory so the caller can
// persist it in the same transaction that binds it to the held operation.
func PrepareStateRecoveryToken(p StateRecoveryPrincipal, expiresAt time.Time) (*models.APIKey, string, error) {
	token, err := GenerateAPIKey()
	if err != nil {
		return nil, "", fmt.Errorf("generate recovery token: %w", err)
	}
	hash, err := HashKey(token)
	if err != nil {
		return nil, "", fmt.Errorf("hash recovery token: %w", err)
	}
	return &models.APIKey{
		ID: uuid.New(), Kind: models.APIKeyKindStateRecovery, Name: "workspace state recovery",
		UserID: &p.OperatorID, OrganizationID: &p.OrganizationID, ExpiresAt: &expiresAt,
		KeyHash: hash, KeyPrefix: GetKeyPrefix(token),
		Scopes: models.StringArray{stateRecoveryScope + ":" + p.WorkspaceID + ":" + p.OperationID.String()},
	}, token, nil
}
