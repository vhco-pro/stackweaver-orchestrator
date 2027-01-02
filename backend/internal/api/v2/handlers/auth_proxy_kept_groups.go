// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	teamsync "github.com/michielvha/stackweaver/backend/internal/services/team_sync"
	"github.com/redis/go-redis/v9"
)

// A user whose email address is not verified gets no platform account, so the groups answer of their
// sign-in cannot be applied at the IdP check. The proxy keeps the answer in Redis while the user
// enters the code, and applies it when the same sign-in creates its browser session.
//
// The entry has a random key that the server makes and writes into the signed, httpOnly cookie of
// the sign-in pages. An entry counts only when it also names the Zitadel session and user of the ID
// token that Zitadel issued at the end, and it is deleted when it is read. Without a usable entry
// the sign-in succeeds and no membership changes.

const (
	keptGroupsPrefix = "stackweaver:sign-in-groups:"

	// keptGroupsTimeout is the most time a sign-in waits for Redis.
	keptGroupsTimeout = 2 * time.Second
)

// errEmailNotVerified stops an answer for a user who has no verified email address yet.
var errEmailNotVerified = failure.New("the user's email address is not verified")

// keptGroups is the groups answer of one sign-in, without the provider's raw answer.
type keptGroups struct {
	SessionID     string          `json:"session-id"`
	ZitadelUserID string          `json:"zitadel-user-id"`
	SignIn        teamsync.SignIn `json:"sign-in"`
}

// KeepSignInGroups gives the proxy the Redis client that holds the groups of a sign-in until the
// user has verified their email address. It does nothing when the proxy runs no team sync.
func (p *AuthProxy) KeepSignInGroups(client *redis.Client) {
	if p.teamSync != nil {
		p.teamSync.kept = client
	}
}

// keepGroups stores the answer and returns its key.
func (t *teamSyncState) keepGroups(ctx context.Context, kept keptGroups) (string, error) {
	if t.kept == nil {
		return "", errEmailNotVerified
	}
	value, err := json.Marshal(kept)
	if err != nil {
		return "", failure.Wrap("encoding the groups of a sign-in", err)
	}
	key, err := randomURLToken()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, keptGroupsTimeout)
	defer cancel()
	if err := t.kept.Set(ctx, keptGroupsPrefix+key, value, loginTransactionTTL).Err(); err != nil {
		return "", failure.Wrap("keeping the groups of a sign-in", err)
	}
	return key, nil
}

// takeGroups reads and deletes the answer under key. ok is false when there is none.
func (t *teamSyncState) takeGroups(ctx context.Context, key string) (kept keptGroups, ok bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, keptGroupsTimeout)
	defer cancel()
	value, err := t.kept.GetDel(ctx, keptGroupsPrefix+key).Bytes()
	if errors.Is(err, redis.Nil) {
		return keptGroups{}, false, nil
	}
	if err != nil {
		return keptGroups{}, false, failure.Wrap("reading the groups of a sign-in", err)
	}
	if err := json.Unmarshal(value, &kept); err != nil {
		return keptGroups{}, false, failure.Wrap("decoding the groups of a sign-in", err)
	}
	return kept, true, nil
}

// applyKeptGroups applies the answer this sign-in left at the IdP check, if any, to the user it
// ended as. A failure is logged and the sign-in goes on.
func (p *AuthProxy) applyKeptGroups(c *gin.Context, claims *idTokenClaims, userID uuid.UUID) {
	t := p.teamSync
	if t == nil || t.kept == nil || !t.sync.IsEnabled() {
		return
	}
	entry := p.findSessionEntry(c, claims.SID)
	if entry == nil || entry.GroupsKey == "" {
		return
	}
	budget := newSyncBudget(middleware.RequestOrigin(c), p.config.ServerWriteTimeout)
	err := budget.stage(c.Request.Context(), func(ctx context.Context) error {
		kept, ok, err := t.takeGroups(ctx, entry.GroupsKey)
		if err != nil || !ok {
			return err
		}
		if kept.SessionID != claims.SID || kept.ZitadelUserID != claims.Subject {
			return failure.New("the kept groups belong to another sign-in")
		}
		kept.SignIn.UserID = userID
		res, err := t.sync.Apply(ctx, kept.SignIn)
		if err == nil {
			logger.Debugf("auth proxy: team sync outcome for user %s after the email verification: %s", userID, res.Outcome)
		}
		return err
	})
	if err != nil {
		p.warnf("auth proxy: team sync did not apply the kept answer of this sign-in: %s", syncFailure(err))
	}
}
