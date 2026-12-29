// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The identity read is the decision point of a personal key's request (#1128, D4, AC-25): a request
// whose read ran before a deactivation committed finishes, one whose read runs after it is refused,
// the read comes before the team-membership lookup of a team-scoped key, and a read that fails
// refuses the key without touching its last use.

//go:build integration

package routes_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/repository"
)

// barrierStore wraps the identity store: once armed, the first read returns its answer only after
// release closes, so a test can commit a deactivation between a request's identity read and the
// rest of that request.
type barrierStore struct {
	inner   auth.IdentityStore
	mu      sync.Mutex
	armed   bool
	reached chan struct{}
	release chan struct{}
	fail    error
}

func (b *barrierStore) Standing(ctx context.Context, userID uuid.UUID) (repository.IdentityStanding, error) {
	b.mu.Lock()
	fail, armed := b.fail, b.armed
	b.armed = false
	b.mu.Unlock()
	if fail != nil {
		return repository.IdentityStanding{}, fail
	}
	standing, err := b.inner.Standing(ctx, userID)
	if armed {
		close(b.reached)
		<-b.release
	}
	return standing, err
}

func TestIdentityDecision(t *testing.T) {
	f := setupIdentity(t)
	store := &barrierStore{inner: repository.NewUserIdentityRepository(f.h.db)}
	f.h.auth.SetIdentityStore(store, 0)
	t.Cleanup(func() { f.h.auth.SetIdentityStore(repository.NewUserIdentityRepository(f.h.db), 0) })
	workspace := "/api/v2/workspaces/" + f.wsInP.ID
	token, _ := f.userToken(t)

	t.Run("a read before the deactivation finishes, a read after it is refused", func(t *testing.T) {
		store.mu.Lock()
		store.armed, store.reached, store.release = true, make(chan struct{}), make(chan struct{})
		store.mu.Unlock()
		done := make(chan int, 1)
		go func() {
			code, _ := f.get(t, token, workspace)
			done <- code
		}()
		<-store.reached
		f.suspend(t, "USER_STATE_INACTIVE")
		if code, body := f.get(t, token, workspace); code != http.StatusUnauthorized {
			t.Errorf("request B, read after the deactivation = %d, want 401.\nbody: %s", code, body)
		}
		close(store.release)
		if code := <-done; code != http.StatusOK {
			t.Errorf("request A, read before the deactivation = %d, want 200", code)
		}
		f.restore(t)
	})

	t.Run("a team-scoped key is refused before its membership lookup", func(t *testing.T) {
		teamKey, _ := f.scopedKeyOf(t, f.member.ID, "team:"+f.owners.String()+":read")
		if code, body := f.get(t, teamKey, workspace); code != http.StatusOK {
			t.Fatalf("the team key before = %d.\nbody: %s", code, body)
		}
		f.suspend(t, "USER_STATE_INACTIVE")
		defer f.restore(t)
		// Make the membership lookup fail: without the identity check first, the key's subject
		// cannot be resolved and the request answers 500.
		if err := f.h.db.Exec(`ALTER TABLE team_members RENAME TO team_members_hidden`).Error; err != nil {
			t.Fatal(err)
		}
		defer f.h.db.Exec(`ALTER TABLE team_members_hidden RENAME TO team_members`)
		code, body := f.get(t, teamKey, workspace)
		refusedAsRevoked(t, "a suspended team key whose membership lookup fails", code, body, revokedDetail)
	})

	t.Run("a failed identity read refuses the key without updating its last use", func(t *testing.T) {
		active, id := f.userToken(t)
		if code, _ := f.get(t, active, workspace); code != http.StatusOK {
			t.Fatalf("the key before = %d", code)
		}
		before := f.lastUsed(t, id)
		time.Sleep(10 * time.Millisecond)
		store.mu.Lock()
		store.fail = errors.New("identity store unavailable")
		store.mu.Unlock()
		defer func() {
			store.mu.Lock()
			store.fail = nil
			store.mu.Unlock()
		}()
		code, body := f.get(t, active, workspace)
		refusedAsRevoked(t, "a key whose identity read fails", code, body, revokedDetail)
		if after := f.lastUsed(t, id); (after == nil) != (before == nil) || (after != nil && !after.Equal(*before)) {
			t.Errorf("a refused request moved the key's last use from %v to %v", before, after)
		}
	})
}
