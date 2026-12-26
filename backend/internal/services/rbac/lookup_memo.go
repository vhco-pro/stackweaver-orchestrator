// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// A lookupMemo keeps the rows this package reads during one read-only request, so a request that
// checks several permissions for the same caller reads each row once
// (docs/internal/plans/security/rbac-lookup-reuse.md).
//
// It stores rows, never decisions: the scope of a team or project key and the permission itself
// are worked out on every check from the rows. Every key carries the full arguments of the read
// that produced it, in a type of its own, so a row read for one user, organization, project or
// team never answers another read. Only a successful read is stored; an error reaches the check
// that met it, and the next lookup reads again. Once released, the memo answers and stores
// nothing, so work that outlives the request reads the database.
type lookupMemo struct {
	mu     sync.Mutex
	closed bool
	slots  map[any]*memoSlot
}

// memoSlot holds one read: the first caller reads while later callers for the same key wait.
type memoSlot struct {
	done  chan struct{}
	value any
	err   error
}

type lookupMemoKey struct{}

type (
	projectKey      struct{ projectID uuid.UUID }
	membershipKey   struct{ userID, orgID uuid.UUID }
	teamInOrgKey    struct{ teamID, orgID uuid.UUID }
	userTeamsKey    struct{ userID, orgID uuid.UUID }
	teamKey         struct{ teamID uuid.UUID }
	orgAccessKey    struct{ teamID uuid.UUID }
	projectGrantKey struct{ teamID, projectID uuid.UUID }
	wsGrantKey      struct {
		teamID      uuid.UUID
		workspaceID string
	}
)

// WithLookupMemo returns a context whose permission checks share their lookups, and the function
// that ends the sharing. Call release when the request is done.
func WithLookupMemo(ctx context.Context) (memoized context.Context, release func()) {
	m := &lookupMemo{slots: map[any]*memoSlot{}}
	return context.WithValue(ctx, lookupMemoKey{}, m), func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.closed = true
		m.slots = nil
	}
}

// memoized answers read once per key within the memo ctx carries, and returns a copy of the
// stored value each time. Without a memo, or once it is released, it calls read.
func memoized[T any](ctx context.Context, key any, read func() (T, error)) (T, error) {
	m, _ := ctx.Value(lookupMemoKey{}).(*lookupMemo)
	if m == nil {
		return read()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return read()
	}
	if s, ok := m.slots[key]; ok {
		m.mu.Unlock()
		select {
		case <-s.done:
		case <-ctx.Done():
			var zero T
			return zero, ctx.Err()
		}
		if s.err != nil {
			var zero T
			return zero, s.err
		}
		return deepCopy(s.value.(T)), nil
	}
	s := &memoSlot{done: make(chan struct{})}
	m.slots[key] = s
	m.mu.Unlock()

	value, err := read()

	m.mu.Lock()
	if err != nil {
		s.err = err
	} else {
		s.value = deepCopy(value)
	}
	if (err != nil || m.closed) && m.slots != nil && m.slots[key] == s {
		delete(m.slots, key)
	}
	close(s.done)
	m.mu.Unlock()
	return value, err
}

// The lookups. Each is the repository read it names, through the memo.

func (s *Service) projectByID(ctx context.Context, projectID uuid.UUID) (*models.Project, error) {
	return memoized(ctx, projectKey{projectID}, func() (*models.Project, error) {
		return s.projectRepo.WithContext(ctx).GetByID(projectID)
	})
}

func readUserInOrg(ctx context.Context, orgRepo *repository.OrganizationRepository, userID, orgID uuid.UUID) (bool, error) {
	return memoized(ctx, membershipKey{userID, orgID}, func() (bool, error) {
		return orgRepo.WithContext(ctx).UserInOrg(userID, orgID)
	})
}

func readTeamInOrg(ctx context.Context, orgRepo *repository.OrganizationRepository, teamID, orgID uuid.UUID) (bool, error) {
	return memoized(ctx, teamInOrgKey{teamID, orgID}, func() (bool, error) {
		return orgRepo.WithContext(ctx).HasTeam(orgID, teamID)
	})
}

func readUserTeams(ctx context.Context, teamRepo *repository.TeamRepository, userID, orgID uuid.UUID) ([]models.Team, error) {
	return memoized(ctx, userTeamsKey{userID, orgID}, func() ([]models.Team, error) {
		return teamRepo.WithContext(ctx).GetTeamsByUserID(userID, orgID)
	})
}

func readTeam(ctx context.Context, teamRepo *repository.TeamRepository, teamID uuid.UUID) (*models.Team, error) {
	return memoized(ctx, teamKey{teamID}, func() (*models.Team, error) {
		return teamRepo.WithContext(ctx).GetByID(teamID)
	})
}

// organizationAccess is a team's organization access, or nil when it has none.
func (s *Service) organizationAccess(ctx context.Context, teamID uuid.UUID) (*models.TeamOrganizationAccess, error) {
	return memoized(ctx, orgAccessKey{teamID}, func() (*models.TeamOrganizationAccess, error) {
		access, err := s.teamRepo.WithContext(ctx).GetOrganizationAccess(teamID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil //nolint:nilnil // An absent access is an ordinary result.
		}
		return access, err
	})
}

// projectGrant is a team's grant on a project, or nil when it has none.
func projectGrant(ctx context.Context, teams *repository.TeamRepository, teamID, projectID uuid.UUID) (*models.TeamProjectAccess, error) {
	return memoized(ctx, projectGrantKey{teamID, projectID}, func() (*models.TeamProjectAccess, error) {
		grant, err := teams.WithContext(ctx).GetProjectAccessByTeamAndProject(teamID, projectID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil //nolint:nilnil // An absent grant is an ordinary result.
		}
		if err != nil {
			return nil, fmt.Errorf("read team project access: %w", err)
		}
		return grant, nil
	})
}

// workspaceGrant is a team's grant on a workspace, or nil when it has none.
func workspaceGrant(ctx context.Context, teams *repository.TeamRepository, teamID uuid.UUID, workspaceID string) (*models.TeamWorkspaceAccess, error) {
	return memoized(ctx, wsGrantKey{teamID, workspaceID}, func() (*models.TeamWorkspaceAccess, error) {
		grant, err := teams.WithContext(ctx).GetWorkspaceAccessByTeamAndWorkspace(teamID, workspaceID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil //nolint:nilnil // An absent grant is an ordinary result.
		}
		if err != nil {
			return nil, fmt.Errorf("read team workspace access: %w", err)
		}
		return grant, nil
	})
}

// deepCopy copies v with every pointer, slice and map it reaches through exported fields, so no
// caller can change a value the memo hands to another. Unexported fields, such as a time's
// location, are copied as they are.
func deepCopy[T any](v T) T {
	src := reflect.ValueOf(&v).Elem()
	dst := reflect.New(src.Type()).Elem()
	copyValue(dst, src)
	return dst.Interface().(T)
}

func copyValue(dst, src reflect.Value) {
	// Scalars, strings, channels and functions are copied as they are.
	//exhaustive:ignore
	switch src.Kind() {
	case reflect.Pointer:
		if src.IsNil() {
			return
		}
		p := reflect.New(src.Type().Elem())
		copyValue(p.Elem(), src.Elem())
		dst.Set(p)
	case reflect.Slice:
		if src.IsNil() {
			return
		}
		s := reflect.MakeSlice(src.Type(), src.Len(), src.Len())
		for i := range src.Len() {
			copyValue(s.Index(i), src.Index(i))
		}
		dst.Set(s)
	case reflect.Map:
		if src.IsNil() {
			return
		}
		m := reflect.MakeMapWithSize(src.Type(), src.Len())
		iter := src.MapRange()
		for iter.Next() {
			val := reflect.New(src.Type().Elem()).Elem()
			copyValue(val, iter.Value())
			m.SetMapIndex(iter.Key(), val)
		}
		dst.Set(m)
	case reflect.Array:
		dst.Set(src)
		for i := range src.Len() {
			copyValue(dst.Index(i), src.Index(i))
		}
	case reflect.Struct:
		dst.Set(src)
		for i := range src.NumField() {
			if dst.Field(i).CanSet() {
				copyValue(dst.Field(i), src.Field(i))
			}
		}
	case reflect.Interface:
		if src.IsNil() {
			return
		}
		val := reflect.New(src.Elem().Type()).Elem()
		copyValue(val, src.Elem())
		dst.Set(val)
	default:
		dst.Set(src)
	}
}

// LookupMemoActive reports whether ctx carries a lookup memo that has not been released.
func LookupMemoActive(ctx context.Context) bool {
	m, _ := ctx.Value(lookupMemoKey{}).(*lookupMemo)
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.closed
}
