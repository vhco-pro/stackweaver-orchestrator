// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package platformadmin

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// The activity actions a platform administrator transition writes. Every row has no
// organization, the target user as its resource, and the actor in its details: a user id, or
// "system" when the deployment's declared list caused it.
const (
	ActionDeclared   = "platform_admin.declared"
	ActionUndeclared = "platform_admin.undeclared"
	ActionGranted    = "platform_admin.granted"
	ActionRevoked    = "platform_admin.revoked"
)

// Errors Grant and Revoke return for a request the target's state does not allow.
var (
	ErrUserNotFound  = errors.New("user not found")
	ErrAlreadyAdmin  = errors.New("user is already a platform administrator")
	ErrNotAdmin      = errors.New("user is not a platform administrator")
	ErrDeclaredAdmin = errors.New("platform administrator is declared by the deployment configuration (STACKWEAVER_PLATFORM_ADMINS) and cannot be revoked here")
)

// Users is the user storage the service reads and writes.
type Users interface {
	GetByID(id uuid.UUID) (*models.User, error)
	SetPlatformAdmin(id uuid.UUID, admin, declared bool) (bool, error)
	ClearDeclaredNotIn(lowerEmails []string) ([]uuid.UUID, error)
}

// ActivityLog records the platform administrator transitions.

// Config is the deployment's platform administration settings.
type Config struct {
	// Declared is the deployment's list of platform administrators.
	Declared Declared
	// OrganizationCreation is who may create organizations; empty means everyone.
	OrganizationCreation OrganizationCreation
	// WelcomeVariant is the presentation of the welcome page new people get; empty means rotate.
	WelcomeVariant WelcomeVariant
}

// Service is the platform administrator: the one place the flag on the user row is interpreted.
type Service struct {
	users    Users
	callers  *auth.Service
	recorder coreaudit.Recorder
	cfg      Config
}

// NewService returns the service. callers resolves the caller of a request from the database;
// it may be nil for a caller that never authorizes a request (startup reconciliation), and
// Require then refuses every request. It is the concrete auth service rather than an interface
// so the route inventory can follow what Require reads from the request.
func NewService(users Users, callers *auth.Service, recorder coreaudit.Recorder, cfg Config) *Service {
	return &Service{users: users, callers: callers, recorder: recorder, cfg: cfg}
}

// Status reports whether u is a platform administrator and whether the deployment declared them.
func Status(u *models.User) (admin, declared bool) {
	if u == nil {
		return false, false
	}
	return u.PlatformAdmin, u.PlatformAdmin && u.PlatformAdminDeclared
}

// Require authorizes a request to an install-wide route. It accepts a signed-in person (a browser
// session) and a user token that carries the platform:admin scope, in both cases only while the row of
// the person behind it carries the flag, and refuses every other identity before the row is
// read, so an identity kind added later fails closed here until someone decides otherwise. It never consults
// team memberships, RBAC or the org wall, and the row is read on every call, so a revocation is
// effective on the next request. A refused request gets 404, as TFE answers a non-administrator,
// and Require returns false.
func (s *Service) Require(c *gin.Context) (*models.User, bool) {
	user, reason := s.Check(c)
	if user == nil {
		userID, _ := c.Get("user_id")
		logger.Warnf("platform admin: refused %s %s for user %v: %s", c.Request.Method, c.FullPath(), userID, reason)
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Not Found")
		return nil, false
	}
	return user, true
}

// Check is the platform administrator verdict without a response (#933, D9): the same
// auth-method, token-kind, platform:admin-scope and flag test Require applies, for a handler that
// gates one field of a request and answers the refusal itself. It returns the administrator, or
// nil and the reason the caller is not one.
func (s *Service) Check(c *gin.Context) (*models.User, string) {
	switch method := c.GetString("auth_method"); method {
	case "session":
	case "api_key":
		// Only a user token that carries platform:admin; an organization-bound key is refused
		// by its kind before its scopes or its owner are looked at.
		if kind := c.GetString("token_kind"); kind != models.APIKeyKindUser {
			return nil, fmt.Sprintf("a %q token cannot act as a platform administrator", kind)
		}
		raw, _ := c.Get("api_key_scopes")
		scopes, _ := raw.([]string)
		checker, err := apikey.NewScopeChecker(scopes)
		if err != nil || !checker.HasPlatformAdmin() {
			return nil, "the token does not carry the platform:admin scope"
		}
	default:
		return nil, fmt.Sprintf("identity %q cannot act as a platform administrator", method)
	}
	if s.callers == nil {
		return nil, "no caller resolver"
	}
	user, err := s.callers.GetUserFromContext(c)
	if err != nil || user == nil {
		return nil, "caller not found"
	}
	if admin, _ := Status(user); !admin {
		return nil, "not a platform administrator"
	}
	return user, ""
}

// IsPlatformAdmin reports whether the user is a platform administrator, for callers that shape a
// response rather than gate one.
func (s *Service) IsPlatformAdmin(_ context.Context, userID uuid.UUID) (bool, error) {
	u, err := s.users.GetByID(userID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading user %s: %w", userID, err)
	}
	admin, _ := Status(u)
	return admin, nil
}

// ApplyDeclared applies the declared list to a user at sign-in (auth.PlatformAdminSeeder). It
// acts only on an address the identity provider verified for this request: a listed address is
// flagged declared (promoting a granted administrator), and a declared administrator whose
// address is off the list loses both columns. A sign-in without a verified email changes
// nothing. user is updated in place.
func (s *Service) ApplyDeclared(ctx context.Context, user *models.User, id auth.BrowserIdentity) error {
	if user == nil || !id.EmailVerified || id.Email == "" {
		return nil
	}
	onList := s.cfg.Declared.Contains(id.Email)
	switch {
	case onList && (!user.PlatformAdmin || !user.PlatformAdminDeclared):
		if err := s.transition(ctx, user, true, true, ActionDeclared, "sign-in"); err != nil {
			return err
		}
	case !onList && user.PlatformAdminDeclared:
		if err := s.transition(ctx, user, false, false, ActionUndeclared, "sign-in"); err != nil {
			return err
		}
	}
	return nil
}

// transition writes the system-caused change and its audit row; a repeat that changes nothing
// (a concurrent request won) writes no row.
func (s *Service) transition(ctx context.Context, user *models.User, admin, declared bool, action, source string) error {
	changed, err := s.users.SetPlatformAdmin(user.ID, admin, declared)
	if err != nil {
		return err
	}
	user.PlatformAdmin, user.PlatformAdminDeclared = admin, declared
	if changed {
		s.audit(ctx, action, user.ID, user.Email, nil, source)
	}
	return nil
}

// Reconcile is the startup half of the declared list: every declared administrator whose stored
// address is no longer on it loses both columns, so a removal takes effect at the restart that
// loads the new list rather than at that person's next sign-in. It never grants: flags follow the
// identity provider's verified address, which only a sign-in carries.
func (s *Service) Reconcile(ctx context.Context) error {
	if s.cfg.Declared.Empty() {
		logger.Warn("no platform administrators declared; set STACKWEAVER_PLATFORM_ADMINS")
	}
	ids, err := s.users.ClearDeclaredNotIn(s.cfg.Declared.Emails())
	if err != nil {
		return err
	}
	for _, id := range ids {
		email := ""
		if u, err := s.users.GetByID(id); err == nil {
			email = u.Email
		}
		logger.Infof("platform admin: %s (%s) is no longer declared by the deployment", id, email)
		s.audit(ctx, ActionUndeclared, id, email, nil, "startup")
	}
	return nil
}

// Grant makes the target a platform administrator. A declared administrator is left as it is.
func (s *Service) Grant(ctx context.Context, actor *models.User, targetID uuid.UUID) (*models.User, error) {
	target, err := s.target(targetID)
	if err != nil {
		return nil, err
	}
	admin, declared := Status(target)
	switch {
	case declared:
		return target, nil
	case admin:
		return nil, ErrAlreadyAdmin
	}
	changed, err := s.users.SetPlatformAdmin(target.ID, true, false)
	if err != nil {
		return nil, err
	}
	if !changed {
		return nil, ErrAlreadyAdmin
	}
	target.PlatformAdmin, target.PlatformAdminDeclared = true, false
	s.audit(ctx, ActionGranted, target.ID, target.Email, actor, "api")
	return target, nil
}

// Revoke removes a granted platform administrator. A declared administrator cannot be revoked
// here; revoking oneself is allowed, because the declared administrators always remain.
func (s *Service) Revoke(ctx context.Context, actor *models.User, targetID uuid.UUID) (*models.User, error) {
	target, err := s.target(targetID)
	if err != nil {
		return nil, err
	}
	admin, declared := Status(target)
	switch {
	case declared:
		return nil, ErrDeclaredAdmin
	case !admin:
		return nil, ErrNotAdmin
	}
	changed, err := s.users.SetPlatformAdmin(target.ID, false, false)
	if err != nil {
		return nil, err
	}
	if !changed {
		return nil, ErrNotAdmin
	}
	target.PlatformAdmin, target.PlatformAdminDeclared = false, false
	s.audit(ctx, ActionRevoked, target.ID, target.Email, actor, "api")
	return target, nil
}

func (s *Service) target(id uuid.UUID) (*models.User, error) {
	u, err := s.users.GetByID(id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading user %s: %w", id, err)
	}
	return u, nil
}

// audit records one platform event (D2): category system, no organization, the target user's ID in the
// legacy resource_id column and today's detail keys. A request records with the Meta its handler put
// on ctx; startup and sign-in reconciliation record as the system with the affected user. A failed
// write is reported and does not undo the change.
func (s *Service) audit(ctx context.Context, action string, targetID uuid.UUID, targetEmail string, actor *models.User, source string) {
	if s.recorder == nil {
		return
	}
	details := map[string]any{"actor": "system", "target_user_id": targetID.String(), "target_email": targetEmail, "source": source}
	if actor != nil {
		details["actor"] = actor.ID.String()
	}
	resourceID := targetID.String()
	ev := coreaudit.Event{
		Action: action, ResourceType: "user", Category: coreaudit.CategorySystem,
		ResourceID: &resourceID, ResourceRef: &resourceID, Details: details,
	}
	if meta, ok := coreaudit.MetaFrom(ctx); ok {
		ev.Meta = meta
	} else {
		// Reconciliation at startup or at sign-in: the system acts on the affected user.
		system := "system"
		display := "startup"
		initiator := map[string]any{"kind": "startup"}
		if source == "sign-in" {
			display = "sign_in"
			initiator = map[string]any{"kind": "sign_in", "id": targetID.String()}
		}
		affected := targetID
		ev.Meta = coreaudit.Meta{ActorType: &system, ActorDisplay: &display, UserID: &affected}
		ev.Initiator = initiator
	}
	if err := s.recorder.Record(ctx, ev); err != nil {
		audit.ReportWriteFailure(ctx, action, err)
	}
}
