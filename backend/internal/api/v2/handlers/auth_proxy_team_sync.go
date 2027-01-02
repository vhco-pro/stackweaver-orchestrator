// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	teamsync "github.com/michielvha/stackweaver/backend/internal/services/team_sync"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/redis/go-redis/v9"
)

// Team sync at the IdP check. When a session request carries an IdP intent, the proxy reads that
// sign-in's answer from the provider before it forwards the request, and applies it to the user's
// SSO memberships once Zitadel has accepted the check, before it answers the browser. A user the
// provider removed from a group has therefore lost the team by the time the browser can finish
// signing in. Whatever becomes of this added work, the browser gets Zitadel's answer unchanged.

// TeamSync is the part of the team sync service the proxy drives.
type TeamSync interface {
	IsEnabled() bool
	Apply(ctx context.Context, in teamsync.SignIn) (teamsync.Result, error)
}

// teamSyncBudget is the most time one request spends on the added work.
const teamSyncBudget = 10 * time.Second

// teamSyncState is what EnableTeamSync gives the proxy.
type teamSyncState struct {
	sync TeamSync
	// provision finds or creates the platform user for a Zitadel user.
	provision func(ctx context.Context, subject, email, name string) (*models.User, error)
	// alwaysAsserted holds the providers whose missing group claim means no groups.
	alwaysAsserted map[string]bool
	// kept holds the answer of a user who still has to verify their email address; nil keeps none.
	kept *redis.Client
}

// EnableTeamSync makes the session routes apply each IdP sign-in's groups answer through sync.
// alwaysAsserted holds the Zitadel IdP IDs the operator declared in OIDC_GROUPS_ALWAYS_ASSERTED_IDPS.
func (p *AuthProxy) EnableTeamSync(sync TeamSync, users *repository.UserRepository, alwaysAsserted map[string]bool) {
	p.teamSync = &teamSyncState{
		sync: sync,
		provision: func(ctx context.Context, subject, email, name string) (*models.User, error) {
			return users.WithContext(ctx).GetOrCreateByZitadelSubject(subject, email, name)
		},
		alwaysAsserted: alwaysAsserted,
	}
}

// LoginProviderIDs lists the identity providers Zitadel offers at sign-in to the users of an
// organization (teamsync.LoginProviders). A team that names no provider is managed only when this
// lists exactly one.
func (p *AuthProxy) LoginProviderIDs(ctx context.Context, zitadelOrgID string) ([]string, error) {
	if zitadelOrgID == "" {
		return nil, failure.New("the user's Zitadel organization is not known")
	}
	body, status, err := p.proxyJSON(ctx, http.MethodGet, "/v2/settings/login/idps?ctx.orgId="+url.QueryEscape(zitadelOrgID), nil)
	if err != nil {
		return nil, failure.Wrap("reading the login providers", err)
	}
	if status != http.StatusOK {
		return nil, failure.Status("reading the login providers: Zitadel answered", status)
	}
	var listed struct {
		IdentityProviders []struct {
			ID string `json:"id"`
		} `json:"identityProviders"`
	}
	if err := json.Unmarshal(body, &listed); err != nil {
		return nil, failure.Wrap("decoding the login providers", err)
	}
	ids := make([]string, 0, len(listed.IdentityProviders))
	for _, idp := range listed.IdentityProviders {
		if idp.ID == "" {
			return nil, failure.New("a login provider has no id")
		}
		ids = append(ids, idp.ID)
	}
	return ids, nil
}

var _ teamsync.LoginProviders = (*AuthProxy)(nil)

// intentCheck returns the IdP intent a session request asks Zitadel to check, under either spelling
// ProtoJSON accepts. ok is false for a request without one, and for one that spells a field both
// ways: Zitadel refuses that, and the proxy does not guess which spelling it would read.
func intentCheck(body map[string]any) (id, token string, ok bool) {
	checks, _ := body["checks"].(map[string]any)
	camel, hasCamel := checks["idpIntent"]
	snake, hasSnake := checks["idp_intent"]
	if hasCamel == hasSnake {
		return "", "", false
	}
	check, _ := camel.(map[string]any)
	if hasSnake {
		check, _ = snake.(map[string]any)
	}
	id, okID := eitherSpelling(check, "idpIntentId", "idp_intent_id")
	token, okToken := eitherSpelling(check, "idpIntentToken", "idp_intent_token")
	return id, token, okID && okToken
}

// eitherSpelling returns the non-empty string under exactly one of the two keys.
func eitherSpelling(m map[string]any, camel, snake string) (string, bool) {
	a, hasA := m[camel]
	b, hasB := m[snake]
	if hasA == hasB {
		return "", false
	}
	v := a
	if hasB {
		v = b
	}
	s, _ := v.(string)
	return s, s != ""
}

// errStageSkipped means a stage was not started because its deadline had passed.
var errStageSkipped = failure.New("not started: the time for team sync at this sign-in is used up")

// syncBudget is the time one request may spend on the added work (D2). With a positive server write
// timeout W, the stages together get ten seconds or W/3, whichever is shorter, and none starts
// after the cutoff, 2W/3 after the request's origin. Without a write timeout the server sets no
// write deadline: the stages get ten seconds and there is no cutoff. Only the stages use up the
// budget; the forward to Zitadel between them does not.
type syncBudget struct {
	left   time.Duration
	cutoff time.Time // zero for none
}

func newSyncBudget(origin time.Time, writeTimeout time.Duration) *syncBudget {
	b := &syncBudget{left: teamSyncBudget}
	if writeTimeout > 0 {
		b.left = min(teamSyncBudget, writeTimeout/3)
		b.cutoff = origin.Add(2 * writeTimeout / 3)
	}
	return b
}

// stage runs fn under the sooner of what is left of the budget and the cutoff, and takes the time
// fn used off the budget. It returns errStageSkipped without calling fn once that deadline has
// passed. The deadline is the stage's own: a browser that goes away does not stop an answer Zitadel
// has already accepted from being applied.
func (b *syncBudget) stage(ctx context.Context, fn func(ctx context.Context) error) error {
	start := time.Now()
	deadline := start.Add(b.left)
	if !b.cutoff.IsZero() && b.cutoff.Before(deadline) {
		deadline = b.cutoff
	}
	if !deadline.After(start) {
		return errStageSkipped
	}
	ctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()
	err := fn(ctx)
	b.left -= time.Since(start)
	return err
}

// intentSync is the added work of one session request that carries an IdP intent check.
type intentSync struct {
	p      *AuthProxy
	budget *syncBudget
	signIn teamsync.SignIn
	// read is false when the intent could not be read: nothing is applied then.
	read bool
}

// beginIntentSync starts the added work for a session request, before it is forwarded: it reads
// the intent the request presents and classifies the provider's answer. It returns nil, having done
// nothing, when team sync is off or the request carries no intent check.
func (p *AuthProxy) beginIntentSync(c *gin.Context, reqBody map[string]any) *intentSync {
	if p.teamSync == nil || !p.teamSync.sync.IsEnabled() {
		return nil
	}
	intentID, intentToken, ok := intentCheck(reqBody)
	if !ok {
		return nil
	}
	s := &intentSync{p: p, budget: newSyncBudget(middleware.RequestOrigin(c), p.config.ServerWriteTimeout)}
	err := s.budget.stage(c.Request.Context(), func(ctx context.Context) error {
		request, err := json.Marshal(map[string]any{"idpIntentToken": intentToken})
		if err != nil {
			return failure.Wrap("encoding the intent request", err)
		}
		// The read stops at the size the classifier accepts: a longer answer is never held or
		// decoded, and nothing is applied for it.
		body, status, _, err := p.proxyRequestWithin(ctx, http.MethodPost, "/v2/idp_intents/"+url.PathEscape(intentID),
			bytes.NewReader(request), "application/json", teamsync.MaxIntentBytes)
		if err != nil {
			return failure.Wrap("reading the intent", err)
		}
		if status != http.StatusOK {
			return failure.Status("reading the intent: Zitadel answered", status)
		}
		var intent struct {
			Details struct {
				ChangeDate string `json:"changeDate"`
			} `json:"details"`
		}
		_ = json.Unmarshal(body, &intent)
		s.signIn = teamsync.SignIn{
			Answer:   teamsync.ClassifyIntent(body, p.teamSync.alwaysAsserted),
			IntentID: intentID,
		}
		// The order of answers is the time Zitadel recorded the provider's reply. Without it the
		// answer has no place in that order and team sync leaves it alone.
		if at, err := time.Parse(time.RFC3339Nano, intent.Details.ChangeDate); err == nil {
			s.signIn.ChangeDate = at
		}
		return nil
	})
	if err != nil {
		p.warnf("auth proxy: team sync skipped at this sign-in: %s", syncFailure(err))
		return s
	}
	s.read = true
	return s
}

// finish applies the answer after Zitadel accepted the request: it answered 2xx to a request that
// carried the intent check, and it answers an error when any submitted check fails. The answer goes
// to the user the session's verified factors name, never to one the request names. A nil receiver
// does nothing.
//
// It returns the key under which the answer is kept when the user still has to verify their email
// address, for the session's cookie entry (applyKeptGroups), and "" otherwise.
func (s *intentSync) finish(c *gin.Context, sessionID string) (groupsKey string) {
	if s == nil || !s.read || sessionID == "" {
		return ""
	}
	p := s.p
	factors, err := s.apply(c.Request.Context(), sessionID)
	if errors.Is(err, errEmailNotVerified) {
		s.signIn.ZitadelOrgID = factors.User.OrganizationID
		err = s.budget.stage(c.Request.Context(), func(ctx context.Context) error {
			var err error
			groupsKey, err = p.teamSync.keepGroups(ctx, keptGroups{SessionID: sessionID, ZitadelUserID: factors.User.ID, SignIn: s.signIn})
			return err
		})
	}
	if err != nil {
		p.warnf("auth proxy: team sync did not apply the answer of this sign-in: %s", syncFailure(err))
	}
	return groupsKey
}

// apply applies the answer to the user of the session, and returns the session's factors.
func (s *intentSync) apply(ctx context.Context, sessionID string) (factors sessionFactors, err error) {
	p := s.p
	if err := s.budget.stage(ctx, func(ctx context.Context) error {
		var ok bool
		if factors, ok = p.fetchSessionFactors(ctx, sessionID); !ok {
			return failure.New("reading the session failed")
		}
		return nil
	}); err != nil {
		return factors, err
	}
	if factors.User.ID == "" || factors.Intent.VerifiedAt == "" {
		return factors, failure.New("the session shows no user with a verified identity provider sign-in")
	}

	var email, name string
	if err := s.budget.stage(ctx, func(ctx context.Context) error {
		body, status, err := p.proxyJSON(ctx, http.MethodGet, zitadelUserPath(factors.User.ID), nil)
		if err != nil {
			return failure.Wrap("reading the user", err)
		}
		if status != http.StatusOK {
			return failure.Status("reading the user: Zitadel answered", status)
		}
		var got struct {
			User struct {
				State string `json:"state"`
				Human *struct {
					Profile struct {
						DisplayName string `json:"displayName"`
					} `json:"profile"`
					Email struct {
						Email      string `json:"email"`
						IsVerified bool   `json:"isVerified"`
					} `json:"email"`
				} `json:"human"`
			} `json:"user"`
		}
		if err := json.Unmarshal(body, &got); err != nil {
			return failure.Wrap("decoding the user", err)
		}
		// The same bar a browser sign-in has to clear before it gets a platform user.
		if got.User.State != "USER_STATE_ACTIVE" {
			return failure.New("the user is not active")
		}
		if got.User.Human == nil {
			return failure.New("the user is not a person")
		}
		if !got.User.Human.Email.IsVerified {
			return errEmailNotVerified
		}
		email, name = got.User.Human.Email.Email, got.User.Human.Profile.DisplayName
		if name == "" {
			name = email
		}
		return nil
	}); err != nil {
		return factors, err
	}

	var user *models.User
	if err := s.budget.stage(ctx, func(ctx context.Context) error {
		var err error
		user, err = p.teamSync.provision(ctx, factors.User.ID, email, name)
		return err
	}); err != nil {
		return factors, failure.Wrap("getting or creating the user", err)
	}

	s.signIn.UserID = user.ID
	s.signIn.ZitadelOrgID = factors.User.OrganizationID
	return factors, s.budget.stage(ctx, func(ctx context.Context) error {
		res, err := p.teamSync.sync.Apply(ctx, s.signIn)
		if err == nil {
			logger.Debugf("auth proxy: team sync outcome for user %s: %s", user.ID, res.Outcome)
		}
		return err
	})
}

// syncFailure is what the log says about a failed stage: the class of an upstream or database
// error, never its text, which can carry what a provider sent.
func syncFailure(err error) string {
	return failure.Class(err)
}
